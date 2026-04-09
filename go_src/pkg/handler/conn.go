package handler

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"sync"

	"github.com/Glonee/tcp-proxy/pkg/secret"
	"github.com/Glonee/tcp-proxy/pkg/telemetry"
	"github.com/quic-go/webtransport-go"
	"golang.org/x/sync/errgroup"
)

type ConnHandler struct {
	WebTransportServer *webtransport.Server
	mu                 sync.Mutex
	conns              map[string]struct{}
}

func (h *ConnHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	logger := slog.With("method", r.Method, "proto", r.Proto, "remote_addr", r.RemoteAddr)

	if r.Method != http.MethodConnect || r.Proto != "webtransport" {
		logger.Debug("unsupported request")
		return
	}
	msg := r.Header.Get("X-Request-Msg")
	if msg == "" {
		logger.Warn("missing sign message")
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	name, ok := secret.VerifyRaw(msg)
	if !ok {
		logger.Warn("failed to verify sign message")
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	logger = logger.With("user", name)
	logger.Info("authenticating user")

	h.mu.Lock()
	if _, ok := h.conns[name]; ok {
		h.mu.Unlock()
		logger.Warn("connection already exists")
		w.WriteHeader(http.StatusConflict)
		return
	}
	if h.conns == nil {
		h.conns = make(map[string]struct{})
	}
	h.conns[name] = struct{}{}
	h.mu.Unlock()

	defer func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		delete(h.conns, name)
		telemetry.ConnectionsActive.WithLabelValues(name).Dec()
		logger.Info("connection closed")
	}()

	telemetry.ConnectionsActive.WithLabelValues(name).Inc()

	var tcpAddr *net.TCPAddr
	if port, err := strconv.Atoi(r.Header.Get("X-Port")); err == nil && port != 0 {
		tcpAddr = &net.TCPAddr{Port: port}
	}
	listener, err := net.ListenTCP("tcp", tcpAddr)
	if err != nil {
		logger.Error("failed to listen tcp", "error", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	defer listener.Close()

	assignedPort := listener.Addr().(*net.TCPAddr).Port
	logger = logger.With("assigned_port", assignedPort)
	w.Header().Set("X-Assigned-Port", strconv.Itoa(assignedPort))

	sess, err := h.WebTransportServer.Upgrade(w, r)
	if err != nil {
		logger.Error("failed to upgrade", "error", err)
		return
	}
	defer sess.CloseWithError(0, "server closed") //nolint:errcheck

	logger.Info("connection upgraded to WebTransport")
	ServeStream(sess, listener, logger, name)
}

func ServeStream(session *webtransport.Session, listener *net.TCPListener, logger *slog.Logger, userName string) {
	ctx, cancel := context.WithCancel(session.Context())
	defer cancel()

	tcpConnChan := make(chan *net.TCPConn)
	go func() {
		for {
			conn, err := listener.AcceptTCP()
			if err != nil {
				select {
				case <-ctx.Done():
				default:
					logger.Error("failed to accept tcp connection", "error", err)
				}
				return
			}
			tcpConnChan <- conn
		}
	}()

	for {
		select {
		case <-ctx.Done():
			return
		case conn := <-tcpConnChan:
			stream, err := session.OpenStreamSync(ctx)
			if err != nil {
				logger.Error("failed to open stream", "error", err)
				conn.Close()
				continue
			}
			telemetry.StreamsActive.WithLabelValues(userName).Inc()
			go func(s webtransport.Stream, c *net.TCPConn) {
				defer s.Close()
				defer c.Close()
				defer telemetry.StreamsActive.WithLabelValues(userName).Dec()

				// the peer can know the stream exists only if it received something from it
				_, err := s.Write([]byte{0})
				if err != nil {
					return
				}

				// Instrumented pipe
				err = pipe(c, s, userName)
				if err != nil {
					logger.Debug("stream finished", "error", err)
				}
			}(stream, conn)
		}
	}
}

func pipe(c *net.TCPConn, s webtransport.Stream, user string) error {
	var eg errgroup.Group
	eg.Go(func() error {
		n, err := io.Copy(s, c)
		telemetry.BytesTransferred.WithLabelValues(user, "upload").Add(float64(n))
		return err
	})
	eg.Go(func() error {
		n, err := io.Copy(c, s)
		telemetry.BytesTransferred.WithLabelValues(user, "download").Add(float64(n))
		return err
	})
	err := eg.Wait()
	if err != nil && err != io.EOF {
		return err
	}
	return nil
}
