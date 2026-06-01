package handler

import (
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"sync"

	"github.com/Glonee/tcp-proxy/secret"
	"github.com/Glonee/tcp-proxy/utils"
	"github.com/quic-go/webtransport-go"
)

type ConnHandler struct {
	WebTransportServer *webtransport.Server
	mu                 sync.Mutex
	conns              map[string]struct{}
}

func (h *ConnHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect || r.Proto != "webtransport" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	msg := r.Header.Get("X-Request-Msg")
	if msg == "" {
		log.Printf("missing sign message")
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	name, ok := secret.VerifyRaw(msg)
	if !ok {
		log.Printf("failed to verify sign message")
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	h.mu.Lock()
	if _, ok := h.conns[name]; ok {
		h.mu.Unlock()
		log.Printf("connection already exists, name=%s", name)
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
	}()

	var tcpAddr *net.TCPAddr
	if port, err := strconv.Atoi(r.Header.Get("X-Port")); err == nil && port != 0 {
		tcpAddr = &net.TCPAddr{Port: port}
	}
	listener, err := net.ListenTCP("tcp", tcpAddr)
	if err != nil {
		log.Printf("failed to listen tcp: %v", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	defer listener.Close()
	w.Header().Set("X-Assigned-Port", strconv.Itoa(listener.Addr().(*net.TCPAddr).Port))

	sess, err := h.WebTransportServer.Upgrade(w, r)
	if err != nil {
		log.Printf("failed to upgrade: %v", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	defer sess.CloseWithError(0, "server closed") //nolint:errcheck
	ServeStream(sess, listener)
}

func ServeStream(session *webtransport.Session, listener *net.TCPListener) {
	tcpConnChan := make(chan *net.TCPConn)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.AcceptTCP()
			if err != nil {
				log.Printf("failed to accept tcp connection: %v", err)
				return
			}
			select {
			case tcpConnChan <- conn:
			case <-session.Context().Done():
				conn.Close()
				return
			}
		}
	}()
	for {
		select {
		case <-done:
			return
		case <-session.Context().Done():
			return
		case conn := <-tcpConnChan:
			stream, err := session.OpenStreamSync(session.Context())
			if err != nil {
				log.Printf("failed to open stream: %v", err)
				conn.Close()
				continue
			}
			go func(s, c io.ReadWriteCloser) {
				defer s.Close()
				defer c.Close()
				// the peer can know the stream exists only if it received something from it
				_, err := s.Write([]byte{0})
				if err != nil {
					return
				}
				err = utils.Pipe(c, s)
				if err != nil {
					log.Printf("failed to pipe: %v", err)
				}
			}(stream, conn)
		}
	}
}
