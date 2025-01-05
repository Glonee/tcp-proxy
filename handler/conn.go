package handler

import (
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
	if r.Proto != "HTTP/3.0" && r.Proto != "webtransport" {
		return
	}
	sig := r.Header.Get("X-Request-Sig")
	msg := r.Header.Get("X-Request-Msg")
	if sig == "" || msg == "" {
		log.Printf("missing signature or message")
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if ok, err := secret.VerifyBase64(msg, sig); err != nil || !ok {
		log.Printf("failed to verify request: %v", err)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	h.mu.Lock()
	if _, ok := h.conns[msg]; ok {
		h.mu.Unlock()
		log.Printf("connection already exists, msg=%s", msg)
		w.WriteHeader(http.StatusConflict)
		return
	}
	h.conns[msg] = struct{}{}
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		delete(h.conns, msg)
	}()

	var tcpAddr *net.TCPAddr
	if port, err := strconv.Atoi(r.Header.Get("X-Port")); err != nil && port != 0 {
		tcpAddr = &net.TCPAddr{Port: port}
	}
	listener, err := net.ListenTCP("tcp", tcpAddr)
	if err != nil {
		log.Printf("failed to listen tcp: %v", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	defer listener.Close()
	w.Write([]byte(listener.Addr().String()))

	sess, err := h.WebTransportServer.Upgrade(w, r)
	if err != nil {
		log.Printf("failed to upgrade: %v", err)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	defer sess.CloseWithError(0, "server closed")
	ServeStream(sess, listener)
}

func ServeStream(session *webtransport.Session, listener *net.TCPListener) {
	tcpConnChan := make(chan *net.TCPConn)
	done := make(chan struct{})
	go func() {
		for {
			conn, err := listener.AcceptTCP()
			if err != nil {
				close(done)
				log.Printf("failed to accept tcp connection: %v", err)
				return
			}
			tcpConnChan <- conn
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
			go func() {
				err := utils.Pipe(conn, stream)
				if err != nil {
					log.Printf("failed to pipe: %v", err)
				}
			}()
		}
	}
}
