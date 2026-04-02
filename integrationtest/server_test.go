package integrationtest

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/Glonee/tcp-proxy/pkg/handler"
	"github.com/Glonee/tcp-proxy/pkg/model"
	"github.com/Glonee/tcp-proxy/pkg/secret"
	"github.com/Glonee/tcp-proxy/pkg/utils"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/webtransport-go"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/acme"
)

func setupServer(t *testing.T) (*webtransport.Dialer, string) {
	rootCA, rootKey, err := utils.GenerateRootCA(time.Hour * 24)
	require.NoError(t, err)

	// Use 127.0.0.1 for both cert and address to avoid lookup issues
	// We rely on utils.GenerateCert (modified) to put 127.0.0.1 in IPAddresses
	cert, key, err := utils.GenerateCert(rootCA, rootKey, time.Hour, []string{"localhost", "127.0.0.1"}, x509.ExtKeyUsageServerAuth)
	require.NoError(t, err)

	// Bind to a random UDP port
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := pc.LocalAddr().String()

	mux := http.NewServeMux()
	s := webtransport.Server{
		H3: http3.Server{
			EnableDatagrams: true,
			TLSConfig: &tls.Config{
				Certificates: []tls.Certificate{{
					Certificate: [][]byte{cert.Raw},
					PrivateKey:  key,
				}},
				NextProtos: []string{
					http3.NextProtoH3, "h2", "http/1.1",
					acme.ALPNProto,
				},
			},
		},
	}
	mux.Handle("/", &handler.ConnHandler{WebTransportServer: &s})
	s.H3.Handler = mux

	go func() {
		// Serve on the packet connection
		_ = s.Serve(pc)
	}()

	t.Cleanup(func() {
		_ = s.Close()
		_ = pc.Close()
	})

	certPool := x509.NewCertPool()
	certPool.AddCert(rootCA)
	dialer := &webtransport.Dialer{
		TLSClientConfig: &tls.Config{
			RootCAs: certPool,
		},
	}

	return dialer, "https://" + addr
}

func TestConnect(t *testing.T) {
	dialer, url := setupServer(t)
	require := require.New(t)
	sig, err := secret.GenerateSig(&model.MessageBlock{
		UserName:  "test1",
		ExpiredAt: time.Now().Add(time.Hour).Unix(),
	})
	require.NoError(err)
	header := make(http.Header)
	header.Add("X-Request-Msg", sig)
	header.Add("X-Port", "0") // Dynamic port
	resp, sess, err := dialer.Dial(context.Background(), url, header)
	require.NoError(err)
	defer resp.Body.Close()
	defer sess.CloseWithError(0, "client closed") //nolint:errcheck

	// Read assigned port
	portStr := resp.Header.Get("X-Assigned-Port")
	port, err := strconv.Atoi(portStr)
	require.NoError(err)
	require.NotEqual(0, port)

	var oneByte [1]byte

	go func() {
		conn, err := net.Dial("tcp", fmt.Sprintf("localhost:%d", port))
		require.NoError(err)
		defer conn.Close()
		_, err = conn.Write([]byte("foo"))
		require.NoError(err)
		var buf [32]byte
		n, err := conn.Read(buf[:])
		require.NoError(err)
		require.Equal(string(buf[:n]), "bar")
	}()

	stream, err := sess.AcceptStream(context.Background())
	require.NoError(err)
	defer stream.Close()
	_, err = stream.Read(oneByte[:])
	require.NoError(err)
	var buffer [32]byte
	n, err := stream.Read(buffer[:])
	require.NoError(err)
	require.Equal(string(buffer[:n]), "foo")
	_, err = stream.Write([]byte("bar"))
	require.NoError(err)

	// revert
	go func() {
		conn, err := net.Dial("tcp", fmt.Sprintf("localhost:%d", port))
		require.NoError(err)
		defer conn.Close()
		var buf [32]byte
		n, err := conn.Read(buf[:])
		require.NoError(err)
		require.Equal(string(buf[:n]), "bar")
		_, err = conn.Write([]byte("foo"))
		require.NoError(err)
	}()

	stream, err = sess.AcceptStream(context.Background())
	require.NoError(err)
	defer stream.Close()
	_, err = stream.Read(oneByte[:])
	require.NoError(err)
	_, err = stream.Write([]byte("bar"))
	require.NoError(err)
	n, err = stream.Read(buffer[:])
	require.NoError(err)
	require.Equal(string(buffer[:n]), "foo")
}

func TestUserConflict(t *testing.T) {
	dialer, url := setupServer(t)
	require := require.New(t)
	sig, err := secret.GenerateSig(&model.MessageBlock{
		UserName:  "test2",
		ExpiredAt: time.Now().Add(time.Hour).Unix(),
	})
	require.NoError(err)

	header := make(http.Header)
	header.Add("X-Request-Msg", sig)
	header.Add("X-Port", "0")
	resp, sess, err := dialer.Dial(context.Background(), url, header)
	require.NoError(err)
	defer resp.Body.Close()
	defer sess.CloseWithError(0, "client closed") //nolint:errcheck

	resp2, sess2, err := dialer.Dial(context.Background(), url, header)
	require.Error(err)
	defer resp2.Body.Close()
	require.Equal(http.StatusConflict, resp2.StatusCode)
	require.Nil(sess2)
}

func TestPortConflict(t *testing.T) {
	dialer, url := setupServer(t)
	require := require.New(t)
	sigA, err := secret.GenerateSig(&model.MessageBlock{
		UserName:  "a",
		ExpiredAt: time.Now().Add(time.Hour).Unix(),
	})
	require.NoError(err)

	sigB, err := secret.GenerateSig(&model.MessageBlock{
		UserName:  "b",
		ExpiredAt: time.Now().Add(time.Hour).Unix(),
	})
	require.NoError(err)

	headerA := make(http.Header)
	headerA.Add("X-Request-Msg", sigA)
	headerA.Add("X-Port", "0") // User A gets a random port
	respA, sessA, err := dialer.Dial(context.Background(), url, headerA)
	require.NoError(err)
	defer respA.Body.Close()
	defer sessA.CloseWithError(0, "client closed") //nolint:errcheck

	// Get the port assigned to A
	portStr := respA.Header.Get("X-Assigned-Port")

	headerB := make(http.Header)
	headerB.Add("X-Request-Msg", sigB)
	headerB.Add("X-Port", portStr) // User B tries to use the same port
	respB, sessB, err := dialer.Dial(context.Background(), url, headerB)
	require.Error(err)
	require.Equal(http.StatusInternalServerError, respB.StatusCode)
	require.Nil(sessB)
	_ = respB.Body.Close()
}

func TestInvalidUser(t *testing.T) {
	dialer, url := setupServer(t)
	require := require.New(t)
	sig, err := secret.GenerateSig(&model.MessageBlock{
		UserName:  "test3",
		ExpiredAt: time.Now().Add(-time.Hour).Unix(),
	})
	require.NoError(err)

	header := make(http.Header)
	header.Add("X-Request-Msg", sig)
	header.Add("X-Port", "0")
	resp, sess, err := dialer.Dial(context.Background(), url, header)
	require.Error(err)
	if resp != nil {
		require.Equal(http.StatusUnauthorized, resp.StatusCode)
		_ = resp.Body.Close()
	}
	require.Nil(sess)

	header = make(http.Header)
	header.Add("X-Port", "0")
	resp, sess, err = dialer.Dial(context.Background(), url, header)
	require.Error(err)
	if resp != nil {
		require.Equal(http.StatusBadRequest, resp.StatusCode)
		_ = resp.Body.Close()
	}
	require.Nil(sess)

	// Malformed X-Request-Msg
	header = make(http.Header)
	header.Add("X-Request-Msg", "malformed")
	header.Add("X-Port", "0")
	resp, sess, err = dialer.Dial(context.Background(), url, header)
	require.Error(err)
	if resp != nil {
		require.Equal(http.StatusUnauthorized, resp.StatusCode)
		_ = resp.Body.Close()
	}
	require.Nil(sess)

	client := &http.Client{
		Transport: &http3.Transport{
			TLSClientConfig: dialer.TLSClientConfig,
		},
	}
	resp, err = client.Get(url)
	require.NoError(err)
	defer resp.Body.Close()
}

func TestRandomPort(t *testing.T) {
	dialer, url := setupServer(t)
	require := require.New(t)
	sig, err := secret.GenerateSig(&model.MessageBlock{
		UserName:  "test4",
		ExpiredAt: time.Now().Add(time.Hour).Unix(),
	})
	require.NoError(err)

	header := make(http.Header)
	header.Add("X-Request-Msg", sig)
	// No X-Port, implies random
	resp, sess, err := dialer.Dial(context.Background(), url, header)
	require.NoError(err)
	defer resp.Body.Close()
	defer sess.CloseWithError(0, "client closed") //nolint:errcheck
	port, err := strconv.Atoi(resp.Header.Get("X-Assigned-Port"))
	require.NoError(err)
	require.NotEqual(0, port)

	conn, err := net.Dial("tcp", fmt.Sprintf("localhost:%d", port))
	require.NoError(err)
	defer conn.Close()
}