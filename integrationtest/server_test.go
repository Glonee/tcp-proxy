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

	"github.com/Glonee/tcp-proxy/handler"
	"github.com/Glonee/tcp-proxy/model"
	"github.com/Glonee/tcp-proxy/secret"
	"github.com/Glonee/tcp-proxy/utils"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/webtransport-go"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/acme"
)

var dialer *webtransport.Dialer

func TestMain(m *testing.M) {
	rootCA, rootKey, err := utils.GenerateRootCA(time.Hour * 24)
	if err != nil {
		panic(err)
	}
	cert, key, err := utils.GenerateCert(rootCA, rootKey, time.Hour, []string{"localhost"}, x509.ExtKeyUsageServerAuth)
	if err != nil {
		panic(err)
	}
	certPool := x509.NewCertPool()
	certPool.AddCert(rootCA)
	dialer = &webtransport.Dialer{
		TLSClientConfig: &tls.Config{
			RootCAs: certPool,
		},
	}
	s := webtransport.Server{
		H3: http3.Server{
			Addr: ":45678",
			TLSConfig: &tls.Config{
				Certificates: []tls.Certificate{{
					Certificate: [][]byte{cert.Raw},
					PrivateKey:  key,
				}},
				NextProtos: []string{
					http3.NextProtoH3, "h2", "http/1.1",
					acme.ALPNProto, // enable tls-alpn ACME challenges
				},
			},
		},
	}
	http.Handle("/", &handler.ConnHandler{WebTransportServer: &s})
	go func() {
		err := s.ListenAndServe()
		if err != nil {
			panic(err)
		}
	}()
	defer s.Close()
	m.Run()
}

func TestConnect(t *testing.T) {
	require := require.New(t)
	sig, err := secret.GenerateSig(&model.MessageBlock{
		UserName:  "test1",
		ExpiredAt: time.Now().Add(time.Hour).Unix(),
	})
	require.NoError(err)
	header := make(http.Header)
	header.Add("X-Request-Msg", sig)
	header.Add("X-Port", "25565")
	resp, sess, err := dialer.Dial(context.Background(), "https://localhost:45678", header)
	require.NoError(err)
	defer resp.Body.Close()
	defer sess.CloseWithError(0, "client closed") //nolint:errcheck
	var buf [32]byte
	n, err := resp.Body.Read(buf[:])
	require.NoError(err)
	require.Equal("25565", string(buf[:n]))
	var oneByte [1]byte

	go func() {
		conn, err := net.Dial("tcp", "localhost:25565")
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
	n, err = stream.Read(buffer[:])
	require.NoError(err)
	require.Equal(string(buffer[:n]), "foo")
	_, err = stream.Write([]byte("bar"))
	require.NoError(err)

	// revert
	go func() {
		conn, err := net.Dial("tcp", "localhost:25565")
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
	require := require.New(t)
	sig, err := secret.GenerateSig(&model.MessageBlock{
		UserName:  "test2",
		ExpiredAt: time.Now().Add(time.Hour).Unix(),
	})
	require.NoError(err)

	header := make(http.Header)
	header.Add("X-Request-Msg", sig)
	header.Add("X-Port", "25566")
	resp, sess, err := dialer.Dial(context.Background(), "https://localhost:45678", header)
	require.NoError(err)
	defer resp.Body.Close()
	defer sess.CloseWithError(0, "client closed") //nolint:errcheck

	resp2, sess2, err := dialer.Dial(context.Background(), "https://localhost:45678", header)
	require.Error(err)
	defer resp2.Body.Close()
	require.Equal(http.StatusConflict, resp2.StatusCode)
	require.Nil(sess2)
}

func TestPortConfilct(t *testing.T) {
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
	headerA.Add("X-Port", "25567")
	respA, sessA, err := dialer.Dial(context.Background(), "https://localhost:45678", headerA)
	require.NoError(err)
	defer respA.Body.Close()
	defer sessA.CloseWithError(0, "client closed") //nolint:errcheck

	headerB := make(http.Header)
	headerB.Add("X-Request-Msg", sigB)
	headerB.Add("X-Port", "25567")
	respB, sessB, err := dialer.Dial(context.Background(), "https://localhost:45678", headerB)
	require.Error(err)
	require.Equal(http.StatusInternalServerError, respB.StatusCode)
	require.Nil(sessB)
	respB.Body.Close()
}

func TestInvalidUser(t *testing.T) {
	require := require.New(t)
	sig, err := secret.GenerateSig(&model.MessageBlock{
		UserName:  "test3",
		ExpiredAt: time.Now().Add(-time.Hour).Unix(),
	})
	require.NoError(err)

	header := make(http.Header)
	header.Add("X-Request-Msg", sig)
	header.Add("X-Port", "25565")
	resp, sess, err := dialer.Dial(context.Background(), "https://localhost:45678", header)
	require.Error(err)
	require.Equal(http.StatusUnauthorized, resp.StatusCode)
	require.Nil(sess)
	resp.Body.Close()

	header = make(http.Header)
	header.Add("X-Port", "25565")
	resp, sess, err = dialer.Dial(context.Background(), "https://localhost:45678", header)
	require.Error(err)
	require.Equal(http.StatusBadRequest, resp.StatusCode)
	require.Nil(sess)
	resp.Body.Close()

	client := &http.Client{
		Transport: &http3.Transport{
			TLSClientConfig: dialer.TLSClientConfig,
		},
	}
	resp, err = client.Get("https://localhost:45678")
	require.NoError(err)
	defer resp.Body.Close()
}

func TestRandomPort(t *testing.T) {
	require := require.New(t)
	sig, err := secret.GenerateSig(&model.MessageBlock{
		UserName:  "test4",
		ExpiredAt: time.Now().Add(time.Hour).Unix(),
	})
	require.NoError(err)

	header := make(http.Header)
	header.Add("X-Request-Msg", sig)
	resp, sess, err := dialer.Dial(context.Background(), "https://localhost:45678", header)
	require.NoError(err)
	defer resp.Body.Close()
	defer sess.CloseWithError(0, "client closed") //nolint:errcheck
	var buf [32]byte
	n, err := resp.Body.Read(buf[:])
	require.NoError(err)
	port, err := strconv.Atoi(string(buf[:n]))
	require.NoError(err)
	require.NotEqual(0, port)

	conn, err := net.Dial("tcp", fmt.Sprintf("localhost:%d", port))
	require.NoError(err)
	defer conn.Close()
}
