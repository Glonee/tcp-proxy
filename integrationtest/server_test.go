package integrationtest

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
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
	m.Run()
}

func TestConnect(t *testing.T) {
	require := require.New(t)
	sig, err := secret.GenerateSig(&model.MessageBlock{
		UserName:  "test",
		ExpiredAt: time.Now().Add(time.Hour).Unix(),
	})
	require.NoError(err)
	header := make(http.Header)
	header.Add("X-Request-Msg", sig)
	header.Add("X-Port", "25565")
	resp, sess, err := dialer.Dial(context.Background(), "https://localhost:45678", header)
	require.NoError(err)
	defer resp.Body.Close()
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
