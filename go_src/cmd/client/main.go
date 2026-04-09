package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/Glonee/tcp-proxy/pkg/model"
	"github.com/Glonee/tcp-proxy/pkg/secret"
	"github.com/quic-go/webtransport-go"
	"github.com/spf13/cobra"
)

var (
	serverURL   string
	userName    string
	localTarget string
	remotePort  int
)

func main() {
	var rootCmd = &cobra.Command{
		Use:   "tcp-proxy-client",
		Short: "TCP Proxy Client using WebTransport",
		RunE:  runClient,
	}

	rootCmd.Flags().StringVarP(&serverURL, "server", "s", "", "Server URL (e.g., https://example.com)")
	rootCmd.Flags().StringVarP(&userName, "user", "u", "", "User name for authentication")
	rootCmd.Flags().StringVarP(&localTarget, "target", "t", "localhost:8080", "Local target to forward to")
	rootCmd.Flags().IntVarP(&remotePort, "port", "p", 0, "Remote port to request (0 for random)")

	rootCmd.MarkFlagRequired("server")
	rootCmd.MarkFlagRequired("user")

	if err := rootCmd.Execute(); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
}

func runClient(cmd *cobra.Command, args []string) error {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(logger)

	sig, err := secret.GenerateSig(&model.MessageBlock{
		UserName:  userName,
		ExpiredAt: time.Now().Add(time.Hour * 24).Unix(),
	})
	if err != nil {
		return fmt.Errorf("failed to generate signature: %w", err)
	}

	dialer := &webtransport.Dialer{
		TLSClientConfig: &tls.Config{
			// In enterprise, we might want to verify certs properly.
			// For now, we assume valid certs or system trust.
		},
	}

	header := make(http.Header)
	header.Add("X-Request-Msg", sig)
	if remotePort != 0 {
		header.Add("X-Port", fmt.Sprintf("%d", remotePort))
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	logger.Info("Connecting to server", "url", serverURL, "user", userName)
	resp, sess, err := dialer.Dial(ctx, serverURL, header)
	if err != nil {
		return fmt.Errorf("failed to dial: %w", err)
	}
	defer resp.Body.Close()
	defer sess.CloseWithError(0, "client closed")

	assignedPort := resp.Header.Get("X-Assigned-Port")
	logger.Info("Connected", "assigned_remote_port", assignedPort, "forwarding_to", localTarget)

	for {
		stream, err := sess.AcceptStream(ctx)
		if err != nil {
			logger.Error("failed to accept stream", "error", err)
			return err
		}

		go handleStream(stream, localTarget, logger)
	}
}

func handleStream(stream webtransport.Stream, target string, logger *slog.Logger) {
	defer stream.Close()

	// Read the initial byte (handshake)
	var buf [1]byte
	_, err := stream.Read(buf[:])
	if err != nil {
		logger.Error("failed to read handshake byte", "error", err)
		return
	}

	conn, err := net.Dial("tcp", target)
	if err != nil {
		logger.Error("failed to connect to local target", "target", target, "error", err)
		return
	}
	defer conn.Close()

	errChan := make(chan error, 2)
	go func() {
		_, err := io.Copy(conn, stream)
		errChan <- err
	}()
	go func() {
		_, err := io.Copy(stream, conn)
		errChan <- err
	}()

	err = <-errChan
	if err != nil && err != io.EOF {
		logger.Debug("stream closed with error", "error", err)
	}
}
