package main

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"github.com/Glonee/tcp-proxy/pkg/config"
	"github.com/Glonee/tcp-proxy/pkg/handler"
	"github.com/Glonee/tcp-proxy/pkg/telemetry"
	"github.com/Glonee/tcp-proxy/pkg/utils"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/webtransport-go"
	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
	"golang.org/x/sync/errgroup"
)

func main() {
	cfg, err := config.LoadConfig()
	if err != nil {
		fmt.Printf("failed to load config: %v\n", err)
		os.Exit(1)
	}

	telemetry.InitLogger(cfg.GetSlogLevel())

	if cfg.Domain == "" {
		slog.Error("DOMAIN environment variable or config is required")
		os.Exit(1)
	}

	manager := autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		HostPolicy: autocert.HostWhitelist(cfg.Domain),
		Cache:      autocert.DirCache(utils.CacheDir("golang-autocert")),
	}
	s := webtransport.Server{
		H3: http3.Server{
			Addr: fmt.Sprintf(":%d", cfg.Port),
			TLSConfig: &tls.Config{
				GetCertificate: manager.GetCertificate,
				NextProtos: []string{
					http3.NextProtoH3, "h2", "http/1.1",
					acme.ALPNProto, // enable tls-alpn ACME challenges
				},
			},
		},
	}
	http.Handle("/", &handler.ConnHandler{WebTransportServer: &s})
	http.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("OK"))
	})
	s.H3.Handler = http.DefaultServeMux

	g, ctx := errgroup.WithContext(context.Background())

	// Use signal handling
	sigCtx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	g.Go(func() error {
		slog.Info("Starting WebTransport server", "addr", s.H3.Addr, "domain", cfg.Domain)
		return s.ListenAndServe()
	})

	g.Go(func() error {
		metricsAddr := fmt.Sprintf(":%d", cfg.MetricsPort)
		return telemetry.StartMetricsServer(metricsAddr)
	})

	g.Go(func() error {
		<-sigCtx.Done()
		slog.Info("Shutting down servers...")
		return s.Close()
	})

	if err := g.Wait(); err != nil && err != http.ErrServerClosed {
		slog.Error("Server error", "error", err)
		os.Exit(1)
	}
}
