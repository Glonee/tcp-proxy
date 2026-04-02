package telemetry

import (
	"context"
	"log/slog"
	"net/http"
	"os"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

var (
	ConnectionsActive = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "tcp_proxy_connections_active",
		Help: "Number of active WebTransport connections",
	}, []string{"user"})

	StreamsActive = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Name: "tcp_proxy_streams_active",
		Help: "Number of active proxy streams",
	}, []string{"user"})

	BytesTransferred = promauto.NewCounterVec(prometheus.CounterOpts{
		Name: "tcp_proxy_bytes_total",
		Help: "Total number of bytes transferred",
	}, []string{"user", "direction"})
)

func InitLogger(level slog.Level) {
	opts := &slog.HandlerOptions{
		Level: level,
	}
	handler := slog.NewJSONHandler(os.Stdout, opts)
	logger := slog.New(handler)
	slog.SetDefault(logger)
}

func StartMetricsServer(addr string) error {
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.Handler())
	server := &http.Server{
		Addr:    addr,
		Handler: mux,
	}
	slog.Info("Starting metrics server", "addr", addr)
	return server.ListenAndServe()
}

type contextKey string

const LoggerKey contextKey = "logger"

func WithLogger(ctx context.Context, logger *slog.Logger) context.Context {
	return context.WithValue(ctx, LoggerKey, logger)
}

func FromContext(ctx context.Context) *slog.Logger {
	if logger, ok := ctx.Value(LoggerKey).(*slog.Logger); ok {
		return logger
	}
	return slog.Default()
}
