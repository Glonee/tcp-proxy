use tracing_subscriber::{fmt, prelude::*, EnvFilter};
use metrics::{gauge, counter};
use metrics_exporter_prometheus::PrometheusBuilder;
use anyhow::Result;

pub fn init_logger(level: &str) {
    let filter = EnvFilter::try_from_default_env()
        .or_else(|_| EnvFilter::try_new(level))
        .unwrap_or_else(|_| EnvFilter::new("info"));

    tracing_subscriber::registry()
        .with(fmt::layer().json())
        .with(filter)
        .init();
}

pub fn start_metrics_server(port: u16) -> Result<()> {
    let builder = PrometheusBuilder::new();
    builder
        .with_http_listener(([0, 0, 0, 0], port))
        .install()?;
    Ok(())
}

pub fn connections_active_inc(user: &str) {
    gauge!("tcp_proxy_connections_active", "user" => user.to_string()).increment(1.0);
}

pub fn connections_active_dec(user: &str) {
    gauge!("tcp_proxy_connections_active", "user" => user.to_string()).decrement(1.0);
}

pub fn streams_active_inc(user: &str) {
    gauge!("tcp_proxy_streams_active", "user" => user.to_string()).increment(1.0);
}

pub fn streams_active_dec(user: &str) {
    gauge!("tcp_proxy_streams_active", "user" => user.to_string()).decrement(1.0);
}

pub fn bytes_transferred_add(user: &str, direction: &str, amount: u64) {
    counter!("tcp_proxy_bytes_total", "user" => user.to_string(), "direction" => direction.to_string()).increment(amount);
}
