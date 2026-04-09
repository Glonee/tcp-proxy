use anyhow::{anyhow, Result};
use dashmap::DashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener as TokioTcpListener;
use tokio::net::TcpStream as TokioTcpStream;
use tracing::{error, info, warn};
use wtransport::{Endpoint, ServerConfig, Identity, Connection};

use tcp_proxy::config::Config;
use tcp_proxy::secret;
use tcp_proxy::telemetry;

#[tokio::main]
async fn main() -> Result<()> {
    let cfg = Config::load();
    telemetry::init_logger(&cfg.log_level);

    if cfg.domain.is_empty() {
        error!("DOMAIN environment variable or config is required");
        std::process::exit(1);
    }

    if let Ok(pub_pem) = std::fs::read("pub.pem") {
        secret::set_public_key(&pub_pem)?;
    } else {
        warn!("pub.pem not found in current directory");
    }

    let metrics_port = cfg.metrics_port;
    tokio::spawn(async move {
        if let Err(e) = telemetry::start_metrics_server(metrics_port) {
            error!("failed to start metrics server: {}", e);
        }
    });

    let identity = if std::path::Path::new("cert.pem").exists() && std::path::Path::new("key.pem").exists() {
        Identity::load_pemfiles("cert.pem", "key.pem").await?
    } else {
        info!("Generating self-signed certificate");
        Identity::self_signed(["localhost", &cfg.domain])?
    };

    let server_config = ServerConfig::builder()
        .with_bind_address(SocketAddr::from(([0, 0, 0, 0], cfg.port)))
        .with_identity(identity)
        .build();

    let endpoint = Endpoint::server(server_config)?;
    info!("Starting WebTransport server on :{}, domain: {}", cfg.port, cfg.domain);

    let active_conns = Arc::new(DashMap::<String, ()>::new());

    loop {
        let incoming = endpoint.accept().await;
        let active_conns = Arc::clone(&active_conns);
        
        tokio::spawn(async move {
            let session_request = match incoming.await {
                Ok(r) => r,
                Err(e) => {
                    error!("error during QUIC handshake: {}", e);
                    return;
                }
            };
            if let Err(e) = handle_session_request(session_request, active_conns).await {
                error!("error handling request: {}", e);
            }
        });
    }
}

async fn handle_session_request(request: wtransport::endpoint::SessionRequest, active_conns: Arc<DashMap<String, ()>>) -> Result<()> {
    let headers = request.headers();
    
    let msg = headers.get("x-request-msg")
        .ok_or_else(|| anyhow!("missing x-request-msg header"))?;
    
    let user_name = secret::verify_raw(msg)
        .ok_or_else(|| anyhow!("failed to verify signature"))?;
        
    info!("authenticating user: {}", user_name);
    
    if active_conns.contains_key(&user_name) {
        warn!("connection already exists for user: {}", user_name);
        return Err(anyhow!("connection already exists"));
    }
    
    active_conns.insert(user_name.clone(), ());
    telemetry::connections_active_inc(&user_name);
    
    let _conn_guard = scopeguard::guard(user_name.clone(), |user_name| {
        active_conns.remove(&user_name);
        telemetry::connections_active_dec(&user_name);
        info!("connection closed for user: {}", user_name);
    });

    let requested_port: u16 = headers.get("x-port")
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(0);

    let tcp_listener = TokioTcpListener::bind(SocketAddr::from(([0, 0, 0, 0], requested_port))).await?;
    let assigned_port = tcp_listener.local_addr()?.port();
    info!("assigned port: {} for user: {}", assigned_port, user_name);

    let connection: Connection = request.accept().await?;
    info!("connection established for user: {}", user_name);

    loop {
        let (tcp_conn, remote_addr) = tcp_listener.accept().await?;
        info!("accepted TCP connection from {} for user: {}", remote_addr, user_name);
        
        let connection = connection.clone();
        let user_name = user_name.clone();
        
        tokio::spawn(async move {
            if let Err(e) = handle_tcp_stream(connection, tcp_conn, user_name).await {
                error!("error handling tcp stream: {}", e);
            }
        });
    }
}

async fn handle_tcp_stream(connection: Connection, tcp_conn: TokioTcpStream, user_name: String) -> Result<()> {
    let stream = connection.open_bi().await?.await?;
    telemetry::streams_active_inc(&user_name);
    
    let _stream_guard = scopeguard::guard(user_name.clone(), |user_name| {
        telemetry::streams_active_dec(&user_name);
    });

    let (mut wt_send, mut wt_recv) = (stream.0, stream.1);

    // Handshake byte
    wt_send.write_all(&[0]).await?;

    let (mut tcp_read, mut tcp_write) = tcp_conn.into_split();

    let user1 = user_name.clone();
    let upload = tokio::spawn(async move {
        let n = tokio::io::copy(&mut tcp_read, &mut wt_send).await?;
        telemetry::bytes_transferred_add(&user1, "upload", n);
        wt_send.finish().await?;
        Ok::<u64, anyhow::Error>(n)
    });

    let user2 = user_name.clone();
    let download = tokio::spawn(async move {
        let n = tokio::io::copy(&mut wt_recv, &mut tcp_write).await?;
        telemetry::bytes_transferred_add(&user2, "download", n);
        Ok::<u64, anyhow::Error>(n)
    });

    tokio::select! {
        res = upload => { if let Err(e) = res? { warn!("upload error: {}", e); } }
        res = download => { if let Err(e) = res? { warn!("download error: {}", e); } }
    }

    Ok(())
}
