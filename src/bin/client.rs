use anyhow::Result;
use clap::Parser;
use tokio::net::TcpStream;
use tracing::{error, info};
use wtransport::{ClientConfig, Endpoint, Connection};
use wtransport::endpoint::ConnectOptions;

use tcp_proxy::model::MessageBlock;
use tcp_proxy::secret;
use tcp_proxy::telemetry;

#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    #[arg(short, long)]
    server: String,

    #[arg(short, long)]
    user: String,

    #[arg(short, long, default_value = "localhost:8080")]
    target: String,

    #[arg(short, long, default_value = "0")]
    port: u16,

    #[arg(long, default_value = "priv.pem")]
    priv_key: String,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    telemetry::init_logger("info");

    let priv_pem = std::fs::read(&args.priv_key)?;
    secret::set_private_key(&priv_pem)?;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs() as i64;
    
    let msg = MessageBlock {
        user_name: args.user.clone(),
        expired_at: now + 24 * 3600,
    };

    let sig = secret::generate_sig(&msg)?;

    let config = ClientConfig::builder()
        .with_bind_default()
        .with_no_cert_validation()
        .build();

    let endpoint = Endpoint::client(config)?;

    info!("Connecting to server: {} for user: {}", args.server, args.user);
    
    let connect_options = ConnectOptions::builder(&args.server)
        .add_header("x-request-msg", &sig)
        .add_header("x-port", &args.port.to_string())
        .build();

    let connection: Connection = endpoint.connect(connect_options).await?;
    info!("Connected to server");

    loop {
        let stream = connection.accept_bi().await?;
        info!("Accepted new stream from server");

        let target = args.target.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_stream(stream, target).await {
                error!("error handling stream: {}", e);
            }
        });
    }
}

async fn handle_stream(stream: (wtransport::stream::SendStream, wtransport::stream::RecvStream), target: String) -> Result<()> {
    let (mut wt_send, mut wt_recv) = stream;

    // Read handshake byte
    let mut buf = [0u8; 1];
    wt_recv.read_exact(&mut buf).await?;

    let tcp_conn = TcpStream::connect(&target).await?;
    info!("Connected to local target: {}", target);

    let (mut tcp_read, mut tcp_write) = tcp_conn.into_split();

    let upload = tokio::spawn(async move {
        let n = tokio::io::copy(&mut tcp_read, &mut wt_send).await?;
        wt_send.finish().await?;
        Ok::<u64, anyhow::Error>(n)
    });

    let download = tokio::spawn(async move {
        let n = tokio::io::copy(&mut wt_recv, &mut tcp_write).await?;
        Ok::<u64, anyhow::Error>(n)
    });

    tokio::select! {
        res = upload => { res??; },
        res = download => { res??; },
    }

    Ok(())
}
