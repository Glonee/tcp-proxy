use anyhow::{anyhow, Result};
use clap::Parser;
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};
use tcp_proxy::model::MessageBlock;
use tcp_proxy::secret;

#[derive(Parser, Debug)]
#[command(author, version, about, long_about = None)]
struct Args {
    username: String,
    valid_days: u64,
    priv_pem: Option<String>,
}

fn main() -> Result<()> {
    let args = Args::parse();

    if let Some(priv_path) = args.priv_pem {
        let pem_bytes = fs::read(priv_path)?;
        secret::set_private_key(&pem_bytes)?;
    } else {
        // Try to read from default location or use embedded?
        // The Go version panics if not set.
        // For now, assume it's provided or we'll need it.
        // We can use include_bytes! for default if we have one.
        return Err(anyhow!("private key PEM file is required (use --priv-pem)"));
    }

    let expired_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_secs() as i64
        + (args.valid_days * 24 * 3600) as i64;

    let msg = MessageBlock {
        user_name: args.username.clone(),
        expired_at,
    };

    let sig_str = secret::generate_sig(&msg)?;
    let filename = format!("{}.sig", args.username);
    fs::write(&filename, sig_str)?;

    println!("Generated signature file: {}", filename);
    Ok(())
}
