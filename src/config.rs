use clap::Parser;

#[derive(Parser, Debug, Clone)]
pub struct Config {
    #[arg(long, env = "DOMAIN")]
    pub domain: String,

    #[arg(long, env = "PORT", default_value = "443")]
    pub port: u16,

    #[arg(long, env = "METRICS_PORT", default_value = "9090")]
    pub metrics_port: u16,

    #[arg(long, env = "LOG_LEVEL", default_value = "info")]
    pub log_level: String,
}

impl Config {
    pub fn load() -> Self {
        Self::parse()
    }
}
