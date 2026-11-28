use std::net::SocketAddr;
use std::path::PathBuf;

use clap::{Parser, Subcommand};
use tokio::net::TcpListener;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

use cipherdeck_server::api::{build_router, AppState};
use cipherdeck_server::auth::{
    generate_token, hash_token, load_or_create_session_key, TokenVerifier,
};
use cipherdeck_server::config::Config;
use cipherdeck_server::rate_limit::RateLimiter;
use cipherdeck_server::storage::VaultStorage;

#[derive(Parser)]
#[command(
    name = "cipherdeck-server",
    version,
    about = "Lightweight, secure Linux backend for syncing encrypted .cdeck vaults"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,

    /// Path to TOML configuration file
    #[arg(short, long, env = "CIPHERDECK_CONFIG")]
    config: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the HTTP sync server (default)
    Serve {
        /// Path to TOML configuration file
        #[arg(short, long, env = "CIPHERDECK_CONFIG")]
        config: Option<PathBuf>,
    },
    /// Generate a new random bearer token and print its Argon2id hash
    GenToken,
    /// Hash an existing bearer token from stdin or argument with Argon2id
    HashToken {
        /// Token to hash (if omitted, reads one line from stdin)
        token: Option<String>,
    },
    /// Hash a user sync password from stdin or argument with Argon2id for [[auth.users]]
    HashPassword {
        /// Password to hash (if omitted, reads one line from stdin)
        password: Option<String>,
    },
    /// Validate configuration file + environment overrides and exit
    CheckConfig {
        /// Path to TOML configuration file
        #[arg(short, long, env = "CIPHERDECK_CONFIG")]
        config: Option<PathBuf>,
    },
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();

    match cli.command {
        Some(Commands::GenToken) => {
            let token = generate_token();
            match hash_token(&token) {
                Ok(hash) => {
                    println!("Bearer token (save securely, shown once):\n{token}\n");
                    println!("Argon2id PHC hash (add to auth.token_hashes or CIPHERDECK_TOKEN_HASHES):\n{hash}");
                }
                Err(e) => {
                    eprintln!("Failed to hash token: {e}");
                    std::process::exit(1);
                }
            }
        }
        Some(Commands::HashToken { token }) => {
            hash_secret_cli(token, "Token");
        }
        Some(Commands::HashPassword { password }) => {
            hash_secret_cli(password, "Password");
        }
        Some(Commands::CheckConfig { config }) => {
            let path = config.or(cli.config);
            match Config::load(path.as_deref()) {
                Ok(cfg) => {
                    println!(
                        "Configuration OK (listen={}, data_dir={}, users={}, tokens={})",
                        cfg.server.listen,
                        cfg.storage.data_dir.display(),
                        cfg.auth.users.len(),
                        cfg.auth.token_hashes.len() + cfg.auth.tokens.len()
                    );
                }
                Err(e) => {
                    eprintln!("Configuration error: {e}");
                    std::process::exit(1);
                }
            }
        }
        Some(Commands::Serve { config }) => {
            let path = config.or(cli.config);
            if let Err(e) = run_server(path).await {
                eprintln!("Server error: {e}");
                std::process::exit(1);
            }
        }
        None => {
            if let Err(e) = run_server(cli.config).await {
                eprintln!("Server error: {e}");
                std::process::exit(1);
            }
        }
    }
}

async fn run_server(config_path: Option<PathBuf>) -> Result<(), Box<dyn std::error::Error>> {
    let cfg = Config::load(config_path.as_deref())?;

    let env_filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(cfg.logging.level.clone()));
    tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_target(false)
        .init();

    let storage = VaultStorage::new(
        &cfg.storage.data_dir,
        cfg.storage.max_vault_size_bytes,
        cfg.storage.backups_keep,
        cfg.storage.validate_cdeck_magic,
    )
    .await?;

    let session_key = load_or_create_session_key(
        &cfg.storage.data_dir,
        cfg.auth.session_secret.as_deref(),
    )
    .await?;

    let auth = TokenVerifier::new(
        cfg.auth.token_hashes.clone(),
        cfg.auth.tokens.clone(),
        cfg.auth.users.clone(),
        session_key,
        cfg.auth.session_ttl_secs,
        cfg.auth.token_cache_ttl_secs,
    );
    let rate_limiter = RateLimiter::new(
        cfg.rate_limit.enabled,
        cfg.rate_limit.requests_per_minute,
        cfg.rate_limit.auth_failures_per_minute,
    );

    let state = AppState {
        storage,
        auth,
        rate_limiter,
        trust_proxy: cfg.server.trust_proxy,
    };

    let app = build_router(state);
    let addr: SocketAddr = cfg.server.listen.parse()?;
    let listener = TcpListener::bind(addr).await?;

    info!(
        listen = %addr,
        data_dir = %cfg.storage.data_dir.display(),
        trust_proxy = cfg.server.trust_proxy,
        "cipherdeck-server listening"
    );

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;

    info!("cipherdeck-server shut down cleanly");
    Ok(())
}

fn hash_secret_cli(secret: Option<String>, label: &str) {
    let val = match secret {
        Some(s) => s,
        None => {
            let mut buf = String::new();
            if let Err(e) = std::io::stdin().read_line(&mut buf) {
                eprintln!("Failed to read {label} from stdin: {e}");
                std::process::exit(1);
            }
            buf.trim_end_matches(&['\r', '\n'][..]).to_string()
        }
    };
    if val.is_empty() {
        eprintln!("{label} cannot be empty");
        std::process::exit(1);
    }
    match hash_token(&val) {
        Ok(hash) => println!("{hash}"),
        Err(e) => {
            eprintln!("Failed to hash {label}: {e}");
            std::process::exit(1);
        }
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(e) = tokio::signal::ctrl_c().await {
            error!("failed to install Ctrl+C handler: {e}");
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(e) => {
                error!("failed to install SIGTERM handler: {e}");
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    info!("shutdown signal received");
}
