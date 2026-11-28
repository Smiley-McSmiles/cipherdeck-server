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
use cipherdeck_server::config::{
    resolve_writable_caddy_env_path, resolve_writable_config_path, upsert_caddy_domain,
    upsert_user_in_toml, validate_caddy_domain, validate_username, Config, ConfigError,
};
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

    /// Set CIPHERDECK_DOMAIN in /etc/cipherdeck/caddy.env (shorthand for `set-domain <DOMAIN>`)
    #[arg(long, value_name = "DOMAIN")]
    domain: Option<String>,

    /// Path to Caddy environment file (used with --domain; defaults to /etc/cipherdeck/caddy.env if present)
    #[arg(long, value_name = "PATH")]
    caddy_env: Option<PathBuf>,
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
    /// Hash a user sync password from stdin or argument with Argon2id (optionally writing to TOML)
    HashPassword {
        /// Password to hash (if omitted, reads interactively or from stdin)
        password: Option<String>,
        /// Username to add/update in [[auth.users]] in the config file
        #[arg(short, long)]
        username: Option<String>,
        /// Path to TOML configuration file
        #[arg(short, long, env = "CIPHERDECK_CONFIG")]
        config: Option<PathBuf>,
    },
    /// Add or update a [[auth.users]] user in cipherdeck-server.toml (hashes password with Argon2id)
    AddUser {
        /// Username to add or update
        username: String,
        /// Sync password (if omitted, prompts interactively or reads from stdin)
        #[arg(short, long)]
        password: Option<String>,
        /// Path to TOML configuration file (defaults to /etc/cipherdeck/cipherdeck-server.toml if present)
        #[arg(short, long, env = "CIPHERDECK_CONFIG")]
        config: Option<PathBuf>,
    },
    /// Set CIPHERDECK_DOMAIN in caddy.env (e.g. vault.example.com or example.com:9443)
    SetDomain {
        /// Domain (and optional custom port) for Caddy to serve
        domain: String,
        /// Path to Caddy environment file (defaults to /etc/cipherdeck/caddy.env if present)
        #[arg(long, value_name = "PATH")]
        caddy_env: Option<PathBuf>,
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
        Some(Commands::HashPassword {
            password,
            username,
            config,
        }) => {
            if let Some(user) = username {
                let path = config.or(cli.config);
                add_user_cli(&user, password, path);
            } else {
                hash_secret_cli(password, "Password");
            }
        }
        Some(Commands::AddUser {
            username,
            password,
            config,
        }) => {
            let path = config.or(cli.config);
            add_user_cli(&username, password, path);
        }
        Some(Commands::SetDomain { domain, caddy_env }) => {
            set_domain_cli(&domain, caddy_env.or(cli.caddy_env));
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
            if let Some(domain) = cli.domain {
                set_domain_cli(&domain, cli.caddy_env);
            } else if let Err(e) = run_server(cli.config).await {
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

fn read_secret_line(prompt: &str) -> Result<String, String> {
    use std::io::{IsTerminal, Write};
    let stdin = std::io::stdin();
    let is_tty = stdin.is_terminal();
    if is_tty {
        eprint!("{prompt}");
        let _ = std::io::stderr().flush();
        #[cfg(unix)]
        let _ = std::process::Command::new("stty").arg("-echo").status();
    }

    let mut buf = String::new();
    let read_res = stdin.read_line(&mut buf);

    if is_tty {
        #[cfg(unix)]
        let _ = std::process::Command::new("stty").arg("echo").status();
        eprintln!();
    }

    read_res.map_err(|e| format!("Failed to read input: {e}"))?;
    Ok(buf.trim_end_matches(&['\r', '\n'][..]).to_string())
}

fn read_secret_confirmed(prompt: &str, confirm_prompt: &str) -> Result<String, String> {
    use std::io::IsTerminal;
    let first = read_secret_line(prompt)?;
    if std::io::stdin().is_terminal() {
        let second = read_secret_line(confirm_prompt)?;
        if first != second {
            return Err("Passwords do not match".to_string());
        }
    }
    Ok(first)
}

fn add_user_cli(username: &str, password: Option<String>, config: Option<PathBuf>) {
    if let Err(e) = validate_username(username, "username") {
        eprintln!("Invalid username: {e}");
        std::process::exit(1);
    }

    let pw = match password {
        Some(p) => p,
        None => match read_secret_confirmed(
            &format!("Sync password for '{username}': "),
            "Confirm password: ",
        ) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("{e}");
                std::process::exit(1);
            }
        },
    };

    if pw.is_empty() {
        eprintln!("Password cannot be empty");
        std::process::exit(1);
    }

    let hash = match hash_token(&pw) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("Failed to hash password: {e}");
            std::process::exit(1);
        }
    };

    let cfg_path = resolve_writable_config_path(config);
    match upsert_user_in_toml(&cfg_path, username, &hash) {
        Ok(updated) => {
            let action = if updated { "Updated" } else { "Added" };
            println!("{action} user '{username}' in {}", cfg_path.display());
            println!("Restart cipherdeck-server if it is already running to pick up the change.");
        }
        Err(ConfigError::Io { path, source })
            if source.kind() == std::io::ErrorKind::PermissionDenied =>
        {
            eprintln!(
                "Permission denied writing {}: {source}\nHint: try running with sudo: sudo cipherdeck-server add-user {username}",
                path.display()
            );
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("Failed to update {}: {e}", cfg_path.display());
            std::process::exit(1);
        }
    }
}

fn set_domain_cli(domain: &str, caddy_env: Option<PathBuf>) {
    if let Err(e) = validate_caddy_domain(domain) {
        eprintln!("Invalid domain: {e}");
        std::process::exit(1);
    }

    let env_path = resolve_writable_caddy_env_path(caddy_env);
    match upsert_caddy_domain(&env_path, domain) {
        Ok(()) => {
            println!("Updated CIPHERDECK_DOMAIN={domain} in {}", env_path.display());
            println!("Apply changes with:");
            println!("  sudo systemctl restart cipherdeck-caddy");
            println!("(Or if not yet enabled: sudo systemctl enable --now cipherdeck-caddy)");
        }
        Err(ConfigError::Io { path, source })
            if source.kind() == std::io::ErrorKind::PermissionDenied =>
        {
            eprintln!(
                "Permission denied writing {}: {source}\nHint: try running with sudo: sudo cipherdeck-server set-domain {domain}",
                path.display()
            );
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("Failed to update {}: {e}", env_path.display());
            std::process::exit(1);
        }
    }
}

fn hash_secret_cli(secret: Option<String>, label: &str) {
    let val = match secret {
        Some(s) => s,
        None => {
            let res = if label == "Password" {
                read_secret_confirmed("Password: ", "Confirm password: ")
            } else {
                read_secret_line(&format!("{label}: "))
            };
            match res {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("{e}");
                    std::process::exit(1);
                }
            }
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
