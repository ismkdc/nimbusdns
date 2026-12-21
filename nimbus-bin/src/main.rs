// =============================================================================
// NimbusDNS Rust Port - Binary Entry Point
// =============================================================================
// Daemonization (fork) happens BEFORE tokio runtime starts.
// This ensures the child process has a clean runtime state.

use std::sync::Arc;

use clap::Parser;
use tokio::sync::watch;
use tracing::{info, warn};

use nimbus_core::*;

/// Lookups allocate and free on different threads, which mimalloc is made for:
/// about 30% more of them per second than with glibc's allocator.
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

/// NimbusDNS: NimbusDNS DNS engine with native DNS-over-TLS support
#[derive(Parser, Debug)]
#[command(name = "nimbusdns", version, about)]
struct Args {
    #[arg(short = 'c', long, default_value = "/etc/nimbusdns/nimbus.json")]
    config: std::path::PathBuf,
    #[arg(short = 'f', long)]
    foreground: bool,
    #[arg(long)]
    dump_config: bool,
    #[arg(long)]
    test_config: bool,
}

// -- Sync entry point: fork first, then enter async runtime --------------
fn main() -> anyhow::Result<()> {
    let mut args = Args::parse();

    // Read configuration FIRST so we can honor files.log_file for logging
    // (a daemonized process with stdout=/dev/null would otherwise lose logs).
    let loaded = config::Config::locate(&args.config).and_then(|(path, note)| {
        args.config = path;
        Ok((config::Config::load(&args.config)?, note))
    });
    let (cfg, config_note) = match loaded {
        Ok(c) => c,
        Err(e) => {
            // Fall back to console logging so the error is still visible
            logging::init()?;
            return Err(e.into());
        }
    };
    // Foreground (Docker) → log to stdout so `docker logs` works.
    // Daemon mode (fork redirects stdout to /dev/null) → log to files.log_file.
    if args.foreground {
        logging::init()?;
    } else {
        logging::init_with_file(cfg.files.log_file.as_deref())?;
    }
    info!("########## NimbusDNS started on {}! ##########", hostname());
    if let Some(note) = config_note {
        warn!("{}", note);
    }
    info!("Parsed config file {} successfully", args.config.display());

    if args.dump_config {
        println!("{}", serde_json::to_string_pretty(&cfg)?);
        return Ok(());
    }
    if args.test_config {
        info!("Configuration is valid");
        return Ok(());
    }

    // Daemonize BEFORE entering tokio runtime
    if !args.foreground {
        daemon::daemonize_early()?;
    }

    // Enter async runtime
    let runtime = tokio::runtime::Runtime::new()?;
    runtime.block_on(async_main(args, cfg))
}

// -- Async entry point (runs after fork in child process) ---------------
async fn async_main(args: Args, cfg: config::Config) -> anyhow::Result<()> {
    // Log the effective configuration summary once (after fork, so daemon
    // mode with file logging also captures it).
    logging::log_config_summary(&cfg);

    // Lock the PID file. The lock dies with the process, so a file left
    // behind by a crash or power loss never blocks the next start.
    let _pid_lock = match daemon::lock_pid_file(&cfg.files.pid_file)? {
        daemon::PidLockResult::Acquired(lock) => Some(lock),
        daemon::PidLockResult::HeldByOther(_) if cfg.misc.check_other_instance => {
            // Exit cleanly instead of crashing later with an opaque bind
            // error on port 53/67/80.
            anyhow::bail!("Another nimbusdns instance is already running (see {}). Exiting.", cfg.files.pid_file.display());
        }
        daemon::PidLockResult::HeldByOther(_) => None,
    };

    // Initialize database
    let db = database::Database::open(&cfg.database)
        .map_err(|e| anyhow::anyhow!("Database::open failed: {}", e))?;
    info!("Database initialized");

    // Set process priority (nice)
    daemon::set_nice(cfg.misc.nice)?;

    // Initialize state and signal handling
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (reload_tx, reload_rx) = watch::channel(false);

    // Start background database writer + DHCP server (before wrapping in Arc)
    let mut app_state = AppState::with_config_path(cfg, db, args.config.clone());
    let (writer, writer_task) = database::writer::start(
        app_state.database.nimbus_db.clone(),
        shutdown_rx.clone(),
    );
    app_state.db_writer = Some(writer);

    // Start DHCP server and store handle in AppState
    let dhcp_config = Arc::new(parking_lot::RwLock::new(app_state.config.read().dhcp.clone()));
    app_state.dhcp_config = Some(dhcp_config.clone());
    if let Some(server) = nimbus_core::dhcp::start(dhcp_config, shutdown_rx.clone(), Some(app_state.database.nimbus_db.clone())).await {
        app_state.dhcp_server = Some(server);
        info!("DHCP server started");
    } else {
        info!("DHCP server disabled");
    }

    // Initialize blocking engine (loaded into AppState for live reload)
    let blocking_engine = Arc::new(
        nimbus_core::blocking::BlockingEngine::load(
            &app_state.database.gravity,
            &app_state.config.read(),
        ).map_err(|e| anyhow::anyhow!("Failed to load blocking lists: {}", e))?,
    );
    info!("Blocking engine loaded ({} total blocked, mode: {:?})",
        blocking_engine.stats().total_blocked, blocking_engine.mode());
    app_state.blocking = Some(blocking_engine);

    let state = Arc::new(app_state);
    info!("Background database writer started");

    // Start StevenBlack hosts fetcher
    {
        let cfg = state.config.read();
        let url = cfg.blocking.source_url.clone();
        let interval = std::time::Duration::from_secs(cfg.blocking.refresh_interval);
        drop(cfg);
        nimbus_core::blocking::fetcher::start(
            state.database.gravity.clone(),
            url,
            interval,
            shutdown_rx.clone(),
            state.blocking.clone(),
        );
    }

    // Check GitHub for newer releases (shown in the panel)
    if state.config.read().misc.check_updates {
        nimbus_core::update::start(shutdown_rx.clone());
    }

    // Signal handling
    let signals_task = signals::setup(shutdown_tx.clone(), reload_tx);
    tokio::spawn(signals_task);

    // SIGHUP reload watcher: reloads config + blocking lists
    let reload_state = state.clone();
    let mut reload_rx = reload_rx;
    tokio::spawn(async move {
        loop {
            if reload_rx.changed().await.is_err() {
                break;
            }
            info!("Reload triggered by SIGHUP");

            // Reload config file
            let config_path = reload_state.config_path.clone();
            match nimbus_core::config::Config::load(&config_path) {
                Ok(new_config) => {
                    *reload_state.config.write() = new_config;
                    info!("Configuration reloaded from {}", config_path.display());
                }
                Err(e) => {
                    warn!("Failed to reload config: {}", e);
                }
            }

            // Reload blocking lists from gravity DB into the running engine.
            // BlockingLists::load is CPU/IO heavy (~100k domains) — run it on
            // the blocking pool, never on an async worker.
            if let Some(ref engine) = reload_state.blocking {
                let engine = engine.clone();
                let gravity = reload_state.database.gravity.clone();
                let result = tokio::task::spawn_blocking(move || {
                    let r = engine.reload(&gravity);
                    let total = engine.stats().total_blocked;
                    (r, total)
                })
                .await;
                match result {
                    Ok((Ok(()), total)) => {
                        info!("Blocking lists reloaded ({} total blocked)", total);
                    }
                    Ok((Err(e), _)) => warn!("Failed to reload blocking lists: {}", e),
                    Err(e) => warn!("Blocking lists reload task failed: {}", e),
                }
            }
        }
    });

    // Start DNS forwarder (with DoT)
    let dns_handle = dns::start(state.clone(), shutdown_rx.clone()).await
        .map_err(|e| anyhow::anyhow!("dns::start failed: {}", e))?;
    info!("DNS forwarder started with DoT support");

    // Start HTTP API server (includes embedded web panel)
    let api_handle = nimbus_api::serve(state.clone(), shutdown_rx.clone()).await
        .map_err(|e| anyhow::anyhow!("API serve failed: {}", e))?;
    info!("API + Web server started");

    // Wait for shutdown signal
    info!("NimbusDNS started successfully, awaiting signals...");
    let mut rx = shutdown_rx.clone();
    rx.changed().await.ok();
    info!("Shutdown signal received, beginning graceful shutdown...");

    // Graceful shutdown
    dns_handle.shutdown();
    api_handle.shutdown();

    // Remove PID file
    let pid_path = state.config.read().files.pid_file.clone();
    daemon::remove_pid(&pid_path);

    // Let the last query log entries reach the database.
    if tokio::time::timeout(std::time::Duration::from_secs(5), writer_task).await.is_err() {
        warn!("The query log could not be written completely");
    }
    state.database.close()?;

    info!("########## NimbusDNS terminated! ##########");
    Ok(())
}
