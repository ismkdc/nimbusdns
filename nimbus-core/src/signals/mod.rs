//! Unix signals: SIGTERM, SIGINT and SIGQUIT shut down, SIGHUP reloads.

#[cfg(unix)]
mod imp {
    use std::io;

    use tokio::signal::unix::{Signal, SignalKind, signal};
    use tokio::sync::watch;
    use tracing::{error, info};

    struct Signals {
        term: Signal,
        int: Signal,
        quit: Signal,
        hup: Signal,
        usr1: Signal,
        usr2: Signal,
    }

    impl Signals {
        fn new() -> io::Result<Self> {
            Ok(Self {
                term: signal(SignalKind::terminate())?,
                int: signal(SignalKind::interrupt())?,
                quit: signal(SignalKind::quit())?,
                hup: signal(SignalKind::hangup())?,
                // Handled only so that they do not end the process.
                usr1: signal(SignalKind::user_defined1())?,
                usr2: signal(SignalKind::user_defined2())?,
            })
        }
    }

    /// Registers the handlers at once; the returned future serves them. Must
    /// be called within a tokio runtime.
    pub fn setup(shutdown_tx: watch::Sender<bool>, reload_tx: watch::Sender<bool>) -> impl Future<Output = ()> {
        let signals = Signals::new();
        async move {
            let mut s = match signals {
                Ok(s) => s,
                Err(e) => {
                    error!("Failed to set up signal handlers: {}", e);
                    return;
                }
            };
            info!("Signal handlers initialized");
            loop {
                tokio::select! {
                    _ = s.term.recv() => break,
                    _ = s.int.recv() => break,
                    _ = s.quit.recv() => break,
                    _ = s.hup.recv() => {
                        info!("Received SIGHUP, reloading configuration");
                        let _ = reload_tx.send(true);
                    }
                    _ = s.usr1.recv() => info!("Received SIGUSR1"),
                    _ = s.usr2.recv() => info!("Received SIGUSR2"),
                }
            }
            info!("Received termination signal, starting graceful shutdown");
            let _ = shutdown_tx.send(true);
        }
    }
}

#[cfg(not(unix))]
mod imp {
    use tokio::sync::watch;
    use tracing::info;

    /// On Windows, Unix signals are not available. We register a CTRL+C handler
    /// via tokio and expose a placeholder reload channel (no-op).
    pub fn setup(
        shutdown_tx: watch::Sender<bool>,
        _reload_tx: watch::Sender<bool>,
    ) -> impl Future<Output = ()> {
        let fut = async move {
            info!("Signal handlers initialized (Windows: CTRL+C only)");
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    info!("Received CTRL+C, starting graceful shutdown");
                    let _ = shutdown_tx.send(true);
                }
            }
            info!("Signal handler terminated");
        };
        fut
    }
}

pub use imp::setup;
