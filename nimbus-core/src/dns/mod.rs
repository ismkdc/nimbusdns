// =============================================================================
// DNS Forwarder with native DNS-over-TLS (DoT)
// =============================================================================

pub mod cache;
mod dot;
mod forwarder;
mod listener;
mod resolver;
mod router;
mod udp;
mod wire;

use std::sync::Arc;

use tokio::sync::watch;
use tracing::info;

pub use dot::{DotError, DotManager};

use cache::DnsCache;
use router::QueryRouter;

use crate::AppState;
use crate::DnsHandle;
use crate::blocking::BlockingEngine;
use crate::config::DnsUpstream;

/// Start the DNS subsystem
pub async fn start(
    state: Arc<AppState>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> anyhow::Result<DnsHandle> {
    // Scope the config read to drop the lock before any .await
    let dot_manager = Arc::new(DotManager::new());
    let (cache_entries, bind_addr, max_concurrent_queries, max_concurrent_per_client, upstream_count, dot_count, blocking) = {
        let config_guard = state.config.read();
        let dns = &config_guard.dns;
        // Use pre-loaded blocking engine from AppState if available,
        // otherwise fall back to loading it here (first start)
        let blocking = state.blocking.clone().unwrap_or_else(|| {
            let engine = BlockingEngine::load(&state.database.gravity, &config_guard)
                .expect("Failed to load blocking lists");
            Arc::new(engine)
        });
        info!("Blocking engine loaded ({} total blocked, mode: {:?})", 
              blocking.stats().total_blocked, blocking.mode());
        (dns.cache_size, dns.bind, dns.max_concurrent_queries, dns.max_concurrent_per_client, dns.upstreams.len(),
         dns.upstreams.iter().filter(|u| matches!(u, DnsUpstream::Tls { .. })).count(),
         blocking)
    };
    // config_guard dropped here - before async work

    // Initialize DNS cache (after releasing config lock)
    let cache = Arc::new(DnsCache::new(cache_entries));
    let _ = state.dns_cache.set(cache.clone());

    // Initialize query router
    let router = Arc::new(QueryRouter::new(
        state.clone(),
        cache.clone(),
        dot_manager.clone(),
        blocking.clone(),
    ));

    // Upkeep: drop entries too old to be served even as stale answers, etc.
    {
        let (cache, router) = (cache.clone(), router.clone());
        let mut shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            let mut sweep = tokio::time::interval(std::time::Duration::from_secs(60));
            loop {
                tokio::select! {
                    _ = sweep.tick() => {
                        cache.purge_dead();
                        router.maintain();
                    }
                    _ = shutdown.changed() => break,
                }
            }
        });
    }

    // Start DNS listener with graceful shutdown support
    listener::start(bind_addr, router.clone(), max_concurrent_queries, max_concurrent_per_client, shutdown_rx.clone()).await?;

    info!(
        "DNS listener started on {} ({} upstreams, {} DoT enabled)",
        bind_addr, upstream_count, dot_count,
    );

    // Spawn shutdown monitor task
    let (dns_shutdown_tx, mut dns_shutdown_rx) = watch::channel(false);
    let dns_shutdown_tx_clone = dns_shutdown_tx.clone();

    tokio::spawn(async move {
        tokio::select! {
            _ = shutdown_rx.changed() => {
                info!("DNS subsystem shutting down...");
                let _ = dns_shutdown_tx_clone.send(true);
            }
            _ = dns_shutdown_rx.changed() => {}
        }
    });

    Ok(DnsHandle { shutdown: Some(dns_shutdown_tx) })
}
