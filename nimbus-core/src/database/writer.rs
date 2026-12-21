// =============================================================================
// Background Database Writer
// =============================================================================
// Query log entries are queued by the DNS path and written by one background
// task, many per transaction. When the database can't keep up the queue fills
// and further entries are dropped, so memory use stays bounded.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tracing::{debug, error, info};

use super::QueryDb;
use super::queries::StoredQuery;

/// Most entries waiting to be written.
const QUEUE: usize = 16 * 1024;
/// Most entries written in one transaction.
const MAX_BATCH: usize = 4096;
/// How long entries are collected before they are written. Each transaction
/// writes whole pages, so fewer of them also wear out flash storage less.
const COLLECT: Duration = Duration::from_millis(500);

/// The background database writer handle
#[derive(Clone)]
pub struct DbWriter {
    sender: mpsc::Sender<StoredQuery>,
}

impl DbWriter {
    /// Queue the entry made by `entry`. Returns false, without making it, if
    /// the queue is full or the writer has stopped.
    pub fn store(&self, entry: impl FnOnce() -> StoredQuery) -> bool {
        match self.sender.try_reserve() {
            Ok(slot) => {
                slot.send(entry());
                true
            }
            Err(_) => false,
        }
    }
}

/// Start the background database writer. After a shutdown signal the task
/// writes what is still queued and ends.
pub fn start(db: Arc<QueryDb>, mut shutdown: watch::Receiver<bool>) -> (DbWriter, JoinHandle<()>) {
    let (sender, mut queue) = mpsc::channel(QUEUE);
    let task = tokio::spawn(async move {
        info!("Background database writer started");
        let mut batch = Vec::new();
        let mut running = true;
        loop {
            if running {
                tokio::select! {
                    received = queue.recv_many(&mut batch, MAX_BATCH) => running = received > 0,
                    _ = shutdown.changed() => running = false,
                }
            }
            if running && batch.len() < MAX_BATCH {
                tokio::select! {
                    _ = tokio::time::sleep(COLLECT) => {}
                    _ = shutdown.changed() => running = false,
                }
            }
            while batch.len() < MAX_BATCH && let Ok(entry) = queue.try_recv() {
                batch.push(entry);
            }
            if batch.is_empty() {
                if running { continue } else { break }
            }
            batch = write(db.clone(), batch).await;
        }
        info!("Background database writer stopped");
    });
    (DbWriter { sender }, task)
}

/// Write `batch` off the async threads; returns it empty for reuse. A batch
/// that can't be written is lost rather than retried forever.
async fn write(db: Arc<QueryDb>, mut batch: Vec<StoredQuery>) -> Vec<StoredQuery> {
    let written = tokio::task::spawn_blocking(move || {
        match db.store_query_batch(&batch) {
            Ok(()) => debug!("Wrote {} queries to database", batch.len()),
            Err(e) => error!("Failed to write {} queries: {}", batch.len(), e),
        }
        batch.clear();
        batch
    });
    written.await.unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::database::queries::QueryStatus;

    fn stored(timestamp: i64) -> StoredQuery {
        StoredQuery {
            timestamp,
            domain: format!("d{}.com", timestamp),
            client: Some("192.0.2.1".into()),
            forward: None,
            query_type: 1,
            status: QueryStatus::Forwarded,
            reply_time: None,
            reply_type: 0,
            flags: 0,
            interface: None,
            elapsed_ms: Some(1),
            adlist_id: None,
            cache_id: None,
            regex_id: None,
            upstream_id: None,
        }
    }

    fn db() -> Arc<QueryDb> {
        Arc::new(QueryDb::open(std::path::Path::new(":memory:"), 1000).unwrap())
    }

    #[test]
    fn test_store_query_same_second_not_dropped() {
        // Regression: the queries table used to have UNIQUE(timestamp,
        // dbl_domain, dbl_client) which, combined with INSERT OR IGNORE,
        // silently dropped repeated queries from the same client for the
        // same domain within the same second. Both must now be stored.
        let db = db();
        db.store_query_batch(&[stored(100), stored(100)]).unwrap();
        assert_eq!(db.get_stats().unwrap().total, 2, "both same-second queries must be stored");
    }

    #[tokio::test]
    async fn test_entries_are_written_after_a_moment() {
        let db = db();
        let (_stop, shutdown) = watch::channel(false);
        let (writer, _task) = start(db.clone(), shutdown);
        assert!(writer.store(|| stored(1)) && writer.store(|| stored(2)));
        tokio::time::sleep(COLLECT + Duration::from_millis(500)).await;
        assert_eq!(db.get_stats().unwrap().total, 2);
    }

    #[tokio::test]
    async fn test_shutdown_writes_everything_queued() {
        let db = db();
        let (stop, shutdown) = watch::channel(false);
        let (writer, task) = start(db.clone(), shutdown);
        // On this single-threaded runtime the writer has not run yet.
        for i in 0..10_000 {
            assert!(writer.store(|| stored(i)));
        }
        stop.send(true).unwrap();
        task.await.unwrap();
        assert_eq!(db.get_stats().unwrap().total, 10_000);
        assert!(!writer.store(|| unreachable!("the writer has stopped")));
    }

    #[tokio::test]
    async fn test_full_queue_drops_entries() {
        let (_stop, shutdown) = watch::channel(false);
        let (writer, _task) = start(db(), shutdown);
        assert!((0..QUEUE as i64).all(|i| writer.store(|| stored(i))));
        assert!(!writer.store(|| unreachable!("no room")));
    }
}
