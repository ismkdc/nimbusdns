// =============================================================================
// Query Database (query log, network table, sessions)
// =============================================================================

use std::path::Path;

use rusqlite::params;
use tracing::{debug, info};

use serde::Serialize;

use super::{DatabaseError, SafeConnection, run_migrations};

/// A counted item (domain, client, upstream) with count
#[derive(Debug, Clone, Serialize)]
pub struct CountedItem {
    pub name: String,
    pub count: i64,
}

/// Query type distribution entry
#[derive(Debug, Clone, Serialize)]
pub struct QueryTypeCount {
    pub query_type: i32,
    pub count: i64,
}

/// A recent blocked query
#[derive(Debug, Clone, Serialize)]
pub struct BlockedQuery {
    pub timestamp: i64,
    pub domain: String,
    pub client: Option<String>,
    pub forward: Option<String>,
    pub query_type: i32,
}

/// Query database manager
pub struct QueryDb {
    conn: SafeConnection,
}

impl QueryDb {
    /// Open the Query database
    pub fn open(path: &Path, busy_timeout: u64) -> Result<Self, DatabaseError> {
        let conn = SafeConnection::open(path, busy_timeout)?;

        // Run migrations
        conn.with_conn(|conn| run_migrations(conn))?;

        info!("Query database opened: {}", path.display());
        Ok(Self { conn })
    }

    /// Store a DNS query entry
    pub fn store_query(&self, query: StoredQuery) -> Result<i64, DatabaseError> {
        self.conn.with_conn(|conn| {
            conn.execute(
                "INSERT OR IGNORE INTO queries (timestamp, dbl_domain, dbl_client, dbl_forward,
                 dbl_type, dbl_status, dbl_reply_time, dbl_reply_type, dbl_flags,
                 dbl_interface, dbl_elapsed_ms, dbl_adlist_id, dbl_cache_id,
                 dbl_regex_id, dbl_upstream_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
                params![
                    query.timestamp,
                    query.domain,
                    query.client,
                    query.forward,
                    query.query_type,
                    query.status as i32,
                    query.reply_time,
                    { query.reply_type },
                    query.flags,
                    query.interface,
                    query.elapsed_ms,
                    query.adlist_id,
                    query.cache_id,
                    query.regex_id,
                    query.upstream_id,
                ],
            )?;
            Ok(conn.last_insert_rowid())
        })
    }

    /// Store a batch of DNS query entries in a single transaction.
    pub fn store_query_batch(&self, queries: &[StoredQuery]) -> Result<(), DatabaseError> {
        if queries.is_empty() {
            return Ok(());
        }
        self.conn.with_conn(|conn| {
            let txn = conn.transaction()?;
            {
                let mut stmt = txn.prepare(
                    "INSERT OR IGNORE INTO queries (timestamp, dbl_domain, dbl_client, dbl_forward,
                     dbl_type, dbl_status, dbl_reply_time, dbl_reply_type, dbl_flags,
                     dbl_interface, dbl_elapsed_ms, dbl_adlist_id, dbl_cache_id,
                     dbl_regex_id, dbl_upstream_id)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)"
                )?;
                for query in queries {
                    stmt.execute(rusqlite::params![
                        query.timestamp,
                        query.domain,
                        query.client,
                        query.forward,
                        query.query_type,
                        query.status as i32,
                        query.reply_time,
                        { query.reply_type },
                        query.flags,
                        query.interface,
                        query.elapsed_ms,
                        query.adlist_id,
                        query.cache_id,
                        query.regex_id,
                        query.upstream_id,
                    ])?;
                }
            }
            txn.commit()?;
            Ok(())
        })
    }

    /// Delete queries older than max_age_secs, returns count of deleted rows
    pub fn delete_old_queries(&self, max_age_secs: i64) -> Result<i64, DatabaseError> {
        let cutoff = chrono::Utc::now().timestamp() - max_age_secs;

        self.conn.with_conn(|conn| {
            let count = conn.execute(
                "DELETE FROM queries WHERE timestamp < ?1",
                params![cutoff],
            )?;
            // Runs hourly; a no-op purge is not worth an info line each time.
            if count > 0 {
                info!("Deleted {} old queries (cutoff: {})", count, cutoff);
            } else {
                debug!("No queries older than cutoff {} to delete", cutoff);
            }
            Ok(count as i64)
        })
    }

    /// Get query statistics
    pub fn get_stats(&self) -> Result<QueryStats, DatabaseError> {
        self.conn.with_conn(|conn| {
            let total: i64 = conn.query_row(
                "SELECT COUNT(*) FROM queries",
                [],
                |row| row.get(0),
            )?;

            let blocked: i64 = conn.query_row(
                "SELECT COUNT(*) FROM queries WHERE dbl_status = 1",
                [],
                |row| row.get(0),
            )?;

            let cached: i64 = conn.query_row(
                "SELECT COUNT(*) FROM queries WHERE dbl_status = 2",
                [],
                |row| row.get(0),
            )?;

            let forwarded: i64 = conn.query_row(
                "SELECT COUNT(*) FROM queries WHERE dbl_status = 3",
                [],
                |row| row.get(0),
            )?;

            Ok(QueryStats {
                total,
                blocked,
                cached,
                forwarded,
            })
        })
    }

    /// Run ANALYZE
    pub fn analyze(&self) -> Result<(), DatabaseError> {
        self.conn.analyze()
    }

    /// Whether the database answers at all (health check).
    pub fn ping(&self) -> Result<(), DatabaseError> {
        self.conn.with_conn(|conn| Ok(conn.query_row("SELECT 1 FROM queries LIMIT 1", [], |_| Ok(())).or_else(|e| match e {
            rusqlite::Error::QueryReturnedNoRows => Ok(()),
            e => Err(e),
        })?))
    }

    /// Get total number of queries today
    pub fn todays_queries(&self) -> Result<i64, DatabaseError> {
        let today = chrono::Utc::now().date_naive();
        let start_of_day = today.and_hms_opt(0, 0, 0)
            .ok_or_else(|| DatabaseError::Migration("Invalid midnight timestamp".into()))?
            .and_utc()
            .timestamp();

        self.conn.with_conn(|conn| {
            let count: i64 = conn.query_row(
                "SELECT COUNT(*) FROM queries WHERE timestamp >= ?1",
                params![start_of_day],
                |row| row.get(0),
            )?;
            Ok(count)
        })
    }
}

/// A session entry for API authentication
#[derive(Debug, Clone, Serialize)]
pub struct Session {
    pub sid: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub last_used_at: Option<i64>,
    pub client_ip: Option<String>,
    pub user_agent: Option<String>,
    #[serde(skip)]
    pub data: Option<Vec<u8>>,
}

impl QueryDb {
    /// Create a new session and return the SID
    pub fn create_session(&self, sid: &str, expires_at: i64, client_ip: Option<&str>,
                          user_agent: Option<&str>) -> Result<(), DatabaseError> {
        let now = chrono::Utc::now().timestamp();
        self.conn.with_conn(|conn| {
            conn.execute(
                "INSERT INTO sessions (sid, created_at, expires_at, last_used_at, client_ip, user_agent)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                rusqlite::params![sid, now, expires_at, now, client_ip, user_agent],
            )?;
            Ok(())
        })
    }

    /// Get a session by SID
    pub fn get_session(&self, sid: &str) -> Result<Option<Session>, DatabaseError> {
        self.conn.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT sid, created_at, expires_at, last_used_at, client_ip, user_agent, data
                 FROM sessions WHERE sid = ?1"
            )?;
            let mut rows = stmt.query(rusqlite::params![sid])?;
            match rows.next()? {
                Some(row) => Ok(Some(Session {
                    sid: row.get(0)?,
                    created_at: row.get(1)?,
                    expires_at: row.get(2)?,
                    last_used_at: row.get(3)?,
                    client_ip: row.get(4)?,
                    user_agent: row.get(5)?,
                    data: row.get(6)?,
                })),
                None => Ok(None),
            }
        })
    }

    /// Delete a session by SID
    pub fn delete_session(&self, sid: &str) -> Result<(), DatabaseError> {
        self.conn.with_conn(|conn| {
            conn.execute("DELETE FROM sessions WHERE sid = ?1", rusqlite::params![sid])?;
            Ok(())
        })
    }

    /// Update last_used_at for a session
    pub fn touch_session(&self, sid: &str) -> Result<(), DatabaseError> {
        let now = chrono::Utc::now().timestamp();
        self.conn.with_conn(|conn| {
            conn.execute(
                "UPDATE sessions SET last_used_at = ?1 WHERE sid = ?2",
                rusqlite::params![now, sid],
            )?;
            Ok(())
        })
    }

    /// Delete all expired sessions, returns count of deleted rows
    pub fn cleanup_expired_sessions(&self) -> Result<i64, DatabaseError> {
        let now = chrono::Utc::now().timestamp();
        self.conn.with_conn(|conn| {
            let count = conn.execute(
                "DELETE FROM sessions WHERE expires_at < ?1",
                rusqlite::params![now],
            )?;
            Ok(count as i64)
        })
    }

    /// Extend a session's expiry (for "remember me" / sliding expiry)
    pub fn refresh_session(&self, sid: &str, expires_at: i64) -> Result<(), DatabaseError> {
        let now = chrono::Utc::now().timestamp();
        self.conn.with_conn(|conn| {
            conn.execute(
                "UPDATE sessions SET expires_at = ?1, last_used_at = ?2 WHERE sid = ?3",
                rusqlite::params![expires_at, now, sid],
            )?;
            Ok(())
        })
    }

    // =========================================================================
    // Statistics Queries
    // =========================================================================

    /// Get top N domains by query count within the last 24 hours.
    /// The time filter keeps the query bounded (uses idx_queries_timestamp)
    /// instead of scanning the entire table on every dashboard load.
    pub fn get_top_domains(&self, limit: usize) -> Result<Vec<CountedItem>, DatabaseError> {
        let cutoff = chrono::Utc::now().timestamp() - 86400;
        self.conn.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT dbl_domain, COUNT(*) as cnt FROM queries \
                 WHERE dbl_domain IS NOT NULL AND dbl_domain != '' AND timestamp >= ?1 \
                 GROUP BY dbl_domain ORDER BY cnt DESC LIMIT ?2"
            )?;
            let rows = stmt.query_map(rusqlite::params![cutoff, limit as i64], |row| {
                Ok(CountedItem {
                    name: row.get(0)?,
                    count: row.get(1)?,
                })
            })?;
            let mut result = Vec::new();
            for row in rows {
                result.push(row?);
            }
            Ok(result)
        })
    }

    /// Get top N clients by query count within the last 24 hours.
    pub fn get_top_clients(&self, limit: usize) -> Result<Vec<CountedItem>, DatabaseError> {
        let cutoff = chrono::Utc::now().timestamp() - 86400;
        self.conn.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT dbl_client, COUNT(*) as cnt FROM queries \
                 WHERE dbl_client IS NOT NULL AND dbl_client != '' AND timestamp >= ?1 \
                 GROUP BY dbl_client ORDER BY cnt DESC LIMIT ?2"
            )?;
            let rows = stmt.query_map(rusqlite::params![cutoff, limit as i64], |row| {
                Ok(CountedItem {
                    name: row.get(0)?,
                    count: row.get(1)?,
                })
            })?;
            let mut result = Vec::new();
            for row in rows {
                result.push(row?);
            }
            Ok(result)
        })
    }

    /// Get top N upstreams by query count within the last 24 hours.
    pub fn get_top_upstreams(&self, limit: usize) -> Result<Vec<CountedItem>, DatabaseError> {
        let cutoff = chrono::Utc::now().timestamp() - 86400;
        self.conn.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT dbl_forward, COUNT(*) as cnt FROM queries \
                 WHERE dbl_forward IS NOT NULL AND dbl_forward != '' AND timestamp >= ?1 \
                 GROUP BY dbl_forward ORDER BY cnt DESC LIMIT ?2"
            )?;
            let rows = stmt.query_map(rusqlite::params![cutoff, limit as i64], |row| {
                Ok(CountedItem {
                    name: row.get(0)?,
                    count: row.get(1)?,
                })
            })?;
            let mut result = Vec::new();
            for row in rows {
                result.push(row?);
            }
            Ok(result)
        })
    }

    /// Get query type distribution
    pub fn get_query_type_distribution(&self) -> Result<Vec<QueryTypeCount>, DatabaseError> {
        self.conn.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT dbl_type, COUNT(*) as cnt FROM queries \
                 WHERE dbl_type IS NOT NULL \
                 GROUP BY dbl_type ORDER BY cnt DESC"
            )?;
            let rows = stmt.query_map([], |row| {
                Ok(QueryTypeCount {
                    query_type: row.get(0)?,
                    count: row.get(1)?,
                })
            })?;
            let mut result = Vec::new();
            for row in rows {
                result.push(row?);
            }
            Ok(result)
        })
    }

    /// Get N most recently blocked queries
    pub fn get_recent_blocked(&self, limit: usize) -> Result<Vec<BlockedQuery>, DatabaseError> {
        self.conn.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT timestamp, dbl_domain, dbl_client, dbl_forward, dbl_type \
                 FROM queries WHERE dbl_status = 1 \
                 ORDER BY timestamp DESC LIMIT ?1"
            )?;
            let rows = stmt.query_map(rusqlite::params![limit as i64], |row| {
                Ok(BlockedQuery {
                    timestamp: row.get(0)?,
                    domain: row.get(1)?,
                    client: row.get(2)?,
                    forward: row.get(3)?,
                    query_type: row.get(4)?,
                })
            })?;
            let mut result = Vec::new();
            for row in rows {
                result.push(row?);
            }
            Ok(result)
        })
    }
}

/// Filter parameters for query log queries
#[derive(Debug, Default, Clone)]
pub struct QueryFilter {
    pub domain: Option<String>,
    pub client: Option<String>,
    pub status: Option<i32>,
    pub from: Option<i64>,
    pub until: Option<i64>,
    pub limit: i64,
    pub offset: i64,
}

/// A query log entry returned to the API
#[derive(Debug, Clone, Serialize)]
pub struct QueryLogEntry {
    pub id: i64,
    pub timestamp: i64,
    pub domain: String,
    pub client: Option<String>,
    pub forward: Option<String>,
    pub query_type: i32,
    pub status: i32,
    pub reply_time: Option<i64>,
    pub elapsed_ms: Option<i64>,
}

/// A 10-minute history slot
#[derive(Debug, Clone, Serialize)]
pub struct HistorySlot {
    pub timestamp: i64,
    pub total: i64,
    pub blocked: i64,
    pub cached: i64,
    pub forwarded: i64,
}

impl QueryDb {
    /// Get query log entries with filters and pagination.
    /// Returns (entries, total_count).
    pub fn get_queries(&self, filter: &QueryFilter) -> Result<(Vec<QueryLogEntry>, i64), DatabaseError> {
        self.conn.with_conn(|conn| {
            // Build WHERE clause dynamically
            let mut conditions = Vec::new();
            let mut param_values: Vec<Box<dyn rusqlite::types::ToSql>> = Vec::new();

            if let Some(ref domain) = filter.domain {
                conditions.push(format!("dbl_domain LIKE ?{}", param_values.len() + 1));
                param_values.push(Box::new(format!("%{}%", domain)));
            }
            if let Some(ref client) = filter.client {
                conditions.push(format!("dbl_client LIKE ?{}", param_values.len() + 1));
                param_values.push(Box::new(format!("%{}%", client)));
            }
            if let Some(status) = filter.status {
                conditions.push(format!("dbl_status = ?{}", param_values.len() + 1));
                param_values.push(Box::new(status));
            }
            if let Some(from) = filter.from {
                conditions.push(format!("timestamp >= ?{}", param_values.len() + 1));
                param_values.push(Box::new(from));
            }
            if let Some(until) = filter.until {
                conditions.push(format!("timestamp <= ?{}", param_values.len() + 1));
                param_values.push(Box::new(until));
            }

            let where_clause = if conditions.is_empty() {
                String::new()
            } else {
                format!("WHERE {}", conditions.join(" AND "))
            };

            // Count total matching rows
            let count_sql = format!("SELECT COUNT(*) FROM queries {}", where_clause);
            let count: i64 = {
                let mut stmt = conn.prepare(&count_sql)?;
                let params_refs: Vec<&dyn rusqlite::types::ToSql> = param_values.iter().map(|p| p.as_ref()).collect();
                stmt.query_row(params_refs.as_slice(), |row| row.get(0))?
            };

            // Fetch paginated results
            let query_sql = format!(
                "SELECT id, timestamp, dbl_domain, dbl_client, dbl_forward, \
                 dbl_type, dbl_status, dbl_reply_time, dbl_elapsed_ms \
                 FROM queries {} ORDER BY timestamp DESC LIMIT ?{} OFFSET ?{}",
                where_clause,
                param_values.len() + 1,
                param_values.len() + 2,
            );

            let mut stmt = conn.prepare(&query_sql)?;
            let mut all_params: Vec<&dyn rusqlite::types::ToSql> = param_values.iter().map(|p| p.as_ref()).collect();
            all_params.push(&filter.limit);
            all_params.push(&filter.offset);

            let rows = stmt.query_map(all_params.as_slice(), |row| {
                Ok(QueryLogEntry {
                    id: row.get(0)?,
                    timestamp: row.get(1)?,
                    domain: row.get(2)?,
                    client: row.get(3)?,
                    forward: row.get(4)?,
                    query_type: row.get(5)?,
                    status: row.get(6)?,
                    reply_time: row.get(7)?,
                    elapsed_ms: row.get(8)?,
                })
            })?;

            let mut entries = Vec::new();
            for row in rows {
                entries.push(row?);
            }

            Ok((entries, count))
        })
    }

    /// Get 24-hour query history in 10-minute buckets.
    pub fn get_query_history(&self) -> Result<Vec<HistorySlot>, DatabaseError> {
        let cutoff = chrono::Utc::now().timestamp() - 86400; // 24 hours ago
        self.conn.with_conn(|conn| {
            // Aggregate into 10-minute buckets (600 seconds)
            let mut stmt = conn.prepare(
                "SELECT \
                 (timestamp / 600) * 600 as slot, \
                 COUNT(*) as total, \
                 SUM(CASE WHEN dbl_status = 1 THEN 1 ELSE 0 END) as blocked, \
                 SUM(CASE WHEN dbl_status = 2 THEN 1 ELSE 0 END) as cached, \
                 SUM(CASE WHEN dbl_status = 3 THEN 1 ELSE 0 END) as forwarded \
                 FROM queries WHERE timestamp >= ?1 \
                 GROUP BY slot ORDER BY slot ASC"
            )?;
            let rows = stmt.query_map(rusqlite::params![cutoff], |row| {
                Ok(HistorySlot {
                    timestamp: row.get(0)?,
                    total: row.get(1)?,
                    blocked: row.get(2)?,
                    cached: row.get(3)?,
                    forwarded: row.get(4)?,
                })
            })?;
            let mut result = Vec::new();
            for row in rows {
                result.push(row?);
            }
            Ok(result)
        })
    }

    /// Get autocomplete suggestions for domains.
    pub fn get_domain_suggestions(&self, query: &str, limit: i64) -> Result<Vec<String>, DatabaseError> {
        self.conn.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT DISTINCT dbl_domain FROM queries \
                 WHERE dbl_domain LIKE ?1 \
                 ORDER BY COUNT(*) OVER (PARTITION BY dbl_domain) DESC \
                 LIMIT ?2"
            )?;
            let rows = stmt.query_map(rusqlite::params![format!("%{}%", query), limit], |row| {
                row.get(0)
            })?;
            let mut result = Vec::new();
            for row in rows {
                result.push(row?);
            }
            Ok(result)
        })
    }

    /// Get autocomplete suggestions for clients.
    pub fn get_client_suggestions(&self, query: &str, limit: i64) -> Result<Vec<String>, DatabaseError> {
        self.conn.with_conn(|conn| {
            let mut stmt = conn.prepare(
                "SELECT DISTINCT dbl_client FROM queries \
                 WHERE dbl_client IS NOT NULL AND dbl_client LIKE ?1 \
                 ORDER BY COUNT(*) OVER (PARTITION BY dbl_client) DESC \
                 LIMIT ?2"
            )?;
            let rows = stmt.query_map(rusqlite::params![format!("%{}%", query), limit], |row| {
                row.get(0)
            })?;
            let mut result = Vec::new();
            for row in rows {
                result.push(row?);
            }
            Ok(result)
        })
    }
}

/// A stored DNS query entry
#[derive(Debug, Clone)]
pub struct StoredQuery {
    pub timestamp: i64,
    pub domain: String,
    pub client: Option<String>,
    pub forward: Option<String>,
    pub query_type: i32,
    pub status: QueryStatus,
    pub reply_time: Option<i64>,
    pub reply_type: i32,
    pub flags: i32,
    pub interface: Option<String>,
    pub elapsed_ms: Option<i64>,
    pub adlist_id: Option<i32>,
    pub cache_id: Option<i32>,
    pub regex_id: Option<i32>,
    pub upstream_id: Option<i32>,
}

/// DNS query status
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryStatus {
    /// Unknown / in progress
    Unknown = 0,
    /// Blocked by gravity/denylist
    Blocked = 1,
    /// Answered from cache
    Cached = 2,
    /// Forwarded to upstream
    Forwarded = 3,
    /// NXDOMAIN
    Nxdomain = 4,
    /// SERVFAIL
    Servfail = 5,
    /// Retried
    Retried = 6,
    /// Rate limited
    RateLimited = 7,
}

impl QueryStatus {
    pub fn from_i32(n: i32) -> Self {
        match n {
            1 => Self::Blocked,
            2 => Self::Cached,
            3 => Self::Forwarded,
            4 => Self::Nxdomain,
            5 => Self::Servfail,
            6 => Self::Retried,
            7 => Self::RateLimited,
            _ => Self::Unknown,
        }
    }
}

/// Query statistics summary
#[derive(Debug, Clone, Serialize)]
pub struct QueryStats {
    pub total: i64,
    pub blocked: i64,
    pub cached: i64,
    pub forwarded: i64,
}

// -- DHCP Lease Persistence -----------------------------------------

/// Ensure the dhcp_leases table exists
pub fn ensure_dhcp_leases_table(db: &QueryDb) -> Result<(), DatabaseError> {
    db.conn.with_conn(|conn| {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS dhcp_leases (
                mac TEXT PRIMARY KEY,
                ip INTEGER NOT NULL,
                hostname TEXT NOT NULL DEFAULT '',
                expires_at INTEGER NOT NULL
            );"
        )?;
        Ok(())
    })
}

/// Persist a DHCP lease
pub fn persist_dhcp_lease(db: &QueryDb, mac: &str, ip: u32, hostname: &str, expires_at: i64) -> Result<(), DatabaseError> {
    db.conn.with_conn(|conn| {
        conn.execute(
            "INSERT OR REPLACE INTO dhcp_leases (mac, ip, hostname, expires_at) VALUES (?1, ?2, ?3, ?4)",
            params![mac, ip, hostname, expires_at],
        )?;
        Ok(())
    })
}

/// Delete a persisted DHCP lease
pub fn delete_dhcp_lease(db: &QueryDb, mac: &str) -> Result<(), DatabaseError> {
    db.conn.with_conn(|conn| {
        conn.execute("DELETE FROM dhcp_leases WHERE mac = ?1", params![mac])?;
        Ok(())
    })
}

/// Load all persisted DHCP leases (returns (mac, ip, hostname, expires_at))
pub fn load_dhcp_leases(db: &QueryDb) -> Result<Vec<(String, u32, String, i64)>, DatabaseError> {
    db.conn.with_conn(|conn| {
        let mut stmt = conn.prepare("SELECT mac, ip, hostname, expires_at FROM dhcp_leases")?;
        let rows = stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, u32>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, i64>(3)?,
            ))
        })?;
        let mut result = Vec::new();
        for row in rows {
            result.push(row?);
        }
        Ok(result)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_db() -> QueryDb {
        QueryDb::open(std::path::Path::new(":memory:"), 1000).unwrap()
    }

    fn stored(timestamp: i64, domain: &str, client: &str) -> StoredQuery {
        StoredQuery {
            timestamp,
            domain: domain.to_string(),
            client: Some(client.to_string()),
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

    #[test]
    fn test_get_top_domains_only_recent() {
        let db = test_db();
        let now = chrono::Utc::now().timestamp();
        // Recent queries (within 24h)
        db.store_query(stored(now, "hot.com", "10.0.0.1")).unwrap();
        db.store_query(stored(now, "hot.com", "10.0.0.2")).unwrap();
        // Old query (40h ago) must NOT be included in the top
        db.store_query(stored(now - 40 * 3600, "old.com", "10.0.0.1")).unwrap();

        let top = db.get_top_domains(10).unwrap();
        let hot = top.iter().find(|c| c.name == "hot.com").expect("hot.com in top");
        assert_eq!(hot.count, 2);
        assert!(
            !top.iter().any(|c| c.name == "old.com"),
            "domains older than 24h must be excluded from top stats"
        );
    }

    #[test]
    fn test_get_top_clients_only_recent() {
        let db = test_db();
        let now = chrono::Utc::now().timestamp();
        db.store_query(stored(now, "a.com", "10.0.0.1")).unwrap();
        db.store_query(stored(now, "b.com", "10.0.0.1")).unwrap();
        db.store_query(stored(now - 40 * 3600, "old.com", "10.0.0.9")).unwrap();

        let top = db.get_top_clients(10).unwrap();
        let c1 = top.iter().find(|c| c.name == "10.0.0.1").expect("recent client in top");
        assert_eq!(c1.count, 2);
        assert!(!top.iter().any(|c| c.name == "10.0.0.9"), "old client must be excluded");
    }

    // -- store / stats / filters / pagination ------------------------------

    #[test]
    fn test_store_query_and_stats() {
        let db = test_db();
        db.store_query(stored(1, "a.com", "10.0.0.1")).unwrap();
        db.store_query_batch(&[stored(2, "b.com", "10.0.0.2"), stored(3, "c.com", "10.0.0.3")]).unwrap();
        let stats = db.get_stats().unwrap();
        assert_eq!(stats.total, 3);
    }

    #[test]
    fn test_get_queries_domain_filter() {
        let db = test_db();
        let now = chrono::Utc::now().timestamp();
        db.store_query(stored(now, "example.com", "10.0.0.1")).unwrap();
        db.store_query(stored(now - 60, "tracker.net", "10.0.0.2")).unwrap();
        db.store_query(stored(now - 120, "example.org", "10.0.0.3")).unwrap();

        let filter = QueryFilter {
            domain: Some("example".into()),
            limit: 100,
            ..Default::default()
        };
        let (entries, total) = db.get_queries(&filter).unwrap();
        assert_eq!(total, 2);
        assert!(entries.iter().all(|e| e.domain.contains("example")));
    }

    #[test]
    fn test_get_queries_status_filter() {
        let db = test_db();
        let now = chrono::Utc::now().timestamp();
        let mut blocked = stored(now, "blocked.com", "10.0.0.1");
        blocked.status = QueryStatus::Blocked;
        db.store_query(stored(now, "ok.com", "10.0.0.2")).unwrap();
        db.store_query(blocked).unwrap();

        let filter = QueryFilter { status: Some(1), limit: 100, ..Default::default() };
        let (entries, total) = db.get_queries(&filter).unwrap();
        assert_eq!(total, 1);
        assert_eq!(entries[0].domain, "blocked.com");
    }

    #[test]
    fn test_get_queries_pagination() {
        let db = test_db();
        let now = chrono::Utc::now().timestamp();
        for i in 0..4 {
            db.store_query(stored(now - i * 10, &format!("d{i}.com"), "10.0.0.1")).unwrap();
        }
        // limit + offset page through the newest-first list
        let filter = QueryFilter { limit: 2, offset: 2, ..Default::default() };
        let (entries, total) = db.get_queries(&filter).unwrap();
        assert_eq!(total, 4);
        assert_eq!(entries.len(), 2);
    }

    #[test]
    fn test_get_query_type_distribution_and_recent_blocked() {
        let db = test_db();
        let now = chrono::Utc::now().timestamp();
        let mut q1 = stored(now, "a.com", "10.0.0.1");
        q1.query_type = 1;
        let mut q2 = stored(now - 10, "b.com", "10.0.0.2");
        q2.query_type = 28;
        let mut b = stored(now - 5, "blocked.com", "10.0.0.3");
        b.status = QueryStatus::Blocked;
        db.store_query_batch(&[q1, q2, b]).unwrap();

        let dist = db.get_query_type_distribution().unwrap();
        // q1 + the blocked query both default to type 1
        assert!(dist.iter().any(|c| c.query_type == 1 && c.count == 2));
        assert!(dist.iter().any(|c| c.query_type == 28 && c.count == 1));

        let recent = db.get_recent_blocked(10).unwrap();
        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].domain, "blocked.com");
    }

    #[test]
    fn test_delete_old_queries() {
        let db = test_db();
        let now = chrono::Utc::now().timestamp();
        db.store_query(stored(now, "recent.com", "10.0.0.1")).unwrap();
        db.store_query(stored(now - 100_000, "old.com", "10.0.0.2")).unwrap();

        let deleted = db.delete_old_queries(3600).unwrap();
        assert_eq!(deleted, 1, "only the query older than 1h must be deleted");
        assert_eq!(db.get_stats().unwrap().total, 1);
    }

    #[test]
    fn test_todays_queries() {
        let db = test_db();
        let now = chrono::Utc::now().timestamp();
        db.store_query(stored(now, "today.com", "10.0.0.1")).unwrap();
        db.store_query(stored(now - 864_000, "old.com", "10.0.0.2")).unwrap();
        assert_eq!(db.todays_queries().unwrap(), 1);
    }

    #[test]
    fn test_suggestions() {
        let db = test_db();
        let now = chrono::Utc::now().timestamp();
        db.store_query(stored(now, "news.example.com", "10.0.0.1")).unwrap();
        db.store_query(stored(now, "news.example.com", "10.0.0.2")).unwrap();
        db.store_query(stored(now, "other.org", "10.0.0.1")).unwrap();

        let domains = db.get_domain_suggestions("news", 10).unwrap();
        assert!(domains.contains(&"news.example.com".to_string()));

        let clients = db.get_client_suggestions("10.0.0", 10).unwrap();
        assert!(!clients.is_empty());
    }

    #[test]
    fn test_get_query_history_buckets() {
        let db = test_db();
        let now = chrono::Utc::now().timestamp();
        db.store_query(stored(now, "a.com", "10.0.0.1")).unwrap();
        db.store_query(stored(now - 60, "b.com", "10.0.0.1")).unwrap();
        let history = db.get_query_history().unwrap();
        assert!(!history.is_empty());
        let total: i64 = history.iter().map(|h| h.total).sum();
        assert_eq!(total, 2);
    }

    // -- sessions ----------------------------------------------------------

    #[test]
    fn test_sessions_crud_and_expiry() {
        let db = test_db();
        let now = chrono::Utc::now().timestamp();
        db.create_session("sid1", now + 3600, Some("10.0.0.1"), Some("agent")).unwrap();
        db.create_session("sid2", now - 10, None, None).unwrap(); // already expired

        let s = db.get_session("sid1").unwrap().expect("sid1 must exist");
        assert_eq!(s.client_ip.as_deref(), Some("10.0.0.1"));
        assert_eq!(s.user_agent.as_deref(), Some("agent"));

        db.touch_session("sid1").unwrap();
        assert!(db.get_session("sid1").unwrap().unwrap().last_used_at.unwrap() >= now);

        db.refresh_session("sid1", now + 7200).unwrap();
        assert_eq!(db.get_session("sid1").unwrap().unwrap().expires_at, now + 7200);

        let removed = db.cleanup_expired_sessions().unwrap();
        assert_eq!(removed, 1, "only the expired session must be cleaned");
        assert!(db.get_session("sid2").unwrap().is_none());
        assert!(db.get_session("sid1").unwrap().is_some());

        db.delete_session("sid1").unwrap();
        assert!(db.get_session("sid1").unwrap().is_none());
    }

    // -- DHCP lease persistence --------------------------------------------

    #[test]
    fn test_dhcp_lease_persistence() {
        let db = test_db();
        ensure_dhcp_leases_table(&db).unwrap();
        persist_dhcp_lease(&db, "aa:bb:cc:dd:ee:ff", 0xC0A80101, "laptop", 12345).unwrap();

        let rows = load_dhcp_leases(&db).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, "aa:bb:cc:dd:ee:ff");
        assert_eq!(rows[0].1, 0xC0A80101);
        assert_eq!(rows[0].2, "laptop");
        assert_eq!(rows[0].3, 12345);

        delete_dhcp_lease(&db, "aa:bb:cc:dd:ee:ff").unwrap();
        assert!(load_dhcp_leases(&db).unwrap().is_empty());
    }
}
