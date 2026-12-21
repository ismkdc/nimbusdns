// =============================================================================
// overTime - In-Memory Time-Based Query Statistics
// =============================================================================
// Ported from original C (src/overTime.c, ~252 lines)
//
// Maintains a circular buffer of 10-minute time buckets covering the last
// 24 hours (144 buckets). Each bucket tracks total/blocked/cached/forwarded
// query counts.
//
// This provides fast, real-time data for `/api/history` without DB queries.

use parking_lot::Mutex;
use serde::Serialize;

use crate::database::queries::QueryStatus;

// Number of 10-minute slots in 24 hours
const HISTORY_SLOTS: usize = 144;
// 10 minutes in seconds
const SLOT_INTERVAL: i64 = 600;

/// Queries by how they were answered.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    total: u64,
    blocked: u64,
    cached: u64,
    forwarded: u64,
}

impl Counts {
    pub fn add(&mut self, status: QueryStatus) {
        self.total += 1;
        match status {
            QueryStatus::Blocked => self.blocked += 1,
            QueryStatus::Cached => self.cached += 1,
            QueryStatus::Forwarded => self.forwarded += 1,
            _ => {}
        }
    }
}

/// A single time bucket of query counts
#[derive(Debug, Clone, Copy, Serialize, Default)]
pub struct TimeSlot {
    pub timestamp: i64,
    pub total: u64,
    pub blocked: u64,
    pub cached: u64,
    pub forwarded: u64,
}

/// Snapshot of overTime stats for the API (always available, DB-independent)
#[derive(Debug, Clone, serde::Serialize)]
pub struct OverTimeSnapshot {
    pub total_queries: i64,
    pub blocked_queries: i64,
    pub cached_queries: i64,
    pub forwarded_queries: i64,
    pub uptime_seconds: u64,
    pub queries_per_second: f64,
}

struct State {
    slots: [TimeSlot; HISTORY_SLOTS],
    /// Since the start of the process.
    totals: Counts,
}

/// The overTime engine
pub struct OverTime {
    state: Mutex<State>,
    /// Start time of the process (for uptime)
    start_time: std::time::Instant,
}

impl OverTime {
    /// Create a new overTime engine
    pub fn new() -> Self {
        Self {
            state: Mutex::new(State { slots: [TimeSlot::default(); HISTORY_SLOTS], totals: Counts::default() }),
            start_time: std::time::Instant::now(),
        }
    }

    /// Get the current slot index for a given timestamp
    fn slot_index(timestamp: i64) -> usize {
        ((timestamp / SLOT_INTERVAL) as usize) % HISTORY_SLOTS
    }

    /// Get the slot timestamp (start of the 10-min window)
    fn slot_timestamp(timestamp: i64) -> i64 {
        (timestamp / SLOT_INTERVAL) * SLOT_INTERVAL
    }

    /// Add queries answered at `timestamp`.
    pub fn record(&self, timestamp: i64, counts: &Counts) {
        if counts.total == 0 {
            return;
        }
        let start = Self::slot_timestamp(timestamp);
        let mut state = self.state.lock();
        let slot = &mut state.slots[Self::slot_index(timestamp)];
        // A slot left from 24 hours ago starts over.
        if slot.timestamp != start {
            *slot = TimeSlot { timestamp: start, ..Default::default() };
        }
        slot.total += counts.total;
        slot.blocked += counts.blocked;
        slot.cached += counts.cached;
        slot.forwarded += counts.forwarded;
        state.totals.total += counts.total;
        state.totals.blocked += counts.blocked;
        state.totals.cached += counts.cached;
        state.totals.forwarded += counts.forwarded;
    }

    /// Get history slots for the last N intervals (default 24 hours = 144 slots)
    pub fn get_history(&self) -> Vec<TimeSlot> {
        let now = chrono::Utc::now().timestamp();
        let current_slot = Self::slot_timestamp(now);
        let current_idx = Self::slot_index(now);

        let slots = self.state.lock().slots;
        let mut result = Vec::with_capacity(HISTORY_SLOTS);

        // Walk backwards from current slot to cover 24 hours
        for i in 0..HISTORY_SLOTS {
            let idx = (current_idx + HISTORY_SLOTS - i) % HISTORY_SLOTS;
            let slot = slots[idx];

            // Only include slots within the last 24 hours
            if slot.timestamp > 0 && current_slot - slot.timestamp <= 24 * 3600 {
                result.push(slot);
            }
        }

        // Sort by timestamp ascending
        result.sort_by_key(|a| a.timestamp);
        result
    }

    /// Totals since the start of the process.
    pub fn get_snapshot(&self) -> OverTimeSnapshot {
        let totals = self.state.lock().totals;
        let uptime = self.start_time.elapsed().as_secs();
        OverTimeSnapshot {
            total_queries: totals.total as i64,
            blocked_queries: totals.blocked as i64,
            cached_queries: totals.cached as i64,
            forwarded_queries: totals.forwarded as i64,
            uptime_seconds: uptime,
            queries_per_second: if uptime > 0 { totals.total as f64 / uptime as f64 } else { 0.0 },
        }
    }
}

impl Default for OverTime {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_slot_timestamp() {
        // 2024-01-15 12:34:56 UTC
        let ts = 1705322096;
        let slot = OverTime::slot_timestamp(ts);
        // Should be 12:30:00 = 1705321800
        assert_eq!(slot, 1705321800);
        assert_eq!(slot % SLOT_INTERVAL, 0);
    }

    fn counts(statuses: &[QueryStatus]) -> Counts {
        let mut c = Counts::default();
        statuses.iter().for_each(|s| c.add(*s));
        c
    }

    #[test]
    fn test_record_and_retrieve() {
        let ot = OverTime::new();
        let now = chrono::Utc::now().timestamp();
        ot.record(now, &counts(&[QueryStatus::Forwarded, QueryStatus::Blocked]));
        ot.record(now, &counts(&[QueryStatus::Cached, QueryStatus::Servfail]));
        ot.record(now, &counts(&[]));

        let history = ot.get_history();
        assert_eq!(history.len(), 1);
        let last = history[0];
        assert_eq!((last.total, last.blocked, last.cached, last.forwarded), (4, 1, 1, 1));
        assert_eq!(ot.get_snapshot().total_queries, 4);
    }

    #[test]
    fn test_slot_is_reused_after_a_day() {
        let ot = OverTime::new();
        let now = chrono::Utc::now().timestamp();
        ot.record(now - 86400, &counts(&[QueryStatus::Blocked; 5]));
        ot.record(now, &counts(&[QueryStatus::Cached]));
        let history = ot.get_history();
        assert_eq!(history.iter().map(|s| s.total).sum::<u64>(), 1);
        assert_eq!(ot.get_snapshot().total_queries, 6);
    }
}
