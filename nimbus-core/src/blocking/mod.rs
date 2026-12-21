// =============================================================================
// NimbusDNS Blocking Engine - In-Memory
// =============================================================================
// All blocking data is loaded into RAM at startup (and refreshed on SIGHUP/API).
// This eliminates per-query SQLite queries and regex recompilation.
// Uses: one hash map for all plain names and wildcards, Vec<Regex> for patterns.

use std::collections::HashMap;
use std::sync::Arc;

use foldhash::fast::RandomState;
use parking_lot::{RwLock, RwLockReadGuard};
use regex::Regex;
use tracing::{info, warn};

pub mod fetcher;

use crate::config::{BlockingMode, Config};
use crate::database::gravity::GravityDb;

/// What the lists say about one name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rule {
    /// On the allowlist
    Allow = 1,
    /// On the denylist
    Deny = 2,
    /// On an adlist
    Gravity = 4,
    /// `*.name` on an adlist: covers the name and everything below it
    Wildcard = 8,
}

/// In-memory blocking list loaded from the gravity database
#[derive(Default)]
pub struct BlockingLists {
    /// The rules (as bits) for each name, so one lookup tells everything
    rules: HashMap<Box<str>, u8, RandomState>,
    /// Pre-compiled allowlist regex patterns (type = 2)
    allowlist_regex: Vec<Regex>,
    /// Pre-compiled denylist regex patterns (type = 3)
    denylist_regex: Vec<Regex>,
    wildcards: usize,
    /// Everything that blocks: adlists, wildcards, denylist and its patterns
    total_blocked: usize,
    adlist_count: usize,
}

/// A name as it is looked up: lower case, ASCII (names with other letters are
/// queried as `xn--…`), no final dot.
fn normalize(domain: &str) -> String {
    let domain = domain.trim().trim_end_matches('.');
    if !domain.is_ascii()
        && let Ok(name) = hickory_proto::rr::Name::from_utf8(domain)
    {
        return name.to_ascii().trim_end_matches('.').to_ascii_lowercase();
    }
    domain.to_ascii_lowercase()
}

/// An adlist entry: a name, or `*.name` / `*name` for a wildcard.
fn adlist_rule(entry: &str) -> (Rule, &str) {
    let entry = entry.trim();
    match entry.strip_prefix('*') {
        Some(name) => (Rule::Wildcard, name.strip_prefix('.').unwrap_or(name)),
        None => (Rule::Gravity, entry),
    }
}

impl BlockingLists {
    /// Load all blocking data from the gravity database
    pub fn load(gravity: &GravityDb) -> Result<Self, crate::database::DatabaseError> {
        let regexes = |kind, what| -> Result<Vec<Regex>, crate::database::DatabaseError> {
            let compile = |p: String| {
                let re = Self::compile_regex(&p);
                if re.is_none() {
                    warn!("Invalid {} regex pattern: {}", what, p);
                }
                re
            };
            Ok(gravity.get_domainlist_by_type(kind)?.into_iter().filter_map(compile).collect())
        };

        let mut lists = Self {
            allowlist_regex: regexes(2, "allowlist")?,
            denylist_regex: regexes(3, "denylist")?,
            adlist_count: gravity.adlist_count()? as usize,
            ..Default::default()
        };
        // Count deny regexes in the total so the metric shown by the API
        // matches what actually blocks (B8).
        lists.total_blocked = lists.denylist_regex.len();
        for domain in gravity.get_domainlist_by_type(0)? {
            lists.add_allow_domain(&domain);
        }
        for domain in gravity.get_domainlist_by_type(1)? {
            lists.add_deny_domain(&domain);
        }
        let domains = gravity.get_all_gravity_domains()?;
        lists.rules.reserve(domains.len());
        for domain in &domains {
            lists.add_gravity_domain(domain);
        }
        info!("Blocking lists loaded ({} total blocked, {} wildcards, {} regex patterns, {} adlists)",
            lists.total_blocked, lists.wildcards,
            lists.allowlist_regex.len() + lists.denylist_regex.len(), lists.adlist_count);
        Ok(lists)
    }

    /// Compile a regex pattern safely, returns None on invalid patterns.
    /// Patterns in `/pattern/` format are treated as raw regex.
    /// Patterns starting with `*.` or `*` are wildcard domain patterns.
    /// Everything else is a literal domain (exact, case-insensitive).
    pub(crate) fn compile_regex(pattern: &str) -> Option<Regex> {
        let body = pattern.trim();

        // Empty patterns are invalid
        if body.is_empty() || body.len() < 2 {
            return None;
        }

        // Detect /pattern/ raw regex format
        // NOTE: body.len() > 1 (not > 2) so that `//` (empty pattern) is caught as raw regex → None
        let is_raw_regex = body.starts_with('/') && body.len() > 1 && body.ends_with('/');

        let pattern_str = if is_raw_regex {
            // Raw regex - strip / delimiters, add (?i) for case-insensitive
            let inner = body.strip_prefix('/').and_then(|s| s.strip_suffix('/')).unwrap_or(body);
            if inner.is_empty() {
                return None;
            }
            format!("(?i){}", inner)
        } else if let Some(suffix) = body.strip_prefix("*.") {
            // *.example.com -> matches x.example.com but NOT notexample.com
            let suffix = regex::escape(suffix);
            format!("(?i)(^|\\.){}$", suffix)
        } else if let Some(suffix) = body.strip_prefix('*') {
            // *example.com -> matches anything ending with .example.com
            let suffix = regex::escape(suffix);
            format!("(?i)(^|\\.){}$", suffix)
        } else {
            // Plain literal domain - exact match, case-insensitive
            format!("(?i)^{}$", regex::escape(body))
        };

        // Validate: regex must compile and not be a trivial match-all
        let re = Regex::new(&pattern_str).ok()?;
        // Reject patterns that match empty string or everything
        if re.as_str() == "(?i)" {
            return None;
        }
        Some(re)
    }

    /// Check if a domain is blocked, in any spelling
    pub fn check_blocked(&self, domain: &str) -> BlockingDecision {
        self.decide(&normalize(domain))
    }

    /// Whether `domain` is blocked. It must be lower case, without final dot.
    pub fn is_blocked(&self, domain: &str) -> bool {
        self.decide(domain).is_blocked()
    }

    fn decide(&self, domain: &str) -> BlockingDecision {
        let rules = self.rules.get(domain).copied().unwrap_or(0);
        let has = |rule: Rule| rules & rule as u8 != 0;
        // The allowlist wins over everything, plain names go before patterns.
        if has(Rule::Allow) || self.allowlist_regex.iter().any(|re| re.is_match(domain)) {
            BlockingDecision::Allowlisted
        } else if has(Rule::Deny) {
            BlockingDecision::Blocked("exact")
        } else if has(Rule::Gravity) {
            BlockingDecision::Blocked("gravity")
        } else if has(Rule::Wildcard) || self.below_wildcard(domain) {
            BlockingDecision::Blocked("wildcard")
        } else if self.denylist_regex.iter().any(|re| re.is_match(domain)) {
            BlockingDecision::BlockedByRegex
        } else {
            BlockingDecision::NotBlocked
        }
    }

    /// Whether a wildcard covers one of the names above `domain`.
    fn below_wildcard(&self, mut domain: &str) -> bool {
        if self.wildcards == 0 {
            return false;
        }
        while let Some((_, parent)) = domain.split_once('.') {
            if self.rules.get(parent).is_some_and(|rules| rules & Rule::Wildcard as u8 != 0) {
                return true;
            }
            domain = parent;
        }
        false
    }

    pub fn total_blocked(&self) -> u64 {
        self.total_blocked as u64
    }

    pub fn adlist_count(&self) -> u64 {
        self.adlist_count as u64
    }

    // =====================================================================
    // Delta updates — used by the API for single-domain mutations so we
    // don't reload the entire gravity list (100k+ rows) per change (C2).
    // =====================================================================

    fn add(&mut self, domain: &str, rule: Rule) {
        let rules = self.rules.entry(normalize(domain).into()).or_default();
        if *rules & rule as u8 != 0 {
            return;
        }
        *rules |= rule as u8;
        self.wildcards += usize::from(rule == Rule::Wildcard);
        self.total_blocked += usize::from(rule != Rule::Allow);
    }

    fn remove(&mut self, domain: &str, rule: Rule) {
        let domain = normalize(domain);
        let Some(rules) = self.rules.get_mut(&*domain) else { return };
        if *rules & rule as u8 == 0 {
            return;
        }
        *rules &= !(rule as u8);
        if *rules == 0 {
            self.rules.remove(&*domain);
        }
        self.wildcards -= usize::from(rule == Rule::Wildcard);
        self.total_blocked -= usize::from(rule != Rule::Allow);
    }

    pub fn add_allow_domain(&mut self, domain: &str) {
        self.add(domain, Rule::Allow);
    }

    pub fn remove_allow_domain(&mut self, domain: &str) {
        self.remove(domain, Rule::Allow);
    }

    pub fn add_deny_domain(&mut self, domain: &str) {
        self.add(domain, Rule::Deny);
    }

    pub fn remove_deny_domain(&mut self, domain: &str) {
        self.remove(domain, Rule::Deny);
    }

    pub fn add_gravity_domain(&mut self, entry: &str) {
        let (rule, domain) = adlist_rule(entry);
        self.add(domain, rule);
    }

    pub fn remove_gravity_domain(&mut self, entry: &str) {
        let (rule, domain) = adlist_rule(entry);
        self.remove(domain, rule);
    }
}

/// Result of a domain blocking check (matches original GravityDb::BlockingDecision)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockingDecision {
    NotBlocked,
    Allowlisted,
    /// By which list
    Blocked(&'static str),
    BlockedByRegex,
}

impl BlockingDecision {
    pub fn is_blocked(&self) -> bool {
        matches!(self, Self::Blocked(_) | Self::BlockedByRegex)
    }
}

/// Blocking engine - manages all blocking/filtering state
pub struct BlockingEngine {
    lists: Arc<RwLock<BlockingLists>>,
    mode: BlockingMode,
}

impl BlockingEngine {
    /// Create a new blocking engine and load lists from database
    pub fn load(gravity: &GravityDb, config: &Config) -> Result<Self, crate::database::DatabaseError> {
        let lists = BlockingLists::load(gravity)?;
        Ok(Self {
            lists: Arc::new(RwLock::new(lists)),
            mode: config.dns.blocking_mode,
        })
    }

    /// Reload blocking lists from database (on SIGHUP / API change)
    pub fn reload(&self, gravity: &GravityDb) -> Result<(), crate::database::DatabaseError> {
        let new_lists = BlockingLists::load(gravity)?;
        *self.lists.write() = new_lists;
        info!("Blocking lists reloaded");
        Ok(())
    }

    pub fn mode(&self) -> BlockingMode {
        self.mode
    }

    pub fn set_mode(&mut self, mode: BlockingMode) {
        self.mode = mode;
    }

    /// Check if a domain should be blocked - O(1) for exact, O(n) for regex
    pub fn is_blocked(&self, domain: &str) -> bool {
        self.read().check_blocked(domain).is_blocked()
    }

    /// The lists, locked for a batch of lookups
    pub fn read(&self) -> RwLockReadGuard<'_, BlockingLists> {
        self.lists.read()
    }

    pub fn stats(&self) -> BlockingStats {
        let lists = self.lists.read();
        BlockingStats {
            total_blocked: lists.total_blocked(),
            adlist_count: lists.adlist_count(),
            blocking_mode: self.mode,
        }
    }

    /// Get the inner lists, for single-domain changes
    pub fn lists(&self) -> Arc<RwLock<BlockingLists>> {
        self.lists.clone()
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct BlockingStats {
    pub total_blocked: u64,
    pub adlist_count: u64,
    pub blocking_mode: BlockingMode,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_blocking_decision() {
        assert!(BlockingDecision::Blocked("test").is_blocked());
        assert!(BlockingDecision::BlockedByRegex.is_blocked());
        assert!(!BlockingDecision::NotBlocked.is_blocked());
        assert!(!BlockingDecision::Allowlisted.is_blocked());
    }

    #[test]
    fn test_compile_regex_wildcard_domain_boundary() {
        // *.example.com should NOT match notexample.com
        let re = BlockingLists::compile_regex("*.example.com").unwrap();
        assert!(re.is_match("sub.example.com"), "sub.example.com should match *.example.com");
        assert!(re.is_match("example.com"), "example.com should match *.example.com");
        assert!(!re.is_match("notexample.com"), "notexample.com should NOT match *.example.com");
        assert!(!re.is_match("test.notexample.com"), "test.notexample.com should NOT match *.example.com");
    }

    #[test]
    fn test_compile_regex_exact() {
        let re = BlockingLists::compile_regex("example.com").unwrap();
        assert!(re.is_match("example.com"), "exact match");
        assert!(re.is_match("Example.COM"), "case insensitive");
        assert!(!re.is_match("notexample.com"), "domain boundary");
        assert!(!re.is_match("sub.example.com"), "subdomain not exact");
    }

    #[test]
    fn test_compile_regex_raw_regex() {
        let re = BlockingLists::compile_regex("/^tracker\\..*\\.example\\.com$/").unwrap();
        assert!(re.is_match("tracker.sub.example.com"));
        assert!(!re.is_match("safe.example.com"));
        assert!(!re.is_match("tracker.example.com.evil.com"));
    }

    #[test]
    fn test_compile_regex_invalid() {
        // Empty and whitespace-only patterns are invalid
        assert!(BlockingLists::compile_regex("").is_none());
        assert!(BlockingLists::compile_regex("  ").is_none());
        // Malformed raw regex with empty body
        assert!(BlockingLists::compile_regex("//").is_none());
    }

    #[test]
    fn test_compile_regex_wildcard_boundary() {
        let re = BlockingLists::compile_regex("*.example.com").unwrap();
        assert!(re.is_match("sub.example.com"), "subdomain should match");
        assert!(re.is_match("example.com"), "apex should match");
        assert!(!re.is_match("notexample.com"), "should NOT match substring");
    }

    #[test]
    fn test_wildcards() {
        for (pattern, matches, others) in [
            ("*.example.com", vec!["sub.example.com", "a.b.example.com", "example.com"], vec!["notexample.com", "x.notexample.com", "example.com.evil.com"]),
            ("*Foo.COM", vec!["foo.com", "sub.foo.com"], vec!["xfoo.com", "foo.com.evil.net"]),
            ("*.deep.example.co.uk", vec!["a.deep.example.co.uk", "deep.example.co.uk"], vec!["example.co.uk", "deep.example.co", "uk", ""]),
        ] {
            let lists = lists_with(&[], &[], &[], &[pattern]);
            assert!(matches.iter().all(|d| lists.is_blocked(d)), "{pattern}");
            assert!(!others.iter().any(|d| lists.is_blocked(d)), "{pattern}");
        }
    }

    #[test]
    fn test_international_names_match_in_either_form() {
        for form in ["b\u{fc}cher.example", "B\u{dc}CHER.example.", "xn--bcher-kva.example"] {
            let lists = lists_with(&[], &[], &[form], &[]);
            assert!(lists.is_blocked("xn--bcher-kva.example"), "{form}");
        }
    }

    // -- check_blocked integration: wildcard + ordering semantics ---------

    fn lists_with(
        allow_exact: &[&str],
        deny_exact: &[&str],
        gravity_domains: &[&str],
        wildcard: &[&str],
    ) -> BlockingLists {
        let mut lists = BlockingLists::default();
        allow_exact.iter().for_each(|d| lists.add_allow_domain(d));
        deny_exact.iter().for_each(|d| lists.add_deny_domain(d));
        gravity_domains.iter().chain(wildcard).for_each(|d| lists.add_gravity_domain(d));
        lists
    }

    #[test]
    fn test_check_blocked_wildcard_blocks_subdomains() {
        let lists = lists_with(&[], &[], &[], &["*.ads.example.com"]);
        assert_eq!(lists.check_blocked("ads.example.com"), BlockingDecision::Blocked("wildcard"));
        assert_eq!(lists.check_blocked("banner.ads.example.com"), BlockingDecision::Blocked("wildcard"));
        assert_eq!(lists.check_blocked("safe.example.com"), BlockingDecision::NotBlocked);
        // total_blocked must include the wildcard (B8)
        assert_eq!(lists.total_blocked(), 1);
    }

    #[test]
    fn test_total_blocked_counts_wildcards() {
        // 2 exact gravity + 3 wildcards + 2 exact deny = 7
        let lists = lists_with(&[], &["d1.com", "d2.com"], &["g1.com", "g2.com"],
            &["*.w1.com", "*.w2.com", "*.w3.com"]);
        assert_eq!(lists.total_blocked(), 7);
    }

    #[test]
    fn test_delta_deny_add_remove() {
        let mut lists = lists_with(&[], &[], &[], &[]);
        // Add a deny domain → blocked, total increments
        lists.add_deny_domain("ads.example.com");
        assert_eq!(lists.check_blocked("ads.example.com"), BlockingDecision::Blocked("exact"));
        assert_eq!(lists.total_blocked(), 1);
        // Remove → unblocked, total decrements
        lists.remove_deny_domain("ads.example.com");
        assert_eq!(lists.check_blocked("ads.example.com"), BlockingDecision::NotBlocked);
        assert_eq!(lists.total_blocked(), 0);
    }

    #[test]
    fn test_delta_gravity_add_remove() {
        let mut lists = lists_with(&[], &[], &[], &[]);
        lists.add_gravity_domain("tracker.example.com");
        assert_eq!(lists.check_blocked("tracker.example.com"), BlockingDecision::Blocked("gravity"));
        assert_eq!(lists.total_blocked(), 1);
        lists.remove_gravity_domain("tracker.example.com");
        assert_eq!(lists.check_blocked("tracker.example.com"), BlockingDecision::NotBlocked);
        assert_eq!(lists.total_blocked(), 0);
    }

    #[test]
    fn test_delta_allowlist_wins() {
        let mut lists = lists_with(&[], &[], &["blocked.example.com"], &[]);
        // Deny + allowlist the same domain → allowlist wins
        lists.add_deny_domain("blocked.example.com");
        lists.add_allow_domain("blocked.example.com");
        assert_eq!(lists.check_blocked("blocked.example.com"), BlockingDecision::Allowlisted);
        // Remove from allowlist → blocked again
        lists.remove_allow_domain("blocked.example.com");
        assert_eq!(lists.check_blocked("blocked.example.com"), BlockingDecision::Blocked("exact"));
    }

    #[test]
    fn test_check_blocked_allowlist_wins_over_wildcard_and_gravity() {
        // allowlist must win even when the domain is also a wildcard/gravity hit
        let lists = lists_with(&["safe.example.com"], &[], &["safe.example.com"], &["*.example.com"]);
        assert_eq!(lists.check_blocked("safe.example.com"), BlockingDecision::Allowlisted);
    }

    #[test]
    fn test_check_blocked_gravity_exact_blocks_before_deny_regex() {
        // gravity exact hit is reported before any regex scan (exact-first order)
        let lists = lists_with(&[], &[], &["tracker.example.com"], &[]);
        assert_eq!(lists.check_blocked("tracker.example.com"), BlockingDecision::Blocked("gravity"));
        assert_eq!(lists.check_blocked("tracker.example.net"), BlockingDecision::NotBlocked);
    }

    #[test]
    fn test_check_blocked_order_deny_exact_before_gravity() {
        // deny-exact reported before gravity-exact when both match
        let lists = lists_with(&[], &["both.example.com"], &["both.example.com"], &[]);
        assert_eq!(lists.check_blocked("both.example.com"), BlockingDecision::Blocked("exact"));
    }

    // ── reload: picks up new gravity domains from the DB ──────────────────

    #[test]
    fn test_reload_picks_up_new_gravity_domains() {
        use crate::database::gravity::GravityDb;
        use std::path::Path;

        let db = GravityDb::open(Path::new(":memory:"), 1000).unwrap();
        db.add_gravity_domain("before.example.com").unwrap();
        let cfg = crate::config::Config::default();
        let engine = BlockingEngine::load(&db, &cfg).unwrap();
        assert!(engine.is_blocked("before.example.com"));
        assert!(!engine.is_blocked("after.example.com"));

        // Add a domain after load and reload → the running engine must block it
        db.add_gravity_domain("after.example.com").unwrap();
        engine.reload(&db).unwrap();
        assert!(engine.is_blocked("after.example.com"), "reload must pick up new domains");
        assert!(engine.is_blocked("before.example.com"), "existing domains must survive reload");
    }

    // ── Single-domain changes ignore case and understand wildcards ───────
    #[test]
    fn test_delta_updates_case_and_wildcards() {
        let gravity = GravityDb::open(std::path::Path::new(":memory:"), 1000).unwrap();
        let mut lists = BlockingLists::load(&gravity).unwrap();
        lists.add_deny_domain("Ads.Example.com");
        assert!(lists.check_blocked("ads.example.com.").is_blocked());
        lists.remove_deny_domain("Ads.Example.com");
        assert!(!lists.check_blocked("ads.example.com.").is_blocked());

        lists.add_gravity_domain("*.Tracker.net");
        assert!(lists.check_blocked("a.b.tracker.net").is_blocked());
        lists.remove_gravity_domain("*.tracker.NET");
        assert!(!lists.check_blocked("a.b.tracker.net").is_blocked());
        assert_eq!(lists.total_blocked(), 0);
    }
}
