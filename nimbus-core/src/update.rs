// =============================================================================
// Update check
// =============================================================================
// Asks GitHub for the latest NimbusDNS release a minute after start and every
// 12 hours, so the panel can say when a newer version is out. It sends one
// anonymous GET to api.github.com and nothing about the network; turn it off
// with `check-updates = false` under [misc].

use std::sync::RwLock;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tracing::{debug, info};

const RELEASES_URL: &str = "https://api.github.com/repos/ismkdc/nimbusdns/releases/latest";
const FIRST_CHECK_DELAY: Duration = Duration::from_secs(60);
const CHECK_INTERVAL: Duration = Duration::from_secs(12 * 60 * 60);
const RETRY_INTERVAL: Duration = Duration::from_secs(60 * 60);

pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// What the last successful check found.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct UpdateStatus {
    /// Latest released version, without the leading `v`.
    pub latest: String,
    /// The release page on GitHub.
    pub url: String,
    /// True when `latest` is newer than the running version.
    pub update_available: bool,
    /// Unix time of the check.
    pub checked_at: i64,
}

static STATUS: RwLock<Option<UpdateStatus>> = RwLock::new(None);

/// The result of the last successful check, if any.
pub fn status() -> Option<UpdateStatus> {
    STATUS.read().ok().and_then(|s| s.clone())
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    html_url: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
}

/// Parse `v1.2.3` / `1.2.3` (a `-pre` or `+build` suffix is ignored).
fn parse_version(v: &str) -> Option<(u64, u64, u64)> {
    let v = v.trim().trim_start_matches(['v', 'V']);
    let core = v.split(['-', '+']).next()?;
    let mut parts = core.split('.').map(|p| p.parse::<u64>().ok());
    let major = parts.next()??;
    let minor = parts.next().unwrap_or(Some(0))?;
    let patch = parts.next().unwrap_or(Some(0))?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// True when `latest` is a strictly newer version than `current`.
pub fn is_newer(latest: &str, current: &str) -> bool {
    match (parse_version(latest), parse_version(current)) {
        (Some(l), Some(c)) => l > c,
        _ => false,
    }
}

async fn check_once() -> anyhow::Result<UpdateStatus> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .user_agent(concat!("NimbusDNS/", env!("CARGO_PKG_VERSION")))
        .build()?;
    let response = client
        .get(RELEASES_URL)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await?;
    if !response.status().is_success() {
        anyhow::bail!("GitHub answered HTTP {}", response.status());
    }
    let release: Release = serde_json::from_str(&response.text().await?)?;
    if release.draft || release.prerelease {
        anyhow::bail!("latest release is a draft or prerelease");
    }
    let latest = release.tag_name.trim_start_matches(['v', 'V']).to_string();
    if parse_version(&latest).is_none() {
        anyhow::bail!("unrecognised release tag {:?}", release.tag_name);
    }
    Ok(UpdateStatus {
        update_available: is_newer(&latest, CURRENT_VERSION),
        latest,
        url: release.html_url,
        checked_at: chrono::Utc::now().timestamp(),
    })
}

/// Start the background checker. Returns immediately.
pub fn start(mut shutdown: watch::Receiver<bool>) {
    tokio::spawn(async move {
        let mut wait = FIRST_CHECK_DELAY;
        let mut announced: Option<String> = None;
        loop {
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = shutdown.changed() => break,
            }
            match check_once().await {
                Ok(status) => {
                    if status.update_available && announced.as_deref() != Some(status.latest.as_str()) {
                        info!(
                            "NimbusDNS {} is available (running {}): {}",
                            status.latest, CURRENT_VERSION, status.url
                        );
                        announced = Some(status.latest.clone());
                    } else {
                        debug!("Update check: latest release is {}", status.latest);
                    }
                    if let Ok(mut s) = STATUS.write() {
                        *s = Some(status);
                    }
                    wait = CHECK_INTERVAL;
                }
                Err(e) => {
                    // Routers without internet, or GitHub rate limits, are
                    // normal: keep it out of the default log.
                    debug!("Update check failed: {}", e);
                    wait = RETRY_INTERVAL;
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_version() {
        assert_eq!(parse_version("v0.6.2"), Some((0, 6, 2)));
        assert_eq!(parse_version("1.10.0"), Some((1, 10, 0)));
        assert_eq!(parse_version("v2.0.0-rc.1"), Some((2, 0, 0)));
        assert_eq!(parse_version("1.2"), Some((1, 2, 0)));
        assert_eq!(parse_version("nightly"), None);
        assert_eq!(parse_version("1.2.3.4"), None);
    }

    #[test]
    fn test_is_newer_compares_numerically() {
        assert!(is_newer("v0.6.3", "0.6.2"));
        assert!(is_newer("0.10.0", "0.9.9"));
        assert!(is_newer("1.0.0", "0.99.99"));
        assert!(!is_newer("0.6.2", "0.6.2"));
        assert!(!is_newer("0.6.1", "0.6.2"));
        assert!(!is_newer("garbage", "0.6.2"));
    }
}
