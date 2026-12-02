// =============================================================================
// Daemon Lifecycle
// =============================================================================

use std::fs;
use std::path::Path;

#[cfg(unix)]
use libc::{setpriority, PRIO_PROCESS};
use tracing::{info, warn, debug};

/// Daemonize BEFORE entering tokio runtime.
/// Double-fork: parent exits, grandchild continues as daemon.
/// Only available on Unix.
#[cfg(unix)]
pub fn daemonize_early() -> anyhow::Result<()> {
    info!("Daemonizing (early fork)...");

    // First fork
    match unsafe { libc::fork() } {
        -1 => return Err(anyhow::anyhow!("First fork failed")),
        n if n > 0 => {
            // Parent: exit successfully
            info!("NimbusDNS started!");
            std::process::exit(0);
        }
        _ => {}
    }

    // Child: create new session
    unsafe { libc::setsid(); }

    // Second fork
    match unsafe { libc::fork() } {
        -1 => return Err(anyhow::anyhow!("Second fork failed")),
        n if n > 0 => {
            // First child: exit immediately
            std::process::exit(0);
        }
        _ => {}
    }

    // Grandchild: the actual daemon process
    unsafe { libc::umask(0o077); } // Restrictive: no group/other access

    // chdir to root to avoid blocking unmounts
    if let Err(e) = std::env::set_current_dir("/") {
        warn!("Failed to chdir to /: {}", e);
    }

    // Redirect stdin/stdout/stderr to /dev/null
    if let Ok(null) = std::fs::File::open("/dev/null") {
        use std::os::fd::AsRawFd;
        let _ = unsafe { libc::dup2(null.as_raw_fd(), libc::STDIN_FILENO) };
        let _ = unsafe { libc::dup2(null.as_raw_fd(), libc::STDOUT_FILENO) };
        let _ = unsafe { libc::dup2(null.as_raw_fd(), libc::STDERR_FILENO) };
    }

    info!("Daemonized successfully (PID: {})", std::process::id());
    Ok(())
}

/// Windows stub for daemonize_early (no-op, always runs in foreground)
#[cfg(not(unix))]
pub fn daemonize_early() -> anyhow::Result<()> {
    info!("Running in foreground (daemonize not supported on this platform)");
    Ok(())
}

/// Set the process nice value
#[cfg(unix)]
pub fn set_nice(nice_value: i32) -> anyhow::Result<()> {
    if nice_value == -999 {
        debug!("Not changing process priority (nice == -999)");
        return Ok(());
    }

    let which = PRIO_PROCESS;
    let pid = std::process::id() as libc::id_t;
    let ret = unsafe { setpriority(which, pid, nice_value as libc::c_int) };
    if ret == 0 {
        info!("Set process priority to nice {}", nice_value);
        Ok(())
    } else {
        let err = std::io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EACCES) | Some(libc::EPERM) => {
                warn!("Cannot set priority to {} (CAP_SYS_NICE required)", nice_value);
                Ok(())
            }
            _ => {
                warn!("Cannot set process priority to {}: {}", nice_value, err);
                Ok(())
            }
        }
    }
}

#[cfg(not(unix))]
pub fn set_nice(_nice_value: i32) -> anyhow::Result<()> {
    debug!("Process priority not supported on this platform");
    Ok(())
}

/// Save PID to file
pub fn save_pid(path: &Path) -> anyhow::Result<()> {
    let pid = std::process::id();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, pid.to_string())?;
    info!("PID of nimbusdns process: {}", pid);
    Ok(())
}

/// Remove PID file
pub fn remove_pid(path: &Path) {
    if path.exists() {
        match fs::remove_file(path) {
            Ok(()) => info!("PID file removed"),
            Err(e) => warn!("Unable to remove PID file: {}", e),
        }
    }
}

/// An exclusive lock on the PID file, held for the life of the process.
///
/// The kernel releases the lock when the process exits, however it exits
/// (crash, SIGKILL, power loss), so a PID file left behind never blocks the
/// next start. Checking whether the recorded PID is alive cannot do this: in a
/// container the restarted daemon is PID 1 again, the same PID the stale file
/// records, and on a host the PID may have been reused by another process.
pub struct PidLock {
    _file: fs::File,
}

/// Outcome of [`lock_pid_file`].
pub enum PidLockResult {
    /// The lock is ours and the file holds our PID.
    Acquired(PidLock),
    /// Another live process holds the lock (its PID, if readable).
    HeldByOther(Option<u32>),
}

/// Take the PID file lock and write our PID into it.
#[cfg(unix)]
pub fn lock_pid_file(path: &Path) -> anyhow::Result<PidLockResult> {
    use std::io::{Read, Seek, Write};
    use std::os::fd::AsRawFd;

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;

    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EWOULDBLOCK) {
            let mut contents = String::new();
            let _ = file.read_to_string(&mut contents);
            let pid = contents.trim().parse().ok();
            match pid {
                Some(pid) => warn!("Another nimbusdns process is already running (PID: {})", pid),
                None => warn!("Another nimbusdns process holds {}", path.display()),
            }
            return Ok(PidLockResult::HeldByOther(pid));
        }
        return Err(anyhow::anyhow!("Cannot lock PID file {}: {}", path.display(), err));
    }

    file.set_len(0)?;
    file.rewind()?;
    write!(file, "{}", std::process::id())?;
    file.flush()?;
    info!("PID of nimbusdns process: {}", std::process::id());
    Ok(PidLockResult::Acquired(PidLock { _file: file }))
}

#[cfg(not(unix))]
pub fn lock_pid_file(path: &Path) -> anyhow::Result<PidLockResult> {
    save_pid(path)?;
    let file = fs::File::open(path)?;
    Ok(PidLockResult::Acquired(PidLock { _file: file }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_pid(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("nimbusdns-test-{}-{}", name, std::process::id()))
    }

    #[test]
    fn test_save_and_remove_pid() {
        let path = temp_pid("save");
        let _ = fs::remove_file(&path);
        save_pid(&path).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap().trim(), std::process::id().to_string());
        remove_pid(&path);
        assert!(!path.exists(), "remove_pid must delete the file");
    }

    #[cfg(unix)]
    #[test]
    fn test_stale_pid_file_does_not_block_start() {
        // A PID file left by a crash, holding a PID that is alive (our own,
        // as when a restarted container is PID 1 again) must not block.
        let path = temp_pid("stale");
        fs::write(&path, std::process::id().to_string()).unwrap();
        let lock = match lock_pid_file(&path).unwrap() {
            PidLockResult::Acquired(l) => l,
            PidLockResult::HeldByOther(_) => panic!("a stale PID file must not block start"),
        };
        assert_eq!(fs::read_to_string(&path).unwrap(), std::process::id().to_string());
        drop(lock);

        // Garbage contents are overwritten too.
        fs::write(&path, "not-a-pid-and-longer-than-a-pid").unwrap();
        let lock = lock_pid_file(&path).unwrap();
        assert!(matches!(lock, PidLockResult::Acquired(_)));
        assert_eq!(fs::read_to_string(&path).unwrap(), std::process::id().to_string());
        drop(lock);
        let _ = fs::remove_file(&path);
    }

    #[cfg(unix)]
    #[test]
    fn test_live_lock_blocks_second_instance() {
        let path = temp_pid("held");
        let _ = fs::remove_file(&path);
        let first = lock_pid_file(&path).unwrap();
        assert!(matches!(first, PidLockResult::Acquired(_)));
        // flock locks belong to the open file description, so a second open
        // in the same process conflicts just like another process would.
        match lock_pid_file(&path).unwrap() {
            PidLockResult::HeldByOther(pid) => assert_eq!(pid, Some(std::process::id())),
            PidLockResult::Acquired(_) => panic!("a held lock must be detected"),
        }
        drop(first);
        assert!(matches!(lock_pid_file(&path).unwrap(), PidLockResult::Acquired(_)));
        let _ = fs::remove_file(&path);
    }
}
