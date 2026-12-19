//! Files under the data directory (default /data/udm-reconciler). Everything is created mode 0600
//! in directories mode 0700, since run files can hold console responses, including the worker's
//! own output.

use crate::util::{now_unix, run_stamp, write_private};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub const DEFAULT_DIR: &str = "/data/udm-reconciler";

#[derive(Clone, Debug)]
pub struct Dirs {
    pub root: PathBuf,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct Status {
    /// planned, applying, awaiting-confirm, confirmed, reverting, reverted, revert-incomplete,
    /// aborted, rolled-back
    pub state: String,
    pub message: String,
    pub deadline_unix: Option<u64>,
    pub worker_pid: Option<u32>,
}

pub const FINAL_STATES: [&str; 5] = ["confirmed", "reverted", "revert-incomplete", "aborted", "rolled-back"];

impl Dirs {
    pub fn new(root: impl Into<PathBuf>) -> Dirs {
        Dirs { root: root.into() }
    }
    pub fn api_key(&self) -> PathBuf {
        self.root.join("api-key")
    }
    pub fn state(&self) -> PathBuf {
        self.root.join("state")
    }
    pub fn runs(&self) -> PathBuf {
        self.root.join("runs")
    }
    pub fn run(&self, id: &str) -> PathBuf {
        self.runs().join(id)
    }
    pub fn lock(&self) -> PathBuf {
        self.state().join("lock")
    }

    pub fn ensure(&self) -> std::io::Result<()> {
        for d in [self.root.clone(), self.state(), self.runs(), self.root.join("secrets"), self.root.join("bin")] {
            fs::create_dir_all(&d)?;
            let m = if d.ends_with("bin") { 0o755 } else { 0o700 };
            fs::set_permissions(&d, fs::Permissions::from_mode(m))?;
        }
        Ok(())
    }

    pub fn new_run(&self) -> std::io::Result<String> {
        self.ensure()?;
        let base = run_stamp(now_unix());
        let mut id = base.clone();
        let mut n = 1;
        while self.run(&id).exists() {
            n += 1;
            id = format!("{base}-{n}");
        }
        fs::create_dir_all(self.run(&id))?;
        fs::set_permissions(self.run(&id), fs::Permissions::from_mode(0o700))?;
        Ok(id)
    }

    pub fn write_json(&self, id: &str, file: &str, v: &impl Serialize) -> std::io::Result<()> {
        let text = serde_json::to_string_pretty(v).map_err(std::io::Error::other)?;
        write_private(&self.run(id).join(file), text.as_bytes())
    }

    pub fn read_json<T: serde::de::DeserializeOwned>(&self, id: &str, file: &str) -> Result<T, String> {
        let p = self.run(id).join(file);
        let text = fs::read_to_string(&p).map_err(|e| format!("cannot read {}: {e}", p.display()))?;
        serde_json::from_str(&text).map_err(|e| format!("bad {}: {e}", p.display()))
    }

    pub fn log(&self, id: &str, line: &str) {
        use std::io::Write;
        let p = self.run(id).join("log");
        if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(&p) {
            let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o600));
            let _ = writeln!(f, "{} {line}", run_stamp(now_unix()));
        }
    }

    pub fn set_status(&self, id: &str, state: &str, message: &str, deadline: Option<u64>) {
        let st = Status {
            state: state.into(),
            message: message.into(),
            deadline_unix: deadline,
            worker_pid: Some(std::process::id()),
        };
        let _ = self.write_json(id, "status.json", &st);
        self.log(id, &format!("status {state}: {message}"));
    }

    pub fn status(&self, id: &str) -> Option<Status> {
        self.read_json(id, "status.json").ok()
    }

    pub fn run_ids(&self) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(self.runs())
            .map(|d| d.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().to_string()).collect())
            .unwrap_or_default();
        v.sort();
        v
    }

    pub fn latest_run_in(&self, states: &[&str]) -> Option<String> {
        self.run_ids()
            .into_iter()
            .rev()
            .find(|id| self.status(id).map(|s| states.contains(&s.state.as_str())).unwrap_or(false))
    }

    /// Takes the single lock for the life of the returned guard. It is a kernel `flock`, which the
    /// kernel drops when the holder dies, so a lock never outlives its worker and a reused process id
    /// cannot keep it. The file's text names the holder for messages.
    pub fn try_lock(&self, holder: &str) -> Result<LockGuard, String> {
        use std::io::Write;
        let file = self.open_lock()?;
        // SAFETY: flock on a descriptor this function owns.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let held = self.lock_holder().unwrap_or_else(|| "another run".into());
            return Err(format!("run {held} is still in progress; confirm it or wait for its revert first"));
        }
        file.set_len(0).map_err(|e| e.to_string())?;
        (&file).write_all(holder.as_bytes()).map_err(|e| e.to_string())?;
        Ok(LockGuard(file))
    }

    fn open_lock(&self) -> Result<fs::File, String> {
        fs::create_dir_all(self.state()).map_err(|e| e.to_string())?;
        fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(self.lock())
            .map_err(|e| e.to_string())
    }

    /// The run or rollback that holds the lock now, if any.
    pub fn lock_holder(&self) -> Option<String> {
        let file = self.open_lock().ok()?;
        // SAFETY: flock on a descriptor this function owns; a lock it takes is dropped with the file.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return None;
        }
        Some(fs::read_to_string(self.lock()).unwrap_or_default().trim().to_string())
    }
}

/// Holds the lock until dropped.
pub struct LockGuard(#[allow(dead_code)] fs::File);

impl Dirs {
    /// Runs that stopped before reaching a final state, such as after a reboot of the console.
    pub fn interrupted_runs(&self) -> Vec<String> {
        let holder = self.lock_holder();
        self.run_ids()
            .into_iter()
            .filter(|id| {
                self.status(id).map(|s| !FINAL_STATES.contains(&s.state.as_str())).unwrap_or(false)
                    && holder.as_deref() != Some(id.as_str())
            })
            .collect()
    }
}

pub fn read_value(p: &Path) -> Option<Value> {
    serde_json::from_str(&fs::read_to_string(p).ok()?).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dirs(label: &str) -> Dirs {
        let root = std::env::temp_dir().join(format!("udm-store-{label}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        Dirs::new(root)
    }

    #[test]
    fn a_rollback_holds_the_lock_against_an_apply_until_it_ends() {
        let d = dirs("held");
        let rollback = d.try_lock("rollback-20261218T150900Z").unwrap();
        let err = d.try_lock("20261219T000000Z").err().unwrap();
        assert!(err.contains("rollback-20261218T150900Z") && err.contains("still in progress"), "{err}");
        assert_eq!(d.lock_holder().as_deref(), Some("rollback-20261218T150900Z"));
        drop(rollback);
        assert_eq!(d.lock_holder(), None);
        assert!(d.try_lock("20261219T000000Z").is_ok());
        let _ = fs::remove_dir_all(&d.root);
    }

    #[test]
    fn a_lock_file_left_by_a_dead_holder_does_not_block() {
        let d = dirs("stale");
        d.ensure().unwrap();
        // The text names a holder, but no process holds the kernel lock: the holder died.
        fs::write(d.lock(), "20261218T150900Z").unwrap();
        assert_eq!(d.lock_holder(), None);
        assert!(d.try_lock("20261219T000000Z").is_ok());
        let _ = fs::remove_dir_all(&d.root);
    }
}
