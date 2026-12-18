//! Files under the data directory (default /data/udm-reconciler). Everything is created mode 0600
//! in directories mode 0700, since run files can hold console responses.

use crate::util::{now_unix, run_stamp, write_private};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs;
use std::os::unix::fs::PermissionsExt;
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

    /// Takes the single apply lock, replacing one left by a run that already finished or died.
    pub fn take_lock(&self, id: &str) -> Result<(), String> {
        let lock = self.lock();
        if let Ok(held) = fs::read_to_string(&lock) {
            let held = held.trim();
            let live = self
                .status(held)
                .map(|s| !FINAL_STATES.contains(&s.state.as_str()) && s.worker_pid.map(pid_alive).unwrap_or(false));
            if live == Some(true) {
                return Err(format!("run {held} is still in progress; confirm it or wait for its revert first"));
            }
        }
        write_private(&lock, id.as_bytes()).map_err(|e| e.to_string())
    }

    pub fn release_lock(&self, id: &str) {
        if fs::read_to_string(self.lock()).map(|h| h.trim() == id).unwrap_or(false) {
            let _ = fs::remove_file(self.lock());
        }
    }
}

impl Dirs {
    /// Runs that stopped before reaching a final state, such as after a reboot of the console.
    pub fn interrupted_runs(&self) -> Vec<String> {
        self.run_ids()
            .into_iter()
            .filter(|id| {
                self.status(id)
                    .map(|s| !FINAL_STATES.contains(&s.state.as_str()) && !s.worker_pid.map(pid_alive).unwrap_or(false))
                    .unwrap_or(false)
            })
            .collect()
    }
}

pub fn pid_alive(pid: u32) -> bool {
    // SAFETY: signal 0 only checks that the process exists.
    unsafe { libc::kill(pid as i32, 0) == 0 }
}

pub fn read_value(p: &Path) -> Option<Value> {
    serde_json::from_str(&fs::read_to_string(p).ok()?).ok()
}
