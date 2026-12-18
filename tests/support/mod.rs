#![allow(dead_code)]
pub mod schema;
pub mod standin;

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

static N: AtomicU32 = AtomicU32::new(0);

pub struct Dir(pub PathBuf);

impl Dir {
    pub fn new(label: &str) -> Dir {
        let p = std::env::temp_dir().join(format!(
            "udm-test-{label}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&p).unwrap();
        Dir(p)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn write_secret(path: &Path, text: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, text).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// A data directory with an API key and the example passwords, plus a config file with the stand-in's address.
pub struct Harness {
    pub dir: Dir,
    pub data: PathBuf,
    pub config: PathBuf,
    pub standin: standin::StandIn,
}

pub fn example_yaml() -> String {
    std::fs::read_to_string(format!("{}/examples/three-vlans.yaml", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

impl Harness {
    pub fn new(label: &str) -> Harness {
        Self::with(label, standin::seed("11.0.99"))
    }

    pub fn with(label: &str, state: standin::State) -> Harness {
        let standin = standin::StandIn::start(state);
        let dir = Dir::new(label);
        let data = dir.0.join("data");
        write_secret(&data.join("api-key"), standin::KEY);
        for f in ["trusted", "iot", "lab"] {
            write_secret(&data.join("secrets").join(f), &format!("password-for-{f}-network"));
        }
        let yaml = example_yaml().replace("https://127.0.0.1/proxy/network/integration", &standin.url());
        let config = dir.0.join("udm.yaml");
        std::fs::write(&config, yaml).unwrap();
        Harness { dir, data, config, standin }
    }

    pub fn cmd(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_udm-reconciler"));
        c.args(args).arg("-f").arg(&self.config).arg("--data-dir").arg(&self.data);
        c.env("SSH_CONNECTION", "192.168.1.20 50000 192.168.1.1 22");
        c
    }

    pub fn run(&self, args: &[&str]) -> Out {
        Out(self.cmd(args).output().unwrap())
    }

    pub fn runs(&self) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(self.data.join("runs"))
            .map(|d| d.flatten().map(|e| e.file_name().to_string_lossy().to_string()).collect())
            .unwrap_or_default();
        v.sort();
        v
    }

    pub fn status(&self, run: &str) -> Value {
        std::fs::read_to_string(self.data.join("runs").join(run).join("status.json"))
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or(Value::Null)
    }
}

pub struct Out(pub Output);
impl Out {
    pub fn code(&self) -> i32 {
        self.0.status.code().unwrap_or(-1)
    }
    pub fn out(&self) -> String {
        String::from_utf8_lossy(&self.0.stdout).to_string()
    }
    pub fn err(&self) -> String {
        String::from_utf8_lossy(&self.0.stderr).to_string()
    }
    pub fn all(&self) -> String {
        format!("{}{}", self.out(), self.err())
    }
}

impl Harness {
    pub fn set_config(&self, f: impl FnOnce(String) -> String) {
        let t = std::fs::read_to_string(&self.config).unwrap();
        std::fs::write(&self.config, f(t)).unwrap();
    }

    /// Runs apply and confirms it from a second process once it waits for confirmation.
    pub fn apply_and_confirm(&self) -> Out {
        std::thread::scope(|sc| {
            let t = sc.spawn(|| self.run(&["apply", "--yes", "--confirm-within", "30", "--poll-ms", "50"]));
            self.wait_state("awaiting-confirm", 15);
            let c = self.run(&["confirm"]);
            assert_eq!(c.code(), 0, "{}", c.all());
            t.join().unwrap()
        })
    }

    pub fn wait_state(&self, want: &str, secs: u64) -> String {
        let end = std::time::Instant::now() + std::time::Duration::from_secs(secs);
        loop {
            if let Some(run) = self.runs().last() {
                if self.status(run)["state"] == want {
                    return run.clone();
                }
            }
            assert!(std::time::Instant::now() < end, "run never reached {want}; runs: {:?}", self.runs());
            std::thread::sleep(std::time::Duration::from_millis(30));
        }
    }

    pub fn add_network(&self, name: &str, vlan: u32, host: &str, prefix: u32, zone: &str) -> String {
        self.standin.with(|s| {
            let zid = s.zones.iter().find(|z| z["name"] == zone).unwrap()["id"].clone();
            let nid = format!("00000000-0000-4000-8000-{:012}", 5000 + s.networks.len());
            s.networks.push(serde_json::json!({
                "id": nid, "name": name, "default": false, "enabled": true, "management": "GATEWAY", "vlanId": vlan,
                "zoneId": zid, "metadata": {"origin": "USER_DEFINED"},
                "ipv4Configuration": {"autoScaleEnabled": false, "hostIpAddress": host, "prefixLength": prefix}
            }));
            nid
        })
    }

    pub fn add_client(&self, name: &str, ip: &str, kind: &str) {
        self.standin.with(|s| s.clients.push(serde_json::json!({"id": format!("c-{name}"), "name": name, "type": kind, "ipAddress": ip, "access": {"type": "DEFAULT"}})));
    }
}

pub fn read_all_files(root: &Path) -> Vec<(PathBuf, String)> {
    let mut out = vec![];
    for e in std::fs::read_dir(root).into_iter().flatten().flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(read_all_files(&p));
        } else if let Ok(t) = std::fs::read_to_string(&p) {
            out.push((p, t));
        }
    }
    out
}
