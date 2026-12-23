use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

pub fn now_unix() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Formats seconds since the epoch as `YYYYMMDDTHHMMSSZ`, used for run ids.
pub fn run_stamp(unix: u64) -> String {
    let days = (unix / 86_400) as i64;
    let rem = unix % 86_400;
    // Howard Hinnant's civil-from-days algorithm.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

/// Reads a secret file, refusing anything readable by group or others.
pub fn read_secret(path: &Path) -> Result<String, String> {
    let meta = fs::metadata(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(format!(
            "{} has mode {mode:o}; secrets must be mode 600 (chmod 600 {})",
            path.display(),
            path.display()
        ));
    }
    let text = fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let text = text.trim_end_matches(['\n', '\r']).to_string();
    if text.is_empty() {
        return Err(format!("{} is empty", path.display()));
    }
    Ok(text)
}

/// Writes a file that only its owner can read, replacing any existing file.
pub fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    let mut f = fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    fs::rename(tmp, path)
}

pub fn ipv4_to_u32(s: &str) -> Option<u32> {
    let mut parts = s.split('.');
    let mut out = 0u32;
    for _ in 0..4 {
        let p: u32 = parts.next()?.parse().ok()?;
        if p > 255 {
            return None;
        }
        out = out << 8 | p;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

pub fn u32_to_ipv4(v: u32) -> String {
    format!("{}.{}.{}.{}", v >> 24, v >> 16 & 255, v >> 8 & 255, v & 255)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Subnet {
    pub host: u32,
    pub prefix: u8,
}

impl Subnet {
    pub fn parse(s: &str) -> Option<Subnet> {
        let (ip, p) = s.split_once('/')?;
        let prefix: u8 = p.parse().ok()?;
        if !(8..=30).contains(&prefix) {
            return None;
        }
        Some(Subnet { host: ipv4_to_u32(ip)?, prefix })
    }
    fn mask(&self) -> u32 {
        u32::MAX << (32 - self.prefix as u32)
    }
    pub fn network(&self) -> u32 {
        self.host & self.mask()
    }
    pub fn broadcast(&self) -> u32 {
        self.network() | !self.mask()
    }
    pub fn contains(&self, ip: u32) -> bool {
        ip & self.mask() == self.network()
    }
    pub fn overlaps(&self, other: &Subnet) -> bool {
        self.network() <= other.broadcast() && other.network() <= self.broadcast()
    }
    pub fn cidr(&self) -> String {
        format!("{}/{}", u32_to_ipv4(self.network()), self.prefix)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_stamp_matches_known_instants() {
        assert_eq!(run_stamp(0), "19700101T000000Z");
        // 2026-12-18T15:09:00Z
        assert_eq!(run_stamp(1_797_606_540), "20261218T150900Z");
    }

    #[test]
    fn subnet_overlap_and_membership() {
        let a = Subnet::parse("192.168.30.1/24").unwrap();
        let b = Subnet::parse("192.168.30.128/25").unwrap();
        let c = Subnet::parse("192.168.40.1/24").unwrap();
        assert!(a.overlaps(&b) && !a.overlaps(&c));
        assert!(a.contains(ipv4_to_u32("192.168.30.77").unwrap()));
        assert!(!a.contains(ipv4_to_u32("192.168.31.1").unwrap()));
        assert_eq!(a.cidr(), "192.168.30.0/24");
    }

    #[test]
    fn sha256_known_vector() {
        assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }
}
