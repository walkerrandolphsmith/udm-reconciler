//! Kubernetes-style YAML resources and their offline validation.

use crate::util::{ipv4_to_u32, Subnet};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

pub const API_VERSION: &str = "udm-reconciler/v1alpha1";
pub const DEFAULT_API_URL: &str = "https://127.0.0.1/proxy/network/integration";
pub const SYSTEM_ZONES: [&str; 6] = ["internal", "external", "gateway", "vpn", "hotspot", "dmz"];
const SECRET_KEYS: [&str; 6] = ["password", "passphrase", "psk", "apikey", "api_key", "token"];

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Ensure {
    #[default]
    Present,
    Absent,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConsoleSpec {
    #[serde(default)]
    pub api_url: Option<String>,
    #[serde(default = "default_site")]
    pub site: String,
    #[serde(default)]
    pub api_key_file: Option<String>,
    /// Networks the operator administers the console from; no rule may cut them off from the console.
    #[serde(default)]
    pub admin_networks: Vec<String>,
}

fn default_site() -> String {
    "default".into()
}

impl Default for ConsoleSpec {
    fn default() -> Self {
        ConsoleSpec { api_url: None, site: default_site(), api_key_file: None, admin_networks: vec![] }
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DhcpSpec {
    pub start: String,
    pub stop: String,
    #[serde(default)]
    pub lease_time_seconds: Option<u32>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NetworkSpec {
    pub vlan_id: u32,
    /// Gateway address with prefix length, such as 192.168.30.1/24.
    pub gateway: String,
    #[serde(default)]
    pub dhcp: Option<DhcpSpec>,
    /// Firewall zone the network belongs to: a declared FirewallZone or a system zone.
    pub zone: String,
    #[serde(default = "yes")]
    pub internet_access: bool,
    #[serde(default)]
    pub isolation: bool,
    #[serde(default)]
    pub mdns_forwarding: bool,
    #[serde(default)]
    pub ensure: Ensure,
}

fn yes() -> bool {
    true
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
pub enum Security {
    #[serde(rename = "wpa2")]
    Wpa2,
    #[serde(rename = "wpa3")]
    Wpa3,
    #[serde(rename = "wpa2-wpa3")]
    Wpa2Wpa3,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct WifiSpec {
    pub ssid: String,
    /// Name of a declared Network that this WiFi name puts its clients on.
    pub network: String,
    pub security: Security,
    /// File under <data dir>/secrets holding the password; defaults to the resource name.
    #[serde(default)]
    pub password_file: Option<String>,
    #[serde(default = "default_bands")]
    pub frequencies_ghz: Vec<f64>,
    #[serde(default)]
    pub hide_name: bool,
    #[serde(default)]
    pub client_isolation: bool,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub ensure: Ensure,
}

fn default_bands() -> Vec<f64> {
    vec![2.4, 5.0]
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ZoneSpec {
    #[serde(default)]
    pub ensure: Ensure,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Endpoint {
    pub zone: String,
    /// Narrow the match to these declared networks of the zone.
    #[serde(default)]
    pub networks: Vec<String>,
    #[serde(default)]
    pub ports: Vec<u16>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Allow,
    Block,
    Reject,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    All,
    Tcp,
    Udp,
    #[serde(rename = "tcp_udp")]
    TcpUdp,
    Icmp,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicySpec {
    pub from: Endpoint,
    pub to: Endpoint,
    pub action: Action,
    #[serde(default = "default_protocol")]
    pub protocol: Protocol,
    #[serde(default)]
    pub connection_states: Vec<String>,
    #[serde(default = "yes")]
    pub allow_return_traffic: bool,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub logging: bool,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub ensure: Ensure,
}

fn default_protocol() -> Protocol {
    Protocol::All
}

#[derive(Clone, Debug)]
pub struct Named<T> {
    pub name: String,
    pub spec: T,
    /// The document's spec as written, so a plan can show a new object under the YAML names the person typed.
    pub declared: serde_json::Value,
}

#[derive(Clone, Debug, Default)]
pub struct Config {
    pub console: ConsoleSpec,
    pub networks: Vec<Named<NetworkSpec>>,
    pub wifi: Vec<Named<WifiSpec>>,
    pub zones: Vec<Named<ZoneSpec>>,
    pub policies: Vec<Named<PolicySpec>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Doc {
    api_version: Option<String>,
    kind: Option<String>,
    metadata: Option<Meta>,
    spec: Option<serde_yaml::Value>,
}

#[derive(Deserialize)]
struct Meta {
    name: Option<String>,
}

fn find_secret_keys(v: &serde_yaml::Value, path: &str, out: &mut Vec<String>) {
    match v {
        serde_yaml::Value::Mapping(m) => {
            for (k, val) in m {
                let key = k.as_str().unwrap_or("");
                let p = format!("{path}.{key}");
                if SECRET_KEYS.contains(&key.to_lowercase().as_str()) {
                    out.push(p.clone());
                }
                find_secret_keys(val, &p, out);
            }
        }
        serde_yaml::Value::Sequence(s) => {
            for (i, val) in s.iter().enumerate() {
                find_secret_keys(val, &format!("{path}[{i}]"), out);
            }
        }
        _ => {}
    }
}

fn parse_spec<T: serde::de::DeserializeOwned>(
    label: &str,
    spec: Option<serde_yaml::Value>,
    errors: &mut Vec<String>,
) -> Option<T> {
    let spec = spec.unwrap_or(serde_yaml::Value::Mapping(Default::default()));
    let mut secrets = vec![];
    find_secret_keys(&spec, "spec", &mut secrets);
    for s in secrets {
        errors.push(format!(
            "{label}: {s} must not appear in YAML; keep secrets in a mode 600 file under the data directory"
        ));
    }
    match serde_yaml::from_value::<T>(spec) {
        Ok(v) => Some(v),
        Err(e) => {
            errors.push(format!("{label}: {e}"));
            None
        }
    }
}

/// Parses every YAML document and runs the offline checks. Returns every error found.
pub fn load(text: &str) -> Result<Config, Vec<String>> {
    let mut errors = vec![];
    let mut cfg = Config::default();
    let mut console_seen = false;
    for (i, de) in serde_yaml::Deserializer::from_str(text).enumerate() {
        let value = match serde_yaml::Value::deserialize(de) {
            Ok(v) => v,
            Err(e) => {
                errors.push(format!("document {}: {e}", i + 1));
                return Err(errors);
            }
        };
        if value.is_null() {
            continue;
        }
        let doc: Doc = match serde_yaml::from_value(value) {
            Ok(d) => d,
            Err(e) => {
                errors.push(format!("document {}: {e}", i + 1));
                continue;
            }
        };
        let kind = doc.kind.clone().unwrap_or_default();
        let name = doc.metadata.and_then(|m| m.name).unwrap_or_default();
        let label = format!("{kind}/{name}");
        let declared = doc.spec.as_ref().and_then(|v| serde_json::to_value(v).ok()).unwrap_or_default();
        if doc.api_version.as_deref() != Some(API_VERSION) {
            errors.push(format!("{label}: apiVersion must be {API_VERSION}"));
            continue;
        }
        if kind != "Console" && name.is_empty() {
            errors.push(format!("document {}: {kind} needs metadata.name", i + 1));
            continue;
        }
        match kind.as_str() {
            "Console" => {
                if console_seen {
                    errors.push("only one Console resource is allowed".into());
                }
                console_seen = true;
                if let Some(s) = parse_spec::<ConsoleSpec>(&label, doc.spec, &mut errors) {
                    if let Some(u) = &s.api_url {
                        if let Err(e) = crate::api::check_loopback_url(u) {
                            errors.push(format!("{label}: {e}"));
                        }
                    }
                    cfg.console = s;
                }
            }
            "Network" => {
                if let Some(s) = parse_spec(&label, doc.spec, &mut errors) {
                    cfg.networks.push(Named { name, spec: s, declared });
                }
            }
            "WifiBroadcast" => {
                if let Some(s) = parse_spec(&label, doc.spec, &mut errors) {
                    cfg.wifi.push(Named { name, spec: s, declared });
                }
            }
            "FirewallZone" => {
                if let Some(s) = parse_spec(&label, doc.spec, &mut errors) {
                    cfg.zones.push(Named { name, spec: s, declared });
                }
            }
            "FirewallPolicy" => {
                if let Some(s) = parse_spec(&label, doc.spec, &mut errors) {
                    cfg.policies.push(Named { name, spec: s, declared });
                }
            }
            other => errors.push(format!("{label}: unknown kind {other:?}")),
        }
    }
    check(&cfg, &mut errors);
    if errors.is_empty() {
        Ok(cfg)
    } else {
        Err(errors)
    }
}

fn dup<T>(items: &[Named<T>], kind: &str, errors: &mut Vec<String>) {
    let mut seen = BTreeSet::new();
    for n in items {
        if !seen.insert(n.name.as_str()) {
            errors.push(format!("{kind}/{}: declared twice", n.name));
        }
    }
}

pub fn is_system_zone(name: &str) -> bool {
    SYSTEM_ZONES.contains(&name.to_lowercase().as_str())
}

fn check(cfg: &Config, errors: &mut Vec<String>) {
    dup(&cfg.networks, "Network", errors);
    dup(&cfg.wifi, "WifiBroadcast", errors);
    dup(&cfg.zones, "FirewallZone", errors);
    dup(&cfg.policies, "FirewallPolicy", errors);

    let zones: BTreeSet<String> = cfg.zones.iter().map(|z| z.name.to_lowercase()).collect();
    let zone_known = |z: &str| is_system_zone(z) || zones.contains(&z.to_lowercase());
    let nets: BTreeMap<&str, &NetworkSpec> = cfg.networks.iter().map(|n| (n.name.as_str(), &n.spec)).collect();

    let mut vlans: BTreeMap<u32, &str> = BTreeMap::new();
    let mut subnets: Vec<(&str, Subnet)> = vec![];
    for n in &cfg.networks {
        let label = format!("Network/{}", n.name);
        let s = &n.spec;
        if !(2..=4000).contains(&s.vlan_id) {
            errors.push(format!("{label}: vlanId {} must be between 2 and 4000", s.vlan_id));
        } else if let Some(other) = vlans.insert(s.vlan_id, &n.name) {
            errors.push(format!("{label}: vlanId {} is also used by Network/{other}", s.vlan_id));
        }
        if !zone_known(&s.zone) {
            errors.push(format!("{label}: zone {:?} is neither declared nor a system zone", s.zone));
        }
        match Subnet::parse(&s.gateway) {
            None => errors.push(format!(
                "{label}: gateway {:?} must look like 192.168.30.1/24 with a prefix from 8 to 30",
                s.gateway
            )),
            Some(sub) => {
                if sub.host == sub.network() || sub.host == sub.broadcast() {
                    errors.push(format!("{label}: gateway {} is the network or broadcast address", s.gateway));
                }
                if s.ensure == Ensure::Present {
                    for (other, osub) in &subnets {
                        if sub.overlaps(osub) {
                            errors.push(format!(
                                "{label}: subnet {} overlaps Network/{other} ({})",
                                sub.cidr(),
                                osub.cidr()
                            ));
                        }
                    }
                    subnets.push((&n.name, sub));
                }
                if let Some(d) = &s.dhcp {
                    match (ipv4_to_u32(&d.start), ipv4_to_u32(&d.stop)) {
                        (Some(a), Some(b)) => {
                            if a > b {
                                errors.push(format!("{label}: dhcp.start is after dhcp.stop"));
                            }
                            if !sub.contains(a) || !sub.contains(b) {
                                errors.push(format!("{label}: dhcp range must lie inside {}", sub.cidr()));
                            }
                            if a <= sub.host && sub.host <= b {
                                errors.push(format!("{label}: dhcp range must not include the gateway {}", s.gateway));
                            }
                        }
                        _ => errors.push(format!("{label}: dhcp.start and dhcp.stop must be IPv4 addresses")),
                    }
                }
            }
        }
    }

    for w in &cfg.wifi {
        let label = format!("WifiBroadcast/{}", w.name);
        let s = &w.spec;
        if s.ssid.is_empty() || s.ssid.len() > 32 {
            errors.push(format!("{label}: ssid must be 1 to 32 bytes"));
        }
        if s.ssid.to_uppercase().contains("CHANGE-ME") {
            errors.push(format!("{label}: ssid {:?} is still a placeholder; rename it before planning", s.ssid));
        }
        if !nets.contains_key(s.network.as_str()) {
            errors.push(format!("{label}: network {:?} is not a declared Network", s.network));
        }
        let pf = s.password_file.as_deref().unwrap_or(&w.name);
        if pf.is_empty() || pf.contains('/') || pf.starts_with('.') {
            errors.push(format!("{label}: passwordFile must be a plain file name"));
        }
        for f in &s.frequencies_ghz {
            if ![2.4, 5.0, 6.0].contains(f) {
                errors.push(format!("{label}: frequenciesGhz may only hold 2.4, 5 and 6"));
            }
            if *f == 6.0 && s.security == Security::Wpa2 {
                errors.push(format!("{label}: 6 GHz needs wpa3"));
            }
        }
        if s.frequencies_ghz.is_empty() {
            errors.push(format!("{label}: frequenciesGhz must not be empty"));
        }
    }
    let mut ssids = BTreeSet::new();
    for w in cfg.wifi.iter().filter(|w| w.spec.ensure == Ensure::Present) {
        if !ssids.insert(w.spec.ssid.as_str()) {
            errors.push(format!("WifiBroadcast/{}: ssid {:?} is declared twice", w.name, w.spec.ssid));
        }
    }

    for z in &cfg.zones {
        if is_system_zone(&z.name) {
            errors.push(format!("FirewallZone/{}: system zones are managed by UniFi and cannot be declared", z.name));
        }
    }

    for p in &cfg.policies {
        let label = format!("FirewallPolicy/{}", p.name);
        let s = &p.spec;
        for (side, e) in [("from", &s.from), ("to", &s.to)] {
            if !zone_known(&e.zone) {
                errors.push(format!("{label}: {side}.zone {:?} is neither declared nor a system zone", e.zone));
            }
            for n in &e.networks {
                match nets.get(n.as_str()) {
                    None => errors.push(format!("{label}: {side}.networks names undeclared Network {n:?}")),
                    Some(ns) if !ns.zone.eq_ignore_ascii_case(&e.zone) => errors
                        .push(format!("{label}: Network/{n} is in zone {:?}, not {side}.zone {:?}", ns.zone, e.zone)),
                    _ => {}
                }
            }
        }
        if !s.from.ports.is_empty() {
            errors.push(format!("{label}: from.ports is not supported; match destination ports with to.ports"));
        }
        if !s.to.ports.is_empty() && !matches!(s.protocol, Protocol::Tcp | Protocol::Udp | Protocol::TcpUdp) {
            errors.push(format!("{label}: to.ports needs protocol tcp, udp or tcp_udp"));
        }
        if s.to.ports.contains(&0) {
            errors.push(format!("{label}: ports must be 1 to 65535"));
        }
        for st in &s.connection_states {
            if !["NEW", "INVALID", "ESTABLISHED", "RELATED"].contains(&st.as_str()) {
                errors.push(format!("{label}: connectionStates may hold NEW, INVALID, ESTABLISHED and RELATED"));
            }
        }
    }
}
