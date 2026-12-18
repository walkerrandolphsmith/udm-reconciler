//! A read-only snapshot of what the console holds right now.

use crate::api::{check_version, resolve_site, Api, Res, Transport};
use crate::util::{ipv4_to_u32, Subnet};
use serde_json::Value;

pub struct Live {
    pub version: String,
    pub site_id: String,
    pub networks: Vec<Value>,
    pub zones: Vec<Value>,
    pub wifi: Vec<Value>,
    pub policies: Vec<Value>,
    pub clients: Vec<Value>,
    /// Key naming a zone inside a policy's source and destination: `firewallZoneId` in Network 10.1,
    /// `zoneId` from 11.0 on.
    pub zone_field: &'static str,
}

pub fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("")
}

pub fn origin(v: &Value) -> &str {
    v["metadata"]["origin"].as_str().unwrap_or("")
}

pub fn is_system(v: &Value) -> bool {
    origin(v) == "SYSTEM_DEFINED"
}

impl Live {
    pub fn read(t: &dyn Transport, site_name: &str) -> Res<Live> {
        let version = check_version(t)?;
        let site_id = resolve_site(t, site_name)?;
        let api = Api { t, site: site_id.clone() };
        let zones =
            api.list("/firewall/zones").map_err(|e| format!("the console has no zone-based firewall API: {e}"))?;
        let mut networks = vec![];
        for n in api.list("/networks")? {
            let id = s(&n, "id").to_string();
            networks.push(api.get(&format!("/networks/{id}")).map_err(|e| format!("cannot read network {id}: {e}"))?);
        }
        let mut wifi = vec![];
        for w in api.list("/wifi/broadcasts")? {
            let id = s(&w, "id").to_string();
            wifi.push(api.get(&format!("/wifi/broadcasts/{id}")).map_err(|e| format!("cannot read WiFi {id}: {e}"))?);
        }
        let policies = api.list("/firewall/policies")?;
        let clients = api.list("/clients")?;
        let zone_field = detect_zone_field(&version, &policies);
        Ok(Live { version, site_id, networks, zones, wifi, policies, clients, zone_field })
    }

    pub fn network_by_name(&self, name: &str) -> Option<&Value> {
        self.networks.iter().find(|n| s(n, "name") == name)
    }
    pub fn zone_by_name(&self, name: &str) -> Option<&Value> {
        self.zones.iter().find(|z| s(z, "name").eq_ignore_ascii_case(name))
    }
    pub fn wifi_by_name(&self, ssid: &str) -> Option<&Value> {
        self.wifi.iter().find(|w| s(w, "name") == ssid)
    }
    pub fn policy_by_name(&self, name: &str) -> Option<&Value> {
        self.policies.iter().find(|p| s(p, "name") == name && !is_system(p))
    }
    /// Name of the zone a policy's `source` or `destination` points at.
    pub fn policy_zone(&self, p: &Value, side: &str) -> String {
        let z = &p[side];
        self.zone_name(z["zoneId"].as_str().or(z["firewallZoneId"].as_str()).unwrap_or(""))
    }

    pub fn zone_name(&self, id: &str) -> String {
        self.zones.iter().find(|z| s(z, "id") == id).map(|z| s(z, "name").to_string()).unwrap_or_default()
    }

    pub fn subnet_of(n: &Value) -> Option<Subnet> {
        let c = &n["ipv4Configuration"];
        let ip = c["hostIpAddress"].as_str()?;
        let prefix = c["prefixLength"].as_u64()?;
        Subnet::parse(&format!("{ip}/{prefix}"))
    }

    /// Clients whose address lies in the network's subnet; the API gives a client's address, not its network.
    pub fn clients_in(&self, n: &Value) -> Vec<&Value> {
        let Some(sub) = Self::subnet_of(n) else { return vec![] };
        self.clients
            .iter()
            .filter(|c| c["ipAddress"].as_str().and_then(ipv4_to_u32).map(|ip| sub.contains(ip)).unwrap_or(false))
            .collect()
    }
}

/// Reads the key from an existing policy when there is one; otherwise decides by version.
fn detect_zone_field(version: &str, policies: &[Value]) -> &'static str {
    for p in policies {
        if p["source"].get("firewallZoneId").is_some() {
            return "firewallZoneId";
        }
        if p["source"].get("zoneId").is_some() {
            return "zoneId";
        }
    }
    let major: u32 = version.split('.').next().and_then(|m| m.parse().ok()).unwrap_or(0);
    if major < 11 {
        "firewallZoneId"
    } else {
        "zoneId"
    }
}
