//! Builds request bodies for the documented UniFi Network API v1 from declared resources.
//! Object references are `@zone:<name>`, `@network:<name>` and `@secret:<file>` placeholders,
//! resolved to console ids and secret values only when a request is sent.

use crate::config::*;
use crate::util::Subnet;
use serde_json::{json, Value};

pub fn zone_key(name: &str) -> String {
    format!("@zone:{}", name.to_lowercase())
}

/// `create` adds the settings the YAML cannot express, which the API requires on a new object. An
/// update leaves them out so an adopted object keeps what the console already holds.
pub fn network_body(n: &Named<NetworkSpec>, create: bool) -> Value {
    let sub = Subnet::parse(&n.spec.gateway).expect("validated gateway");
    let mut v4 = json!({
        "hostIpAddress": crate::util::u32_to_ipv4(sub.host),
        "prefixLength": sub.prefix,
    });
    if create {
        v4["autoScaleEnabled"] = json!(false);
    }
    if let Some(d) = &n.spec.dhcp {
        v4["dhcpConfiguration"] = json!({
            "mode": "SERVER",
            "ipAddressRange": {"start": d.start, "stop": d.stop},
        });
        if let Some(l) = d.lease_time_seconds.or(create.then_some(86_400)) {
            v4["dhcpConfiguration"]["leaseTimeSeconds"] = json!(l);
        }
        if create {
            v4["dhcpConfiguration"]["pingConflictDetectionEnabled"] = json!(true);
        }
    }
    let mut body = json!({
        "management": "GATEWAY",
        "name": n.name,
        "enabled": true,
        "vlanId": n.spec.vlan_id,
        "internetAccessEnabled": n.spec.internet_access,
        "isolationEnabled": n.spec.isolation,
        "mdnsForwardingEnabled": n.spec.mdns_forwarding,
        "zoneId": zone_key(&n.spec.zone),
        "ipv4Configuration": v4,
    });
    if create {
        body["cellularBackupEnabled"] = json!(false);
    }
    body
}

pub fn password_file(w: &Named<WifiSpec>) -> String {
    w.spec.password_file.clone().unwrap_or_else(|| w.name.clone())
}

pub fn wifi_body(w: &Named<WifiSpec>, create: bool) -> Value {
    let passphrase = format!("@secret:{}", password_file(w));
    let sae = json!({"anticloggingThresholdSeconds": 5, "syncTimeSeconds": 5});
    let security = match w.spec.security {
        Security::Wpa2 => json!({"type": "WPA2_PERSONAL", "passphrase": passphrase}),
        Security::Wpa3 => json!({"type": "WPA3_PERSONAL", "passphrase": passphrase, "saeConfiguration": sae}),
        Security::Wpa2Wpa3 => json!({
            "type": "WPA2_WPA3_PERSONAL", "passphrase": passphrase, "pmfMode": "OPTIONAL",
            "wpa3FastRoamingEnabled": false, "saeConfiguration": sae
        }),
    };
    let mut body = json!({
        "type": "STANDARD",
        "name": w.spec.ssid,
        "enabled": w.spec.enabled,
        "hideName": w.spec.hide_name,
        "clientIsolationEnabled": w.spec.client_isolation,
        "broadcastingFrequenciesGHz": w.spec.frequencies_ghz.iter().map(|f| if f.fract() == 0.0 { json!(*f as i64) } else { json!(f) }).collect::<Vec<_>>(),
        "network": {"type": "SPECIFIC", "networkId": format!("@network:{}", w.spec.network)},
        "securityConfiguration": security,
    });
    if create {
        for (k, v) in [
            ("multicastToUnicastConversionEnabled", false),
            ("uapsdEnabled", true),
            ("advertiseDeviceName", false),
            ("arpProxyEnabled", false),
            ("bssTransitionEnabled", true),
            ("channel2gLockedTo6", false),
            ("dtimPeriod2gLockedTo3", false),
        ] {
            body[k] = json!(v);
        }
    }
    body
}

pub fn zone_body(name: &str) -> Value {
    json!({"name": name, "networkIds": []})
}

fn network_filter(e: &Endpoint) -> Value {
    json!({"matchOpposite": false, "networkIds": e.networks.iter().map(|n| format!("@network:{n}")).collect::<Vec<_>>()})
}

fn port_filter(ports: &[u16]) -> Value {
    json!({"type": "PORTS", "matchOpposite": false,
           "items": ports.iter().map(|p| json!({"type": "PORT_NUMBER", "value": p})).collect::<Vec<_>>()})
}

fn traffic_filter(e: &Endpoint) -> Option<Value> {
    match (e.networks.is_empty(), e.ports.is_empty()) {
        (true, true) => None,
        (true, false) => Some(json!({"type": "PORT", "portFilter": port_filter(&e.ports)})),
        (false, true) => Some(json!({"type": "NETWORK", "networkFilter": network_filter(e)})),
        (false, false) => Some(json!({"type": "NETWORK", "networkFilter": network_filter(e),
                                       "portFilter": port_filter(&e.ports)})),
    }
}

pub fn policy_body(p: &Named<PolicySpec>, zone_field: &str) -> Value {
    let s = &p.spec;
    let action = match s.action {
        Action::Allow => json!({"type": "ALLOW", "allowReturnTraffic": s.allow_return_traffic}),
        Action::Block => json!({"type": "BLOCK"}),
        Action::Reject => json!({"type": "REJECT"}),
    };
    let mut source = json!({ zone_field: zone_key(&s.from.zone) });
    if let Some(f) = traffic_filter(&s.from) {
        source["trafficFilter"] = f;
    }
    let mut destination = json!({ zone_field: zone_key(&s.to.zone) });
    if let Some(f) = traffic_filter(&s.to) {
        destination["trafficFilter"] = f;
    }
    let mut scope = json!({"ipVersion": "IPV4"});
    let filter = match s.protocol {
        Protocol::All => None,
        Protocol::Tcp => Some(json!({"type": "NAMED_PROTOCOL", "matchOpposite": false, "protocol": {"name": "tcp"}})),
        Protocol::Udp => Some(json!({"type": "NAMED_PROTOCOL", "matchOpposite": false, "protocol": {"name": "udp"}})),
        Protocol::Icmp => Some(json!({"type": "NAMED_PROTOCOL", "matchOpposite": false, "protocol": {"name": "icmp"}})),
        Protocol::TcpUdp => Some(json!({"type": "PRESET", "preset": {"name": "TCP_UDP"}})),
    };
    if let Some(f) = filter {
        scope["protocolFilter"] = f;
    }
    let mut body = json!({
        "name": p.name,
        "enabled": s.enabled,
        "action": action,
        "source": source,
        "destination": destination,
        "ipProtocolScope": scope,
        "loggingEnabled": s.logging,
    });
    if let Some(d) = &s.description {
        body["description"] = json!(d);
    }
    if !s.connection_states.is_empty() {
        body["connectionStateFilter"] = json!(s.connection_states);
    }
    body
}
