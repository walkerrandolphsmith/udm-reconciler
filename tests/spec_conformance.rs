//! The create bodies the program builds for the shipped example, checked against the published
//! UniFi Network API schemas (10.1.68 and 11.0.99), so a body the console would reject fails here
//! first. Update and restore bodies are checked by the journeys, whose stand-in applies the same schemas.

mod support;
use serde_json::{json, Value};
use support::schema::Spec;
use udm_reconciler::{config, desired, diff};

fn ids(cfg: &config::Config) -> diff::Ids {
    let mut m = diff::Ids::new();
    let mut n = 0;
    let mut next = || {
        n += 1;
        format!("00000000-0000-4000-8000-{n:012}")
    };
    for z in ["internal", "external", "gateway", "vpn", "hotspot", "dmz"] {
        m.insert(format!("zone:{z}"), next());
    }
    for z in &cfg.zones {
        m.insert(format!("zone:{}", z.name.to_lowercase()), next());
    }
    for x in &cfg.networks {
        m.insert(format!("network:{}", x.name), next());
    }
    for w in &cfg.wifi {
        m.insert(format!("secret:{}", desired::password_file(w)), "a-test-password-1".into());
    }
    m
}

fn resolved(v: &Value, ids: &diff::Ids) -> Value {
    let mut un = vec![];
    let r = diff::resolve(v, ids, &mut un);
    assert!(un.is_empty(), "unresolved placeholders {un:?}");
    r
}

fn bodies(zone_field: &str) -> Vec<(&'static str, String, Value)> {
    let text = std::fs::read_to_string(format!("{}/examples/three-vlans.yaml", env!("CARGO_MANIFEST_DIR"))).unwrap();
    let cfg = config::load(&text).unwrap();
    let ids = ids(&cfg);
    let mut out = vec![];
    for n in &cfg.networks {
        out.push(("network", format!("Network/{}", n.name), resolved(&desired::network_body(n, true), &ids)));
    }
    for w in &cfg.wifi {
        out.push(("wifi", format!("WifiBroadcast/{}", w.name), resolved(&desired::wifi_body(w, true), &ids)));
    }
    for z in &cfg.zones {
        out.push(("zone", format!("FirewallZone/{}", z.name), desired::zone_body(&z.name)));
    }
    for p in &cfg.policies {
        out.push((
            "policy",
            format!("FirewallPolicy/{}", p.name),
            resolved(&desired::policy_body(p, zone_field), &ids),
        ));
    }
    out.push(("ordering", "ordering".into(), json!({"orderedFirewallPolicyIds": {"beforeSystemDefined": [ids["zone:lab"].clone()], "afterSystemDefined": []}})));
    out
}

#[test]
fn every_body_for_the_example_satisfies_both_published_specs() {
    for (version, zone_field) in [("10.1.68", "firewallZoneId"), ("11.0.99", "zoneId")] {
        let all = bodies(zone_field);
        assert!(all.len() > 20);
        let spec = Spec::load(version);
        for (kind, label, body) in &all {
            let errs = spec.check(kind, body);
            assert!(errs.is_empty(), "{label} breaks the {version} spec: {errs:?}\n{body:#}");
        }
    }
}

#[test]
fn the_validator_rejects_a_missing_field_a_bad_enum_and_a_bad_range() {
    let spec = Spec::load("11.0.99");
    let all = bodies("zoneId");
    let body = |label: &str| all.iter().find(|(_, l, _)| l == label).unwrap().2.clone();

    let mut net = body("Network/iot");
    net.as_object_mut().unwrap().remove("name");
    assert!(spec.check("network", &net).iter().any(|e| e.contains("name") && e.contains("required")));

    let mut net = body("Network/iot");
    net["vlanId"] = json!(5000);
    assert!(spec.check("network", &net).iter().any(|e| e.contains("above")));

    let mut wifi = body("WifiBroadcast/lab");
    wifi["securityConfiguration"]["type"] = json!("WPA9_PERSONAL");
    assert!(!spec.check("wifi", &wifi).is_empty());

    let mut pol = body("FirewallPolicy/iot-to-gateway-services");
    pol["action"]["type"] = json!("ALLOWED");
    assert!(!spec.check("policy", &pol).is_empty());
}

#[test]
fn policy_bodies_carry_the_ports_protocol_and_connection_states_declared() {
    let all = bodies("zoneId");
    let p = &all.iter().find(|(_, l, _)| l == "FirewallPolicy/iot-to-gateway-services").unwrap().2;
    assert_eq!(
        p["destination"]["trafficFilter"]["portFilter"]["items"],
        json!([
            {"type": "PORT_NUMBER", "value": 53}, {"type": "PORT_NUMBER", "value": 67}, {"type": "PORT_NUMBER", "value": 123},
            {"type": "PORT_NUMBER", "value": 5353}
        ])
    );
    assert_eq!(p["ipProtocolScope"]["protocolFilter"]["protocol"]["name"], "udp");
    assert_eq!(p["action"], json!({"type": "ALLOW", "allowReturnTraffic": true}));
    let rest = &all.iter().find(|(_, l, _)| l == "FirewallPolicy/iot-to-gateway-rest").unwrap().2;
    assert_eq!(rest["connectionStateFilter"], json!(["NEW", "INVALID"]));
    assert_eq!(rest["action"], json!({"type": "BLOCK"}));
    // Replies to connections started from the internal side must pass, so these block only new and invalid packets.
    for name in ["iot-to-trusted", "iot-to-internal", "lab-to-internal"] {
        let b = &all.iter().find(|(_, l, _)| *l == format!("FirewallPolicy/{name}")).unwrap().2;
        assert_eq!(b["connectionStateFilter"], json!(["NEW", "INVALID"]), "{name}");
    }
}
