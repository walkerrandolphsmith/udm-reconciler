//! An in-process stand-in for the UniFi Network integration API over real HTTP on loopback.
//! It keeps state, ids and zone membership like the console and rejects any create or update
//! body that does not satisfy the published schemas.

use super::schema::Spec;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

pub const KEY: &str = "test-api-key-0123456789";

pub struct State {
    pub version: String,
    pub networks: Vec<Value>,
    pub zones: Vec<Value>,
    pub wifi: Vec<Value>,
    pub policies: Vec<Value>,
    pub clients: Vec<Value>,
    pub ordering: BTreeMap<(String, String), (Vec<String>, Vec<String>)>,
    pub next: u32,
    /// Every request seen: method and path (query included).
    pub log: Vec<(String, String)>,
    /// Fail the nth write (1-based), counting POST, PUT and DELETE.
    pub fail_write: Option<usize>,
    /// Fail every write from the nth on (1-based).
    pub fail_from: Option<usize>,
    /// Carry out the nth write, then answer 500 as if the answer had been lost.
    pub lose_answer: Option<usize>,
    /// Answer 500 to any read whose path contains this text.
    pub fail_read: Option<String>,
    pub writes: usize,
    pub echo_passphrase: bool,
    pub spec: Spec,
}

pub struct StandIn {
    pub port: u16,
    pub state: Arc<Mutex<State>>,
}

fn id(n: u32) -> String {
    format!("00000000-0000-4000-8000-{n:012}")
}

impl State {
    fn fresh_id(&mut self) -> String {
        self.next += 1;
        id(self.next)
    }
}

pub fn seed(version: &str) -> State {
    let sys = |name: &str, n: u32| json!({"id": id(n), "name": name, "metadata": {"origin": "SYSTEM_DEFINED"}, "networkIds": []});
    let default_net = json!({
        "id": id(100), "name": "Default", "default": true, "enabled": true, "management": "GATEWAY",
        "vlanId": 1, "zoneId": id(1), "metadata": {"origin": "SYSTEM_DEFINED"},
        "internetAccessEnabled": true, "isolationEnabled": false, "mdnsForwardingEnabled": true,
        "ipv4Configuration": {"autoScaleEnabled": false, "hostIpAddress": "192.168.1.1", "prefixLength": 24,
            "dhcpConfiguration": {"mode": "SERVER", "ipAddressRange": {"start": "192.168.1.6", "stop": "192.168.1.254"}}}
    });
    let default_wifi = json!({
        "id": id(300), "type": "STANDARD", "name": "HomeWifi", "enabled": true, "metadata": {"origin": "USER_DEFINED"},
        "network": {"type": "NATIVE"}, "broadcastingFrequenciesGHz": [2.4, 5],
        "hideName": false, "clientIsolationEnabled": false, "multicastToUnicastConversionEnabled": true,
        "uapsdEnabled": false, "advertiseDeviceName": true, "arpProxyEnabled": true, "bssTransitionEnabled": false,
        "channel2gLockedTo6": true, "dtimPeriod2gLockedTo3": true,
        "securityConfiguration": {"type": "WPA2_PERSONAL", "passphrase": "old-home-password"}
    });
    let clients = vec![
        json!({"id": id(400), "name": "operator-laptop", "type": "WIRELESS", "ipAddress": "192.168.1.20", "access": {"type": "DEFAULT"}}),
        json!({"id": id(401), "name": "printer", "type": "WIRED", "ipAddress": "192.168.1.30", "access": {"type": "DEFAULT"}}),
    ];
    State {
        version: version.into(),
        networks: vec![default_net],
        zones: vec![
            sys("Internal", 1),
            sys("External", 2),
            sys("Gateway", 3),
            sys("Vpn", 4),
            sys("Hotspot", 5),
            sys("Dmz", 6),
        ],
        wifi: vec![default_wifi],
        policies: vec![],
        clients,
        ordering: BTreeMap::new(),
        next: 1000,
        log: vec![],
        fail_write: None,
        fail_from: None,
        lose_answer: None,
        fail_read: None,
        writes: 0,
        echo_passphrase: false,
        spec: Spec::load(if version.starts_with("10.") { "10.1.68" } else { "11.0.99" }),
    }
}

impl StandIn {
    pub fn start(state: State) -> StandIn {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(Mutex::new(state));
        let st = state.clone();
        std::thread::spawn(move || {
            for conn in listener.incoming().flatten() {
                let st = st.clone();
                std::thread::spawn(move || serve(conn, st));
            }
        });
        StandIn { port, state }
    }

    pub fn url(&self) -> String {
        format!("http://127.0.0.1:{}/proxy/network/integration", self.port)
    }

    pub fn with<R>(&self, f: impl FnOnce(&mut State) -> R) -> R {
        f(&mut self.state.lock().unwrap())
    }

    pub fn writes(&self) -> Vec<(String, String)> {
        self.with(|s| s.log.iter().filter(|(m, _)| m != "GET").cloned().collect())
    }

    /// A comparable snapshot of the managed state: names and key settings, ids dropped.
    pub fn snapshot(&self) -> Value {
        self.with(|s| {
            let names = |v: &Vec<Value>| {
                let mut n: Vec<Value> = v.iter().map(|x| {
                    let mut x = x.clone();
                    x.as_object_mut().unwrap().remove("id");
                    x
                }).collect();
                n.sort_by_key(|x| x.to_string());
                json!(n)
            };
            json!({"networks": names(&s.networks), "wifi": names(&s.wifi), "zones": names(&s.zones), "policies": names(&s.policies)})
        })
    }
}

fn serve(mut conn: TcpStream, st: Arc<Mutex<State>>) {
    let mut buf = vec![];
    let mut tmp = [0u8; 4096];
    let (head_end, len) = loop {
        let n = conn.read(&mut tmp).unwrap_or(0);
        if n == 0 {
            return;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..p]).to_lowercase();
            let len = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:"))
                .and_then(|v| v.trim().parse().ok())
                .unwrap_or(0usize);
            break (p + 4, len);
        }
    };
    while buf.len() < head_end + len {
        let n = conn.read(&mut tmp).unwrap_or(0);
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut lines = head.lines();
    let mut first = lines.next().unwrap_or("").split_whitespace();
    let (method, target) = (first.next().unwrap_or("").to_string(), first.next().unwrap_or("").to_string());
    let key_ok = head
        .lines()
        .any(|l| l.to_lowercase().starts_with("x-api-key:") && l.split(':').nth(1).map(|v| v.trim()) == Some(KEY));
    let body: Value = serde_json::from_slice(&buf[head_end..head_end + len]).unwrap_or(Value::Null);
    let (status, out) = if !key_ok {
        (401, json!({"message": "unauthorized"}))
    } else {
        let mut s = st.lock().unwrap();
        route(&mut s, &method, &target, &body)
    };
    let text = if out.is_null() { String::new() } else { out.to_string() };
    let resp = format!("HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}", text.len());
    let _ = conn.write_all(resp.as_bytes());
}

fn page(items: Vec<Value>) -> Value {
    json!({"offset": 0, "limit": 200, "count": items.len(), "totalCount": items.len(), "data": items})
}

fn shown(s: &State, w: &Value) -> Value {
    let mut w = w.clone();
    if !s.echo_passphrase {
        if let Some(sec) = w.get_mut("securityConfiguration").and_then(|x| x.as_object_mut()) {
            sec.remove("passphrase");
        }
    }
    w
}

fn route(s: &mut State, method: &str, target: &str, body: &Value) -> (u16, Value) {
    s.log.push((method.to_string(), target.to_string()));
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let path = path.trim_start_matches("/proxy/network/integration");
    let seg: Vec<&str> = path.trim_matches('/').split('/').collect();
    if method == "GET" && s.fail_read.as_deref().is_some_and(|f| target.contains(f)) {
        return (500, json!({"message": "injected read failure"}));
    }
    if method != "GET" {
        s.writes += 1;
        if s.fail_write == Some(s.writes) || s.fail_from.is_some_and(|n| s.writes >= n) {
            return (500, json!({"message": "injected failure"}));
        }
    }
    let lose = method != "GET" && s.lose_answer == Some(s.writes);
    let answer = match (method, seg.as_slice()) {
        ("GET", ["v1", "info"]) => (200, json!({"applicationVersion": s.version})),
        ("GET", ["v1", "sites"]) => {
            (200, page(vec![json!({"id": "site-1", "internalReference": "default", "name": "Default"})]))
        }
        (_, ["v1", "sites", _, rest @ ..]) => site_route(s, method, rest, query, body),
        _ => (404, json!({"message": "not found"})),
    };
    if lose {
        return (500, json!({"message": "answer lost"}));
    }
    answer
}

fn site_route(s: &mut State, method: &str, rest: &[&str], query: &str, body: &Value) -> (u16, Value) {
    let q = |k: &str| query.split('&').find_map(|p| p.strip_prefix(&format!("{k}="))).map(String::from);
    match (method, rest) {
        ("GET", ["clients"]) => (200, page(s.clients.clone())),
        ("GET", ["firewall", "zones"]) => {
            let zs = s.zones.iter().map(|z| zone_view(s, z)).collect();
            (200, page(zs))
        }
        ("POST", ["firewall", "zones"]) => create(s, "zone", body, |s| &mut s.zones, 201),
        ("DELETE", ["firewall", "zones", zid]) => delete(s, |s| &mut s.zones, zid),
        ("GET", ["networks"]) => (200, page(s.networks.clone())),
        ("GET", ["networks", nid]) => get(&s.networks, nid),
        ("POST", ["networks"]) => create(s, "network", body, |s| &mut s.networks, 201),
        ("PUT", ["networks", nid]) => update(s, "network", body, |s| &mut s.networks, nid),
        ("DELETE", ["networks", nid]) => delete(s, |s| &mut s.networks, nid),
        ("GET", ["wifi", "broadcasts"]) => (200, page(s.wifi.iter().map(|w| shown(s, w)).collect())),
        ("GET", ["wifi", "broadcasts", wid]) => get(&s.wifi, wid).map_view(|v| shown(s, &v)),
        ("POST", ["wifi", "broadcasts"]) => create(s, "wifi", body, |s| &mut s.wifi, 201),
        ("PUT", ["wifi", "broadcasts", wid]) => update(s, "wifi", body, |s| &mut s.wifi, wid),
        ("DELETE", ["wifi", "broadcasts", wid]) => delete(s, |s| &mut s.wifi, wid),
        ("GET", ["firewall", "policies", "ordering"]) | ("PUT", ["firewall", "policies", "ordering"]) => {
            let key =
                (q("sourceFirewallZoneId").unwrap_or_default(), q("destinationFirewallZoneId").unwrap_or_default());
            if method == "GET" {
                let (b, a) = s.ordering.get(&key).cloned().unwrap_or_default();
                return (200, json!({"orderedFirewallPolicyIds": {"beforeSystemDefined": b, "afterSystemDefined": a}}));
            }
            let errs = s.spec.check("ordering", body);
            if !errs.is_empty() {
                return (400, json!({"message": errs.join("; ")}));
            }
            let ids = |k: &str| -> Vec<String> {
                body["orderedFirewallPolicyIds"][k]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|v| v.as_str().unwrap().to_string())
                    .collect()
            };
            let (b, a) = (ids("beforeSystemDefined"), ids("afterSystemDefined"));
            for i in b.iter().chain(&a) {
                if !s.policies.iter().any(|p| p["id"] == *i) {
                    return (400, json!({"message": format!("unknown policy {i}")}));
                }
            }
            s.ordering.insert(key, (b, a));
            (200, body.clone())
        }
        ("GET", ["firewall", "policies"]) => (200, page(s.policies.clone())),
        ("POST", ["firewall", "policies"]) => {
            let r = create(s, "policy", body, |s| &mut s.policies, 201);
            if r.0 == 201 {
                let pid = r.1["id"].as_str().unwrap().to_string();
                let zone = |side: &str| {
                    r.1[side]["zoneId"].as_str().or(r.1[side]["firewallZoneId"].as_str()).unwrap().to_string()
                };
                let (f, t) = (zone("source"), zone("destination"));
                s.ordering.entry((f, t)).or_default().0.push(pid);
            }
            r
        }
        ("PUT", ["firewall", "policies", pid]) => update(s, "policy", body, |s| &mut s.policies, pid),
        ("DELETE", ["firewall", "policies", pid]) => {
            for (b, a) in s.ordering.values_mut() {
                b.retain(|x| x != pid);
                a.retain(|x| x != pid);
            }
            delete(s, |s| &mut s.policies, pid)
        }
        _ => (404, json!({"message": "not found"})),
    }
}

trait MapView {
    fn map_view(self, f: impl FnOnce(Value) -> Value) -> Self;
}
impl MapView for (u16, Value) {
    fn map_view(self, f: impl FnOnce(Value) -> Value) -> Self {
        if self.0 == 200 {
            (200, f(self.1))
        } else {
            self
        }
    }
}

fn zone_view(s: &State, z: &Value) -> Value {
    let mut z = z.clone();
    let zid = z["id"].clone();
    let ids: Vec<Value> = s.networks.iter().filter(|n| n["zoneId"] == zid).map(|n| n["id"].clone()).collect();
    z["networkIds"] = json!(ids);
    z
}

fn get(items: &[Value], wanted: &str) -> (u16, Value) {
    match items.iter().find(|i| i["id"] == wanted) {
        Some(v) => (200, v.clone()),
        None => (404, json!({"message": "not found"})),
    }
}

fn create(s: &mut State, kind: &str, body: &Value, list: fn(&mut State) -> &mut Vec<Value>, code: u16) -> (u16, Value) {
    let errs = s.spec.check(kind, body);
    if !errs.is_empty() {
        return (400, json!({"message": format!("{kind} body rejected: {}", errs.join("; "))}));
    }
    if let Some(msg) = refs_exist(s, body) {
        return (400, json!({"message": msg}));
    }
    let mut v = body.clone();
    let o = v.as_object_mut().unwrap();
    o.insert("id".into(), json!(s.fresh_id()));
    o.insert("metadata".into(), json!({"origin": "USER_DEFINED"}));
    if kind == "network" {
        o.insert("default".into(), json!(false));
    }
    if kind == "policy" {
        o.insert("index".into(), json!(0));
    }
    list(s).push(v.clone());
    (code, v)
}

/// Ids named in a body must exist, as on the console.
fn refs_exist(s: &State, body: &Value) -> Option<String> {
    let mut found = None;
    let known: Vec<&Value> = s.zones.iter().chain(&s.networks).map(|x| &x["id"]).collect();
    fn scan(v: &Value, known: &[&Value], found: &mut Option<String>) {
        match v {
            Value::Object(o) => {
                for (k, x) in o {
                    if ["zoneId", "firewallZoneId", "networkId"].contains(&k.as_str()) {
                        if let Some(id) = x.as_str() {
                            if !known.iter().any(|i| *i == id) {
                                *found = Some(format!("{k} {id} does not exist"));
                            }
                        }
                    }
                    if k == "networkIds" {
                        for id in x.as_array().into_iter().flatten() {
                            if !known.contains(&id) {
                                *found = Some(format!("network {id} does not exist"));
                            }
                        }
                    }
                    scan(x, known, found);
                }
            }
            Value::Array(a) => a.iter().for_each(|x| scan(x, known, found)),
            _ => {}
        }
    }
    scan(body, &known, &mut found);
    found
}

fn update(
    s: &mut State,
    kind: &str,
    body: &Value,
    list: fn(&mut State) -> &mut Vec<Value>,
    wanted: &str,
) -> (u16, Value) {
    let errs = s.spec.check(kind, body);
    if !errs.is_empty() {
        return (400, json!({"message": format!("{kind} body rejected: {}", errs.join("; "))}));
    }
    if let Some(msg) = refs_exist(s, body) {
        return (400, json!({"message": msg}));
    }
    let Some(slot) = list(s).iter_mut().find(|i| i["id"] == wanted) else {
        return (404, json!({"message": "not found"}));
    };
    let mut v = body.clone();
    let o = v.as_object_mut().unwrap();
    o.insert("id".into(), json!(wanted));
    for k in ["metadata", "default", "index"] {
        if let Some(old) = slot.get(k) {
            o.insert(k.into(), old.clone());
        }
    }
    *slot = v.clone();
    (200, v)
}

fn delete(s: &mut State, list: fn(&mut State) -> &mut Vec<Value>, wanted: &str) -> (u16, Value) {
    let l = list(s);
    let before = l.len();
    l.retain(|i| i["id"] != wanted);
    if l.len() == before {
        (404, json!({"message": "not found"}))
    } else {
        (200, Value::Null)
    }
}
