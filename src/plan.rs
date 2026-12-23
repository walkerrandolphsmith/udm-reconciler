//! Turns the declared resources and a live snapshot into an ordered list of steps and refusals.

use crate::api::{Api, Res};
use crate::config::*;
use crate::desired::*;
use crate::diff::{resolve, subset_diff, Ids};
use crate::guards;
use crate::live::{is_system, s, Live};
use crate::util::{read_secret, sha256_hex};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum Kind {
    Zone,
    Network,
    Wifi,
    Policy,
    Ordering,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Zone => "FirewallZone",
            Kind::Network => "Network",
            Kind::Wifi => "WifiBroadcast",
            Kind::Policy => "FirewallPolicy",
            Kind::Ordering => "PolicyOrder",
        }
    }
    pub fn path(self) -> &'static str {
        match self {
            Kind::Zone => "/firewall/zones",
            Kind::Network => "/networks",
            Kind::Wifi => "/wifi/broadcasts",
            Kind::Policy => "/firewall/policies",
            Kind::Ordering => "/firewall/policies/ordering",
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum Op {
    Create,
    Update,
    Delete,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Step {
    pub kind: Kind,
    pub name: String,
    pub op: Op,
    pub id: Option<String>,
    /// Request body with `@kind:name` placeholders; never holds a secret value.
    pub body: Option<Value>,
    pub changes: Vec<String>,
    /// For ordering steps: the zone pair and the managed policies in the order they must hold.
    pub order: Option<Order>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Order {
    pub from: String,
    pub to: String,
    pub policies: Vec<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Refusal {
    pub guard: String,
    pub subject: String,
    pub message: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Plan {
    pub version: String,
    pub site: String,
    pub steps: Vec<Step>,
    pub refusals: Vec<Refusal>,
    pub warnings: Vec<String>,
}

pub struct Env {
    pub data_dir: PathBuf,
    /// The operator's SSH client address, from SSH_CONNECTION.
    pub operator_ip: Option<String>,
}

pub fn secret_path(data_dir: &Path, file: &str) -> PathBuf {
    data_dir.join("secrets").join(file)
}

pub fn live_ids(live: &Live) -> Ids {
    let mut ids = Ids::new();
    for z in &live.zones {
        ids.insert(format!("zone:{}", s(z, "name").to_lowercase()), s(z, "id").to_string());
    }
    for n in &live.networks {
        ids.insert(format!("network:{}", s(n, "name")), s(n, "id").to_string());
    }
    for p in live.policies.iter().filter(|p| !is_system(p)) {
        ids.insert(format!("policy:{}", s(p, "name")), s(p, "id").to_string());
    }
    ids
}

/// Fields the console reports but does not accept back.
pub fn writable(detail: &Value) -> Value {
    let mut v = detail.clone();
    if let Some(o) = v.as_object_mut() {
        for k in ["id", "metadata", "default", "index"] {
            o.remove(k);
        }
    }
    v
}

/// Inserts every key of `defaults` the object lacks, at any depth, leaving existing values alone.
fn fill_missing(base: &mut Value, defaults: &Value) {
    if let (Value::Object(b), Value::Object(d)) = (base, defaults) {
        for (k, dv) in d {
            match b.get_mut(k) {
                Some(bv) => fill_missing(bv, dv),
                None => {
                    b.insert(k.clone(), dv.clone());
                }
            }
        }
    }
}

/// The PUT body for an object that exists: its own detail with the declared values on top, then the
/// create-time settings the API requires wherever the result lacks them. The fill comes last because
/// the merge replaces a whole object when its type or mode changes, which drops what was filled earlier.
fn update_body(live: &Value, create_defaults: &Value, want: &Value) -> Value {
    let mut body = writable(live);
    merge(&mut body, want);
    fill_missing(&mut body, create_defaults);
    body
}

/// Lays `over` onto `base` field by field. Two objects whose `type` or `mode` differ are different
/// variants of the API's schema, and a field of the old variant would be refused or ignored in the
/// new one, so the wanted object replaces the old one whole.
pub fn merge(base: &mut Value, over: &Value) {
    match (base, over) {
        (b, o) if variant_changes(b, o) => *b = o.clone(),
        (Value::Object(b), Value::Object(o)) => {
            for (k, v) in o {
                match b.get_mut(k) {
                    Some(bv) => merge(bv, v),
                    None => {
                        b.insert(k.clone(), v.clone());
                    }
                }
            }
        }
        (b, o) => *b = o.clone(),
    }
}

fn variant_changes(base: &Value, over: &Value) -> bool {
    ["type", "mode"].iter().any(|k| matches!((base.get(k), over.get(k)), (Some(a), Some(b)) if a.is_string() && a != b))
}

/// Optional fields the program writes. When the file stops declaring one, the console's value goes
/// too; otherwise the merge into the console's own object would keep it and plan would not notice.
fn owned_paths(kind: Kind) -> &'static [&'static str] {
    match kind {
        Kind::Network => &["ipv4Configuration.dhcpConfiguration"],
        Kind::Policy => &[
            "description",
            "connectionStateFilter",
            "ipProtocolScope.protocolFilter",
            "source.trafficFilter",
            "destination.trafficFilter",
            "source.trafficFilter.portFilter",
            "source.trafficFilter.networkFilter",
            "destination.trafficFilter.portFilter",
            "destination.trafficFilter.networkFilter",
            "source.trafficFilter.macAddressFilter",
            "schedule",
            "ipsecFilter",
        ],
        _ => &[],
    }
}

fn at<'a>(v: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.').try_fold(v, |cur, k| cur.get(k))
}

/// Owned paths the console holds a value for but the wish lacks, outermost first.
fn unset_paths(kind: Kind, want: &Value, have: &Value) -> Vec<String> {
    let mut out: Vec<String> = vec![];
    for p in owned_paths(kind) {
        let covered = out.iter().any(|o| p.starts_with(&format!("{o}.")));
        if !covered && at(want, p).is_none() && at(have, p).is_some_and(|v| !crate::diff::is_empty(v)) {
            out.push((*p).to_string());
        }
    }
    out
}

fn remove_paths(body: &mut Value, paths: &[String]) {
    for p in paths {
        let (parent, leaf) = p.rsplit_once('.').unwrap_or(("", p));
        let holder = if parent.is_empty() { Some(&mut *body) } else { at_mut(body, parent) };
        if let Some(o) = holder.and_then(|h| h.as_object_mut()) {
            o.remove(leaf);
        }
    }
}

fn at_mut<'a>(v: &'a mut Value, path: &str) -> Option<&'a mut Value> {
    path.split('.').try_fold(v, |cur, k| cur.get_mut(k))
}

fn without_secret(body: &Value) -> Value {
    let mut b = body.clone();
    if let Some(sec) = b.get_mut("securityConfiguration").and_then(|s| s.as_object_mut()) {
        sec.remove("passphrase");
    }
    b
}

pub fn build(cfg: &Config, live: &Live, api: &Api, env: &Env) -> Res<Result<Plan, String>> {
    let mut plan = Plan { version: live.version.clone(), site: cfg.console.site.clone(), ..Default::default() };
    let ids = live_ids(live);
    let mut creates = vec![];
    let mut updates = vec![];
    let mut deletes = vec![];

    for z in &cfg.zones {
        let exists = live.zone_by_name(&z.name);
        match (z.spec.ensure, exists) {
            (Ensure::Present, None) => creates.push(Step {
                kind: Kind::Zone,
                name: z.name.clone(),
                op: Op::Create,
                id: None,
                body: Some(zone_body(&z.name)),
                changes: vec!["new custom zone".into()],
                order: None,
            }),
            (Ensure::Absent, Some(e)) => deletes.push(Step {
                kind: Kind::Zone,
                name: z.name.clone(),
                op: Op::Delete,
                id: Some(s(e, "id").into()),
                body: None,
                changes: vec!["delete zone".into()],
                order: None,
            }),
            _ => {}
        }
    }

    for n in &cfg.networks {
        let exists = live.network_by_name(&n.name);
        match (n.spec.ensure, exists) {
            (Ensure::Present, None) => {
                let mut changes = vec![format!("vlan {}, {}, zone {}", n.spec.vlan_id, n.spec.gateway, n.spec.zone)];
                if n.spec.dhcp.is_none() {
                    changes.push("no dhcp server declared".into());
                }
                creates.push(Step {
                    kind: Kind::Network,
                    name: n.name.clone(),
                    op: Op::Create,
                    id: None,
                    body: Some(network_body(n, true)),
                    changes,
                    order: None,
                });
            }
            (Ensure::Present, Some(e)) => {
                let want = network_body(n, false);
                let mut changes = diff_against(&want, e, &ids);
                let unset = unset_paths(Kind::Network, &want, e);
                changes.extend(unset.iter().map(|p| format!("{p}: removed from the file -> unset")));
                if !changes.is_empty() {
                    let mut body = update_body(e, &network_body(n, true), &want);
                    remove_paths(&mut body, &unset);
                    updates.push(Step {
                        kind: Kind::Network,
                        name: n.name.clone(),
                        op: Op::Update,
                        id: Some(s(e, "id").into()),
                        body: Some(body),
                        changes,
                        order: None,
                    });
                }
            }
            (Ensure::Absent, Some(e)) => deletes.push(Step {
                kind: Kind::Network,
                name: n.name.clone(),
                op: Op::Delete,
                id: Some(s(e, "id").into()),
                body: None,
                changes: vec!["delete network".into()],
                order: None,
            }),
            (Ensure::Absent, None) => {}
        }
    }

    for w in &cfg.wifi {
        let exists = live.wifi_by_name(&w.spec.ssid);
        match (w.spec.ensure, exists) {
            (Ensure::Present, found) => {
                let file = password_file(w);
                let secret = match read_secret(&secret_path(&env.data_dir, &file)) {
                    Ok(p) => p,
                    Err(e) => return Ok(Err(format!("WifiBroadcast/{}: {e}", w.name))),
                };
                if !(8..=63).contains(&secret.len()) {
                    return Ok(Err(format!(
                        "WifiBroadcast/{}: the password in {file} must be 8 to 63 characters",
                        w.name
                    )));
                }
                let want = wifi_body(w, found.is_none());
                match found {
                    None => creates.push(Step {
                        kind: Kind::Wifi,
                        name: w.name.clone(),
                        op: Op::Create,
                        id: None,
                        body: Some(want),
                        changes: vec![format!("ssid {:?} on network {}", w.spec.ssid, w.spec.network)],
                        order: None,
                    }),
                    Some(e)
                        if e["securityConfiguration"]["presharedKeys"].as_array().is_some_and(|k| !k.is_empty()) =>
                    {
                        // Updating it would carry those passwords into plan output and run files.
                        plan.refusals.push(Refusal {
                            guard: "wifi-several-passwords".into(),
                            subject: format!("WifiBroadcast/{}", w.name),
                            message: "this WiFi name has several passwords; manage it in the UniFi app".into(),
                        });
                    }
                    Some(e) => {
                        let mut changes = diff_against(&without_secret(&want), e, &ids);
                        let pw_changed = match e["securityConfiguration"]["passphrase"].as_str() {
                            Some(live_pw) => live_pw != secret,
                            None => std::fs::read_to_string(applied_secret_path(&env.data_dir, &w.name))
                                .map(|applied| applied.trim() != secret)
                                .unwrap_or(false),
                        };
                        if pw_changed {
                            changes.push("securityConfiguration.passphrase: changed (value not shown)".into());
                        }
                        if !changes.is_empty() {
                            warn_unrestorable_password(&mut plan, &env.data_dir, &w.name, e);
                            let body = update_body(e, &wifi_body(w, true), &want);
                            updates.push(Step {
                                kind: Kind::Wifi,
                                name: w.name.clone(),
                                op: Op::Update,
                                id: Some(s(e, "id").into()),
                                body: Some(body),
                                changes,
                                order: None,
                            });
                        }
                    }
                }
            }
            (Ensure::Absent, Some(e)) => {
                warn_unrestorable_password(&mut plan, &env.data_dir, &w.name, e);
                deletes.push(Step {
                    kind: Kind::Wifi,
                    name: w.name.clone(),
                    op: Op::Delete,
                    id: Some(s(e, "id").into()),
                    body: None,
                    changes: vec!["delete WiFi broadcast".into()],
                    order: None,
                })
            }
            (Ensure::Absent, None) => {}
        }
    }

    let mut touched_pairs: Vec<(String, String)> = vec![];
    for p in &cfg.policies {
        let exists = live.policy_by_name(&p.name);
        match (p.spec.ensure, exists) {
            (Ensure::Present, None) => {
                creates.push(Step {
                    kind: Kind::Policy,
                    name: p.name.clone(),
                    op: Op::Create,
                    id: None,
                    body: Some(policy_body(p, live.zone_field)),
                    changes: vec![format!("{:?} {} -> {}", p.spec.action, p.spec.from.zone, p.spec.to.zone)],
                    order: None,
                });
            }
            (Ensure::Present, Some(e)) => {
                let want = policy_body(p, live.zone_field);
                let mut changes = diff_against(&want, e, &ids);
                let unset = unset_paths(Kind::Policy, &want, e);
                changes.extend(unset.iter().map(|p| format!("{p}: removed from the file -> unset")));
                if !changes.is_empty() {
                    let mut body = writable(e);
                    merge(&mut body, &want);
                    remove_paths(&mut body, &unset);
                    updates.push(Step {
                        kind: Kind::Policy,
                        name: p.name.clone(),
                        op: Op::Update,
                        id: Some(s(e, "id").into()),
                        body: Some(body),
                        changes,
                        order: None,
                    });
                }
            }
            (Ensure::Absent, Some(e)) => deletes.push(Step {
                kind: Kind::Policy,
                name: p.name.clone(),
                op: Op::Delete,
                id: Some(s(e, "id").into()),
                body: None,
                changes: vec!["delete policy".into()],
                order: None,
            }),
            (Ensure::Absent, None) => {}
        }
        if p.spec.ensure == Ensure::Present {
            let pair = (zone_key(&p.spec.from.zone), zone_key(&p.spec.to.zone));
            if !touched_pairs.contains(&pair) {
                touched_pairs.push(pair);
            }
        }
    }

    let mut orderings = vec![];
    for (from, to) in touched_pairs {
        let managed: Vec<String> = cfg
            .policies
            .iter()
            .filter(|p| {
                p.spec.ensure == Ensure::Present
                    && zone_key(&p.spec.from.zone) == from
                    && zone_key(&p.spec.to.zone) == to
            })
            .map(|p| p.name.clone())
            .collect();
        let pending =
            creates.iter().chain(updates.iter()).any(|st| st.kind == Kind::Policy && managed.contains(&st.name))
                || managed.iter().any(|m| live.policy_by_name(m).is_none());
        if managed.len() < 2 {
            continue;
        }
        let (fid, tid) = (ids.get(&from[1..]), ids.get(&to[1..]));
        let in_order = match (pending, fid, tid) {
            (false, Some(f), Some(t)) => {
                let cur = api.call("GET", &format!("/v1/sites/{}/firewall/policies/ordering?sourceFirewallZoneId={f}&destinationFirewallZoneId={t}", live.site_id), None)?;
                let before: Vec<String> = cur["orderedFirewallPolicyIds"]["beforeSystemDefined"]
                    .as_array()
                    .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
                    .unwrap_or_default();
                let wanted: Vec<String> =
                    managed.iter().filter_map(|m| ids.get(&format!("policy:{m}")).cloned()).collect();
                let held: Vec<String> = before.iter().filter(|b| wanted.contains(b)).cloned().collect();
                held == wanted
            }
            _ => false,
        };
        if !in_order {
            orderings.push(Step {
                kind: Kind::Ordering,
                name: format!("{}->{}", &from[6..], &to[6..]),
                op: Op::Update,
                id: None,
                body: None,
                changes: vec![format!("order {}", managed.join(", "))],
                order: Some(Order { from, to, policies: managed }),
            });
        }
    }

    plan.steps.extend(creates);
    plan.steps.extend(updates);
    plan.steps.extend(orderings);
    deletes.sort_by_key(|d| match d.kind {
        Kind::Policy => 0,
        Kind::Wifi => 1,
        Kind::Network => 2,
        _ => 3,
    });
    plan.steps.extend(deletes);

    guards::run(cfg, live, env, &mut plan);
    Ok(Ok(plan))
}

pub fn applied_secret_path(data_dir: &Path, resource: &str) -> PathBuf {
    data_dir.join("state").join("applied-secrets").join(resource)
}

fn warn_unrestorable_password(plan: &mut Plan, data_dir: &Path, resource: &str, live: &Value) {
    if live["securityConfiguration"]["passphrase"].is_null() && !applied_secret_path(data_dir, resource).exists() {
        plan.warnings.push(format!(
            "WifiBroadcast/{resource}: the console does not return its current password, so a revert cannot restore it; you would set it again in the UniFi app"
        ));
    }
}

fn diff_against(want: &Value, have: &Value, ids: &Ids) -> Vec<String> {
    let mut unresolved = vec![];
    let resolved = resolve(want, ids, &mut unresolved);
    let mut out = vec![];
    subset_diff("", &resolved, have, &mut out);
    out.retain(|l| !(l.contains("@zone:") || l.contains("@network:")));
    for u in unresolved {
        out.push(format!("references {u}, which does not exist yet"));
    }
    out
}

pub fn render(plan: &Plan) -> String {
    let mut out = String::new();
    let c = |op| plan.steps.iter().filter(|s| s.op == op && s.kind != Kind::Ordering).count();
    out += &format!(
        "Plan for site {} (UniFi Network {}): {} to create, {} to update, {} to delete\n",
        plan.site,
        plan.version,
        c(Op::Create),
        c(Op::Update),
        c(Op::Delete)
    );
    for st in &plan.steps {
        let mark = match st.op {
            Op::Create => "+",
            Op::Update => "~",
            Op::Delete => "-",
        };
        out += &format!("{mark} {}/{}\n", st.kind.label(), st.name);
        for l in &st.changes {
            out += &format!("    {l}\n");
        }
    }
    for w in &plan.warnings {
        out += &format!("warning: {w}\n");
    }
    for r in &plan.refusals {
        out += &format!("REFUSED [{}] {}: {}\n", r.guard, r.subject, r.message);
    }
    if plan.steps.is_empty() && plan.refusals.is_empty() {
        out += "Nothing to do: the console matches the declared state.\n";
    }
    out
}

pub fn digest(plan: &Plan) -> String {
    sha256_hex(serde_json::to_string(plan).unwrap_or_default().as_bytes())
}
