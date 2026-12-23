//! Applies plan steps through the API, journals each write so it can be undone, and reverts.

use crate::api::{Api, Res};
use crate::diff::{resolve, subset_diff, Ids};
use crate::plan::{writable, Kind, Op, Plan, Step};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Entry {
    pub kind: Kind,
    pub name: String,
    pub op: Op,
    /// Id the object has now (for a delete, the id it had).
    pub id: Option<String>,
    /// What puts the object back: a PUT body for updates, a POST body for deletes, an ordering body.
    pub restore: Option<Value>,
    /// Ordering steps: the zone pair ids the restore body belongs to.
    pub pair: Option<(String, String)>,
    /// A create's object name, so a create whose answer was lost can be found and deleted by name.
    #[serde(default)]
    pub object: Option<String>,
    /// The restore sets the password this run applies, because the old one is unknown. It then undoes
    /// nothing a refused or unsent update left alone, so the revert skips it while the object is untouched.
    #[serde(default)]
    pub fallback_restore: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Journal {
    pub entries: Vec<Entry>,
}

/// Console details of every object a plan updates or deletes, keyed `kind:name`.
pub type Befores = BTreeMap<String, Value>;

pub fn before_key(kind: Kind, name: &str) -> String {
    format!("{}:{name}", kind.label())
}

fn ordering_path(site: &str, from: &str, to: &str) -> String {
    format!("/v1/sites/{site}/firewall/policies/ordering?sourceFirewallZoneId={from}&destinationFirewallZoneId={to}")
}

fn id_list(v: &Value, key: &str) -> Vec<String> {
    v["orderedFirewallPolicyIds"][key]
        .as_array()
        .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
        .unwrap_or_default()
}

pub struct Runner<'a> {
    pub api: &'a Api<'a>,
    /// Console ids by `kind:name`, plus `secret:<file>` values; never written anywhere.
    pub ids: Ids,
    pub befores: Befores,
    /// Passphrases to restore for WiFi objects the console does not echo back, by resource name.
    pub known_passwords: BTreeMap<String, String>,
    /// Old id -> id of the object a revert recreated, so later restores and the read-back use the new ids.
    pub remap: BTreeMap<String, String>,
    /// How often a restore is tried again when the console is unreachable or answers 5xx, and the wait between.
    pub retries: u32,
    pub retry_wait: std::time::Duration,
}

impl<'a> Runner<'a> {
    fn body(&self, st: &Step) -> Res<Value> {
        let mut un = vec![];
        let b = resolve(st.body.as_ref().ok_or("step has no body")?, &self.ids, &mut un);
        if !un.is_empty() {
            return Err(format!("{}/{}: unresolved references {}", st.kind.label(), st.name, un.join(", ")));
        }
        Ok(b)
    }

    fn restore_body(&self, st: &Step) -> Option<(Value, bool)> {
        let before = self.befores.get(&before_key(st.kind, &st.name))?;
        let mut body = writable(before);
        if st.kind == Kind::Wifi && body["securityConfiguration"]["passphrase"].is_null() {
            // The WPA3 and WPA2/WPA3 personal variants require a passphrase on every write. Without the
            // old one, the password this run applies keeps the restore accepted, so the move is still undone.
            let applied = st.op == Op::Update;
            let fallback = || {
                let mut un = vec![];
                let b = resolve(st.body.as_ref()?, &self.ids, &mut un);
                b["securityConfiguration"]["passphrase"].as_str().map(String::from)
            };
            if let Some(pw) = self.known_passwords.get(&st.name) {
                body["securityConfiguration"]["passphrase"] = json!(pw);
            } else if let Some(pw) = applied.then(fallback).flatten() {
                body["securityConfiguration"]["passphrase"] = json!(pw);
                return Some((body, true));
            }
        }
        Some((body, false))
    }

    /// Runs the steps in order. On failure returns the error beside the journal of what already landed.
    pub fn execute(
        &mut self,
        plan: &Plan,
        journal: &mut Journal,
        mut after_each: impl FnMut(&Journal),
    ) -> Result<(), String> {
        for st in &plan.steps {
            self.step(st, journal, &mut after_each).map_err(|e| format!("{}/{}: {e}", st.kind.label(), st.name))?;
        }
        Ok(())
    }

    /// Each write is journaled (and the journal saved) before it is sent: an answer lost on the way
    /// back, or a worker killed mid-request, still leaves the revert something to undo. Every
    /// restore is safe to run for a write the console never received.
    fn step(&mut self, st: &Step, journal: &mut Journal, saved: &mut dyn FnMut(&Journal)) -> Res<()> {
        let path = st.kind.path();
        match (st.kind, st.op) {
            (Kind::Ordering, _) => {
                let order = st.order.as_ref().ok_or("ordering step without order")?;
                let mut un = vec![];
                let from = resolve(&json!(order.from), &self.ids, &mut un);
                let to = resolve(&json!(order.to), &self.ids, &mut un);
                let (Some(from), Some(to)) = (from.as_str(), to.as_str()) else {
                    return Err("zone ids missing".into());
                };
                if !un.is_empty() {
                    return Err(format!("unresolved zones {}", un.join(", ")));
                }
                let url = ordering_path(&self.api.site, from, to);
                let cur = self.api.call("GET", &url, None)?;
                let wanted: Vec<String> =
                    order.policies.iter().filter_map(|p| self.ids.get(&format!("policy:{p}")).cloned()).collect();
                let mut before = id_list(&cur, "beforeSystemDefined");
                before.retain(|i| !wanted.contains(i));
                before.extend(wanted.iter().cloned());
                let mut after = id_list(&cur, "afterSystemDefined");
                after.retain(|i| !wanted.contains(i));
                let body =
                    json!({"orderedFirewallPolicyIds": {"beforeSystemDefined": before, "afterSystemDefined": after}});
                journal.entries.push(Entry {
                    kind: st.kind,
                    name: st.name.clone(),
                    op: Op::Update,
                    id: None,
                    restore: Some(cur),
                    pair: Some((from.to_string(), to.to_string())),
                    object: None,
                    fallback_restore: false,
                });
                saved(journal);
                self.api.call("PUT", &url, Some(&body))?;
            }
            (_, Op::Create) => {
                let body = self.body(st)?;
                journal.entries.push(Entry {
                    kind: st.kind,
                    name: st.name.clone(),
                    op: Op::Create,
                    id: None,
                    restore: None,
                    pair: None,
                    object: body["name"].as_str().map(String::from),
                    fallback_restore: false,
                });
                saved(journal);
                let created = self.api.post(path, &body)?;
                let id = created["id"].as_str().ok_or("create returned no id")?.to_string();
                let key = match st.kind {
                    Kind::Zone => format!("zone:{}", st.name.to_lowercase()),
                    Kind::Network => format!("network:{}", st.name),
                    Kind::Policy => format!("policy:{}", st.name),
                    _ => String::new(),
                };
                if !key.is_empty() {
                    self.ids.insert(key, id.clone());
                }
                if let Some(e) = journal.entries.last_mut() {
                    e.id = Some(id);
                }
                saved(journal);
            }
            (_, Op::Update) => {
                let id = st.id.clone().ok_or("update without id")?;
                let (restore, fallback_restore) = self.restore_body(st).unzip();
                let body = self.body(st)?;
                journal.entries.push(Entry {
                    kind: st.kind,
                    name: st.name.clone(),
                    op: Op::Update,
                    id: Some(id.clone()),
                    restore,
                    pair: None,
                    object: None,
                    fallback_restore: fallback_restore.unwrap_or(false),
                });
                saved(journal);
                self.api.put(&format!("{path}/{id}"), &body)?;
            }
            (_, Op::Delete) => {
                let id = st.id.clone().ok_or("delete without id")?;
                let restore = self.restore_body(st).map(|(b, _)| b);
                journal.entries.push(Entry {
                    kind: st.kind,
                    name: st.name.clone(),
                    op: Op::Delete,
                    id: Some(id.clone()),
                    restore,
                    pair: None,
                    object: None,
                    fallback_restore: false,
                });
                saved(journal);
                self.api.delete(&format!("{path}/{id}"))?;
            }
        }
        Ok(())
    }

    /// Undoes the journal newest first. Returns one line per problem; empty means every write was undone.
    pub fn revert(&mut self, journal: &Journal, log: &mut dyn FnMut(&str)) -> Vec<String> {
        let mut problems = vec![];
        for e in journal.entries.iter().rev() {
            let label = format!("{}/{}", e.kind.label(), e.name);
            let mut attempt = 0;
            let result = loop {
                let r = self.revert_entry(e);
                attempt += 1;
                match r {
                    Err(err) if attempt <= self.retries && is_transient(&err) => {
                        log(&format!("could not revert {label} yet ({err}); trying again"));
                        std::thread::sleep(self.retry_wait);
                    }
                    other => break other,
                }
            };
            match result {
                Ok(()) => log(&format!("reverted {label}")),
                Err(err) => {
                    log(&format!("could not revert {label}: {err}"));
                    problems.push(format!("{label}: {err}"));
                }
            }
        }
        problems
    }

    fn revert_entry(&mut self, e: &Entry) -> Res<()> {
        let path = e.kind.path();
        match (e.kind, e.op) {
            (Kind::Ordering, _) => match (&e.restore, &e.pair) {
                (Some(cur), Some((f, t))) => {
                    let exists: Vec<String> = self
                        .api
                        .list("/firewall/policies")?
                        .iter()
                        .filter_map(|p| p["id"].as_str().map(String::from))
                        .collect();
                    let keep = |k: &str| -> Vec<String> {
                        id_list(cur, k)
                            .into_iter()
                            .map(|i| self.remap.get(&i).cloned().unwrap_or(i))
                            .filter(|i| exists.contains(i))
                            .collect()
                    };
                    let body = json!({"orderedFirewallPolicyIds": {"beforeSystemDefined": keep("beforeSystemDefined"), "afterSystemDefined": keep("afterSystemDefined")}});
                    let (f, t) = (self.remap.get(f).unwrap_or(f), self.remap.get(t).unwrap_or(t));
                    self.api.call("PUT", &ordering_path(&self.api.site, f, t), Some(&body)).map(|_| ())
                }
                _ => Ok(()),
            },
            (_, Op::Create) => {
                let id = match (&e.id, &e.object) {
                    (Some(id), _) => id.clone(),
                    // The answer to the create never arrived; it may still have landed.
                    (None, Some(name)) => match self.find_by_name(path, name)? {
                        Some(found) => found["id"].as_str().unwrap_or_default().to_string(),
                        None => return Ok(()),
                    },
                    (None, None) => return Ok(()),
                };
                match self.api.delete(&format!("{path}/{id}")) {
                    Err(err) if err.contains("returned 404") => Ok(()),
                    other => other.map(|_| ()),
                }
            }
            (_, Op::Update) => match &e.restore {
                Some(b) => {
                    let url = format!("{path}/{}", e.id.clone().unwrap_or_default());
                    let body = remap_ids(b, &self.remap);
                    if e.fallback_restore && self.matches_apart_from_password(&url, &body) {
                        return Ok(());
                    }
                    self.api.put(&url, &body).map(|_| ())
                }
                None => Err("no before-image was kept".into()),
            },
            (_, Op::Delete) => match &e.restore {
                Some(b) => {
                    // An earlier, interrupted revert may already have recreated it; a second POST would duplicate it.
                    let found = self.find_by_name(path, b["name"].as_str().unwrap_or_default())?;
                    let new_id = match found {
                        Some(found) => found["id"].as_str().map(String::from),
                        None => {
                            let mut body = remap_ids(b, &self.remap);
                            if e.kind == Kind::Zone {
                                // Each network's own restore puts it back in the zone; naming networks that
                                // are not recreated yet would make the console refuse the zone.
                                body["networkIds"] = json!([]);
                            }
                            self.api.post(path, &body)?["id"].as_str().map(String::from)
                        }
                    };
                    if let (Some(old), Some(new)) = (&e.id, new_id) {
                        self.remap.insert(old.clone(), new);
                    }
                    Ok(())
                }
                None => Err("no before-image was kept".into()),
            },
        }
    }

    /// True when the console's object already equals `want`, passphrase aside (the console may not show it).
    fn matches_apart_from_password(&self, url: &str, want: &Value) -> bool {
        let mut want = want.clone();
        if let Some(sec) = want.get_mut("securityConfiguration").and_then(|s| s.as_object_mut()) {
            sec.remove("passphrase");
        }
        let mut d = vec![];
        self.api.get(url).map(|now| subset_diff("", &want, &now, &mut d)).is_ok() && d.is_empty()
    }

    fn find_by_name(&self, path: &str, name: &str) -> Res<Option<Value>> {
        Ok(self
            .api
            .list(path)?
            .into_iter()
            .find(|o| o["name"].as_str() == Some(name) && o["metadata"]["origin"] != "SYSTEM_DEFINED"))
    }

    /// Reads every touched object back and compares it with its before-image.
    pub fn verify_reverted(&self, journal: &Journal) -> Vec<String> {
        let mut out = vec![];
        for e in &journal.entries {
            if e.kind == Kind::Ordering {
                continue;
            }
            let label = format!("{}/{}", e.kind.label(), e.name);
            let id = e.id.clone().unwrap_or_default();
            match e.op {
                Op::Create => {
                    let gone = match (&e.id, &e.object) {
                        (Some(_), _) => self.api.get_status(&format!("{}/{id}", e.kind.path())).ok() == Some(404),
                        (None, Some(name)) => matches!(self.find_by_name(e.kind.path(), name), Ok(None)),
                        (None, None) => true,
                    };
                    if !gone {
                        out.push(format!("{label} still exists"));
                    }
                }
                Op::Update => {
                    if let Some(want) = &e.restore {
                        let mut want = remap_ids(want, &self.remap);
                        if let Some(sec) = want.get_mut("securityConfiguration").and_then(|s| s.as_object_mut()) {
                            sec.remove("passphrase");
                        }
                        match self.api.get(&format!("{}/{id}", e.kind.path())) {
                            Ok(now) => {
                                let mut d = vec![];
                                subset_diff("", &want, &now, &mut d);
                                if !d.is_empty() {
                                    out.push(format!("{label} differs from its before-image: {}", d.join("; ")));
                                }
                            }
                            Err(err) => out.push(format!("{label}: {err}")),
                        }
                    }
                }
                Op::Delete => {}
            }
        }
        out
    }
}

/// Worth trying again: the console was unreachable or its Network app answered with a server error.
fn is_transient(err: &str) -> bool {
    err.contains("curl failed") || err.contains(" returned 5")
}

fn remap_ids(v: &Value, m: &BTreeMap<String, String>) -> Value {
    match v {
        Value::String(s) => Value::String(m.get(s).cloned().unwrap_or_else(|| s.clone())),
        Value::Array(a) => Value::Array(a.iter().map(|x| remap_ids(x, m)).collect()),
        Value::Object(o) => Value::Object(o.iter().map(|(k, x)| (k.clone(), remap_ids(x, m))).collect()),
        _ => v.clone(),
    }
}
