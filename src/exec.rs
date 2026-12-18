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

    fn restore_body(&self, st: &Step) -> Option<Value> {
        let before = self.befores.get(&before_key(st.kind, &st.name))?;
        let mut body = writable(before);
        if st.kind == Kind::Wifi && body["securityConfiguration"]["passphrase"].is_null() {
            if let Some(pw) = self.known_passwords.get(&st.name) {
                body["securityConfiguration"]["passphrase"] = json!(pw);
            }
        }
        Some(body)
    }

    /// Runs the steps in order. On failure returns the error beside the journal of what already landed.
    pub fn execute(
        &mut self,
        plan: &Plan,
        journal: &mut Journal,
        mut after_each: impl FnMut(&Journal),
    ) -> Result<(), String> {
        for st in &plan.steps {
            self.step(st, journal).map_err(|e| format!("{}/{}: {e}", st.kind.label(), st.name))?;
            after_each(journal);
        }
        Ok(())
    }

    fn step(&mut self, st: &Step, journal: &mut Journal) -> Res<()> {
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
                self.api.call("PUT", &url, Some(&body))?;
                journal.entries.push(Entry {
                    kind: st.kind,
                    name: st.name.clone(),
                    op: Op::Update,
                    id: None,
                    restore: Some(cur),
                    pair: Some((from.to_string(), to.to_string())),
                });
            }
            (_, Op::Create) => {
                let body = self.body(st)?;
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
                journal.entries.push(Entry {
                    kind: st.kind,
                    name: st.name.clone(),
                    op: Op::Create,
                    id: Some(id),
                    restore: None,
                    pair: None,
                });
            }
            (_, Op::Update) => {
                let id = st.id.clone().ok_or("update without id")?;
                let restore = self.restore_body(st);
                self.api.put(&format!("{path}/{id}"), &self.body(st)?)?;
                journal.entries.push(Entry {
                    kind: st.kind,
                    name: st.name.clone(),
                    op: Op::Update,
                    id: Some(id),
                    restore,
                    pair: None,
                });
            }
            (_, Op::Delete) => {
                let id = st.id.clone().ok_or("delete without id")?;
                let restore = self.restore_body(st);
                self.api.delete(&format!("{path}/{id}"))?;
                journal.entries.push(Entry {
                    kind: st.kind,
                    name: st.name.clone(),
                    op: Op::Delete,
                    id: Some(id),
                    restore,
                    pair: None,
                });
            }
        }
        Ok(())
    }

    /// Undoes the journal newest first. Returns one line per problem; empty means every write was undone.
    pub fn revert(&mut self, journal: &Journal, log: &mut dyn FnMut(&str)) -> Vec<String> {
        let mut problems = vec![];
        let mut remap: BTreeMap<String, String> = BTreeMap::new();
        for e in journal.entries.iter().rev() {
            let label = format!("{}/{}", e.kind.label(), e.name);
            let path = e.kind.path();
            let result: Res<()> = match (e.kind, e.op) {
                (Kind::Ordering, _) => match (&e.restore, &e.pair) {
                    (Some(cur), Some((f, t))) => {
                        let exists: Vec<String> = self
                            .api
                            .list("/firewall/policies")
                            .unwrap_or_default()
                            .iter()
                            .filter_map(|p| p["id"].as_str().map(String::from))
                            .collect();
                        let keep = |k: &str| -> Vec<String> {
                            id_list(cur, k)
                                .into_iter()
                                .map(|i| remap.get(&i).cloned().unwrap_or(i))
                                .filter(|i| exists.contains(i))
                                .collect()
                        };
                        let body = json!({"orderedFirewallPolicyIds": {"beforeSystemDefined": keep("beforeSystemDefined"), "afterSystemDefined": keep("afterSystemDefined")}});
                        let (f, t) = (remap.get(f).unwrap_or(f), remap.get(t).unwrap_or(t));
                        self.api.call("PUT", &ordering_path(&self.api.site, f, t), Some(&body)).map(|_| ())
                    }
                    _ => Ok(()),
                },
                (_, Op::Create) => {
                    let id = e.id.clone().unwrap_or_default();
                    self.api.delete(&format!("{path}/{id}")).map(|_| ()).or_else(|err| {
                        if err.contains("returned 404") {
                            Ok(())
                        } else {
                            Err(err)
                        }
                    })
                }
                (_, Op::Update) => match &e.restore {
                    Some(b) => self
                        .api
                        .put(&format!("{path}/{}", e.id.clone().unwrap_or_default()), &remap_ids(b, &remap))
                        .map(|_| ()),
                    None => Err("no before-image was kept".into()),
                },
                (_, Op::Delete) => match &e.restore {
                    Some(b) => {
                        // An earlier, interrupted revert may already have recreated it; a second POST would duplicate it.
                        let name = b["name"].as_str().unwrap_or_default();
                        let present = self.api.list(path).map(|l| {
                            l.iter()
                                .find(|o| {
                                    o["name"].as_str() == Some(name) && o["metadata"]["origin"] != "SYSTEM_DEFINED"
                                })
                                .cloned()
                        });
                        match present {
                            Err(err) => Err(err),
                            Ok(Some(found)) => {
                                if let (Some(old), Some(new)) = (&e.id, found["id"].as_str()) {
                                    remap.insert(old.clone(), new.to_string());
                                }
                                Ok(())
                            }
                            Ok(None) => self.api.post(path, &remap_ids(b, &remap)).map(|created| {
                                if let (Some(old), Some(new)) = (&e.id, created["id"].as_str()) {
                                    remap.insert(old.clone(), new.to_string());
                                }
                            }),
                        }
                    }
                    None => Err("no before-image was kept".into()),
                },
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
                    if self.api.get_status(&format!("{}/{id}", e.kind.path())).ok() != Some(404) {
                        out.push(format!("{label} still exists"));
                    }
                }
                Op::Update => {
                    if let Some(want) = &e.restore {
                        let mut want = want.clone();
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

fn remap_ids(v: &Value, m: &BTreeMap<String, String>) -> Value {
    match v {
        Value::String(s) => Value::String(m.get(s).cloned().unwrap_or_else(|| s.clone())),
        Value::Array(a) => Value::Array(a.iter().map(|x| remap_ids(x, m)).collect()),
        Value::Object(o) => Value::Object(o.iter().map(|(k, x)| (k.clone(), remap_ids(x, m))).collect()),
        _ => v.clone(),
    }
}
