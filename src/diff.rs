//! Subset comparison of a desired request body against the console's detail object.

use serde_json::Value;
use std::collections::BTreeMap;

pub fn is_empty(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::Bool(b) => !b,
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.values().all(is_empty),
        Value::Number(_) => false,
    }
}

fn show(v: &Value) -> String {
    let t = v.to_string();
    if t.len() > 80 {
        format!("{}…", t.chars().take(77).collect::<String>())
    } else {
        t
    }
}

fn norm(v: &Value) -> String {
    match v {
        Value::Number(n) => n.as_f64().map(|f| f.to_string()).unwrap_or_default(),
        other => other.to_string(),
    }
}

/// Lists every place `want` asks for something `have` does not hold. Fields only `have` carries are
/// ignored. A field the console omits counts as equal to an empty or false wish, since the console
/// leaves such defaults out.
pub fn subset_diff(path: &str, want: &Value, have: &Value, out: &mut Vec<String>) {
    match (want, have) {
        (Value::Object(w), Value::Object(h)) => {
            for (k, wv) in w {
                let p = if path.is_empty() { k.clone() } else { format!("{path}.{k}") };
                match h.get(k) {
                    Some(hv) => subset_diff(&p, wv, hv, out),
                    None if is_empty(wv) => {}
                    None => out.push(format!("{p}: unset -> {}", show(wv))),
                }
            }
        }
        (Value::Array(w), Value::Array(h)) => {
            let mut a: Vec<String> = w.iter().map(norm).collect();
            let mut b: Vec<String> = h.iter().map(norm).collect();
            a.sort();
            b.sort();
            if a != b {
                out.push(format!("{path}: {} -> {}", show(have), show(want)));
            }
        }
        (Value::Number(_), Value::Number(_)) => {
            if norm(want) != norm(have) {
                out.push(format!("{path}: {} -> {}", show(have), show(want)));
            }
        }
        _ => {
            if want != have {
                out.push(format!("{path}: {} -> {}", show(have), show(want)));
            }
        }
    }
}

pub type Ids = BTreeMap<String, String>;

/// Replaces `@kind:name` placeholder strings with console ids. Placeholders whose object does not
/// exist yet are left in place and returned, so the caller knows the body is not final.
pub fn resolve(v: &Value, ids: &Ids, unresolved: &mut Vec<String>) -> Value {
    match v {
        Value::String(s) if s.starts_with('@') && s.contains(':') => {
            let key = &s[1..];
            match ids.get(key) {
                Some(id) => Value::String(id.clone()),
                None => {
                    unresolved.push(key.to_string());
                    v.clone()
                }
            }
        }
        Value::Array(a) => Value::Array(a.iter().map(|x| resolve(x, ids, unresolved)).collect()),
        Value::Object(o) => Value::Object(o.iter().map(|(k, x)| (k.clone(), resolve(x, ids, unresolved))).collect()),
        _ => v.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn d(w: Value, h: Value) -> Vec<String> {
        let mut o = vec![];
        subset_diff("", &w, &h, &mut o);
        o
    }

    #[test]
    fn extra_live_fields_and_omitted_false_are_not_drift() {
        assert!(d(json!({"a": 1, "b": false, "c": {"x": []}}), json!({"a": 1.0, "z": 9})).is_empty());
    }

    #[test]
    fn real_differences_are_listed_with_their_path() {
        let out = d(json!({"ipv4": {"prefix": 24}, "name": "iot"}), json!({"ipv4": {"prefix": 25}, "name": "iot"}));
        assert_eq!(out, vec!["ipv4.prefix: 25 -> 24".to_string()]);
    }

    #[test]
    fn arrays_compare_without_order() {
        assert!(d(json!({"f": [5, 2.4]}), json!({"f": [2.4, 5]})).is_empty());
        assert_eq!(d(json!({"f": [5]}), json!({"f": [2.4, 5]})).len(), 1);
    }

    #[test]
    fn placeholders_resolve_and_unknown_ones_are_reported() {
        let mut ids = Ids::new();
        ids.insert("zone:dev".into(), "z-1".into());
        let mut un = vec![];
        let r = resolve(&json!({"a": "@zone:dev", "b": ["@network:iot"], "c": "plain"}), &ids, &mut un);
        assert_eq!(r, json!({"a": "z-1", "b": ["@network:iot"], "c": "plain"}));
        assert_eq!(un, vec!["network:iot"]);
    }
}
