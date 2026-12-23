//! A small OpenAPI 3.1 request-body validator over the schema extracts in tests/fixtures, enough for
//! the constructs the UniFi spec uses: $ref, allOf, oneOf, discriminator, required, type, enum,
//! bounds and items. Unknown properties are allowed, as the spec allows them.

use serde_json::Value;

pub struct Spec {
    doc: Value,
}

impl Spec {
    pub fn load(version: &str) -> Spec {
        let path = format!("{}/tests/fixtures/api-{version}.json", env!("CARGO_MANIFEST_DIR"));
        Spec { doc: serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap() }
    }

    pub fn check(&self, body_kind: &str, value: &Value) -> Vec<String> {
        let mut errs = vec![];
        let root = &self.doc["bodies"][body_kind];
        assert!(!root.is_null(), "no body schema {body_kind}");
        self.walk(root, value, body_kind, false, &mut errs);
        errs
    }

    fn named(&self, r: &str) -> &Value {
        let name = r.rsplit('/').next().unwrap();
        self.doc["schemas"].get(name).unwrap_or_else(|| panic!("schema {name} missing from fixture"))
    }

    fn walk(&self, sc: &Value, v: &Value, path: &str, skip_disc: bool, errs: &mut Vec<String>) {
        if let Some(r) = sc["$ref"].as_str() {
            return self.walk(self.named(r), v, path, skip_disc, errs);
        }
        for sub in sc["allOf"].as_array().into_iter().flatten() {
            self.walk(sub, v, path, skip_disc, errs);
        }
        if let Some(alts) = sc["oneOf"].as_array().or(sc["anyOf"].as_array()) {
            if !alts.iter().any(|a| {
                let mut e = vec![];
                self.walk(a, v, path, skip_disc, &mut e);
                e.is_empty()
            }) {
                errs.push(format!("{path}: matches none of the allowed shapes"));
            }
        }
        if !skip_disc {
            if let Some(d) = sc.get("discriminator") {
                let prop = d["propertyName"].as_str().unwrap();
                match v.get(prop).and_then(|x| x.as_str()) {
                    None => errs.push(format!("{path}.{prop}: discriminator missing")),
                    Some(val) => {
                        let map = d["mapping"].as_object().unwrap();
                        let key = [val.to_string(), val.to_uppercase(), val.to_uppercase().replace(['.', '-'], "_")]
                            .into_iter()
                            .find(|k| map.contains_key(k));
                        match key {
                            Some(k) => self.walk(&serde_json::json!({"$ref": map[&k]}), v, path, true, errs),
                            None => errs.push(format!("{path}.{prop}: {val:?} is not one of the mapped values")),
                        }
                    }
                }
            }
        }
        if let Some(t) = sc["type"].as_str() {
            let ok = match t {
                "object" => v.is_object(),
                "array" => v.is_array(),
                "string" => v.is_string(),
                "boolean" => v.is_boolean(),
                "integer" => v.is_i64() || v.is_u64(),
                "number" => v.is_number(),
                _ => true,
            };
            if !ok {
                errs.push(format!("{path}: expected {t}, got {v}"));
                return;
            }
        }
        if let Some(e) = sc["enum"].as_array() {
            if !e.iter().any(|x| x == v || (x.is_number() && x.as_f64() == v.as_f64())) {
                errs.push(format!("{path}: {v} is not one of {e:?}"));
            }
        }
        if let Some(n) = v.as_f64() {
            if let Some(min) = sc["minimum"].as_f64() {
                if n < min {
                    errs.push(format!("{path}: {n} is below {min}"));
                }
            }
            if let Some(max) = sc["maximum"].as_f64() {
                if n > max {
                    errs.push(format!("{path}: {n} is above {max}"));
                }
            }
        }
        if let Some(s) = v.as_str() {
            if let Some(min) = sc["minLength"].as_u64() {
                if (s.chars().count() as u64) < min {
                    errs.push(format!("{path}: shorter than {min}"));
                }
            }
            if let Some(max) = sc["maxLength"].as_u64() {
                if s.chars().count() as u64 > max {
                    errs.push(format!("{path}: longer than {max}"));
                }
            }
            if sc["format"] == "uuid" && !is_uuid(s) {
                errs.push(format!("{path}: {s:?} is not a uuid"));
            }
        }
        if let Some(obj) = v.as_object() {
            for r in sc["required"].as_array().into_iter().flatten() {
                let k = r.as_str().unwrap();
                if !obj.contains_key(k) {
                    errs.push(format!("{path}.{k}: required"));
                }
            }
            for (k, psc) in sc["properties"].as_object().into_iter().flatten() {
                if let Some(pv) = obj.get(k) {
                    self.walk(psc, pv, &format!("{path}.{k}"), false, errs);
                }
            }
        }
        if let Some(arr) = v.as_array() {
            if let Some(min) = sc["minItems"].as_u64() {
                if (arr.len() as u64) < min {
                    errs.push(format!("{path}: needs at least {min} item(s)"));
                }
            }
            if sc.get("items").is_some() {
                for (i, item) in arr.iter().enumerate() {
                    self.walk(&sc["items"], item, &format!("{path}[{i}]"), false, errs);
                }
            }
        }
    }
}

fn is_uuid(s: &str) -> bool {
    let p: Vec<&str> = s.split('-').collect();
    p.len() == 5
        && [8, 4, 4, 4, 12].iter().zip(&p).all(|(n, x)| x.len() == *n && x.chars().all(|c| c.is_ascii_hexdigit()))
}
