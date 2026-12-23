//! Human-readable plan and apply output in the shape of `terraform plan` and `terraform apply`.
//!
//! Only presentation lives here: it reads a `Plan` and never changes it, so the JSON output, the
//! guards' `Step.changes` strings and the plan digest stay as they are.

use crate::exec::{before_key, Befores};
use crate::plan::{writable, Kind, Op, Plan, Step};
use serde_json::Value;

#[derive(Clone, Copy, Debug)]
pub struct Style {
    pub color: bool,
}

impl Style {
    pub const PLAIN: Style = Style { color: false };

    fn paint(self, code: &str, text: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }
    fn bold(self, t: &str) -> String {
        self.paint("1", t)
    }
    fn green(self, t: &str) -> String {
        self.paint("32", t)
    }
    fn yellow(self, t: &str) -> String {
        self.paint("33", t)
    }
    fn red(self, t: &str) -> String {
        self.paint("31", t)
    }
}

/// Color is for a person at a terminal. A pipe, `NO_COLOR` (when non-empty, per no-color.org), a
/// dumb terminal and `--no-color` all keep the symbols and spacing but drop the escape codes.
pub fn color_enabled(is_terminal: bool, no_color_flag: bool) -> bool {
    let no_color_env = std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty());
    let dumb = std::env::var("TERM").map(|t| t == "dumb").unwrap_or(false);
    is_terminal && !no_color_flag && !no_color_env && !dumb
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Totals {
    pub add: usize,
    pub change: usize,
    pub destroy: usize,
}

/// Every step counts once, a policy reorder as a change.
pub fn totals(plan: &Plan) -> Totals {
    let n = |op| plan.steps.iter().filter(|s| s.op == op).count();
    Totals { add: n(Op::Create), change: n(Op::Update), destroy: n(Op::Delete) }
}

fn is_sensitive_key(k: &str) -> bool {
    let k = k.to_lowercase();
    ["pass", "psk", "secret", "presharedkey", "apikey", "token"].iter().any(|p| k.contains(p))
}

const SENSITIVE: &str = "(sensitive value)";

/// One value on one line. Placeholders show the name they stand for; secrets never show.
fn inline(v: &Value) -> String {
    match v {
        Value::String(s) if s.starts_with("@secret:") => SENSITIVE.into(),
        Value::String(s) if s.starts_with('@') && s.contains(':') => {
            serde_json::to_string(&s[s.find(':').unwrap_or(0) + 1..]).unwrap_or_default()
        }
        Value::Array(a) => format!("[{}]", a.iter().map(inline).collect::<Vec<_>>().join(", ")),
        Value::Object(o) => {
            let parts: Vec<String> = o
                .iter()
                .map(|(k, x)| format!("{k} = {}", if is_sensitive_key(k) { SENSITIVE.to_string() } else { inline(x) }))
                .collect();
            format!("{{{}}}", parts.join(", "))
        }
        other => other.to_string(),
    }
}

/// Objects become dotted paths; lists and scalars stay on one line.
fn flatten(prefix: &str, v: &Value, out: &mut Vec<(String, String)>) {
    match v {
        Value::Object(o) if !o.is_empty() => {
            for (k, x) in o {
                let p = if prefix.is_empty() { k.clone() } else { format!("{prefix}.{k}") };
                if is_sensitive_key(k) {
                    out.push((p, SENSITIVE.into()));
                } else {
                    flatten(&p, x, out);
                }
            }
        }
        Value::Null => {}
        other => out.push((prefix.to_string(), inline(other))),
    }
}

/// A line of a block: its symbol, an attribute path with an optional value, or free text.
struct Field {
    sym: char,
    path: String,
    value: Option<String>,
}

fn create_fields(st: &Step) -> Vec<Field> {
    if let Some(order) = &st.order {
        return vec![Field {
            sym: '+',
            path: "policies".into(),
            value: Some(inline(&serde_json::json!(order.policies))),
        }];
    }
    let mut flat = vec![];
    if let Some(b) = &st.body {
        flatten("", b, &mut flat);
    }
    flat.into_iter().map(|(path, v)| Field { sym: '+', path, value: Some(v) }).collect()
}

fn update_fields(st: &Step) -> Vec<Field> {
    if let Some(order) = &st.order {
        return vec![Field {
            sym: '~',
            path: "policies".into(),
            value: Some(inline(&serde_json::json!(order.policies))),
        }];
    }
    st.changes
        .iter()
        .map(|line| {
            let Some((path, rest)) = line.split_once(": ") else {
                return Field { sym: '~', path: line.clone(), value: None };
            };
            if is_sensitive_key(path) {
                return Field { sym: '~', path: path.into(), value: Some(SENSITIVE.into()) };
            }
            if let Some(new) = rest.strip_prefix("unset -> ") {
                return Field { sym: '+', path: path.into(), value: Some(new.into()) };
            }
            if rest == "removed from the file -> unset" {
                return Field { sym: '~', path: path.into(), value: Some("(removed from the file) -> null".into()) };
            }
            Field { sym: '~', path: path.into(), value: Some(rest.into()) }
        })
        .collect()
}

fn delete_fields(st: &Step, priors: &Befores) -> Vec<Field> {
    let Some(prior) = priors.get(&before_key(st.kind, &st.name)) else { return vec![] };
    let mut flat = vec![];
    flatten("", &writable(prior), &mut flat);
    flat.into_iter().map(|(path, v)| Field { sym: '-', path, value: Some(format!("{v} -> null")) }).collect()
}

fn block(st: &Step, priors: &Befores, s: Style) -> String {
    let (verb, sym, fields) = match st.op {
        Op::Create => ("will be created", '+', create_fields(st)),
        Op::Update => ("will be updated in-place", '~', update_fields(st)),
        Op::Delete => ("will be destroyed", '-', delete_fields(st, priors)),
    };
    let paint_sym = |c: char, text: &str| match c {
        '+' => s.green(text),
        '~' => s.yellow(text),
        _ => s.red(text),
    };
    let label = format!("{}/{}", st.kind.label(), st.name);
    let mut out = format!("  {}\n", s.bold(&format!("# {label} {verb}")));
    out += &format!("  {} resource \"{}\" \"{}\" {{\n", paint_sym(sym, &sym.to_string()), st.kind.label(), st.name);
    let width = fields.iter().filter(|f| f.value.is_some()).map(|f| f.path.len()).max().unwrap_or(0);
    for f in &fields {
        let mark = paint_sym(f.sym, &f.sym.to_string());
        match &f.value {
            Some(v) => out += &format!("      {mark} {:<width$} = {v}\n", f.path),
            None => out += &format!("      {mark} # {}\n", f.path),
        }
    }
    out += "    }\n";
    out
}

fn diag_box(color: &dyn Fn(&str) -> String, lines: &[String]) -> String {
    let mut out = color("╷");
    out.push('\n');
    for l in lines {
        out += &if l.is_empty() { format!("{}\n", color("│")) } else { format!("{} {l}\n", color("│")) };
    }
    out += &color("╵");
    out.push('\n');
    out
}

pub fn totals_line(t: Totals) -> String {
    format!("{} to add, {} to change, {} to destroy.", t.add, t.change, t.destroy)
}

/// The whole human plan. `priors` holds the console's current objects, used to show what a delete removes.
pub fn plan(plan: &Plan, priors: &Befores, s: Style) -> String {
    let t = totals(plan);
    let blocked = !plan.refusals.is_empty();
    let mut out = format!("Site {} (UniFi Network {})\n\n", plan.site, plan.version);

    if plan.steps.is_empty() && !blocked {
        out += &format!(
            "{} The console matches the declared state.\n\n{} {}\n",
            s.bold(&s.green("No changes.")),
            s.bold("Plan:"),
            totals_line(t)
        );
        out += &diagnostics(plan, s);
        return out;
    }

    if !plan.steps.is_empty() {
        let used = |op| plan.steps.iter().any(|st| st.op == op);
        out += "Resource actions are indicated with the following symbols:\n";
        if used(Op::Create) {
            out += &format!("  {} create\n", s.green("+"));
        }
        if used(Op::Update) {
            out += &format!("  {} update in-place\n", s.yellow("~"));
        }
        if used(Op::Delete) {
            out += &format!("  {} destroy\n", s.red("-"));
        }
        out += &if blocked {
            "\nThe guards below block this plan, so none of these actions will run:\n\n".to_string()
        } else {
            "\nudm-reconciler will perform the following actions:\n\n".to_string()
        };
        for st in &plan.steps {
            out += &block(st, priors, s);
            out.push('\n');
        }
    }
    let prefix = if blocked { "Plan blocked:" } else { "Plan:" };
    let suffix = if blocked { " (not applied until the errors below are resolved)" } else { "" };
    out += &format!("{} {}{suffix}\n", s.bold(prefix), totals_line(t));
    out += &diagnostics(plan, s);
    out
}

fn diagnostics(plan: &Plan, s: Style) -> String {
    let mut out = String::new();
    let yellow = |t: &str| s.yellow(t);
    let red = |t: &str| s.red(t);
    for w in &plan.warnings {
        out.push('\n');
        out += &diag_box(&yellow, &[s.bold(&s.yellow("Warning:")) + " " + w]);
    }
    for r in &plan.refusals {
        out.push('\n');
        out += &diag_box(
            &red,
            &[
                s.bold(&s.red("Error:")) + &format!(" Refused by guard {}", r.guard),
                String::new(),
                format!("  with {}", r.subject),
                String::new(),
                r.message.clone(),
            ],
        );
    }
    out
}

/// One line per completed action, printed once as the worker's journal advances.
pub fn progress_line(kind: Kind, name: &str, op: Op, s: Style) -> String {
    let what = match (kind, op) {
        (Kind::Ordering, _) => "Modification complete",
        (_, Op::Create) => "Creation complete",
        (_, Op::Update) => "Modification complete",
        (_, Op::Delete) => "Destruction complete",
    };
    format!("{}: {what}", s.bold(&format!("{}/{name}", kind.label())))
}

pub fn awaiting(t: Totals, remaining: u64, s: Style) -> String {
    format!(
        "{}\nRun `udm-reconciler confirm` from any session within {remaining} seconds to keep these changes; otherwise they are reverted.",
        s.bold(&s.yellow(&format!(
            "Applied, awaiting confirmation. {} added, {} changed, {} destroyed.",
            t.add, t.change, t.destroy
        )))
    )
}

pub fn complete(t: Totals, s: Style) -> String {
    s.bold(
        &s.green(&format!(
            "Apply complete! Resources: {} added, {} changed, {} destroyed.",
            t.add, t.change, t.destroy
        )),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::{Order, Refusal};
    use serde_json::json;

    fn step(kind: Kind, name: &str, op: Op, body: Option<Value>, changes: &[&str]) -> Step {
        Step {
            kind,
            name: name.into(),
            op,
            id: None,
            body,
            changes: changes.iter().map(|s| s.to_string()).collect(),
            order: None,
        }
    }

    fn sample() -> Plan {
        let mut order = step(Kind::Ordering, "iot->gateway", Op::Update, None, &["order a, b"]);
        order.order = Some(Order {
            from: "@zone:iot".into(),
            to: "@zone:gateway".into(),
            policies: vec!["a".into(), "b".into()],
        });
        Plan {
            version: "11.1.61".into(),
            site: "default".into(),
            steps: vec![
                step(
                    Kind::Network,
                    "iot",
                    Op::Create,
                    Some(
                        json!({"vlanId": 30, "zoneId": "@zone:iot", "ipv4Configuration": {"hostIpAddress": "192.168.30.1"}}),
                    ),
                    &["vlan 30"],
                ),
                step(
                    Kind::Network,
                    "lab",
                    Op::Update,
                    None,
                    &["ipv4Configuration.x: \"a\" -> \"b\"", "schedule: removed from the file -> unset"],
                ),
                order,
            ],
            ..Default::default()
        }
    }

    #[test]
    fn counts_every_step_once_with_a_reorder_as_a_change() {
        // Source: the captain's Network 11.1.61 run reported 0 updates beside a PolicyOrder step.
        assert_eq!(totals(&sample()), Totals { add: 1, change: 2, destroy: 0 });
    }

    #[test]
    fn plain_output_has_the_terraform_shape_and_no_escape_codes() {
        let text = plan(&sample(), &Befores::new(), Style::PLAIN);
        let want = "Site default (UniFi Network 11.1.61)

Resource actions are indicated with the following symbols:
  + create
  ~ update in-place

udm-reconciler will perform the following actions:

  # Network/iot will be created
  + resource \"Network\" \"iot\" {
      + ipv4Configuration.hostIpAddress = \"192.168.30.1\"
      + vlanId                          = 30
      + zoneId                          = \"iot\"
    }

  # Network/lab will be updated in-place
  ~ resource \"Network\" \"lab\" {
      ~ ipv4Configuration.x = \"a\" -> \"b\"
      ~ schedule            = (removed from the file) -> null
    }

  # PolicyOrder/iot->gateway will be updated in-place
  ~ resource \"PolicyOrder\" \"iot->gateway\" {
      ~ policies = [\"a\", \"b\"]
    }

Plan: 1 to add, 2 to change, 0 to destroy.
";
        assert_eq!(text, want);
    }

    #[test]
    fn color_marks_symbols_headings_and_totals() {
        let text = plan(&sample(), &Befores::new(), Style { color: true });
        assert!(text.contains("\x1b[1m# Network/iot will be created\x1b[0m"), "{text:?}");
        assert!(text.contains("\x1b[32m+\x1b[0m resource"), "{text:?}");
        assert!(text.contains("\x1b[33m~\x1b[0m resource"), "{text:?}");
        assert!(text.contains("\x1b[1mPlan:\x1b[0m 1 to add"), "{text:?}");
    }

    #[test]
    fn secrets_never_reach_the_output() {
        let mut p = Plan::default();
        p.steps.push(step(
            Kind::Wifi,
            "iot",
            Op::Create,
            Some(
                json!({"name": "IoT", "securityConfiguration": {"passphrase": "@secret:iot", "type": "WPA2_PERSONAL"}}),
            ),
            &[],
        ));
        p.steps.push(step(
            Kind::Wifi,
            "home",
            Op::Update,
            None,
            &["securityConfiguration.passphrase: changed (value not shown)"],
        ));
        let mut priors = Befores::new();
        p.steps.push(step(Kind::Wifi, "old", Op::Delete, None, &["delete WiFi broadcast"]));
        priors.insert(
            before_key(Kind::Wifi, "old"),
            json!({"id": "x", "name": "Old", "securityConfiguration": {"passphrase": "hunter2hunter2"}}),
        );
        let text = plan(&p, &priors, Style::PLAIN);
        assert!(!text.contains("hunter2") && !text.contains("@secret"), "{text}");
        assert!(text.contains("securityConfiguration.passphrase = (sensitive value)\n"), "{text}");
        assert!(text.contains("= \"Old\" -> null"), "{text}");
    }

    #[test]
    fn a_refused_plan_is_labelled_blocked_and_the_error_names_guard_subject_and_remedy() {
        let mut p = sample();
        p.refusals.push(Refusal {
            guard: "wifi-in-use".into(),
            subject: "WifiBroadcast/x".into(),
            message: "Move your device first.".into(),
        });
        p.warnings.push("careful".into());
        let text = plan(&p, &Befores::new(), Style::PLAIN);
        assert!(text.contains("none of these actions will run"), "{text}");
        assert!(!text.contains("will perform the following actions"), "{text}");
        assert!(text.contains("Plan blocked: 1 to add, 2 to change, 0 to destroy."), "{text}");
        assert!(text.contains("╷\n│ Error: Refused by guard wifi-in-use\n│\n│   with WifiBroadcast/x\n│\n│ Move your device first.\n╵\n"), "{text}");
        assert!(text.contains("│ Warning: careful"), "{text}");
    }

    #[test]
    fn no_changes_shows_zero_totals() {
        let p = Plan { version: "11.1.61".into(), site: "default".into(), ..Default::default() };
        let text = plan(&p, &Befores::new(), Style::PLAIN);
        assert!(
            text.contains(
                "No changes. The console matches the declared state.\n\nPlan: 0 to add, 0 to change, 0 to destroy.\n"
            ),
            "{text}"
        );
    }

    #[test]
    fn color_is_off_for_a_pipe_the_flag_and_nothing_else_is_forced() {
        assert!(!color_enabled(false, false));
        assert!(!color_enabled(true, true));
    }
}
