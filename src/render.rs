//! Human-readable plan and apply output in the shape of `terraform plan` and `terraform apply`.
//!
//! Only presentation lives here: it reads a `Plan` and never changes it, so the JSON output, the
//! guards' `Step.changes` strings and the plan digest stay as they are.

use crate::config::Config;
use crate::exec::{before_key, Befores};
use crate::plan::{writable, Kind, Op, Plan, Step};
use serde_json::Value;
use std::collections::BTreeMap;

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

/// Color is for a person at a terminal. A pipe, a non-empty `NO_COLOR` (no-color.org), `TERM=dumb`
/// and `--no-color` keep the symbols and spacing but drop the escape codes. The environment is passed in
/// so each case can be tested without touching the process.
pub fn color_enabled(is_terminal: bool, no_color_flag: bool, no_color_env: Option<&str>, term: Option<&str>) -> bool {
    is_terminal && !no_color_flag && no_color_env.unwrap_or("").is_empty() && term != Some("dumb")
}

/// What a plan is drawn from beyond the plan itself.
pub struct Context<'a> {
    pub cfg: &'a Config,
    /// The console's current objects, for what a delete removes.
    pub priors: &'a Befores,
    /// Console id to object name, so an id in a value reads as the name it stands for.
    pub names: &'a BTreeMap<String, String>,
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

/// One value on one line. Console ids show the name they stand for; secrets never show.
fn inline(v: &Value, names: &BTreeMap<String, String>) -> String {
    match v {
        Value::String(s) if names.contains_key(s) => serde_json::to_string(&names[s]).unwrap_or_default(),
        Value::Array(a) => format!("[{}]", a.iter().map(|x| inline(x, names)).collect::<Vec<_>>().join(", ")),
        Value::Object(o) => {
            let parts: Vec<String> = o
                .iter()
                .map(|(k, x)| {
                    format!("{k} = {}", if is_sensitive_key(k) { SENSITIVE.to_string() } else { inline(x, names) })
                })
                .collect();
            format!("{{{}}}", parts.join(", "))
        }
        other => other.to_string(),
    }
}

/// Swaps each known console id inside already-formatted `old -> new` text for its name.
fn name_ids(text: &str, names: &BTreeMap<String, String>) -> String {
    names.iter().fold(text.to_string(), |acc, (id, name)| {
        acc.replace(&format!("\"{id}\""), &serde_json::to_string(name).unwrap_or_default())
    })
}

/// Objects become dotted paths; lists and scalars stay on one line.
fn flatten(prefix: &str, v: &Value, names: &BTreeMap<String, String>, out: &mut Vec<(String, String)>) {
    match v {
        Value::Object(o) if !o.is_empty() => {
            for (k, x) in o {
                let p = if prefix.is_empty() { k.clone() } else { format!("{prefix}.{k}") };
                if is_sensitive_key(k) {
                    out.push((p, SENSITIVE.into()));
                } else {
                    flatten(&p, x, names, out);
                }
            }
        }
        Value::Null => {}
        other => out.push((prefix.to_string(), inline(other, names))),
    }
}

/// A line of a block: its symbol, an attribute path with an optional value, or free text.
struct Field {
    sym: char,
    path: String,
    value: Option<String>,
}

/// A new object shows what its YAML document declares, under the names the YAML uses.
fn create_fields(st: &Step, ctx: &Context) -> Vec<Field> {
    let cfg = ctx.cfg;
    let declared = match st.kind {
        Kind::Zone => cfg.zones.iter().find(|n| n.name == st.name).map(|n| &n.declared),
        Kind::Network => cfg.networks.iter().find(|n| n.name == st.name).map(|n| &n.declared),
        Kind::Wifi => cfg.wifi.iter().find(|n| n.name == st.name).map(|n| &n.declared),
        Kind::Policy => cfg.policies.iter().find(|n| n.name == st.name).map(|n| &n.declared),
        Kind::Ordering => None,
    };
    let mut flat = vec![];
    if let Some(Value::Object(spec)) = declared {
        for (k, v) in spec.iter().filter(|(k, _)| k.as_str() != "ensure") {
            flatten(k, v, ctx.names, &mut flat);
        }
    }
    flat.into_iter().map(|(path, v)| Field { sym: '+', path, value: Some(v) }).collect()
}

fn update_fields(st: &Step, ctx: &Context) -> Vec<Field> {
    if let Some(order) = &st.order {
        let list = inline(&serde_json::json!(order.policies), ctx.names);
        return vec![Field { sym: '~', path: "policies".into(), value: Some(list) }];
    }
    st.changes
        .iter()
        .map(|line| {
            let Some((path, rest)) = line.split_once(": ") else {
                return Field { sym: '~', path: line.clone(), value: None };
            };
            let rest = name_ids(rest, ctx.names);
            if is_sensitive_key(path) {
                return Field { sym: '~', path: path.into(), value: Some(SENSITIVE.into()) };
            }
            if let Some(new) = rest.strip_prefix("unset -> ") {
                return Field { sym: '+', path: path.into(), value: Some(new.into()) };
            }
            if rest == "removed from the file -> unset" {
                return Field { sym: '~', path: path.into(), value: Some("(removed from the file) -> null".into()) };
            }
            Field { sym: '~', path: path.into(), value: Some(rest) }
        })
        .collect()
}

fn delete_fields(st: &Step, ctx: &Context) -> Vec<Field> {
    let Some(prior) = ctx.priors.get(&before_key(st.kind, &st.name)) else { return vec![] };
    let mut flat = vec![];
    flatten("", &writable(prior), ctx.names, &mut flat);
    flat.into_iter().map(|(path, v)| Field { sym: '-', path, value: Some(format!("{v} -> null")) }).collect()
}

fn block(st: &Step, ctx: &Context, s: Style) -> String {
    let (verb, sym, fields) = match st.op {
        Op::Create => ("will be created", '+', create_fields(st, ctx)),
        Op::Update => ("will be updated in-place", '~', update_fields(st, ctx)),
        Op::Delete => ("will be destroyed", '-', delete_fields(st, ctx)),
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

/// The whole human plan.
pub fn plan(plan: &Plan, ctx: &Context, s: Style) -> String {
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
            out += &block(st, ctx, s);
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

    const YAML: &str = "apiVersion: udm-reconciler/v1alpha1
kind: FirewallZone
metadata: {name: iot}
spec: {}
---
apiVersion: udm-reconciler/v1alpha1
kind: FirewallZone
metadata: {name: lab}
spec: {}
---
apiVersion: udm-reconciler/v1alpha1
kind: Network
metadata: {name: iot}
spec:
  vlanId: 30
  gateway: 192.168.30.1/24
  dhcp: {start: 192.168.30.6, stop: 192.168.30.254}
  zone: iot
---
apiVersion: udm-reconciler/v1alpha1
kind: WifiBroadcast
metadata: {name: iot}
spec:
  ssid: ExampleIoT
  network: iot
  security: wpa2
---
apiVersion: udm-reconciler/v1alpha1
kind: FirewallPolicy
metadata: {name: iot-to-lab}
spec:
  from: {zone: iot}
  to: {zone: lab, ports: [53, 123]}
  action: block
  protocol: tcp_udp
  ensure: present
";

    fn cfg() -> Config {
        crate::config::load(YAML).expect("test config is valid")
    }

    fn render(p: &Plan, priors: &Befores, names: &BTreeMap<String, String>, s: Style) -> String {
        plan(p, &Context { cfg: &cfg(), priors, names }, s)
    }

    fn step(kind: Kind, name: &str, op: Op, changes: &[&str]) -> Step {
        Step {
            kind,
            name: name.into(),
            op,
            id: None,
            body: None,
            changes: changes.iter().map(|s| s.to_string()).collect(),
            order: None,
        }
    }

    fn sample() -> Plan {
        let mut order = step(Kind::Ordering, "iot->lab", Op::Update, &["order a, b"]);
        order.order =
            Some(Order { from: "@zone:iot".into(), to: "@zone:lab".into(), policies: vec!["a".into(), "b".into()] });
        Plan {
            version: "11.1.61".into(),
            site: "default".into(),
            steps: vec![
                step(Kind::Network, "iot", Op::Create, &["vlan 30"]),
                step(
                    Kind::Network,
                    "lab",
                    Op::Update,
                    &[
                        "ipv4Configuration.x: \"a\" -> \"b\"",
                        "schedule: removed from the file -> unset",
                        "network.networkId: unset -> \"id-iot\"",
                    ],
                ),
                order,
            ],
            ..Default::default()
        }
    }

    fn names() -> BTreeMap<String, String> {
        BTreeMap::from([("id-iot".to_string(), "iot".to_string())])
    }

    #[test]
    fn a_reorder_counts_as_a_change_beside_the_creates() {
        assert_eq!(totals(&sample()), Totals { add: 1, change: 2, destroy: 0 });
    }

    #[test]
    fn plain_output_has_the_terraform_shape_with_yaml_paths_and_names() {
        let text = render(&sample(), &Befores::new(), &names(), Style::PLAIN);
        let want = "Site default (UniFi Network 11.1.61)

Resource actions are indicated with the following symbols:
  + create
  ~ update in-place

udm-reconciler will perform the following actions:

  # Network/iot will be created
  + resource \"Network\" \"iot\" {
      + dhcp.start = \"192.168.30.6\"
      + dhcp.stop  = \"192.168.30.254\"
      + gateway    = \"192.168.30.1/24\"
      + vlanId     = 30
      + zone       = \"iot\"
    }

  # Network/lab will be updated in-place
  ~ resource \"Network\" \"lab\" {
      ~ ipv4Configuration.x = \"a\" -> \"b\"
      ~ schedule            = (removed from the file) -> null
      + network.networkId   = \"iot\"
    }

  # PolicyOrder/iot->lab will be updated in-place
  ~ resource \"PolicyOrder\" \"iot->lab\" {
      ~ policies = [\"a\", \"b\"]
    }

Plan: 1 to add, 2 to change, 0 to destroy.
";
        assert_eq!(text, want);
    }

    #[test]
    fn a_new_policy_lists_only_declared_fields_and_never_the_ensure_flag() {
        let p = Plan { steps: vec![step(Kind::Policy, "iot-to-lab", Op::Create, &[])], ..Default::default() };
        let text = render(&p, &Befores::new(), &BTreeMap::new(), Style::PLAIN);
        let fields = "      + action    = \"block\"
      + from.zone = \"iot\"
      + protocol  = \"tcp_udp\"
      + to.ports  = [53, 123]
      + to.zone   = \"lab\"
";
        assert!(text.contains(fields), "{text}");
        assert!(!text.contains("ensure"), "{text}");
    }

    #[test]
    fn color_marks_symbols_headings_and_totals() {
        let text = render(&sample(), &Befores::new(), &names(), Style { color: true });
        assert!(text.contains("\x1b[1m# Network/iot will be created\x1b[0m"), "{text:?}");
        assert!(text.contains("\x1b[32m+\x1b[0m resource"), "{text:?}");
        assert!(text.contains("\x1b[33m~\x1b[0m resource"), "{text:?}");
        assert!(text.contains("\x1b[1mPlan:\x1b[0m 1 to add"), "{text:?}");
    }

    #[test]
    fn secrets_never_reach_the_output() {
        let mut p = Plan::default();
        p.steps.push(step(Kind::Wifi, "iot", Op::Create, &[]));
        p.steps.push(step(
            Kind::Wifi,
            "home",
            Op::Update,
            &["securityConfiguration.passphrase: changed (value not shown)"],
        ));
        p.steps.push(step(Kind::Wifi, "old", Op::Delete, &["delete WiFi broadcast"]));
        let mut priors = Befores::new();
        priors.insert(
            before_key(Kind::Wifi, "old"),
            json!({"id": "x", "name": "Old", "securityConfiguration": {"passphrase": "hunter2hunter2"}}),
        );
        let text = render(&p, &priors, &BTreeMap::new(), Style::PLAIN);
        assert!(!text.contains("hunter2"), "{text}");
        assert!(text.contains("securityConfiguration.passphrase = (sensitive value)\n"), "{text}");
        assert!(text.contains("- securityConfiguration.passphrase = (sensitive value) -> null"), "{text}");
        assert!(text.contains("= \"Old\" -> null"), "{text}");
    }

    #[test]
    fn a_destroy_lists_what_it_removes_with_names_for_ids() {
        let mut p = Plan::default();
        p.steps.push(step(Kind::Network, "old", Op::Delete, &["delete network"]));
        let mut priors = Befores::new();
        priors.insert(
            before_key(Kind::Network, "old"),
            json!({"id": "n-1", "name": "old", "vlanId": 50, "zoneId": "id-iot"}),
        );
        let text = render(&p, &priors, &names(), Style::PLAIN);
        assert!(text.contains("  # Network/old will be destroyed\n  - resource \"Network\" \"old\" {"), "{text}");
        assert!(text.contains("- vlanId = 50 -> null\n"), "{text}");
        assert!(text.contains("- zoneId = \"iot\" -> null\n"), "{text}");
        assert!(
            text.contains("  - destroy\n") && text.contains("Plan: 0 to add, 0 to change, 1 to destroy."),
            "{text}"
        );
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
        let text = render(&p, &Befores::new(), &names(), Style::PLAIN);
        assert!(text.contains("none of these actions will run"), "{text}");
        assert!(!text.contains("will perform the following actions"), "{text}");
        assert!(text.contains("Plan blocked: 1 to add, 2 to change, 0 to destroy."), "{text}");
        assert!(
            text.contains(
                "╷\n│ Error: Refused by guard wifi-in-use\n│\n│   with WifiBroadcast/x\n│\n│ Move your device first.\n╵\n"
            ),
            "{text}"
        );
        assert!(text.contains("│ Warning: careful"), "{text}");
    }

    #[test]
    fn no_changes_shows_zero_totals() {
        let p = Plan { version: "11.1.61".into(), site: "default".into(), ..Default::default() };
        let text = render(&p, &Befores::new(), &names(), Style::PLAIN);
        assert!(
            text.contains(
                "No changes. The console matches the declared state.\n\nPlan: 0 to add, 0 to change, 0 to destroy.\n"
            ),
            "{text}"
        );
    }

    #[test]
    fn color_needs_a_terminal_and_none_of_the_opt_outs() {
        assert!(color_enabled(true, false, None, Some("xterm-256color")));
        assert!(!color_enabled(false, false, None, Some("xterm")), "a pipe");
        assert!(!color_enabled(true, true, None, Some("xterm")), "--no-color");
        assert!(!color_enabled(true, false, Some("1"), Some("xterm")), "NO_COLOR set");
        assert!(color_enabled(true, false, Some(""), Some("xterm")), "an empty NO_COLOR does not count");
        assert!(!color_enabled(true, false, None, Some("dumb")), "TERM=dumb");
    }
}
