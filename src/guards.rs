//! Guards refuse steps that can lock the operator out or strand devices. They run inside plan,
//! so a refused step is shown in the plan and never reaches the console.

use crate::config::*;
use crate::live::{s, Live};
use crate::plan::{Env, Kind, Op, Plan, Refusal, Step};
use crate::util::{ipv4_to_u32, Subnet};

fn refuse(plan: &mut Plan, guard: &str, subject: impl Into<String>, message: impl Into<String>) {
    plan.refusals.push(Refusal { guard: guard.into(), subject: subject.into(), message: message.into() });
}

fn subject(st: &Step) -> String {
    format!("{}/{}", st.kind.label(), st.name)
}

/// Where a network will sit once the plan is applied.
struct FinalNet {
    name: String,
    zone: String,
    subnet: Option<Subnet>,
}

fn final_networks(cfg: &Config, live: &Live) -> Vec<FinalNet> {
    let mut out: Vec<FinalNet> = vec![];
    for n in &live.networks {
        let name = s(n, "name").to_string();
        if cfg.networks.iter().any(|d| d.name == name) {
            continue;
        }
        out.push(FinalNet { zone: live.zone_name(s(n, "zoneId")).to_lowercase(), subnet: Live::subnet_of(n), name });
    }
    for d in cfg.networks.iter().filter(|d| d.spec.ensure == Ensure::Present) {
        out.push(FinalNet {
            name: d.name.clone(),
            zone: d.spec.zone.to_lowercase(),
            subnet: Subnet::parse(&d.spec.gateway),
        });
    }
    out
}

pub fn run(cfg: &Config, live: &Live, env: &Env, plan: &mut Plan) {
    let finals = final_networks(cfg, live);
    let operator = env.operator_ip.as_deref().and_then(ipv4_to_u32);
    let operator_net =
        operator.and_then(|ip| finals.iter().find(|n| n.subnet.map(|s| s.contains(ip)).unwrap_or(false)));
    if env.operator_ip.is_some() && operator_net.is_none() {
        plan.warnings.push(
            "your SSH address is on no known network, so the lockout guard checks only the declared adminNetworks"
                .into(),
        );
    }
    for name in &cfg.console.admin_networks {
        if !finals.iter().any(|n| &n.name == name) {
            refuse(
                plan,
                "lockout",
                "Console/adminNetworks",
                format!("adminNetworks names {name:?}, which is no network on the console or in the file once applied, so nothing would be protected"),
            );
        }
    }
    let mut protected: Vec<String> = cfg.console.admin_networks.clone();
    if let Some(n) = operator_net {
        protected.push(n.name.clone());
    }

    let steps = plan.steps.clone();
    for st in &steps {
        match st.kind {
            Kind::Network => network_guards(live, &protected, &finals, st, plan),
            Kind::Zone => zone_guards(cfg, live, st, plan),
            Kind::Wifi => wifi_guards(cfg, live, st, operator, plan),
            _ => {}
        }
    }
    lockout(cfg, &finals, &protected, plan);
}

fn network_guards(live: &Live, protected: &[String], finals: &[FinalNet], st: &Step, plan: &mut Plan) {
    let subj = subject(st);
    let existing = live.network_by_name(&st.name);
    if let Some(e) = existing {
        if e["default"].as_bool() == Some(true) {
            refuse(plan, "default-network", &subj, "this is the default network; the reconciler never changes it");
        } else if s(e, "management") != "GATEWAY" {
            refuse(plan, "default-network", &subj, "only gateway-managed networks can be changed");
        }
        if protected.contains(&st.name) && st.op != Op::Create {
            refuse(
                plan,
                "lockout",
                &subj,
                "this network carries your administration access; change it in the UniFi app",
            );
        }
        if st.op == Op::Delete {
            let n = live.clients_in(e).len();
            if n > 0 {
                refuse(plan, "clients-present", &subj, format!("{n} client(s) are connected; move them first"));
            }
        }
    }
    if st.op != Op::Delete {
        if let Some(body) = &st.body {
            let vlan = body["vlanId"].as_u64().unwrap_or(0);
            for o in &live.networks {
                if s(o, "name") != st.name && o["vlanId"].as_u64() == Some(vlan) {
                    refuse(plan, "overlap", &subj, format!("vlan {vlan} is already used by network {}", s(o, "name")));
                }
            }
            let mine = Subnet::parse(&format!(
                "{}/{}",
                body["ipv4Configuration"]["hostIpAddress"].as_str().unwrap_or(""),
                body["ipv4Configuration"]["prefixLength"].as_u64().unwrap_or(0)
            ));
            if let Some(mine) = mine {
                for o in finals.iter().filter(|o| o.name != st.name) {
                    if o.subnet.map(|x| x.overlaps(&mine)).unwrap_or(false) {
                        refuse(plan, "overlap", &subj, format!("subnet {} overlaps network {}", mine.cidr(), o.name));
                    }
                }
            }
        }
    }
}

fn zone_guards(cfg: &Config, live: &Live, st: &Step, plan: &mut Plan) {
    if st.op != Op::Delete {
        return;
    }
    let subj = subject(st);
    let Some(z) = live.zone_by_name(&st.name) else { return };
    if crate::live::is_system(z) || is_system_zone(&st.name) {
        refuse(plan, "system-zone", &subj, "system zones can gain or lose networks but never be deleted");
        return;
    }
    let remaining = z["networkIds"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter(|id| {
            let id = id.as_str().unwrap_or("");
            let name = live.networks.iter().find(|n| s(n, "id") == id).map(|n| s(n, "name")).unwrap_or("");
            !cfg.networks.iter().any(|d| {
                d.name == name && (d.spec.ensure == Ensure::Absent || !d.spec.zone.eq_ignore_ascii_case(&st.name))
            })
        })
        .count();
    if remaining > 0 {
        refuse(plan, "zone-in-use", &subj, format!("{remaining} network(s) still belong to this zone"));
    }
}

fn wifi_guards(cfg: &Config, live: &Live, st: &Step, operator: Option<u32>, plan: &mut Plan) {
    let Some(ssid) = cfg.wifi.iter().find(|w| w.name == st.name).map(|w| w.spec.ssid.as_str()) else { return };
    let Some(e) = live.wifi_by_name(ssid) else { return };
    let moves = st.op == Op::Delete
        || st.changes.iter().any(|c| c.starts_with("network.networkId") || c.starts_with("enabled: true"))
        || st.changes.iter().any(|c| c.starts_with("references network"));
    if !moves {
        return;
    }
    let Some(ip) = operator else { return };
    let current = match e["network"]["type"].as_str() {
        Some("SPECIFIC") => {
            live.networks.iter().find(|n| s(n, "id") == e["network"]["networkId"].as_str().unwrap_or(""))
        }
        _ => live.networks.iter().find(|n| n["default"].as_bool() == Some(true)),
    };
    let on_it = current.and_then(Live::subnet_of).map(|sub| sub.contains(ip)).unwrap_or(false);
    let wireless = live
        .clients
        .iter()
        .any(|c| c["ipAddress"].as_str().and_then(ipv4_to_u32) == Some(ip) && c["type"].as_str() == Some("WIRELESS"));
    if on_it && wireless {
        refuse(
            plan,
            "wifi-in-use",
            subject(st),
            "your own device is connected through this WiFi name; move your device first, then apply",
        );
    }
}

/// True when the rule can match a packet in one of the `wanted` connection states; no states listed means all.
fn matches_state(states: &[String], wanted: &[&str]) -> bool {
    states.is_empty() || states.iter().any(|c| wanted.contains(&c.as_str()))
}

/// Refuses a rule that would block the console's web UI or SSH from a network the operator administers
/// from: new connections to it, the packets that follow them, or the console's replies back.
fn lockout(cfg: &Config, finals: &[FinalNet], protected: &[String], plan: &mut Plan) {
    for p in cfg.policies.iter().filter(|p| p.spec.ensure == Ensure::Present && p.spec.enabled) {
        let s = &p.spec;
        if s.action == Action::Allow || !matches!(s.protocol, Protocol::All | Protocol::Tcp | Protocol::TcpUdp) {
            continue;
        }
        let has_ssh_or_web = |ports: &[u16]| ports.is_empty() || ports.iter().any(|p| *p == 22 || *p == 443);
        // Only INVALID or RELATED packets never carry an SSH or web session.
        let inbound = s.to.zone.eq_ignore_ascii_case("gateway")
            && has_ssh_or_web(&s.to.ports)
            && matches_state(&s.connection_states, &["NEW", "ESTABLISHED"]);
        let replies = s.from.zone.eq_ignore_ascii_case("gateway")
            && has_ssh_or_web(&s.from.ports)
            && matches_state(&s.connection_states, &["ESTABLISHED"]);
        for n in finals.iter().filter(|n| protected.contains(&n.name)) {
            let on = |e: &Endpoint| {
                e.zone.eq_ignore_ascii_case(&n.zone) && (e.networks.is_empty() || e.networks.contains(&n.name))
            };
            let what = if inbound && on(&s.from) {
                "would block the console's SSH or web UI (22/443) from"
            } else if replies && on(&s.to) {
                "would drop the console's SSH and web UI replies (22/443) to"
            } else {
                continue;
            };
            refuse(
                plan,
                "lockout",
                format!("FirewallPolicy/{}", p.name),
                format!("{what} network {}, which you administer from", n.name),
            );
        }
    }
}
