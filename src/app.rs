//! Commands: validate, plan, apply, confirm, rollback, inventory, and the detached apply worker.

use crate::api::{Api, CurlTransport};
use crate::config::{self, Config, Ensure, DEFAULT_API_URL};
use crate::exec::{before_key, Befores, Journal, Runner};
use crate::live::{is_system, s, Live};
use crate::plan::{self, applied_secret_path, live_ids, secret_path, Env, Kind, Op, Plan};
use crate::render::{self, Style};
use crate::store::{Dirs, LockGuard, DEFAULT_DIR, FINAL_STATES};
use crate::util::{now_unix, read_secret, write_private};
use serde_json::{json, Value};
use std::io::{BufRead, IsTerminal, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

pub const EXIT_OK: i32 = 0;
pub const EXIT_ERROR: i32 = 1;
pub const EXIT_DRIFT: i32 = 2;
pub const EXIT_REFUSED: i32 = 3;
pub const EXIT_CONFIG: i32 = 4;
pub const EXIT_USAGE: i32 = 64;

pub const USAGE: &str =
    "udm-reconciler: declare VLANs, WiFi and firewall rules in YAML and apply them on a UniFi OS console

usage: udm-reconciler <command> [options]

commands:
  validate            check the YAML offline
  plan                show what would change (read-only)
  apply               apply the plan, then wait for `confirm` or revert
  confirm [run]       keep the applied changes
  rollback [run]      undo a run from its before-images
  inventory           list networks, WiFi, zones, policies and clients

options:
  -f, --file PATH         YAML resources (default: ./udm.yaml)
  --data-dir PATH         program data directory (default: /data/udm-reconciler)
  -o, --output FORMAT     human (default) or json
  --yes                   skip the confirmation prompt of apply and rollback
  --no-color              plain output; also set by NO_COLOR, TERM=dumb or a pipe
  --confirm-within TIME   how long apply waits for confirm: 300, 90s or 5m (default 5m)
  --force                 rollback even if objects changed since the run

exit codes: 0 nothing pending, 1 error, 2 changes pending, 3 refused by a guard, 4 invalid config, 64 usage
";

#[derive(Debug, Default)]
pub struct Opts {
    pub command: String,
    pub positional: Option<String>,
    pub file: Option<String>,
    pub data_dir: Option<String>,
    pub json: bool,
    pub yes: bool,
    pub no_color: bool,
    pub force: bool,
    pub confirm_within: Option<u64>,
    pub poll_ms: Option<u64>,
    pub retry_ms: Option<u64>,
    pub run: Option<String>,
}

pub struct Fail {
    pub code: i32,
    pub msg: String,
}

fn fail<T>(code: i32, msg: impl Into<String>) -> Result<T, Fail> {
    Err(Fail { code, msg: msg.into() })
}

pub fn parse_duration(s: &str) -> Option<u64> {
    let (num, mult) = if let Some(n) = s.strip_suffix('m') {
        (n, 60)
    } else if let Some(n) = s.strip_suffix('s') {
        (n, 1)
    } else {
        (s, 1)
    };
    num.parse::<u64>().ok().filter(|v| *v > 0).map(|v| v * mult)
}

pub fn parse_args(args: &[String]) -> Result<Opts, String> {
    let mut o = Opts::default();
    let mut it = args.iter();
    o.command = it.next().cloned().ok_or("missing command")?;
    while let Some(a) = it.next() {
        let mut val = |name: &str| it.next().cloned().ok_or(format!("{name} needs a value"));
        match a.as_str() {
            "-f" | "--file" => o.file = Some(val("--file")?),
            "--data-dir" => o.data_dir = Some(val("--data-dir")?),
            "-o" | "--output" => match val("--output")?.as_str() {
                "json" => o.json = true,
                "human" => o.json = false,
                other => return Err(format!("unknown output format {other:?}")),
            },
            "--yes" | "-y" => o.yes = true,
            "--no-color" => o.no_color = true,
            "--force" => o.force = true,
            "--confirm-within" => {
                let v = val("--confirm-within")?;
                o.confirm_within = Some(parse_duration(&v).ok_or(format!("bad duration {v:?}"))?);
            }
            "--poll-ms" => o.poll_ms = val("--poll-ms")?.parse().ok(),
            "--retry-ms" => o.retry_ms = val("--retry-ms")?.parse().ok(),
            "--run" => o.run = Some(val("--run")?),
            other if other.starts_with('-') => return Err(format!("unknown option {other}")),
            other => {
                if o.positional.is_some() {
                    return Err(format!("unexpected argument {other}"));
                }
                o.positional = Some(other.to_string());
            }
        }
    }
    Ok(o)
}

pub fn main_with(args: Vec<String>) -> i32 {
    if args.is_empty() || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
        print!("{USAGE}");
        return if args.is_empty() { EXIT_USAGE } else { EXIT_OK };
    }
    if args[0] == "--version" || args[0] == "version" {
        println!("udm-reconciler {}", env!("CARGO_PKG_VERSION"));
        return EXIT_OK;
    }
    let o = match parse_args(&args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("error: {e}\n\n{USAGE}");
            return EXIT_USAGE;
        }
    };
    let r = match o.command.as_str() {
        "validate" => cmd_validate(&o),
        "plan" => cmd_plan(&o),
        "apply" => cmd_apply(&o),
        "apply-worker" => cmd_worker(&o),
        "confirm" => cmd_confirm(&o),
        "rollback" => cmd_rollback(&o),
        "inventory" => cmd_inventory(&o),
        other => {
            eprintln!("error: unknown command {other:?}\n\n{USAGE}");
            return EXIT_USAGE;
        }
    };
    match r {
        Ok(code) => code,
        Err(f) => {
            if !f.msg.is_empty() {
                eprintln!("{}", f.msg);
            }
            f.code
        }
    }
}

fn dirs(o: &Opts) -> Dirs {
    Dirs::new(o.data_dir.clone().or_else(|| std::env::var("UDM_RECONCILER_DIR").ok()).unwrap_or(DEFAULT_DIR.into()))
}

fn load_config(o: &Opts) -> Result<Config, Fail> {
    let path = o.file.clone().unwrap_or_else(|| "udm.yaml".into());
    let text = std::fs::read_to_string(&path)
        .map_err(|e| Fail { code: EXIT_CONFIG, msg: format!("cannot read {path}: {e}") })?;
    config::load(&text).map_err(|errs| Fail {
        code: EXIT_CONFIG,
        msg: errs.iter().map(|e| format!("invalid: {e}")).collect::<Vec<_>>().join("\n"),
    })
}

fn operator_ip() -> Option<String> {
    std::env::var("SSH_CONNECTION").ok().and_then(|v| v.split_whitespace().next().map(String::from))
}

fn transport(cfg: &Config, d: &Dirs) -> Result<CurlTransport, Fail> {
    let key = cfg.console.api_key_file.clone().map(PathBuf::from).unwrap_or_else(|| d.api_key());
    CurlTransport::new(cfg.console.api_url.as_deref().unwrap_or(DEFAULT_API_URL), &key, d.state().join("tmp"))
        .map_err(|e| Fail { code: EXIT_CONFIG, msg: e })
}

fn env(d: &Dirs) -> Env {
    Env { data_dir: d.root.clone(), operator_ip: operator_ip() }
}

fn runtime<T>(r: Result<T, String>) -> Result<T, Fail> {
    r.map_err(|msg| Fail { code: EXIT_ERROR, msg })
}

fn cmd_validate(o: &Opts) -> Result<i32, Fail> {
    let cfg = load_config(o)?;
    let msg = format!(
        "valid: {} network(s), {} WiFi broadcast(s), {} zone(s), {} policy(ies)",
        cfg.networks.len(),
        cfg.wifi.len(),
        cfg.zones.len(),
        cfg.policies.len()
    );
    if o.json {
        println!(
            "{}",
            json!({"valid": true, "networks": cfg.networks.len(), "wifi": cfg.wifi.len(),
            "zones": cfg.zones.len(), "policies": cfg.policies.len()})
        );
    } else {
        println!("{msg}");
    }
    Ok(EXIT_OK)
}

fn plan_now(cfg: &Config, d: &Dirs, t: &CurlTransport) -> Result<(Live, Plan), Fail> {
    let live = runtime(Live::read(t, &cfg.console.site))?;
    let api = Api { t, site: live.site_id.clone() };
    let plan = runtime(plan::build(cfg, &live, &api, &env(d)))?.map_err(|m| Fail { code: EXIT_CONFIG, msg: m })?;
    Ok((live, plan))
}

fn plan_exit(p: &Plan) -> i32 {
    if !p.refusals.is_empty() {
        EXIT_REFUSED
    } else if !p.steps.is_empty() {
        EXIT_DRIFT
    } else {
        EXIT_OK
    }
}

fn out_style(o: &Opts) -> Style {
    let no_color = std::env::var("NO_COLOR").ok();
    let term = std::env::var("TERM").ok();
    Style {
        color: render::color_enabled(std::io::stdout().is_terminal(), o.no_color, no_color.as_deref(), term.as_deref()),
    }
}

fn print_plan(p: &Plan, cfg: &Config, live: &Live, o: &Opts) {
    if o.json {
        println!("{}", serde_json::to_string_pretty(p).unwrap_or_default());
    } else {
        let names =
            live_ids(live).into_iter().filter_map(|(k, id)| Some((id, k.split_once(':')?.1.to_string()))).collect();
        let ctx = render::Context { cfg, priors: &befores_for(p, live), names: &names };
        print!("{}", render::plan(p, &ctx, out_style(o)));
    }
}

fn warn_interrupted(d: &Dirs) {
    for id in d.interrupted_runs() {
        eprintln!("warning: run {id} stopped before it finished (for example the console restarted), so objects may be half-applied; run `udm-reconciler rollback {id}`");
    }
}

fn cmd_plan(o: &Opts) -> Result<i32, Fail> {
    let cfg = load_config(o)?;
    let d = dirs(o);
    warn_interrupted(&d);
    let t = transport(&cfg, &d)?;
    let (live, plan) = plan_now(&cfg, &d, &t)?;
    print_plan(&plan, &cfg, &live, o);
    Ok(plan_exit(&plan))
}

/// Asks at a terminal and accepts only `yes`. A non-terminal stdin never approves, so a script cannot
/// apply or roll back by accident.
fn ask(prompt: &str) -> bool {
    if !std::io::stdin().is_terminal() {
        return false;
    }
    print!("{prompt}");
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line).is_ok() && line.trim() == "yes"
}

fn confirm_prompt(question: &str) -> bool {
    ask(&format!("{question} Type yes to continue: "))
}

fn apply_prompt() -> bool {
    ask("\nDo you want to perform these actions?\n  Only 'yes' will be accepted to approve.\n\n  Enter a value: ")
}

fn befores_for(plan: &Plan, live: &Live) -> Befores {
    let mut b = Befores::new();
    for st in plan.steps.iter().filter(|s| s.op != Op::Create) {
        let found = match st.kind {
            Kind::Network => live.network_by_name(&st.name).cloned(),
            Kind::Zone => live.zone_by_name(&st.name).cloned(),
            Kind::Policy => live.policy_by_name(&st.name).cloned(),
            Kind::Wifi => st.id.as_ref().and_then(|id| live.wifi.iter().find(|w| s(w, "id") == id).cloned()),
            Kind::Ordering => None,
        };
        if let Some(v) = found {
            b.insert(before_key(st.kind, &st.name), v);
        }
    }
    b
}

fn cmd_apply(o: &Opts) -> Result<i32, Fail> {
    let cfg = load_config(o)?;
    let d = dirs(o);
    let t = transport(&cfg, &d)?;
    warn_interrupted(&d);
    let (first_live, plan) = plan_now(&cfg, &d, &t)?;
    print_plan(&plan, &cfg, &first_live, o);
    let style = out_style(o);
    if !plan.refusals.is_empty() {
        eprintln!("apply refused: nothing was changed.");
        return Ok(EXIT_REFUSED);
    }
    if plan.steps.is_empty() {
        if !o.json {
            println!("\n{}", render::complete(render::totals(&plan), style));
        }
        return Ok(EXIT_OK);
    }
    if !o.yes && !apply_prompt() {
        eprintln!("not applied: pass --yes or answer yes at a terminal.");
        return Ok(EXIT_USAGE);
    }
    // Plan again after the prompt: what runs is exactly what was just decided on.
    let (live, again) = plan_now(&cfg, &d, &t)?;
    if plan::digest(&again) != plan::digest(&plan) {
        return fail(EXIT_ERROR, "the console changed while you were deciding; run apply again");
    }
    let id = runtime(d.new_run().map_err(|e| e.to_string()))?;
    if let Some(held) = d.lock_holder() {
        return fail(EXIT_ERROR, format!("run {held} is still in progress; confirm it or wait for its revert first"));
    }
    let window = o.confirm_within.unwrap_or(300);
    let io = |r: std::io::Result<()>| runtime(r.map_err(|e| e.to_string()));
    io(d.write_json(&id, "plan.json", &again))?;
    io(d.write_json(&id, "before.json", &befores_for(&again, &live)))?;
    io(d.write_json(&id, "journal.json", &Journal::default()))?;
    d.set_status(&id, "planned", "waiting for the worker", None);

    let exe = std::env::current_exe().map_err(|e| Fail { code: EXIT_ERROR, msg: e.to_string() })?;
    let out = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(d.run(&id).join("worker.out"))
        .map_err(|e| Fail { code: EXIT_ERROR, msg: e.to_string() })?;
    let cfg_path = std::fs::canonicalize(o.file.clone().unwrap_or("udm.yaml".into()))
        .map_err(|e| Fail { code: EXIT_ERROR, msg: e.to_string() })?;
    let mut cmd = Command::new(exe);
    cmd.args(["apply-worker", "--run", &id, "-f"])
        .arg(cfg_path)
        .arg("--data-dir")
        .arg(&d.root)
        .args(["--confirm-within", &window.to_string()]);
    for (flag, v) in [("--poll-ms", o.poll_ms), ("--retry-ms", o.retry_ms)] {
        if let Some(v) = v {
            cmd.args([flag, &v.to_string()]);
        }
    }
    cmd.stdin(Stdio::null()).stdout(out.try_clone().unwrap()).stderr(out);
    // SAFETY: setsid and signal are async-signal-safe and run between fork and exec. A new session
    // with SIGHUP ignored keeps the worker alive when the SSH session that started it closes.
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            libc::signal(libc::SIGHUP, libc::SIG_IGN);
            Ok(())
        });
    }
    let mut child =
        cmd.spawn().map_err(|e| Fail { code: EXIT_ERROR, msg: format!("cannot start the apply worker: {e}") })?;
    if !o.json {
        println!("run {id}: applying in the background; it survives this SSH session closing.");
    }

    let mut last = String::new();
    let mut shown = 0usize;
    let mut applied = false;
    loop {
        std::thread::sleep(Duration::from_millis(150));
        // Waiting on the child also reaps it, so a dead worker is never mistaken for a running one.
        let exited = child.try_wait().ok().flatten();
        let status = d.status(&id);
        if let Some(st) = &status {
            // Every step has landed once the worker waits for confirmation or has been confirmed.
            applied |= st.state == "awaiting-confirm" || st.state == "confirmed";
            if !o.json {
                // The status is read before the journal, so a journal read after "applied" is complete.
                shown = print_progress(&d, &id, shown, applied, style);
            }
            if st.state != last {
                last = st.state.clone();
                if !o.json {
                    match st.state.as_str() {
                        "applying" => {}
                        "awaiting-confirm" => {
                            let left = st.deadline_unix.map(|dl| dl.saturating_sub(now_unix())).unwrap_or(window);
                            println!("\n{}", render::awaiting(render::totals(&again), left, style));
                        }
                        "confirmed" => println!("\n{}", render::complete(render::totals(&again), style)),
                        _ => println!("{}: {}", st.state, st.message),
                    }
                }
            }
            if FINAL_STATES.contains(&st.state.as_str()) {
                if o.json {
                    println!("{}", json!({"run": id, "state": st.state, "message": st.message}));
                }
                return Ok(if st.state == "confirmed" { EXIT_OK } else { EXIT_ERROR });
            }
        }
        if let Some(code) = exited {
            let state = status.map(|s| s.state).unwrap_or_default();
            let out = std::fs::read_to_string(d.run(&id).join("worker.out")).unwrap_or_default();
            let out = out.trim();
            if state == "planned" {
                d.set_status(&id, "aborted", "the worker exited before it started", None);
                return fail(EXIT_ERROR, format!("the worker for run {id} exited before it started ({code}): {out}"));
            }
            return fail(
                EXIT_ERROR,
                format!(
                    "the worker for run {id} stopped unexpectedly in state {state}; run `udm-reconciler rollback {id}`"
                ),
            );
        }
    }
}

/// Prints a line for each action that has finished since the last call and returns how many have.
/// The worker journals a write before it sends it, so an update, delete or reorder is finished only
/// once the next entry exists or the run is applied; a create is finished once it carries its id.
/// Reading the journal never touches the worker: an unreadable file is skipped until the next poll.
fn print_progress(d: &Dirs, id: &str, shown: usize, applied: bool, style: Style) -> usize {
    let Ok(journal) = d.read_json::<Journal>(id, "journal.json") else { return shown };
    let n = journal.entries.len();
    let done = match journal.entries.last() {
        Some(last) if !applied && !(last.op == Op::Create && last.id.is_some()) => n - 1,
        _ => n,
    };
    for e in journal.entries.iter().take(done).skip(shown) {
        println!("{}", render::progress_line(e.kind, &e.name, e.op, style));
    }
    shown.max(done)
}

fn new_runner<'a>(
    api: &'a Api<'a>,
    ids: crate::diff::Ids,
    befores: Befores,
    known_passwords: std::collections::BTreeMap<String, String>,
    o: &Opts,
) -> Runner<'a> {
    // About three minutes of retries, enough to ride out the Network app restarting.
    Runner {
        api,
        ids,
        befores,
        known_passwords,
        remap: Default::default(),
        retries: 12,
        retry_wait: Duration::from_millis(o.retry_ms.unwrap_or(15_000)),
    }
}

fn cmd_worker(o: &Opts) -> Result<i32, Fail> {
    let id = o.run.clone().ok_or(Fail { code: EXIT_USAGE, msg: "--run needed".into() })?;
    let cfg = load_config(o)?;
    let d = dirs(o);
    let t = transport(&cfg, &d)?;
    let poll = Duration::from_millis(o.poll_ms.unwrap_or(1000));
    let window = o.confirm_within.unwrap_or(300);
    // Held until this process ends, however it ends, and let go just before the final status is
    // written: whoever sees that status may start the next run at once, and this process lingers a moment.
    let mut lock = match d.try_lock(&id) {
        Ok(l) => Some(l),
        Err(e) => {
            d.set_status(&id, "aborted", &e, None);
            return Ok(EXIT_ERROR);
        }
    };
    let abort = |msg: &str, lock: &mut Option<LockGuard>| -> Result<i32, Fail> {
        lock.take();
        d.set_status(&id, "aborted", msg, None);
        Ok(EXIT_ERROR)
    };
    d.set_status(&id, "applying", "starting", None);
    let approved: Plan = runtime(d.read_json(&id, "plan.json"))?;
    let befores: Befores = runtime(d.read_json(&id, "before.json"))?;
    let (live, now) = match plan_now(&cfg, &d, &t) {
        Ok(x) => x,
        Err(f) => return abort(&format!("could not re-read the console: {}", f.msg), &mut lock),
    };
    if plan::digest(&now) != plan::digest(&approved) {
        return abort("the console changed after the plan was approved; nothing was written", &mut lock);
    }
    let api = Api { t: &t, site: live.site_id.clone() };
    let mut ids = live_ids(&live);
    for w in cfg.wifi.iter().filter(|w| w.spec.ensure == Ensure::Present) {
        let file = crate::desired::password_file(w);
        match read_secret(&secret_path(&d.root, &file)) {
            Ok(pw) => {
                ids.insert(format!("secret:{file}"), pw);
            }
            Err(e) => return abort(&e, &mut lock),
        }
    }
    let mut known = std::collections::BTreeMap::new();
    for w in &cfg.wifi {
        if let Ok(pw) = read_secret(&applied_secret_path(&d.root, &w.name)) {
            known.insert(w.name.clone(), pw);
        }
    }
    let mut runner = new_runner(&api, ids, befores, known, o);
    let mut journal = Journal::default();
    d.set_status(&id, "applying", &format!("{} step(s)", approved.steps.len()), None);
    let result = runner.execute(&approved, &mut journal, |j| {
        let _ = d.write_json(&id, "journal.json", j);
    });
    if let Err(e) = result {
        d.log(&id, &format!("apply failed: {e}"));
        return revert_and_finish(
            &d,
            &id,
            &mut runner,
            &journal,
            &cfg,
            &approved,
            &format!("apply failed: {e}"),
            &t,
            &mut lock,
        );
    }
    let after = touched_details(&api, &journal);
    let _ = d.write_json(&id, "after.json", &after);
    let deadline = now_unix() + window;
    d.set_status(&id, "awaiting-confirm", &format!("applied {} step(s)", journal.entries.len()), Some(deadline));
    let confirm_file = d.run(&id).join("confirm");
    loop {
        if confirm_file.exists() {
            for w in cfg.wifi.iter().filter(|w| w.spec.ensure == Ensure::Present) {
                if approved.steps.iter().any(|st| st.kind == Kind::Wifi && st.name == w.name && st.op != Op::Delete) {
                    let file = crate::desired::password_file(w);
                    if let Some(pw) = runner.ids.get(&format!("secret:{file}")) {
                        let _ = write_private(&applied_secret_path(&d.root, &w.name), pw.as_bytes());
                    }
                }
            }
            lock.take();
            d.set_status(&id, "confirmed", "changes kept", None);
            return Ok(EXIT_OK);
        }
        if now_unix() >= deadline {
            return revert_and_finish(
                &d,
                &id,
                &mut runner,
                &journal,
                &cfg,
                &approved,
                "not confirmed in time",
                &t,
                &mut lock,
            );
        }
        std::thread::sleep(poll);
    }
}

/// Differences between what a run left on the console (`after.json`) and what the console holds now.
fn drift_since(api: &Api, journal: &Journal, after: &Value) -> Vec<String> {
    let mut drift = vec![];
    for e in journal.entries.iter().filter(|e| e.kind != Kind::Ordering && e.op != Op::Delete) {
        let (Some(want), Some(eid)) = (after.get(format!("{}:{}", e.kind.label(), e.name)), &e.id) else { continue };
        match api.get(&format!("{}/{eid}", e.kind.path())) {
            Ok(now) => {
                let mut dd = vec![];
                crate::diff::subset_diff("", want, &now, &mut dd);
                if !dd.is_empty() {
                    drift.push(format!("{}/{} changed since the run: {}", e.kind.label(), e.name, dd.join("; ")));
                }
            }
            Err(_) => drift.push(format!("{}/{} no longer exists", e.kind.label(), e.name)),
        }
    }
    drift
}

/// After a rollback the console holds each restored WiFi password, so the applied-password state
/// must say the same: the old password where the before-image has it, nothing where it is unknown.
fn reset_applied_passwords(d: &Dirs, journal: &Journal) {
    for e in journal.entries.iter().filter(|e| e.kind == Kind::Wifi) {
        let path = applied_secret_path(&d.root, &e.name);
        let old = e.restore.as_ref().and_then(|b| b["securityConfiguration"]["passphrase"].as_str());
        match (e.op, old) {
            (Op::Create, _) | (_, None) => {
                let _ = std::fs::remove_file(&path);
            }
            (_, Some(pw)) => {
                let _ = write_private(&path, pw.as_bytes());
            }
        }
    }
}

fn touched_details(api: &Api, journal: &Journal) -> Value {
    let mut out = serde_json::Map::new();
    for e in &journal.entries {
        if let (Some(id), true) = (&e.id, e.op != Op::Delete && e.kind != Kind::Ordering) {
            if let Ok(mut v) = api.get(&format!("{}/{id}", e.kind.path())) {
                if let Some(sec) = v.get_mut("securityConfiguration").and_then(|x| x.as_object_mut()) {
                    sec.remove("passphrase");
                }
                out.insert(format!("{}:{}", e.kind.label(), e.name), v);
            }
        }
    }
    Value::Object(out)
}

#[allow(clippy::too_many_arguments)]
fn revert_and_finish(
    d: &Dirs,
    id: &str,
    runner: &mut Runner,
    journal: &Journal,
    cfg: &Config,
    approved: &Plan,
    why: &str,
    t: &CurlTransport,
    lock: &mut Option<LockGuard>,
) -> Result<i32, Fail> {
    d.set_status(id, "reverting", why, None);
    let after: Value = d.read_json(id, "after.json").unwrap_or(Value::Null);
    let drift = drift_since(runner.api, journal, &after);
    for l in &drift {
        d.log(id, &format!("overwritten by the revert: {l}"));
    }
    let why = &if drift.is_empty() {
        why.to_string()
    } else {
        format!("{why}; the revert overwrote changes made meanwhile: {}", drift.join("; "))
    };
    let mut problems = runner.revert(journal, &mut |l| d.log(id, l));
    problems.extend(runner.verify_reverted(journal));
    let converged = match plan_now(cfg, d, t) {
        Ok((_, again)) => plan::digest(&again) == plan::digest(approved),
        Err(_) => false,
    };
    lock.take();
    if problems.is_empty() {
        let tail = if converged {
            "a new plan matches the pre-apply plan"
        } else {
            "the console differs from the pre-apply plan; run `plan` to review"
        };
        d.set_status(id, "reverted", &format!("{why}; every write undone; {tail}"), None);
    } else {
        d.set_status(id, "revert-incomplete", &format!("{why}; {}", problems.join("; ")), None);
    }
    Ok(EXIT_ERROR)
}

fn cmd_confirm(o: &Opts) -> Result<i32, Fail> {
    let d = dirs(o);
    let id = match &o.positional {
        Some(id) => id.clone(),
        None => d
            .latest_run_in(&["awaiting-confirm"])
            .ok_or(Fail { code: EXIT_ERROR, msg: "no run is waiting for confirmation".into() })?,
    };
    let st = d.status(&id).ok_or(Fail { code: EXIT_ERROR, msg: format!("no such run {id}") })?;
    if st.state != "awaiting-confirm" {
        return fail(EXIT_ERROR, format!("run {id} is {}, not waiting for confirmation", st.state));
    }
    runtime(write_private(&d.run(&id).join("confirm"), b"confirmed").map_err(|e| e.to_string()))?;
    for _ in 0..200 {
        std::thread::sleep(Duration::from_millis(100));
        if let Some(st) = d.status(&id) {
            if st.state == "confirmed" {
                println!("run {id} confirmed; the changes are kept.");
                return Ok(EXIT_OK);
            }
            if st.state != "awaiting-confirm" {
                return fail(EXIT_ERROR, format!("run {id} ended as {}: {}", st.state, st.message));
            }
        }
    }
    fail(EXIT_ERROR, format!("run {id} did not acknowledge the confirmation"))
}

fn cmd_rollback(o: &Opts) -> Result<i32, Fail> {
    let cfg = load_config(o)?;
    let d = dirs(o);
    let id = match &o.positional {
        Some(id) => id.clone(),
        None => d
            .latest_run_in(&["confirmed"])
            .ok_or(Fail { code: EXIT_CONFIG, msg: "no confirmed run to roll back".into() })?,
    };
    // Held from before the first read through the prompt: an apply confirmed meanwhile must not be overwritten.
    let _lock = runtime(d.try_lock(&format!("rollback-{id}")))?;
    let Some(st) = d.status(&id) else { return fail(EXIT_CONFIG, format!("no such run {id}")) };
    let stopped = d.interrupted_runs().contains(&id);
    if !stopped && !["confirmed", "revert-incomplete", "aborted"].contains(&st.state.as_str()) {
        return fail(
            EXIT_CONFIG,
            format!(
                "run {id} is {}; only a confirmed, interrupted or incompletely reverted run can be rolled back",
                st.state
            ),
        );
    }
    let journal: Journal = runtime(d.read_json(&id, "journal.json"))?;
    let after: Value = d.read_json(&id, "after.json").unwrap_or(Value::Null);
    let t = transport(&cfg, &d)?;
    let live = runtime(Live::read(&t, &cfg.console.site))?;
    let api = Api { t: &t, site: live.site_id.clone() };
    let drift = drift_since(&api, &journal, &after);
    if !drift.is_empty() && !o.force {
        for l in &drift {
            eprintln!("{l}");
        }
        eprintln!("rollback refused: the console no longer matches what this run left. Use --force to restore the before-images anyway.");
        return Ok(EXIT_REFUSED);
    }
    println!("rollback of run {id}: {} write(s) to undo", journal.entries.len());
    if !o.yes && !confirm_prompt("Roll back?") {
        eprintln!("not rolled back: pass --yes or answer yes at a terminal.");
        return Ok(EXIT_USAGE);
    }
    let mut runner = new_runner(&api, live_ids(&live), Befores::new(), Default::default(), o);
    d.log(&id, "rollback requested");
    let mut problems = runner.revert(&journal, &mut |l| {
        println!("{l}");
        d.log(&id, l)
    });
    problems.extend(runner.verify_reverted(&journal));
    if problems.is_empty() {
        reset_applied_passwords(&d, &journal);
        d.set_status(&id, "rolled-back", "restored from before-images", None);
        println!("run {id} rolled back.");
        Ok(EXIT_OK)
    } else {
        d.set_status(&id, "revert-incomplete", &problems.join("; "), None);
        fail(EXIT_ERROR, format!("rollback incomplete: {}", problems.join("; ")))
    }
}

fn cmd_inventory(o: &Opts) -> Result<i32, Fail> {
    let cfg =
        if o.file.is_some() || std::path::Path::new("udm.yaml").exists() { load_config(o)? } else { Config::default() };
    let d = dirs(o);
    let t = transport(&cfg, &d)?;
    let live = runtime(Live::read(&t, &cfg.console.site))?;
    let mark = |system: bool, declared: bool| {
        if declared {
            "declared"
        } else if system {
            "system"
        } else {
            "unmanaged"
        }
    };
    let mut networks = vec![];
    for n in &live.networks {
        let name = s(n, "name");
        let clients = live.clients_in(n);
        networks.push(json!({
            "name": name, "vlanId": n["vlanId"], "subnet": Live::subnet_of(n).map(|x| x.cidr()),
            "zone": live.zone_name(s(n, "zoneId")), "clients": clients.len(),
            "mark": mark(n["default"].as_bool() == Some(true) || is_system(n), cfg.networks.iter().any(|c| c.name == name)),
        }));
    }
    let wifi: Vec<Value> = live
        .wifi
        .iter()
        .map(|w| {
            let name = s(w, "name");
            let net = w["network"]["networkId"]
                .as_str()
                .and_then(|id| live.networks.iter().find(|n| s(n, "id") == id))
                .map(|n| s(n, "name").to_string());
            json!({"ssid": name, "network": net, "enabled": w["enabled"],
            "mark": mark(is_system(w), cfg.wifi.iter().any(|c| c.spec.ssid == name))})
        })
        .collect();
    let zones: Vec<Value> = live
        .zones
        .iter()
        .map(|z| {
            json!({"name": s(z, "name"), "networks": z["networkIds"].as_array().map(|a| a.len()).unwrap_or(0),
            "mark": mark(is_system(z), cfg.zones.iter().any(|c| c.name.eq_ignore_ascii_case(s(z, "name"))))})
        })
        .collect();
    let policies: Vec<Value> = live
        .policies
        .iter()
        .map(|p| {
            let name = s(p, "name");
            json!({"name": name, "from": live.policy_zone(p, "source"), "to": live.policy_zone(p, "destination"),
            "action": p["action"]["type"], "mark": mark(is_system(p), cfg.policies.iter().any(|c| c.name == name))})
        })
        .collect();
    if o.json {
        println!("{}", serde_json::to_string_pretty(&json!({"version": live.version, "networks": networks, "wifi": wifi, "zones": zones, "policies": policies})).unwrap_or_default());
    } else {
        println!("UniFi Network {}", live.version);
        let cell = |v: &Value, k: &str| v[k].as_str().map(String::from).unwrap_or_else(|| v[k].to_string());
        println!("\nNetworks");
        for n in &networks {
            println!(
                "  {:<10} {:<18} vlan {:<5} {:<18} zone {:<10} {} client(s)",
                cell(n, "mark"),
                cell(n, "name"),
                cell(n, "vlanId"),
                cell(n, "subnet"),
                cell(n, "zone"),
                n["clients"]
            );
        }
        println!("\nWiFi");
        for w in &wifi {
            println!("  {:<10} {:<24} network {}", cell(w, "mark"), cell(w, "ssid"), cell(w, "network"));
        }
        println!("\nZones");
        for z in &zones {
            println!("  {:<10} {:<18} {} network(s)", cell(z, "mark"), cell(z, "name"), z["networks"]);
        }
        println!("\nPolicies");
        for p in &policies {
            println!(
                "  {:<10} {:<28} {} -> {} ({})",
                cell(p, "mark"),
                cell(p, "name"),
                cell(p, "from"),
                cell(p, "to"),
                cell(p, "action")
            );
        }
    }
    Ok(EXIT_OK)
}
