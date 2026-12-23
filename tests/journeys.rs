//! Journeys through the built binary against the in-process stand-in of the UniFi Network API.
//! They guard the commands, the lockout and overlap guards, before-images, the detached apply with
//! confirm-or-revert, and that secrets live only in root-only files.

mod support;
use serde_json::{json, Value};
use support::*;

/// Plan blocks align their `=` columns, so assertions compare with runs of spaces collapsed.
fn squash(text: &str) -> String {
    text.split(' ').filter(|w| !w.is_empty()).collect::<Vec<_>>().join(" ")
}

fn pre_apply_snapshot(h: &Harness) -> Value {
    h.standin.snapshot()
}

// ---- validate -------------------------------------------------------------------------------

#[test]
fn validate_accepts_the_example_and_rejects_each_broken_file() {
    let h = Harness::new("validate");
    let ok = h.run(&["validate"]);
    assert_eq!(ok.code(), 0, "{}", ok.all());
    assert!(ok.out().contains("3 network(s)"), "{}", ok.out());

    let cases: [(&str, &str, &str); 7] = [
        ("vlanId: 30", "vlanId: 4001", "vlanId 4001 must be between 2 and 4000"),
        ("vlanId: 40", "vlanId: 30", "vlanId 30 is also used by Network/iot"),
        ("gateway: 192.168.30.1/24", "gateway: 192.168.30.1/33", "gateway \"192.168.30.1/33\" must look like"),
        ("gateway: 192.168.40.1/24", "gateway: 192.168.30.9/24", "overlaps Network/iot"),
        (
            "kind: FirewallZone\nmetadata: {name: lab}",
            "kind: Firewall\nmetadata: {name: lab}",
            "unknown kind \"Firewall\"",
        ),
        ("  ssid: ExampleIoT", "  ssid: CHANGE-ME-iot", "still a placeholder"),
        (
            "  network: iot\n  security: wpa2",
            "  network: iot\n  password: hunter2hunter2\n  security: wpa2",
            "must not appear in YAML",
        ),
    ];
    for (from, to, expect) in cases {
        h.set_config(|t| t.replacen(from, to, 1));
        let r = h.run(&["validate"]);
        assert_eq!(r.code(), 4, "{expect}: {}", r.all());
        assert!(r.all().contains(expect), "wanted {expect:?} in {}", r.all());
        h.set_config(|_| example_yaml().replace("https://127.0.0.1/proxy/network/integration", &h.standin.url()));
    }
    let phase2 =
        h.run(&["validate", "-f", &format!("{}/examples/three-vlans-phase2.yaml", env!("CARGO_MANIFEST_DIR"))]);
    assert_eq!(phase2.code(), 0, "{}", phase2.all());
    let bad = h.run(&["validate", "--bogus"]);
    assert_eq!(bad.code(), 64, "{}", bad.all());
}

// ---- plan -----------------------------------------------------------------------------------

#[test]
fn plan_is_read_only_and_converges_after_apply() {
    let h = Harness::new("plan");
    let p = h.run(&["plan"]);
    assert_eq!(p.code(), 2, "{}", p.all());
    assert!(p.out().contains("Plan: 23 to add, 1 to change, 0 to destroy."), "{}", p.out());
    assert!(h.standin.writes().is_empty(), "plan wrote: {:?}", h.standin.writes());

    let a = h.apply_and_confirm();
    assert_eq!(a.code(), 0, "{}", a.all());
    let again = h.run(&["plan"]);
    assert_eq!(again.code(), 0, "{}", again.all());

    // Objects the YAML does not name stay as they were.
    h.standin.with(|s| {
        let default = s.networks.iter().find(|n| n["name"] == "Default").unwrap();
        assert_eq!(default["vlanId"], 1);
        assert_eq!(default["zoneId"], "00000000-0000-4000-8000-000000000001");
        assert!(s.wifi.iter().any(|w| w["name"] == "HomeWifi" && w["network"]["type"] == "NATIVE"));
        assert_eq!(s.networks.len(), 4);
    });
}

#[test]
fn plan_stops_on_a_console_older_than_10_1() {
    let mut st = standin::seed("10.0.162");
    st.version = "10.0.162".into();
    let h = Harness::with("old", st);
    let p = h.run(&["plan"]);
    assert_eq!(p.code(), 1, "{}", p.all());
    assert!(p.err().contains("older than 10.1"), "{}", p.err());
}

#[test]
fn plan_with_a_wrong_api_key_is_an_error_not_a_change() {
    let h = Harness::new("badkey");
    write_secret(&h.data.join("api-key"), "wrong-key-value");
    let p = h.run(&["plan"]);
    assert_eq!(p.code(), 1, "{}", p.all());
    assert!(p.err().contains("401"), "{}", p.err());
}

// ---- guards ---------------------------------------------------------------------------------

fn refused(h: &Harness, guard: &str) {
    let p = h.run(&["plan"]);
    assert_eq!(p.code(), 3, "{}", p.all());
    assert!(p.out().contains(&format!("Refused by guard {guard}")), "wanted {guard}: {}", p.out());
    let a = h.run(&["apply", "--yes"]);
    assert_eq!(a.code(), 3, "{}", a.all());
    assert!(h.standin.writes().is_empty(), "apply wrote despite a refusal: {:?}", h.standin.writes());
    assert!(h.runs().is_empty(), "a refused apply must not start a run");
}

fn append(h: &Harness, doc: &str) {
    h.set_config(|t| format!("{t}\n---\n{doc}"));
}

#[test]
fn guard_refuses_any_change_to_the_default_network() {
    let h = Harness::new("g-default");
    append(&h, "apiVersion: udm-reconciler/v1alpha1\nkind: Network\nmetadata: {name: Default}\nspec:\n  vlanId: 2\n  gateway: 10.9.9.1/24\n  zone: trusted\n");
    refused(&h, "default-network");
}

#[test]
fn guard_refuses_a_rule_that_cuts_the_operator_off_but_not_a_near_miss() {
    let h = Harness::new("g-lockout");
    // The operator's SSH address 192.168.1.20 sits on the Default network, in the Internal zone.
    let rule = |ports: &str| {
        format!("apiVersion: udm-reconciler/v1alpha1\nkind: FirewallPolicy\nmetadata: {{name: cut-off}}\nspec:\n  from: {{zone: internal}}\n  to: {{zone: gateway, ports: {ports}}}\n  protocol: tcp\n  action: block\n")
    };
    append(&h, &rule("[443]"));
    refused(&h, "lockout");

    let h2 = Harness::new("g-lockout-near");
    append(&h2, &rule("[8080]"));
    let p = h2.run(&["plan"]);
    assert_eq!(p.code(), 2, "a block on another port must not be refused: {}", p.out());
}

#[test]
fn guard_refuses_blocking_a_declared_admin_network() {
    let h = Harness::new("g-admin");
    h.set_config(|t| t.replacen("  site: default", "  site: default\n  adminNetworks: [trusted]", 1));
    append(&h, "apiVersion: udm-reconciler/v1alpha1\nkind: FirewallPolicy\nmetadata: {name: cut-off}\nspec:\n  from: {zone: trusted}\n  to: {zone: gateway}\n  action: reject\n");
    refused(&h, "lockout");
}

#[test]
fn guard_refuses_deleting_a_network_with_clients_but_not_an_empty_one() {
    let h = Harness::new("g-clients");
    h.add_network("iot", 30, "192.168.30.1", 24, "Internal");
    h.add_client("camera", "192.168.30.55", "WIRED");
    h.set_config(|t| t.replacen("  zone: iot\n  mdnsForwarding: true", "  zone: iot\n  ensure: absent", 1));
    let p = h.run(&["plan"]);
    assert_eq!(p.code(), 3, "{}", p.out());
    assert!(p.out().contains("Refused by guard clients-present") && p.out().contains("1 client(s)"), "{}", p.out());

    let h2 = Harness::new("g-clients-empty");
    h2.add_network("iot", 30, "192.168.30.1", 24, "Internal");
    h2.set_config(|t| t.replacen("  zone: iot\n  mdnsForwarding: true", "  zone: iot\n  ensure: absent", 1));
    let p2 = h2.run(&["plan"]);
    assert!(!p2.out().contains("clients-present"), "{}", p2.out());
}

#[test]
fn guard_refuses_moving_the_wifi_name_the_operators_device_uses() {
    let h = Harness::new("g-wifi");
    // HomeWifi is on the Default network where the operator's wireless laptop sits.
    append(&h, "apiVersion: udm-reconciler/v1alpha1\nkind: WifiBroadcast\nmetadata: {name: home}\nspec:\n  ssid: HomeWifi\n  network: iot\n  security: wpa2\n  passwordFile: iot\n");
    refused(&h, "wifi-in-use");

    let h2 = Harness::new("g-wifi-wired");
    h2.standin.with(|s| s.clients.retain(|c| c["id"] != "00000000-0000-4000-8000-000000000400"));
    h2.add_client("operator-laptop", "192.168.1.20", "WIRED");
    append(&h2, "apiVersion: udm-reconciler/v1alpha1\nkind: WifiBroadcast\nmetadata: {name: home}\nspec:\n  ssid: HomeWifi\n  network: iot\n  security: wpa2\n  passwordFile: iot\n");
    let p = h2.run(&["plan"]);
    assert_eq!(p.code(), 2, "a wired operator does not use the WiFi: {}", p.out());
}

#[test]
fn guard_refuses_a_vlan_or_subnet_another_network_already_holds() {
    let h = Harness::new("g-overlap-vlan");
    h.add_network("legacy", 30, "10.30.0.1", 24, "Internal");
    refused(&h, "overlap");

    let h2 = Harness::new("g-overlap-subnet");
    h2.add_network("legacy", 77, "192.168.40.1", 24, "Internal");
    refused(&h2, "overlap");
}

#[test]
fn guard_refuses_deleting_a_zone_that_still_has_networks() {
    let h = Harness::new("g-zone");
    h.standin.with(|s| s.zones.push(json!({"id": "00000000-0000-4000-8000-000000000777", "name": "legacy", "metadata": {"origin": "USER_DEFINED"}, "networkIds": []})));
    h.add_network("old-net", 55, "10.55.0.1", 24, "legacy");
    append(
        &h,
        "apiVersion: udm-reconciler/v1alpha1\nkind: FirewallZone\nmetadata: {name: legacy}\nspec: {ensure: absent}\n",
    );
    let p = h.run(&["plan"]);
    assert_eq!(p.code(), 3, "{}", p.out());
    assert!(p.out().contains("Refused by guard zone-in-use"), "{}", p.out());
}

// ---- apply, confirm, revert --------------------------------------------------------------

#[test]
fn apply_writes_before_images_and_private_run_files_then_confirm_keeps_the_result() {
    let h = Harness::new("apply");
    assert_eq!(h.apply_and_confirm().code(), 0);
    // A second apply updates objects, so it has before-images to keep.
    h.set_config(|t| t.replacen("start: 192.168.40.6", "start: 192.168.40.50", 1));
    let before = h.standin.with(|s| s.networks.iter().find(|n| n["name"] == "lab").unwrap().clone());
    let a = h.apply_and_confirm();
    assert_eq!(a.code(), 0, "{}", a.all());
    let run = h.runs().last().unwrap().clone();
    assert_eq!(h.status(&run)["state"], "confirmed");
    let dir = h.data.join("runs").join(&run);
    let b: Value = serde_json::from_str(&std::fs::read_to_string(dir.join("before.json")).unwrap()).unwrap();
    assert_eq!(b["Network:lab"], before, "before-image is the pre-apply object");
    let plan: Value = serde_json::from_str(&std::fs::read_to_string(dir.join("plan.json")).unwrap()).unwrap();
    assert_eq!(plan["steps"].as_array().unwrap().len(), 1);
    for f in ["plan.json", "before.json", "after.json", "journal.json", "log", "status.json", "worker.out"] {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(dir.join(f)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{f} must be owner-only");
    }
    let now = h.standin.with(|s| {
        s.networks.iter().find(|n| n["name"] == "lab").unwrap()["ipv4Configuration"]["dhcpConfiguration"]
            ["ipAddressRange"]["start"]
            .clone()
    });
    assert_eq!(now, "192.168.40.50");
}

#[test]
fn an_unconfirmed_apply_reverts_every_write_after_the_window() {
    let h = Harness::new("timeout");
    assert_eq!(h.apply_and_confirm().code(), 0);
    h.set_config(|t| t.replacen("start: 192.168.40.6", "start: 192.168.40.50", 1));
    let baseline = pre_apply_snapshot(&h);
    let a = h.run(&["apply", "--yes", "--confirm-within", "2", "--poll-ms", "50"]);
    assert_eq!(a.code(), 1, "{}", a.all());
    let run = h.runs().last().unwrap().clone();
    let st = h.status(&run);
    assert_eq!(st["state"], "reverted", "{st}");
    assert!(st["message"].as_str().unwrap().contains("not confirmed in time"), "{st}");
    assert_eq!(h.standin.snapshot(), baseline, "the console must equal its pre-apply state");
    assert_eq!(h.run(&["plan"]).code(), 2, "the drift is pending again after the revert");
}

#[test]
fn an_unconfirmed_first_apply_deletes_everything_it_created() {
    let h = Harness::new("timeout-create");
    let baseline = pre_apply_snapshot(&h);
    let a = h.run(&["apply", "--yes", "--confirm-within", "2", "--poll-ms", "50"]);
    assert_eq!(a.code(), 1, "{}", a.all());
    assert_eq!(h.standin.snapshot(), baseline);
    assert!(h.standin.writes().iter().any(|(m, _)| m == "DELETE"), "creates are undone with deletes");
}

#[test]
fn a_failing_write_midway_reverts_what_already_landed() {
    let h = Harness::new("midway");
    let baseline = pre_apply_snapshot(&h);
    h.standin.with(|s| s.fail_write = Some(9));
    let a = h.run(&["apply", "--yes", "--confirm-within", "30", "--poll-ms", "50"]);
    assert_eq!(a.code(), 1, "{}", a.all());
    let run = h.runs().last().unwrap().clone();
    let st = h.status(&run);
    assert_eq!(st["state"], "reverted", "{st}");
    assert!(
        st["message"].as_str().unwrap().contains("injected failure") || a.all().contains("injected failure"),
        "{st}"
    );
    assert_eq!(h.standin.snapshot(), baseline);
}

#[test]
fn a_second_apply_is_refused_while_one_awaits_confirmation() {
    let h = Harness::new("lock");
    std::thread::scope(|sc| {
        let t = sc.spawn(|| h.run(&["apply", "--yes", "--confirm-within", "30", "--poll-ms", "50"]));
        h.wait_state("awaiting-confirm", 15);
        h.set_config(|t| t.replacen("start: 192.168.40.6", "start: 192.168.40.50", 1));
        let second = h.run(&["apply", "--yes"]);
        assert_eq!(second.code(), 1, "{}", second.all());
        assert!(second.err().contains("still in progress"), "{}", second.all());
        assert_eq!(h.run(&["confirm"]).code(), 0);
        assert_eq!(t.join().unwrap().code(), 0);
    });
}

#[test]
fn apply_without_yes_and_without_a_terminal_changes_nothing() {
    let h = Harness::new("noyes");
    let a = h.run(&["apply"]);
    assert_eq!(a.code(), 64, "{}", a.all());
    assert!(h.standin.writes().is_empty());
}

// ---- detached from the SSH session ---------------------------------------------------------

fn spawn_detached_apply(h: &Harness, window: &str) -> std::process::Child {
    use std::os::unix::process::CommandExt;
    let mut c = h.cmd(&["apply", "--yes", "--confirm-within", window, "--poll-ms", "50"]);
    // SAFETY: setsid runs between fork and exec, giving the launcher its own session like an SSH login.
    unsafe {
        c.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    c.stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).spawn().unwrap()
}

#[test]
fn the_apply_worker_outlives_its_ssh_session_and_still_accepts_confirm() {
    let h = Harness::new("hup-confirm");
    let mut launcher = spawn_detached_apply(&h, "30");
    let run = h.wait_state("awaiting-confirm", 15);
    let worker = h.status(&run)["worker_pid"].as_u64().unwrap() as i32;
    assert_ne!(worker as u32, launcher.id());
    // The SSH session closes: hang up, then kill, the launcher's whole session.
    unsafe {
        libc::kill(-(launcher.id() as i32), libc::SIGHUP);
        libc::kill(-(launcher.id() as i32), libc::SIGKILL);
    }
    launcher.wait().unwrap();
    assert_eq!(unsafe { libc::kill(worker, 0) }, 0, "the worker must still be running");
    let c = h.run(&["confirm"]);
    assert_eq!(c.code(), 0, "{}", c.all());
    assert_eq!(h.status(&run)["state"], "confirmed");
}

#[test]
fn the_apply_worker_still_reverts_after_its_ssh_session_closes() {
    let h = Harness::new("hup-revert");
    let baseline = pre_apply_snapshot(&h);
    let mut launcher = spawn_detached_apply(&h, "3");
    let run = h.wait_state("awaiting-confirm", 15);
    unsafe {
        libc::kill(-(launcher.id() as i32), libc::SIGKILL);
    }
    launcher.wait().unwrap();
    h.wait_state("reverted", 15);
    assert_eq!(h.status(&run)["state"], "reverted");
    assert_eq!(h.standin.snapshot(), baseline);
}

// ---- secrets --------------------------------------------------------------------------------

#[test]
fn secret_files_must_be_owner_only_and_never_appear_in_output_or_run_files() {
    use std::os::unix::fs::PermissionsExt;
    let h = Harness::new("secrets");
    for f in [h.data.join("api-key"), h.data.join("secrets/iot")] {
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        let p = h.run(&["plan"]);
        assert_eq!(p.code(), 4, "{}", p.all());
        assert!(p.err().contains("must be mode 600"), "{}", p.err());
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let mut seen = String::new();
    let a = h.apply_and_confirm();
    seen += &a.all();
    seen += &h.run(&["plan"]).all();
    seen += &h.run(&["plan", "-o", "json"]).all();
    seen += &h.run(&["inventory", "-o", "json"]).all();
    for (path, text) in read_all_files(&h.data.join("runs")).into_iter().chain(read_all_files(&h.data.join("state"))) {
        if path.ends_with("applied-secrets/iot") || path.to_string_lossy().contains("applied-secrets") {
            continue;
        }
        seen += &text;
    }
    for pw in
        ["password-for-trusted-network", "password-for-iot-network", "password-for-lab-network", support::standin::KEY]
    {
        assert!(!seen.contains(pw), "{pw} leaked into output or run files");
    }
}

#[test]
fn a_changed_password_shows_as_changed_without_its_value() {
    let h = Harness::new("pwchange");
    assert_eq!(h.apply_and_confirm().code(), 0);
    assert_eq!(h.run(&["plan"]).code(), 0);
    write_secret(&h.data.join("secrets/iot"), "a-brand-new-password-value");
    let p = h.run(&["plan"]);
    assert_eq!(p.code(), 2, "{}", p.all());
    assert!(squash(&p.out()).contains("securityConfiguration.passphrase = (sensitive value)"), "{}", p.out());
    assert!(!p.all().contains("a-brand-new-password-value"));
}

#[test]
fn a_console_that_echoes_passphrases_is_compared_directly() {
    let mut st = standin::seed("11.0.99");
    st.echo_passphrase = true;
    let h = Harness::with("pwecho", st);
    assert_eq!(h.apply_and_confirm().code(), 0);
    assert_eq!(h.run(&["plan"]).code(), 0);
    h.standin.with(|s| {
        let w = s.wifi.iter_mut().find(|w| w["name"] == "ExampleIoT").unwrap();
        w["securityConfiguration"]["passphrase"] = json!("changed-in-the-app-0000");
    });
    let p = h.run(&["plan"]);
    assert_eq!(p.code(), 2);
    assert!(squash(&p.out()).contains("passphrase = (sensitive value)"), "{}", p.out());
}

// ---- inventory and rollback -----------------------------------------------------------------

#[test]
fn inventory_marks_declared_system_and_unmanaged_objects() {
    let h = Harness::new("inventory");
    assert_eq!(h.apply_and_confirm().code(), 0);
    h.add_client("sensor", "192.168.30.77", "WIRELESS");
    let r = h.run(&["inventory", "-o", "json"]);
    assert_eq!(r.code(), 0, "{}", r.all());
    let v: Value = serde_json::from_str(&r.out()).unwrap();
    let find = |list: &str, key: &str, name: &str| {
        v[list].as_array().unwrap().iter().find(|x| x[key] == name).unwrap_or_else(|| panic!("{name} missing")).clone()
    };
    assert_eq!(find("networks", "name", "Default")["mark"], "system");
    assert_eq!(find("networks", "name", "iot")["mark"], "declared");
    assert_eq!(find("networks", "name", "iot")["clients"], 1);
    assert_eq!(find("networks", "name", "iot")["subnet"], "192.168.30.0/24");
    assert_eq!(find("wifi", "ssid", "HomeWifi")["mark"], "unmanaged");
    assert_eq!(find("wifi", "ssid", "ExampleLab")["mark"], "declared");
    assert_eq!(find("zones", "name", "Internal")["mark"], "system");
    assert_eq!(find("zones", "name", "lab")["mark"], "declared");
    assert_eq!(find("policies", "name", "trusted-to-iot")["mark"], "declared");
    let human = h.run(&["inventory"]);
    assert!(human.out().contains("unmanaged") && human.out().contains("HomeWifi"), "{}", human.out());
}

#[test]
fn rollback_restores_the_before_images_and_refuses_after_outside_changes() {
    let h = Harness::new("rollback");
    let baseline = pre_apply_snapshot(&h);
    assert_eq!(h.apply_and_confirm().code(), 0);
    let run = h.runs().last().unwrap().clone();

    // Someone edits a managed network in the app after the run: rollback refuses unless forced.
    h.standin.with(|s| {
        let n = s.networks.iter_mut().find(|n| n["name"] == "lab").unwrap();
        n["isolationEnabled"] = json!(true);
    });
    let refused = h.run(&["rollback", &run, "--yes"]);
    assert_eq!(refused.code(), 3, "{}", refused.all());
    assert!(refused.err().contains("changed since the run"), "{}", refused.err());
    assert_eq!(h.run(&["rollback", "no-such-run", "--yes"]).code(), 4);

    let ok = h.run(&["rollback", &run, "--yes", "--force"]);
    assert_eq!(ok.code(), 0, "{}", ok.all());
    assert_eq!(h.status(&run)["state"], "rolled-back");
    assert_eq!(h.standin.snapshot(), baseline);
}

#[test]
fn a_network_10_1_console_takes_the_same_config_with_its_own_policy_field_names() {
    let h = Harness::with("v10_1", standin::seed("10.1.68"));
    let a = h.apply_and_confirm();
    assert_eq!(a.code(), 0, "{}", a.all());
    assert_eq!(h.run(&["plan"]).code(), 0);
    h.standin.with(|s| {
        let p = s.policies.iter().find(|p| p["name"] == "lab-to-gateway").unwrap();
        assert!(p["source"].get("firewallZoneId").is_some() && p["source"].get("zoneId").is_none(), "{p}");
    });
}

#[test]
fn a_run_whose_worker_died_is_flagged_and_can_be_rolled_back() {
    let h = Harness::new("died");
    let baseline = pre_apply_snapshot(&h);
    let mut launcher = spawn_detached_apply(&h, "300");
    let run = h.wait_state("awaiting-confirm", 15);
    let worker = h.status(&run)["worker_pid"].as_u64().unwrap() as i32;
    // The console restarts: the worker and its pending revert are gone.
    unsafe {
        libc::kill(worker, libc::SIGKILL);
        libc::kill(-(launcher.id() as i32), libc::SIGKILL);
    }
    launcher.wait().unwrap();
    while unsafe { libc::kill(worker, 0) } == 0 {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let p = h.run(&["plan"]);
    assert!(p.err().contains(&format!("run {run} stopped before it finished")), "{}", p.err());
    let r = h.run(&["rollback", &run, "--yes"]);
    assert_eq!(r.code(), 0, "{}", r.all());
    assert_eq!(h.standin.snapshot(), baseline);
}

#[test]
fn phase_two_moves_the_existing_wifi_name_to_iot_once_the_operator_has_left_it() {
    let h = Harness::new("phase2");
    let phase2 = std::fs::read_to_string(format!("{}/examples/three-vlans-phase2.yaml", env!("CARGO_MANIFEST_DIR")))
        .unwrap()
        .replace("https://127.0.0.1/proxy/network/integration", &h.standin.url())
        .replace("ExistingHomeWifi", "HomeWifi");
    write_secret(&h.data.join("secrets/existing-home-wifi"), "old-home-password");
    assert_eq!(h.apply_and_confirm().code(), 0, "phase 1 first");
    std::fs::write(&h.config, &phase2).unwrap();

    // Phase 2 is refused while the operator's own wireless device still uses the name.
    let p = h.run(&["plan"]);
    assert_eq!(p.code(), 3, "{}", p.out());
    assert!(p.out().contains("Refused by guard wifi-in-use"), "{}", p.out());

    // The operator re-joins through a new name (here: a wired link), then phase 2 applies.
    h.standin.with(|s| {
        for c in s.clients.iter_mut().filter(|c| c["ipAddress"] == "192.168.1.20") {
            c["type"] = json!("WIRED");
        }
    });
    let a = h.apply_and_confirm();
    assert_eq!(a.code(), 0, "{}", a.all());
    h.standin.with(|s| {
        let iot = s.networks.iter().find(|n| n["name"] == "iot").unwrap()["id"].clone();
        let w = s.wifi.iter().find(|w| w["name"] == "HomeWifi").unwrap();
        assert_eq!(w["network"], json!({"type": "SPECIFIC", "networkId": iot}));
        // Adopting the name keeps the radio settings the file cannot express.
        assert_eq!(w["uapsdEnabled"], false);
        assert_eq!(w["advertiseDeviceName"], true);
        assert_eq!(w["channel2gLockedTo6"], true);
        assert_eq!(w["multicastToUnicastConversionEnabled"], true);
    });
    assert_eq!(h.run(&["plan"]).code(), 0);
}

// ---- edits, partial reads, URL, revert and password state ----------------------

const NARROW: &str = "apiVersion: udm-reconciler/v1alpha1\nkind: FirewallPolicy\nmetadata: {name: narrow}\nspec: {from: {zone: lab, networks: [lab]}, to: {zone: trusted, networks: [trusted], ports: [443]}, protocol: tcp, action: block, description: narrow rule, connectionStates: [NEW]}\n";

fn policy(h: &Harness, name: &str) -> Option<Value> {
    h.standin.with(|s| s.policies.iter().find(|p| p["name"] == name).cloned())
}

#[test]
fn removing_or_editing_a_declared_value_reaches_the_console() {
    // The file says what the console must hold, so deleting a line must delete it there too.
    let h = Harness::new("edit");
    append(&h, NARROW);
    assert_eq!(h.apply_and_confirm().code(), 0);
    assert_eq!(h.run(&["plan"]).code(), 0);
    let before = policy(&h, "narrow").unwrap();
    assert!(before["source"]["trafficFilter"]["networkFilter"].is_object(), "{before}");
    assert!(before["destination"]["trafficFilter"]["portFilter"].is_object(), "{before}");

    h.set_config(|t| {
        t.replace(
            NARROW,
            &NARROW
                .replace("{zone: lab, networks: [lab]}", "{zone: lab}")
                .replace(", networks: [trusted], ports: [443]}", ", networks: [trusted]}")
                .replace(", protocol: tcp", "")
                .replace(", description: narrow rule", "")
                .replace(", connectionStates: [NEW]", ""),
        )
        .replace(", ports: [53, 67, 123, 5353]}", "}")
        .replace("  dhcp: {start: 192.168.40.6, stop: 192.168.40.254}\n", "")
    });
    let p = h.run(&["plan"]);
    assert_eq!(p.code(), 2, "{}", p.all());
    for want in [
        "source.trafficFilter = (removed from the file) -> null",
        "destination.trafficFilter.portFilter = (removed from the file) -> null",
        "ipProtocolScope.protocolFilter = (removed from the file) -> null",
        "description = (removed from the file) -> null",
        "connectionStateFilter = (removed from the file) -> null",
        "ipv4Configuration.dhcpConfiguration = (removed from the file) -> null",
    ] {
        assert!(squash(&p.out()).contains(want), "missing {want:?} in {}", p.out());
    }
    assert!(!p.out().contains("No changes."));
    let a = h.apply_and_confirm();
    assert_eq!(a.code(), 0, "{}", a.all());
    assert_eq!(h.run(&["plan"]).code(), 0, "a re-plan after the edit must converge");
    let after = policy(&h, "narrow").unwrap();
    assert!(after["source"].get("trafficFilter").is_none(), "{after}");
    assert!(after["destination"]["trafficFilter"].get("portFilter").is_none(), "{after}");
    assert!(after["ipProtocolScope"].get("protocolFilter").is_none(), "{after}");
    assert!(after.get("description").is_none() && after.get("connectionStateFilter").is_none(), "{after}");
    h.standin.with(|s| {
        let lab = s.networks.iter().find(|n| n["name"] == "lab").unwrap();
        assert!(lab["ipv4Configuration"].get("dhcpConfiguration").is_none(), "{lab}");
        let svc = s.policies.iter().find(|p| p["name"] == "iot-to-gateway-services").unwrap();
        assert!(svc["destination"].get("trafficFilter").is_none(), "{svc}");
    });

    // Putting the dhcp block back on an object that lost it needs the API's required create settings.
    h.set_config(|t| {
        t.replace(
            "  gateway: 192.168.40.1/24\n",
            "  gateway: 192.168.40.1/24\n  dhcp: {start: 192.168.40.6, stop: 192.168.40.254}\n",
        )
    });
    assert_eq!(h.run(&["plan"]).code(), 2);
    let a = h.apply_and_confirm();
    assert_eq!(a.code(), 0, "{}", a.all());
    assert_eq!(h.run(&["plan"]).code(), 0);
    h.standin.with(|s| {
        let lab = s.networks.iter().find(|n| n["name"] == "lab").unwrap();
        assert_eq!(lab["ipv4Configuration"]["dhcpConfiguration"]["leaseTimeSeconds"], 86400, "{lab}");
        assert_eq!(lab["ipv4Configuration"]["dhcpConfiguration"]["pingConflictDetectionEnabled"], true, "{lab}");
    });

    // And a resource set to absent goes away.
    h.set_config(|t| {
        t.replace("metadata: {name: narrow}\nspec: {", "metadata: {name: narrow}\nspec: {ensure: absent, ")
    });
    let p = h.run(&["plan"]);
    assert_eq!(p.code(), 2, "{}", p.all());
    assert!(p.out().contains("FirewallPolicy/narrow"), "{}", p.out());
    assert_eq!(h.apply_and_confirm().code(), 0);
    assert!(policy(&h, "narrow").is_none());
    assert_eq!(h.run(&["plan"]).code(), 0);
}

#[test]
fn a_failed_detail_read_stops_the_plan_instead_of_planning_from_the_overview() {
    let h = Harness::new("partial-read");
    h.standin.with(|s| s.fail_read = Some("/wifi/broadcasts/00000000-0000-4000-8000-000000000300".into()));
    for cmd in [vec!["plan"], vec!["apply", "--yes"]] {
        let r = h.run(&cmd);
        assert_eq!(r.code(), 1, "{}", r.all());
        assert!(r.err().contains("cannot read WiFi"), "{}", r.err());
    }
    assert!(h.standin.writes().is_empty(), "nothing may be written from partial data");
}

#[test]
fn an_api_url_that_could_send_the_key_elsewhere_is_rejected() {
    let h = Harness::new("api-url");
    let good = h.standin.url();
    for bad in [
        "https://127.0.0.1@other.example/x",
        "https://127.0.0.1.example.net/x",
        "http://localhost:80@other.example/",
        "https://127.0.0.1/a\\\"b",
        "https://127.0.0.1/a\\nurl = \\\"https://other.example\\\"",
    ] {
        h.set_config(|t| t.replace(&format!("apiUrl: {good}"), &format!("apiUrl: \"{bad}\"")));
        let r = h.run(&["validate"]);
        assert_eq!(r.code(), 4, "{bad}: {}", r.all());
        assert!(r.all().contains("must be http(s)://127.0.0.1 or localhost"), "{bad}: {}", r.all());
        h.set_config(|t| t.replace(&format!("apiUrl: \"{bad}\""), &format!("apiUrl: {good}")));
    }
    assert_eq!(h.run(&["validate"]).code(), 0);
}

#[test]
fn rolling_back_an_incompletely_reverted_run_does_not_recreate_what_is_back() {
    let h = Harness::new("rollback-twice");
    assert_eq!(h.apply_and_confirm().code(), 0);
    let baseline = pre_apply_snapshot(&h);
    h.set_config(|t| {
        t.replacen("start: 192.168.40.6", "start: 192.168.40.50", 1).replace(
            "metadata: {name: lab-to-internet}\nspec:",
            "metadata: {name: lab-to-internet}\nspec:\n  ensure: absent",
        )
    });
    assert_eq!(h.apply_and_confirm().code(), 0);
    let run = h.runs().last().unwrap().clone();
    // The policy delete is undone first (newest first); the network restore then fails.
    h.standin.with(|s| s.fail_from = Some(s.writes + 2));
    let first = h.run(&["rollback", &run, "--yes", "--retry-ms", "5"]);
    assert_eq!(first.code(), 1, "{}", first.all());
    assert_eq!(h.status(&run)["state"], "revert-incomplete");
    h.standin.with(|s| s.fail_from = None);
    let second = h.run(&["rollback", &run, "--yes"]);
    assert_eq!(second.code(), 0, "{}", second.all());
    let n = h.standin.with(|s| s.policies.iter().filter(|p| p["name"] == "lab-to-internet").count());
    assert_eq!(n, 1, "the policy must not be created twice");
    assert_eq!(h.standin.snapshot(), baseline);
}

#[test]
fn an_expired_window_names_the_changes_it_overwrites() {
    let h = Harness::new("expiry-drift");
    assert_eq!(h.apply_and_confirm().code(), 0);
    h.set_config(|t| t.replacen("start: 192.168.40.6", "start: 192.168.40.50", 1));
    let mut launcher = spawn_detached_apply(&h, "3");
    let run = h.wait_state("awaiting-confirm", 15);
    h.standin.with(|s| {
        let n = s.networks.iter_mut().find(|n| n["name"] == "lab").unwrap();
        n["isolationEnabled"] = json!(true);
    });
    h.wait_state("reverted", 20);
    launcher.wait().unwrap();
    let msg = h.status(&run)["message"].as_str().unwrap().to_string();
    assert!(msg.contains("overwrote changes made meanwhile") && msg.contains("Network/lab"), "{msg}");
    let log = std::fs::read_to_string(h.data.join("runs").join(&run).join("log")).unwrap();
    assert!(log.contains("overwritten by the revert: Network/lab"), "{log}");
}

#[test]
fn rolling_back_a_password_change_makes_the_next_plan_show_it_again() {
    let h = Harness::new("pw-rollback");
    assert_eq!(h.apply_and_confirm().code(), 0);
    write_secret(&h.data.join("secrets/iot"), "a-brand-new-password-value");
    assert_eq!(h.apply_and_confirm().code(), 0);
    assert_eq!(h.run(&["plan"]).code(), 0);
    let r = h.run(&["rollback", "--yes"]);
    assert_eq!(r.code(), 0, "{}", r.all());
    let p = h.run(&["plan"]);
    assert_eq!(p.code(), 2, "the console holds the old password again: {}", p.all());
    assert!(squash(&p.out()).contains("securityConfiguration.passphrase = (sensitive value)"), "{}", p.out());
}

#[test]
fn passwords_sit_only_in_root_only_input_state_and_restore_files() {
    use std::os::unix::fs::PermissionsExt;
    let mut st = standin::seed("11.0.99");
    st.echo_passphrase = true;
    let h = Harness::with("pw-files", st);
    assert_eq!(h.apply_and_confirm().code(), 0);
    write_secret(&h.data.join("secrets/iot"), "a-brand-new-password-value");
    assert_eq!(h.apply_and_confirm().code(), 0);
    let mut holders = vec![];
    for (path, text) in read_all_files(&h.data) {
        if ["password-for-iot-network", "a-brand-new-password-value"].iter().any(|pw| text.contains(pw)) {
            let rel = path.strip_prefix(&h.data).unwrap().to_string_lossy().to_string();
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode & 0o077, 0, "{rel} holds a password but is mode {mode:o}");
            holders.push(rel);
        }
    }
    let allowed = |rel: &str| {
        rel == "secrets/iot"
            || rel == "state/applied-secrets/iot"
            || (rel.starts_with("runs/") && (rel.ends_with("/journal.json") || rel.ends_with("/before.json")))
    };
    assert!(holders.iter().all(|r| allowed(r)), "passwords found in unexpected files: {holders:?}");
    assert!(
        holders.iter().any(|r| r.ends_with("/journal.json")),
        "the update run keeps the password to restore: {holders:?}"
    );
}

// ---- review fixes: revert, locking, guards, plan -----------------------------------------------

const API: &str = "apiVersion: udm-reconciler/v1alpha1\n";

/// A custom zone and a network inside it, present or declared absent.
fn scratch(present: bool, network_zone: &str) -> String {
    let (zone, ens) = if present { ("{}", "") } else { ("{ensure: absent}", "  ensure: absent\n") };
    format!(
        "{API}kind: FirewallZone\nmetadata: {{name: scratch}}\nspec: {zone}\n---\n{API}kind: Network\nmetadata: {{name: scratch}}\nspec:\n  vlanId: 50\n  gateway: 192.168.50.1/24\n  zone: {network_zone}\n{ens}"
    )
}

fn unconfirmed_apply(h: &Harness) -> (Out, String) {
    let a = h.run(&["apply", "--yes", "--confirm-within", "2", "--poll-ms", "50", "--retry-ms", "5"]);
    (a, h.runs().last().unwrap().clone())
}

#[test]
fn deleting_a_zone_with_its_network_is_undone_by_the_revert_and_by_rollback() {
    // The approved plan: an unconfirmed apply puts everything back. The zone returns before its network does.
    let h = Harness::new("zone-delete");
    append(&h, &scratch(true, "scratch"));
    assert_eq!(h.apply_and_confirm().code(), 0);
    h.set_config(|t| t.replace(&scratch(true, "scratch"), &scratch(false, "scratch")));

    let (a, run) = unconfirmed_apply(&h);
    assert_eq!(a.code(), 1, "{}", a.all());
    assert_eq!(h.status(&run)["state"], "reverted", "{}", h.status(&run));
    assert_eq!(h.run(&["plan"]).code(), 2, "the deletes are pending again, nothing else");
    h.standin.with(|s| {
        let zone = s.zones.iter().find(|z| z["name"] == "scratch").expect("zone is back");
        let net = s.networks.iter().find(|n| n["name"] == "scratch").expect("network is back");
        assert_eq!(net["zoneId"], zone["id"], "the network sits in the recreated zone");
    });

    assert_eq!(h.apply_and_confirm().code(), 0);
    let run = h.runs().last().unwrap().clone();
    let r = h.run(&["rollback", &run, "--yes"]);
    assert_eq!(r.code(), 0, "{}", r.all());
    assert_eq!(h.status(&run)["state"], "rolled-back");
    h.standin.with(|s| assert!(s.networks.iter().any(|n| n["name"] == "scratch")));
}

#[test]
fn a_network_moved_out_of_a_zone_the_same_run_deletes_reverts_cleanly() {
    let h = Harness::new("zone-move");
    append(&h, &scratch(true, "scratch"));
    assert_eq!(h.apply_and_confirm().code(), 0);
    h.set_config(|t| {
        t.replace(&scratch(true, "scratch"), &scratch(false, "trusted").replace("  ensure: absent\n", ""))
    });
    let p = h.run(&["plan"]);
    assert_eq!(p.code(), 2, "{}", p.all());
    let (_, run) = unconfirmed_apply(&h);
    let st = h.status(&run);
    assert_eq!(st["state"], "reverted", "a correct revert must not read as incomplete: {st}");
}

#[test]
fn a_create_whose_answer_was_lost_is_still_undone() {
    let h = Harness::new("lost-answer");
    let baseline = pre_apply_snapshot(&h);
    h.standin.with(|s| s.lose_answer = Some(1));
    let a = h.run(&["apply", "--yes", "--confirm-within", "30", "--poll-ms", "50", "--retry-ms", "5"]);
    assert_eq!(a.code(), 1, "{}", a.all());
    let run = h.runs().last().unwrap().clone();
    assert_eq!(h.status(&run)["state"], "reverted", "{}", h.status(&run));
    assert_eq!(h.standin.snapshot(), baseline, "the write that landed unseen must be deleted too");
}

#[test]
fn a_restore_the_console_refuses_once_is_tried_again() {
    let h = Harness::new("retry");
    assert_eq!(h.apply_and_confirm().code(), 0);
    h.set_config(|t| t.replacen("start: 192.168.40.6", "start: 192.168.40.50", 1));
    let baseline = pre_apply_snapshot(&h);
    // Write 1 of this run is the update; write 2 is the restore, which the console refuses once.
    h.standin.with(|s| s.fail_write = Some(s.writes + 2));
    let (a, run) = unconfirmed_apply(&h);
    assert_eq!(a.code(), 1, "{}", a.all());
    assert_eq!(h.status(&run)["state"], "reverted", "{}", h.status(&run));
    assert_eq!(h.standin.snapshot(), baseline);
}

#[test]
fn an_adopted_wifi_name_the_console_never_shows_a_password_for_is_still_put_back() {
    // Phase-2 style adoption of a WPA2/WPA3 name: the restore body must carry a passphrase the schema requires.
    let h = Harness::new("restore-pass");
    h.standin.with(|s| {
        s.wifi[0]["securityConfiguration"] = json!({"type": "WPA2_WPA3_PERSONAL", "passphrase": "old-home-password",
            "pmfMode": "OPTIONAL", "wpa3FastRoamingEnabled": false,
            "saeConfiguration": {"anticloggingThresholdSeconds": 5, "syncTimeSeconds": 5}});
        s.clients.retain(|c| c["id"] != "00000000-0000-4000-8000-000000000400");
    });
    assert_eq!(h.apply_and_confirm().code(), 0);
    append(&h, &format!("{API}kind: WifiBroadcast\nmetadata: {{name: home}}\nspec:\n  ssid: HomeWifi\n  network: iot\n  security: wpa2-wpa3\n  passwordFile: iot\n"));
    let (_, run) = unconfirmed_apply(&h);
    let st = h.status(&run);
    assert_eq!(st["state"], "reverted", "{st}");
    h.standin
        .with(|s| assert_eq!(s.wifi.iter().find(|w| w["name"] == "HomeWifi").unwrap()["network"]["type"], "NATIVE"));
}

#[test]
fn a_worker_that_dies_is_noticed_by_the_apply_that_started_it() {
    let h = Harness::new("dead-worker");
    let mut launcher = h
        .cmd(&["apply", "--yes", "--confirm-within", "60", "--poll-ms", "50"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let run = h.wait_state("awaiting-confirm", 15);
    let worker = h.status(&run)["worker_pid"].as_u64().unwrap() as i32;
    unsafe { libc::kill(worker, libc::SIGKILL) };
    let end = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let status = loop {
        if let Some(s) = launcher.try_wait().unwrap() {
            break s;
        }
        if std::time::Instant::now() > end {
            launcher.kill().unwrap();
            panic!("apply kept waiting on a worker that is gone");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    };
    assert_eq!(status.code(), Some(1));
    let mut err = String::new();
    std::io::Read::read_to_string(&mut launcher.stderr.take().unwrap(), &mut err).unwrap();
    assert!(err.contains("stopped unexpectedly"), "{err}");
    // The kernel dropped the dead worker's lock, so the next run may start.
    let r = h.run(&["rollback", &run, "--yes"]);
    assert_eq!(r.code(), 0, "{}", r.all());
    assert_eq!(h.run(&["apply", "--yes", "--confirm-within", "2", "--poll-ms", "50"]).code(), 1);
    assert_eq!(h.status(h.runs().last().unwrap())["state"], "reverted");
}

#[test]
fn guard_refuses_a_rule_that_drops_established_packets_or_replies() {
    let rule = |from: &str, to: &str, states: &str| {
        format!("{API}kind: FirewallPolicy\nmetadata: {{name: cut-off}}\nspec:\n  from: {from}\n  to: {to}\n  protocol: tcp\n  action: block\n  connectionStates: {states}\n")
    };
    // The operator's SSH address sits on Default, in the Internal zone.
    let h = Harness::new("g-established");
    append(&h, &rule("{zone: internal}", "{zone: gateway, ports: [22]}", "[ESTABLISHED]"));
    refused(&h, "lockout");
    let h = Harness::new("g-replies");
    append(&h, &rule("{zone: gateway}", "{zone: internal}", "[ESTABLISHED]"));
    refused(&h, "lockout");

    for (from, to, states) in [
        ("{zone: internal}", "{zone: gateway, ports: [22]}", "[INVALID]"),
        ("{zone: gateway}", "{zone: internal}", "[NEW]"),
    ] {
        let h = Harness::new("g-established-near");
        append(&h, &rule(from, to, states));
        let p = h.run(&["plan"]);
        assert_eq!(p.code(), 2, "{from} -> {to} {states} must pass: {}", p.out());
    }
}

#[test]
fn guard_refuses_an_admin_network_name_that_matches_nothing() {
    let h = Harness::new("g-admin-typo");
    h.set_config(|t| t.replacen("  site: default", "  site: default\n  adminNetworks: [trustd]", 1));
    refused(&h, "lockout");
    let p = h.run(&["plan"]);
    assert!(p.out().contains("\"trustd\""), "the refusal names the entry: {}", p.out());
}

#[test]
fn plan_shows_a_schedule_or_mac_filter_added_in_the_app_and_unsets_it() {
    let h = Harness::new("ui-edit");
    append(&h, NARROW);
    assert_eq!(h.apply_and_confirm().code(), 0);
    assert_eq!(h.run(&["plan"]).code(), 0);
    h.standin.with(|s| {
        let p = s.policies.iter_mut().find(|p| p["name"] == "narrow").unwrap();
        p["schedule"] = json!({"mode": "EVERY_DAY", "timeRangeSchedule": {"startTime": "22:00", "endTime": "06:00"}});
        p["source"]["trafficFilter"]["macAddressFilter"] = json!({"macAddresses": ["aa:bb:cc:dd:ee:ff"]});
    });
    let p = h.run(&["plan"]);
    assert_eq!(p.code(), 2, "{}", p.all());
    for want in [
        "schedule = (removed from the file) -> null",
        "source.trafficFilter.macAddressFilter = (removed from the file) -> null",
    ] {
        assert!(squash(&p.out()).contains(want), "missing {want:?} in {}", p.out());
    }
    assert_eq!(h.apply_and_confirm().code(), 0);
    let after = policy(&h, "narrow").unwrap();
    assert!(
        after.get("schedule").is_none() && after["source"]["trafficFilter"].get("macAddressFilter").is_none(),
        "{after}"
    );
    assert_eq!(h.run(&["plan"]).code(), 0);
}

#[test]
fn changing_a_variant_sends_the_new_one_whole_without_the_old_ones_fields() {
    let h = Harness::new("variant");
    assert_eq!(h.apply_and_confirm().code(), 0);
    h.set_config(|t| {
        t.replacen(
            "metadata: {name: trusted-to-iot}\nspec:\n  from: {zone: trusted}\n  to: {zone: iot}\n  action: allow",
            "metadata: {name: trusted-to-iot}\nspec:\n  from: {zone: trusted}\n  to: {zone: iot}\n  action: block",
            1,
        )
        .replacen(
            "  ssid: ExampleTrusted\n  network: trusted\n  security: wpa2-wpa3",
            "  ssid: ExampleTrusted\n  network: trusted\n  security: wpa2",
            1,
        )
        .replacen(
            "  to: {zone: gateway, ports: [53, 67, 123, 5353]}\n  protocol: udp",
            "  to: {zone: gateway, ports: [53, 67, 123, 5353]}\n  protocol: tcp_udp",
            1,
        )
    });
    let a = h.apply_and_confirm();
    assert_eq!(a.code(), 0, "{}", a.all());
    assert_eq!(policy(&h, "trusted-to-iot").unwrap()["action"], json!({"type": "BLOCK"}));
    assert_eq!(
        policy(&h, "iot-to-gateway-services").unwrap()["ipProtocolScope"]["protocolFilter"],
        json!({"type": "PRESET", "preset": {"name": "TCP_UDP"}})
    );
    h.standin.with(|s| {
        let w = s.wifi.iter().find(|w| w["name"] == "ExampleTrusted").unwrap();
        assert_eq!(
            w["securityConfiguration"],
            json!({"type": "WPA2_PERSONAL", "passphrase": "password-for-trusted-network"})
        );
    });
    assert_eq!(h.run(&["plan"]).code(), 0);
}

#[test]
fn a_wifi_name_with_several_passwords_is_refused_and_none_reaches_the_output() {
    let h = Harness::new("psk-list");
    h.standin.with(|s| {
        let mut w = s.wifi[0].clone();
        w["id"] = json!("00000000-0000-4000-8000-000000000301");
        w["name"] = json!("FamilyWifi");
        w["securityConfiguration"] = json!({"type": "WPA2_PERSONAL", "passphrase": "main-family-secret",
            "presharedKeys": [{"passphrase": "guest-room-secret", "networkId": "00000000-0000-4000-8000-000000000100"}]});
        s.wifi.push(w);
    });
    h.standin.with(|s| s.echo_passphrase = true);
    append(&h, &format!("{API}kind: WifiBroadcast\nmetadata: {{name: family}}\nspec:\n  ssid: FamilyWifi\n  network: iot\n  security: wpa2\n  passwordFile: iot\n"));
    let p = h.run(&["plan", "-o", "json"]);
    assert_eq!(p.code(), 3, "{}", p.all());
    assert!(p.out().contains("wifi-several-passwords"), "{}", p.out());
    assert!(!p.all().contains("guest-room-secret") && !p.all().contains("main-family-secret"), "{}", p.all());
}

// ---- review round two ---------------------------------------------------------------------------

#[test]
fn a_network_whose_dhcp_mode_changes_still_carries_the_settings_the_api_requires() {
    let h = Harness::new("dhcp-mode");
    assert_eq!(h.apply_and_confirm().code(), 0);
    h.standin.with(|s| {
        let lab = s.networks.iter_mut().find(|n| n["name"] == "lab").unwrap();
        lab["ipv4Configuration"]["dhcpConfiguration"] =
            json!({"mode": "RELAY", "dhcpServerIpAddresses": ["192.168.40.2"]});
    });
    let a = h.apply_and_confirm();
    assert_eq!(a.code(), 0, "{}", a.all());
    h.standin.with(|s| {
        let dhcp = &s.networks.iter().find(|n| n["name"] == "lab").unwrap()["ipv4Configuration"]["dhcpConfiguration"];
        assert_eq!(dhcp["mode"], "SERVER", "{dhcp}");
        assert_eq!(dhcp["leaseTimeSeconds"], 86400, "{dhcp}");
        assert_eq!(dhcp["pingConflictDetectionEnabled"], true, "{dhcp}");
        assert!(dhcp.get("dhcpServerIpAddresses").is_none(), "{dhcp}");
    });
    assert_eq!(h.run(&["plan"]).code(), 0);
}

#[test]
fn a_refused_wifi_update_does_not_set_the_new_password_on_revert() {
    let h = Harness::new("refused-update");
    h.standin.with(|s| {
        s.wifi[0]["securityConfiguration"] = json!({"type": "WPA2_WPA3_PERSONAL", "passphrase": "old-home-password",
            "pmfMode": "OPTIONAL", "wpa3FastRoamingEnabled": false,
            "saeConfiguration": {"anticloggingThresholdSeconds": 5, "syncTimeSeconds": 5}});
        s.clients.retain(|c| c["id"] != "00000000-0000-4000-8000-000000000400");
    });
    assert_eq!(h.apply_and_confirm().code(), 0);
    append(&h, &format!("{API}kind: WifiBroadcast\nmetadata: {{name: home}}\nspec:\n  ssid: HomeWifi\n  network: iot\n  security: wpa2-wpa3\n  passwordFile: iot\n"));
    let before = h.standin.writes().len();
    // The only write of this run is the WiFi update, and the console refuses it.
    h.standin.with(|s| s.fail_write = Some(s.writes + 1));
    let (a, run) = unconfirmed_apply(&h);
    assert_eq!(a.code(), 1, "{}", a.all());
    assert_eq!(h.status(&run)["state"], "reverted", "{}", h.status(&run));
    assert_eq!(h.standin.writes().len(), before + 1, "the revert must not write what never landed");
    h.standin.with(|s| {
        let w = s.wifi.iter().find(|w| w["name"] == "HomeWifi").unwrap();
        assert_eq!(w["securityConfiguration"]["passphrase"], "old-home-password");
    });
}

#[test]
fn rollback_takes_the_lock_before_it_reads_the_run() {
    let h = Harness::new("rollback-lock");
    assert_eq!(h.apply_and_confirm().code(), 0);
    let first = h.runs().last().unwrap().clone();
    h.set_config(|t| t.replacen("start: 192.168.40.6", "start: 192.168.40.50", 1));
    std::thread::scope(|sc| {
        let t = sc.spawn(|| h.run(&["apply", "--yes", "--confirm-within", "30", "--poll-ms", "50"]));
        h.wait_state("awaiting-confirm", 15);
        // Without --yes the old order stopped at the prompt, or at the drift check, before taking the lock.
        let r = h.run(&["rollback", &first]);
        assert_eq!(r.code(), 1, "{}", r.all());
        assert!(r.err().contains("still in progress"), "{}", r.all());
        assert_eq!(h.run(&["confirm"]).code(), 0);
        assert_eq!(t.join().unwrap().code(), 0);
    });
}

// ---- Terraform-style human output ------------------------------------------------------------

#[test]
fn a_confirmed_apply_prints_one_completion_line_per_action_and_the_success_total() {
    let h = Harness::new("out-confirmed");
    let a = h.apply_and_confirm();
    assert_eq!(a.code(), 0, "{}", a.all());
    let out = a.out();
    assert!(out.contains("Plan: 23 to add, 1 to change, 0 to destroy."), "{out}");
    assert_eq!(out.matches(": Creation complete").count(), 23, "{out}");
    assert_eq!(out.matches(": Modification complete").count(), 1, "{out}");
    assert!(out.contains("PolicyOrder/iot->gateway: Modification complete"), "{out}");
    assert!(out.contains("Apply complete! Resources: 23 added, 1 changed, 0 destroyed."), "{out}");
    assert!(!out.contains('\x1b'), "a pipe must stay plain: {out:?}");
}

#[test]
fn an_unconfirmed_apply_never_claims_success_and_says_it_was_reverted() {
    let h = Harness::new("out-reverted");
    let a = h.run(&["apply", "--yes", "--confirm-within", "2", "--poll-ms", "50"]);
    assert_eq!(a.code(), 1, "{}", a.all());
    let out = a.out();
    assert!(out.contains("Applied, awaiting confirmation. 23 added, 1 changed, 0 destroyed."), "{out}");
    assert!(out.contains("within 2 seconds") || out.contains("within 1 seconds"), "{out}");
    assert!(out.contains("reverted: not confirmed in time"), "{out}");
    assert!(!out.contains("Apply complete!"), "{out}");
}

#[test]
fn a_failed_apply_reports_only_the_actions_that_finished_and_no_success() {
    let h = Harness::new("out-failed");
    h.standin.with(|s| s.fail_write = Some(9));
    let a = h.run(&["apply", "--yes", "--confirm-within", "30", "--poll-ms", "50"]);
    assert_eq!(a.code(), 1, "{}", a.all());
    let out = a.out();
    // The ninth write is the third WiFi create; the eight before it finished and it did not.
    assert_eq!(out.matches(": Creation complete").count(), 8, "{out}");
    assert!(out.contains("WifiBroadcast/iot: Creation complete"), "{out}");
    assert!(!out.contains("WifiBroadcast/lab: Creation complete"), "{out}");
    assert!(out.contains("reverted:") && out.contains("injected failure"), "{out}");
    assert!(!out.contains("Apply complete!") && !out.contains("awaiting confirmation"), "{out}");
}

#[test]
fn an_apply_with_nothing_to_do_shows_zero_totals_and_starts_no_run() {
    let h = Harness::new("out-noop");
    assert_eq!(h.apply_and_confirm().code(), 0);
    let runs = h.runs().len();
    let a = h.run(&["apply"]);
    assert_eq!(a.code(), 0, "{}", a.all());
    let out = a.out();
    assert!(out.contains("No changes."), "{out}");
    assert!(out.contains("Plan: 0 to add, 0 to change, 0 to destroy."), "{out}");
    assert!(out.contains("Apply complete! Resources: 0 added, 0 changed, 0 destroyed."), "{out}");
    assert_eq!(h.runs().len(), runs, "no run, no prompt");
}

#[test]
fn json_output_and_color_flags_leave_the_machine_output_alone() {
    let h = Harness::new("out-json");
    let p = h.run(&["plan", "-o", "json"]);
    assert_eq!(p.code(), 2, "{}", p.all());
    let v: Value = serde_json::from_str(&p.out()).expect("plan JSON is still a bare Plan object");
    assert_eq!(v["steps"].as_array().unwrap().len(), 24);
    assert!(v["steps"][0]["changes"][0].as_str().unwrap().contains("new custom zone"));
    let with_flag = h.run(&["plan", "--no-color", "-o", "json"]);
    assert_eq!(with_flag.out(), p.out());
}

#[test]
fn a_destroy_plan_shows_what_goes_and_counts_it_as_a_destroy() {
    let h = Harness::new("out-destroy");
    assert_eq!(h.apply_and_confirm().code(), 0);
    h.set_config(|t| {
        t.replace(
            "metadata: {name: lab-to-internet}\nspec:",
            "metadata: {name: lab-to-internet}\nspec:\n  ensure: absent",
        )
    });
    let p = h.run(&["plan"]);
    assert_eq!(p.code(), 2, "{}", p.all());
    let out = p.out();
    assert!(out.contains("  - destroy\n"), "{out}");
    assert!(out.contains("# FirewallPolicy/lab-to-internet will be destroyed"), "{out}");
    assert!(squash(&out).contains("- name = \"lab-to-internet\" -> null"), "{out}");
    assert!(out.contains("Plan: 0 to add, 0 to change, 1 to destroy."), "{out}");
    // The policy's zone ids come back as the zone names, through the id-to-name map print_plan builds.
    let lab_zone =
        h.standin.with(|s| s.zones.iter().find(|z| z["name"] == "lab").unwrap()["id"].as_str().unwrap().to_string());
    assert!(squash(&out).contains("- source.zoneId = \"lab\" -> null"), "{out}");
    assert!(!out.contains(&lab_zone), "no raw zone id: {out}");
}

#[test]
fn an_order_only_plan_counts_the_reorder_as_the_one_change() {
    let h = Harness::new("out-order");
    assert_eq!(h.apply_and_confirm().code(), 0);
    h.standin.with(|s| {
        let held = s.ordering.values_mut().find(|(before, _)| before.len() == 2).expect("a pair with two policies");
        held.0.reverse();
    });
    let p = h.run(&["plan"]);
    assert_eq!(p.code(), 2, "{}", p.all());
    let out = p.out();
    assert!(out.contains("# PolicyOrder/iot->gateway will be updated in-place"), "{out}");
    assert!(out.contains("~ policies = [\"iot-to-gateway-services\", \"iot-to-gateway-rest\"]"), "{out}");
    assert!(out.contains("Plan: 0 to add, 1 to change, 0 to destroy."), "{out}");
    assert!(!out.contains("  + create"), "only the symbols in use are listed: {out}");
}

/// Runs the binary with a pseudo-terminal as stdin and stdout, feeding it `input`.
fn in_terminal(h: &Harness, args: &[&str], input: &str) -> String {
    let q = |s: &str| format!("'{s}'");
    let mut cmd = vec![q(env!("CARGO_BIN_EXE_udm-reconciler"))];
    cmd.extend(args.iter().map(|a| q(a)));
    cmd.extend(["-f".into(), q(&h.config.to_string_lossy()), "--data-dir".into(), q(&h.data.to_string_lossy())]);
    let cmd = cmd.join(" ");
    // The input pipe stays open for a few seconds: at its end `script` sends an end-of-file to the
    // terminal, which would reach the prompt before the answer does.
    let script = if cfg!(target_os = "macos") {
        format!("(printf '{input}'; sleep 3) | script -q /dev/null sh -c \"{}\"", cmd.replace('"', "\\\""))
    } else {
        format!("(printf '{input}'; sleep 3) | script -qec \"{}\" /dev/null", cmd.replace('"', "\\\""))
    };
    let out = std::process::Command::new("sh")
        .arg("-c")
        .arg(script)
        .env("SSH_CONNECTION", "192.168.1.20 50000 192.168.1.1 22")
        .env_remove("NO_COLOR")
        .env("TERM", "xterm")
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).replace('\r', "")
}

#[test]
fn the_apply_prompt_at_a_terminal_accepts_only_yes_and_colors_the_plan() {
    let h = Harness::new("out-prompt");
    let declined = in_terminal(&h, &["apply"], "no\\n");
    assert!(declined.contains("Do you want to perform these actions?"), "{declined}");
    assert!(declined.contains("Only 'yes' will be accepted to approve."), "{declined}");
    assert!(declined.contains("Enter a value: "), "{declined}");
    assert!(declined.contains("\x1b[32m+\x1b[0m create"), "a terminal gets color: {declined:?}");
    assert!(h.runs().is_empty(), "an answer other than yes starts no run");
    assert!(h.standin.writes().is_empty());

    let accepted = in_terminal(&h, &["apply", "--confirm-within", "1", "--poll-ms", "50"], "yes\\n");
    assert!(accepted.contains("applying in the background"), "{accepted}");
    assert!(accepted.contains("Creation complete"), "{accepted}");
    assert!(!accepted.contains("Apply complete!"), "unconfirmed, so no success: {accepted}");
    assert_eq!(h.runs().len(), 1);
}
