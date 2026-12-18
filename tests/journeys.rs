//! Journeys through the built binary against the in-process stand-in of the UniFi Network API.
//! Intent sources: the SCR-67 builder spec (commands, guards, before-images, detached apply with
//! confirm-or-revert, secrets) and the brief's requirement that secrets live only in root-only files.

mod support;
use serde_json::{json, Value};
use support::*;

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
    assert!(p.out().contains("23 to create, 0 to update, 0 to delete"), "{}", p.out());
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
    assert!(p.out().contains(&format!("REFUSED [{guard}]")), "wanted {guard}: {}", p.out());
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
    assert!(p.out().contains("REFUSED [clients-present]") && p.out().contains("1 client(s)"), "{}", p.out());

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
    assert!(p.out().contains("REFUSED [zone-in-use]"), "{}", p.out());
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
    for f in ["plan.json", "before.json", "after.json", "journal.json", "log", "status.json"] {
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
    assert!(p.out().contains("securityConfiguration.passphrase: changed (value not shown)"), "{}", p.out());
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
    assert!(p.out().contains("passphrase: changed"), "{}", p.out());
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
    assert!(p.out().contains("REFUSED [wifi-in-use]"), "{}", p.out());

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
    });
    assert_eq!(h.run(&["plan"]).code(), 0);
}
