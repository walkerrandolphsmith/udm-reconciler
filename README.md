# udm-reconciler

Declare VLANs, WiFi names and firewall rules in YAML, log in to your UniFi console over SSH, and run one
program that makes the console match. It validates the file, shows a plan, applies it, and puts everything
back unless you confirm within five minutes.

- Runs **on** the console as one static aarch64 Linux program. Nothing to install, nothing outside `/data`.
- Changes things only through UniFi Network's documented local API (v1, with an API key), so every change is
  stored by the Network app, shown in its UI and kept across reboots and firmware updates.
- Built for the zone-based firewall of Network 10.1 and newer.
- Supports any UniFi OS console running Network 10.1 or newer, but it has not yet been run on one. All
  commands, including `apply`, `confirm` and the automatic revert, have been tested only against an
  in-process stand-in of the API, so treat your first `plan` and your first apply as tests of your own setup
  and recovery path.
- Runs when you run it. There is no background loop.

> **Read this first.** A wrong network or firewall change can cut you off from your own console. The guards,
> the before-images and the automatic revert exist for that, but you are still changing a live network. Read
> [Recovery](#recovery) before your first apply.

## Contents

[How it works](#how-it-works) · [Example session](#example-session) · [Install](#install) · [API key](#create-the-api-key) · [Write the config](#write-the-config) ·
[First plan](#first-plan) · [Two-phase rollout](#two-phase-rollout) · [Apply, confirm, rollback](#apply-confirm-and-rollback) ·
[Guards](#guards) · [Recovery](#recovery) · [Reference](#reference) · [Build](#build-from-source)

## How it works

```
 your computer                     UniFi console (over SSH)
 ┌───────────┐  scp / curl   ┌──────────────────────────────────────┐
 │ udm.yaml  │ ────────────► │ /data/udm-reconciler/                │
 └───────────┘               │   bin/  state/  runs/  secrets/      │
                             │   api-key                            │
                             └──────────────────────────────────────┘
 validate ─► plan ─► apply ─► detached worker ─► UniFi Network API (127.0.0.1)
                                  │
                       confirm within 5 min ─► keep
                       no confirm / failure ─► restore before-images
```

1. `plan` reads the console, compares it with your YAML and prints the difference. It writes nothing.
2. `apply` shows the plan, asks for `yes`, plans again, saves a **before-image** of every object it will
   touch, then hands the work to a worker that is detached from your SSH session.
3. The worker applies the steps and waits for `udm-reconciler confirm` from any session. If you do not
   confirm in time, or any write fails, it restores the before-images, deletes what it created, and checks the
   console again. Closing your SSH session does not stop it.

Only objects the YAML names are touched. Anything else on the console is left alone, and nothing is deleted
unless you write `ensure: absent`.

## Example session

The input is a Kubernetes-style YAML file. These three documents are excerpts from
[`examples/three-vlans.yaml`](examples/three-vlans.yaml): a network, its WiFi name and one firewall policy.

```yaml
apiVersion: udm-reconciler/v1alpha1
kind: Network
metadata: {name: trusted}
spec:
  vlanId: 20
  gateway: 192.168.20.1/24
  dhcp: {start: 192.168.20.6, stop: 192.168.20.254}
  zone: trusted
  mdnsForwarding: true
---
apiVersion: udm-reconciler/v1alpha1
kind: WifiBroadcast
metadata: {name: trusted}
spec:
  ssid: ExampleTrusted
  network: trusted
  security: wpa2-wpa3
  frequenciesGhz: [2.4, 5]
---
# Trusted devices may start connections to IoT devices; replies always pass.
apiVersion: udm-reconciler/v1alpha1
kind: FirewallPolicy
metadata: {name: trusted-to-iot}
spec:
  from: {zone: trusted}
  to: {zone: iot}
  action: allow
```

`plan` prints what would change. It writes nothing. The output below is captured from the test stand-in
(UniFi Network 11.0.99) with the whole example file, so the full plan has 23 creates and one reorder. Blocks
between the ones shown are trimmed; the shown blocks are copied as printed:

```text
$ bin/udm-reconciler plan -f udm.yaml
Site default (UniFi Network 11.0.99)

Resource actions are indicated with the following symbols:
  + create
  ~ update in-place

udm-reconciler will perform the following actions:

  # Network/trusted will be created
  + resource "Network" "trusted" {
      + dhcp.start     = "192.168.20.6"
      + dhcp.stop      = "192.168.20.254"
      + gateway        = "192.168.20.1/24"
      + mdnsForwarding = true
      + vlanId         = 20
      + zone           = "trusted"
    }

  # WifiBroadcast/trusted will be created
  + resource "WifiBroadcast" "trusted" {
      + frequenciesGhz = [2.4, 5]
      + network        = "trusted"
      + security       = "wpa2-wpa3"
      + ssid           = "ExampleTrusted"
    }

  # FirewallPolicy/trusted-to-iot will be created
  + resource "FirewallPolicy" "trusted-to-iot" {
      + action    = "allow"
      + from.zone = "trusted"
      + to.zone   = "iot"
    }

  ... 20 more blocks ...

  # PolicyOrder/iot->gateway will be updated in-place
  ~ resource "PolicyOrder" "iot->gateway" {
      ~ policies = ["iot-to-gateway-services", "iot-to-gateway-rest"]
    }

Plan: 23 to add, 1 to change, 0 to destroy.
```

`apply` shows the same plan, asks for `yes`, then saves before-images and hands the work to a worker. The
prompt text is the program's own. The lines after it are the captured run, trimmed in the middle:

```text
$ bin/udm-reconciler apply -f udm.yaml
...the plan above...

Do you want to perform these actions?
  Only 'yes' will be accepted to approve.

  Enter a value: yes
run 20261223T042629Z: applying in the background; it survives this SSH session closing.
FirewallZone/trusted: Creation complete
FirewallZone/iot: Creation complete
FirewallZone/lab: Creation complete
Network/trusted: Creation complete
...
PolicyOrder/iot->gateway: Modification complete

Applied, awaiting confirmation. 23 added, 1 changed, 0 destroyed.
Run `udm-reconciler confirm` from any session within 300 seconds to keep these changes; otherwise they are reverted.
```

Then, from this or any other session, within five minutes:

```text
$ bin/udm-reconciler confirm
run 20261223T042629Z confirmed; the changes are kept.
```

The apply session then prints its last line, and a second `plan` shows nothing left to do:

```text
Apply complete! Resources: 23 added, 1 changed, 0 destroyed.

$ bin/udm-reconciler plan -f udm.yaml
Site default (UniFi Network 11.0.99)

No changes. The console matches the declared state.

Plan: 0 to add, 0 to change, 0 to destroy.
```

## Install

On the console, over SSH (use the release you want in place of `latest`):

```sh
mkdir -p /data/udm-reconciler/bin && cd /data/udm-reconciler/bin
curl -fsSLO https://github.com/walkerrandolphsmith/udm-reconciler/releases/latest/download/udm-reconciler-aarch64-linux
curl -fsSLO https://github.com/walkerrandolphsmith/udm-reconciler/releases/latest/download/udm-reconciler-aarch64-linux.sha256
sha256sum -c udm-reconciler-aarch64-linux.sha256      # must print: OK
mv udm-reconciler-aarch64-linux udm-reconciler && chmod 755 udm-reconciler
./udm-reconciler version
```

Files under `/data` survive reboots and
firmware updates; nothing else is installed.

## Create the API key

Only an administrator can do this, in the UniFi Network web app:
**Settings → Control Plane → Integrations** (named *API Access* in some versions) → create a key. It is shown
once. Save it on the console:

```sh
umask 077
cat > /data/udm-reconciler/api-key        # paste the key, press Enter, then Ctrl-D
chmod 600 /data/udm-reconciler/api-key
```

The program refuses to run if the key file, or any WiFi password file, can be read by anyone but its owner.

## Write the config

Resources are Kubernetes-style YAML documents (`apiVersion: udm-reconciler/v1alpha1`). Start from
[`examples/three-vlans.yaml`](examples/three-vlans.yaml): a trusted, an IoT and a lab network, a WiFi name
for each, and explicit policies for the six pairs between those three zones, each zone's access to the internet, and IoT
and lab access to the gateway and the internal zone. Every other pair (for example trusted to the gateway,
or the console's internal zone to a custom zone) keeps the console's default rules. Every name, subnet and WiFi name in the
examples is generic; use your own.

| Kind | What it declares |
| --- | --- |
| `Console` | API address (default `https://127.0.0.1/proxy/network/integration`), site, API key file, `adminNetworks` |
| `Network` | VLAN id 2–4000, gateway with prefix, DHCP range, zone, internet access, isolation, mDNS forwarding |
| `WifiBroadcast` | SSID, the network it joins, `wpa2`, `wpa3` or `wpa2-wpa3`, bands, password file |
| `FirewallZone` | A custom zone. System zones (internal, external, gateway, vpn, hotspot, dmz) can gain or lose networks, never be declared |
| `FirewallPolicy` | `from` and `to` zones (optionally narrowed to networks, destination ports), protocol, `allow`, `block` or `reject`, connection states |

Every kind except `Console` accepts `ensure: present` (default) or `ensure: absent`.

**Secrets never go in the YAML.** A key named `password`, `passphrase`, `psk`, `apiKey` or `token` makes
`validate` fail. Put each WiFi password in `/data/udm-reconciler/secrets/<name>` (the resource name, or the
file named by `passwordFile`), mode 600, 8–63 characters. The plan reports a changed password as
`(sensitive value)` and never prints it.

A WiFi name containing `CHANGE-ME` is a placeholder; the program refuses it until you rename it.

Copy the YAML to the console from your computer:

```sh
scp udm.yaml root@<console-address>:/data/udm-reconciler/udm.yaml
```

Check it without touching the network:

```sh
/data/udm-reconciler/bin/udm-reconciler validate -f /data/udm-reconciler/udm.yaml
```

## First plan

`plan` is read-only and safe to run any time:

```sh
cd /data/udm-reconciler
bin/udm-reconciler plan -f udm.yaml
```

The output follows `terraform plan`: the site and version, a legend of the symbols in use, one block per
object under a `# Kind/name will be ...` heading (`+` green to create, `~` yellow to update in place, `-` red
to destroy), then the totals:

```text
  # Network/iot will be updated in-place
  ~ resource "Network" "iot" {
      ~ ipv4Configuration.dhcpConfiguration.ipAddressRange.start = "192.168.30.6" -> "192.168.30.10"
    }

Plan: 23 to add, 1 to change, 0 to destroy.
```

Every step counts once; a policy reorder (`PolicyOrder`) counts as a change. A new object lists the fields the
file declares, under the YAML names you wrote (`dhcp.start`, `to.ports`). An update lists only what
changes, under the console's field names, with known ids shown as object names, and a delete lists what it removes with `-> null`. Passwords are never shown (`(sensitive value)`).
Warnings and guard refusals appear in boxes after the totals; a refused plan reads `Plan blocked:` and its
actions will not run. With nothing to do it prints `No changes.` and zero totals.

Color is used only on a terminal. A pipe, `NO_COLOR`, `TERM=dumb` or `--no-color` keep the symbols and
spacing and drop the color. `-o json` is unchanged.
The exit code says what to do next: `0` nothing pending, `2` changes pending, `3` a guard refused something,
`1` an error, `4` invalid config. `inventory` lists every network, WiFi name, zone, policy and the number of
clients per network, each marked `declared`, `system` or `unmanaged`.

## Two-phase rollout

Moving devices between networks changes how they connect, so do it in two applies and never move the device
you are working from by surprise.

**Phase 1: add, move nothing.** [`examples/three-vlans.yaml`](examples/three-vlans.yaml) adds the new
networks, their zones, new WiFi names and the firewall policies. No existing device moves, because the
existing WiFi name is not mentioned.

1. `plan`, read it, then `apply`, then `confirm` within five minutes.
2. On each phone and computer, join its new WiFi name (once). Check that you can still reach the console.

**Phase 2: move the old name.** [`examples/three-vlans-phase2.yaml`](examples/three-vlans-phase2.yaml) adds
the WiFi name your IoT devices already use to the IoT network, keeping its password, so those devices
reconnect by themselves and need no re-pairing. Put the existing password in
`secrets/existing-home-wifi` first.

1. Make sure the computer you are applying from has already joined its new name. The guard refuses phase 2
   while your own wireless device connects through the name being moved.
2. `plan`, `apply`, `confirm`.

## Apply, confirm and rollback

```sh
bin/udm-reconciler apply -f udm.yaml        # shows the plan, asks you to type yes
bin/udm-reconciler confirm                  # from this or any other session, within 5 minutes
```

`apply` shows the plan, asks `Do you want to perform these actions?` (only `yes` approves; `--yes` skips it),
then prints the run ID and one `Kind/name: Creation complete` (or `Modification complete`, `Destruction complete`)
line as each action finishes. When every action has landed it prints `Applied, awaiting confirmation.` with the
totals and the seconds left. Only `confirm` turns that into `Apply complete! Resources: 23 added, 1 changed, 0 destroyed.`;
a failed, aborted or timed-out run prints its state and the revert result and never claims success. An apply with
nothing to do prints zero totals and starts no run.

If you do nothing, the worker puts everything back after the window (`--confirm-within 90s` or `10m` changes
it). Check that the console and your connection still work before you confirm.

```sh
bin/udm-reconciler rollback [run] [--yes] [--force]
```

`rollback` undoes a confirmed run from its before-images (the latest run by default). It refuses if the
console has changed since the run, unless you pass `--force`.

Each run leaves `runs/<time>/`: `plan.json`, `before.json`, `after.json`, `journal.json`, `status.json` and
`log` and `worker.out`, all mode 600.

## Guards

Guards run inside `plan`, so a refused step is visible before anything happens, and `apply` exits `3` with
no write sent. They refuse:

- any change to the **default network**, or to a network the console manages other than as a gateway (WAN
  settings are never written at all);
- changes to a system zone other than gaining or losing networks, and deleting a zone that still has networks;
- a rule that blocks TCP 22 or 443 to the console (the `gateway` zone) from a network you administer from, or
  that drops the console's replies to it: every network in `adminNetworks`, plus the network holding your own
  SSH address (read from `SSH_CONNECTION`). A rule limited to `INVALID` or `RELATED` packets is not refused.
  A name in `adminNetworks` that matches no network is refused, since it would protect nothing;
- changing or deleting those administration networks;
- deleting a network that still has connected clients;
- moving, disabling or deleting a WiFi name while your own wireless device connects through it;
- a VLAN id or subnet that overlaps another network, declared or not;
- changing a WiFi name that has several passwords, which would put them in the plan output.

The API gives each client's address but not its network, so client and subnet checks match addresses
against subnets.

## Recovery

If something goes wrong, from the least to the most drastic:

1. **A pending revert.** If you lose access during the five minutes, do nothing: the worker reverts by itself,
   and tries each restore again for about three minutes if the Network app is briefly unreachable.
2. **Reach the console another way.** The UniFi mobile app works through the cloud with no local network
   path. The console's front screen (UDM Pro) shows its address and status. Both let you reach the Network
   app even when the new rules block your computer.
3. **Roll back from SSH or the console's own address.** `bin/udm-reconciler rollback` restores before-images.
   After a console restart, a run that was waiting for confirmation is not reverted automatically, because the
   worker is gone; `plan` and `apply` warn about it and `rollback <run>` finishes the job.
4. **Undo in the Network app.** Everything the program writes is an ordinary Network object. Delete or edit it
   in the app, or use its backup feature.
5. **Restore a UniFi backup.** Take a backup in the Network app (or have automatic backups on) before the
   first apply, and restore it from *Settings → System → Backups* if everything else fails.

A WiFi password that the console never returns cannot be restored by a revert unless the program applied it
earlier; the plan warns about this beforehand. Set it again in the app in that case.

## Reference

```
udm-reconciler validate                 check the YAML offline
udm-reconciler plan                     show the difference (read-only)
udm-reconciler apply                    apply, then wait for confirm or revert
udm-reconciler confirm [run]            keep an applied run
udm-reconciler rollback [run]           undo a run from its before-images
udm-reconciler inventory                list what the console holds
options: -f FILE  --data-dir DIR  -o human|json  --no-color  --yes  --confirm-within 5m  --force
```

Exit codes: `0` nothing pending, `1` error, `2` changes pending, `3` refused by a guard, `4` invalid config,
`64` usage. The data directory defaults to `/data/udm-reconciler` (or `UDM_RECONCILER_DIR`).

Files: `bin/`, `state/` (`lock`, held by the running worker or rollback, and `applied-secrets/<name>`), `secrets/<name>`, `api-key`, `runs/<time>/`.
All are readable by root only. WiFi passwords sit in plain text in three of them: `secrets/<name>` (your
input), `state/applied-secrets/<name>` (the last password applied, used to notice a change and to restore it
on a revert) and, for a run that changes or deletes a WiFi broadcast, that run's `journal.json` (the password
to restore). A run's `before.json` also holds it on consoles that return passwords. Delete the `runs/`
directories you no longer need for rollback.

### Out of scope

Per-device VLAN override, switch-port VLANs and DHCP reservations (the documented API has no endpoints for
them), a continuous enforcement loop, running from another computer, more than one console or site, traffic
rules and QoS, IPv6, and the guest hotspot.

### How requests are sent

The program calls the console's own `curl` for HTTP and hands it the API key on standard input, so the key
never appears in a process listing and the binary carries no TLS code. It talks only to `127.0.0.1` and
accepts the console's self-signed certificate there.

## Build from source

```sh
cargo test                                   # unit and journey tests against an in-process API stand-in
rustup target add aarch64-unknown-linux-musl
cargo build --release --target aarch64-unknown-linux-musl   # static binary for the console
```

The tests check every request body against the published UniFi Network API 10.1.68 and 11.0.99 schemas
(extracts in `tests/fixtures`, regenerated with `scripts/extract-api-schemas.py`). Pushing a tag such as
`v0.1.0` runs the release workflow, which publishes the aarch64 build with its SHA-256 checksum.

## License

Apache-2.0. See [LICENSE](LICENSE). Not affiliated with Ubiquiti Inc.; UniFi is a trademark of its owner.
