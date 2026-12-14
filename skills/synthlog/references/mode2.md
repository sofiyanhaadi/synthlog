# Mode 2: environments, scenarios and runs

A scenario describes what happens (activities); the environment says who and what is there (segments, users, hosts, devices). synthlog routes every activity to the devices and host agents that would see it, and each writes its own log line from the same activity, so IPs, ports, users, command lines and times agree across vendors.

## 1. Environment

A file in the workspace's `environments/` folder (schema: `synthlog schema environment`). The built-in `lab-default` can be used instead for quick tests.

```yaml
id: examplecorp
org: {name: ExampleCorp, dns_domain: corp.example.com, ad_domain: EXAMPLECORP, timezone: Asia/Jakarta}
segments:
  - {name: internet, cidr: 203.0.113.0/24, external: true}
  - {name: dmz,      cidr: 10.10.50.0/24}
  - {name: user_lan, cidr: 10.20.0.0/16}
users:
  - {name: finance.user01, dept: Finance}
  - {name: it.admin, dept: IT, privileged: true}
hosts:
  - {name: FIN-LT-0231, ip: 10.20.31.45, os: windows11, owner: finance.user01, role: workstation,
     agents: [windows_security, sysmon, vision_one]}
  - {name: portal, fqdn: portal.example.com, ip: 10.10.50.20, os: ubuntu22, role: web}
devices:
  - id: fgt-dc-01
    profile_family: fortinet.fortigate
    hostname: FGT-DC-01
    source_ip: 10.0.0.11              # only for --identity bind
    inline: true                      # can block, not only watch
    interfaces:
      port1: {segment: internet, role: wan}
      port5: {segment: dmz, role: dmz}
      port6: {segment: user_lan, role: lan}
    features: [ips]
  - id: pa-dc
    profile_family: panw.panos
    inline: true
    interfaces:
      ethernet1/1: {segment: internet, zone: untrust}
      ethernet1/3: {segment: dmz, zone: dmz}
    features: [threat]
```

```
synthlog -w infra-a env check examplecorp --json
```

- `profile_family` comes from the product choice (SKILL.md "Choosing products"); never pick one yourself.
- A device sees traffic between two segments it has interfaces on; its log uses those interface names, roles and zones. An address outside every segment counts as the first `external` segment.
- Cisco ASA (`cisco.asa`): name the interfaces as the ASA does (`outside`, `inside`, `dmz`) and give each a `role` (`wan`, `dmz`, `lan`): the role decides whether a connection is logged as inbound or outbound. One allowed connection gives two lines, Built and Teardown, with the same connection number, the same time and duration 0:00:00.
- `net.exploit` is only logged by devices with an IPS feature (`ips` for FortiGate, `threat` for PAN-OS).
- Host agents: `windows_security` (Windows Security log), `sysmon` (Sysmon), `vision_one` (Vision One alerts, only through `detect`).
- `org.timezone` sets the local time of device logs that write local time.

## 2. Scenario

A file in `scenarios/` (schema: `synthlog schema scenario`). Times are offsets from `start`; `start` needs a zone (`Z` or `+07:00`).

```yaml
id: log4shell-dmz
environment: examplecorp
start: 2026-11-30T07:00:00Z
duration: 2h
seed: 42
background:
  - {activity: net.connection, from: "segment:user_lan", to: "segment:internet", rate: 20/min}
  - {activity: auth.logon, hosts: "role:workstation", rate: 2/min}
steps:
  - id: s1-exploit
    at: "+00:05:12"
    mitre: [T1190]
    activities:
      - type: net.exploit
        src: 203.0.113.77
        dst: "host:portal"
        port: 80
        cve: CVE-2021-44228
        url: /api/v1/login
        user_agent: "Mozilla/5.0 (placeholder)"
        outcome: detected
  - id: s2-macro-powershell
    at: "+00:41:00"
    mitre: [T1059.001]
    activities:
      - type: host.process
        host: FIN-LT-0231
        user: finance.user01
        parent: 'C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE'
        image: 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
        command_line: "powershell.exe -NoP -W Hidden -Enc <placeholder>"
        detect: {vision_one: "Suspicious Encoded PowerShell Spawned by Office Application"}
    expect:
      - {siem: wazuh, rule_id: "<rule id the user expects>", note: "what should fire"}
red_herrings:
  - id: rh-1
    at: "+01:10:00"
    activities:
      - {type: auth.logon, host: FIN-LT-0231, user: finance.user01, outcome: failure, count: 3}
    note: "Mistyped password after the lock screen, not an attack"
```

Activities and who logs them:

| `type` | Main fields | Logged by |
|---|---|---|
| `net.connection` | `src`, `dst`, `port`, `proto` (tcp/udp/icmp), `app`, `bytes` or `bytes_sent`/`bytes_received`, `outcome` allowed/blocked | firewalls on the path (traffic log) |
| `net.exploit` | `src`, `dst`, `port`, `cve`, `url`, `user_agent`, `outcome` detected/blocked | firewalls on the path with an IPS feature (IPS/threat log, the vendor's own signature for the CVE) |
| `auth.logon` | `host`, `user`, `logon_type` (2, 3, 10), `source_ip`, `outcome` success/failure, `reason` bad_password/unknown_user, `privileged` | `windows_security` (4624, 4625; 4672 when privileged) |
| `account.change` | `host`, `actor`, `target`, `action` (created is logged today) | `windows_security` (4720) |
| `host.process` | `host`, `user`, `image`, `command_line`, `parent`, `parent_command_line`, `file_info`, `integrity` | `sysmon` (event 1); plus an alert per `detect` entry |
| `host.network` | `host`, `user`, `process`, `dst`, `port` | `sysmon` (event 3) |
| `host.file` | `host`, `user`, `process`, `path`, `action` (create is logged today) | `sysmon` (event 11) |

- Endpoints (`src`, `dst`): an IP, a host name, or `host:NAME`; add `country` for GeoIP-style fields.
- Volume: for an upload or exfiltration give `bytes_sent` (the source's side, e.g. `bytes_sent: 80000000000`); `bytes` alone counts as a download with a tenth of it sent. FortiGate, PAN-OS and ASA traffic logs show these numbers.
- A host with `role: dc` in the environment is a domain controller: `account.change` there creates a domain account, on any other host a local one. Log on with the same account name later and it has the same SID. Put the activity on the DC for `net user ... /add /dom`.
- `user: SYSTEM` (also `LOCAL SERVICE`, `NETWORK SERVICE`) is the service account. `integrity` follows the user: System for those, High for a `privileged` user of the environment, else Medium; set it when the attack needs another level.
- Sysmon's OriginalFileName, Description, Product, Company and FileVersion are known for common Windows programs in their own folder (`C:\Windows\System32\nltest.exe`). Any other program has `-`; for a renamed or third-party tool state what the report gives: `file_info: {original_file_name: rclone.exe, description: ..., product: ..., company: ..., file_version: ...}`. Do not invent values.
- `count: N` repeats an activity N times, 1 to 5 seconds apart.
- `outcome: blocked` on network activities: devices before the first inline blocker log it as passing, the blocker logs the block. With no inline device able to block, `scenario check` warns.
- `path: [device ids]` (net activities only) forces which devices see it.
- `detect: {vision_one: "<model>"}` on `host.process` also writes one Vision One alert with the same host, user and command line. The model must exist in the `models` pool of the Vision One profile (`synthlog profile show trendmicro.vision_one.alert --json`, under `profile.pools.models`); an unknown model fails `scenario check` with exit 1. A model the user needs that is not there can be added to a workspace override of the profile, as `synthetic: true` if it is not taken from a real alert (see references/ips-signatures.md for the same procedure).
- `raw: {DEVICE_ID: [lines]}` on a step writes literal lines at that time, for log types no profile covers.
- Background: `net.connection` with `from`/`to` segments, `auth.logon` with `hosts: "role:NAME"`; `rate` like `20/min`; `pattern: steady` or `diurnal` (busier in local working hours). Background never reuses the addresses of steps or red herrings.
- Red herrings look suspicious but are benign; `note` is required and ends up in the ground truth.
- Payloads stay placeholders or plain strings (rule 6): describe the technique in fields, do not write working payloads.

## 3. Check, dry-run, run

```
synthlog -w infra-a scenario check log4shell-dmz --json
synthlog -w infra-a run log4shell-dmz --dry-run --json
synthlog -w infra-a run log4shell-dmz --json
synthlog -w infra-a run log4shell-dmz --mode realtime --speed 10x --out @wazuh-lab --dry-run
```

- `scenario check` lists, per activity, the observers (device or `host/agent`), profile, event type and outcome, plus warnings: activities nobody logs, CVEs without a signature in a device's profile (see references/ips-signatures.md), `verified: false` or `synthetic: true` pool entries, GeoIP countries on private addresses, unusable profiles. Fix errors (exit 1, `error.path` names the field); tell the user about warnings.
- `--mode backfill` (default) renders the whole timeline at once with the scenario's own times. Same scenario and seed give a byte-identical bundle.
- `--mode realtime --speed Nx` plays the timeline in wall-clock time from now, N times faster (background rates speed up too). Log times are the scheduled send times, which is what SIEM correlation rules need. `run.json` reports lateness; anything over 1 s is a problem to report.
- The default `--out` is `file:` (`logs/` inside the run folder). Other targets follow rule 4.

## 4. The run folder

`runs/<scenario>-<time>/` in the workspace:

- `GROUND_TRUTH.md`: timeline of steps and red herrings (UTC and local time, MITRE, observers, event ids, `expect`), red herring notes, detection alerts, background summary, events that used synthetic signatures.
- `manifest.jsonl`: one line per log line, with `label` (`attack`, `benign`, `background`), `step`, `device`, `profile`, `event_type`, `expect`; in realtime also `lateness_ms`. It is never sent to the SIEM.
- `run.json`: seed, profile revisions and hashes, counts per device and label, warnings, status (`completed`, `interrupted`, `failed`).
- `scenario.resolved.yaml`: the scenario and environment as used.

To compare with the SIEM, give the user the step times from `GROUND_TRUTH.md` and the `expect` entries; matching alerts is manual in v1.
