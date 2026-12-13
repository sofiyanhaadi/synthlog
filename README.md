# synthlog

[![CI](https://github.com/sofiyanhaadi/synthlog/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/sofiyanhaadi/synthlog/actions/workflows/ci.yml)
[![Clean clone](https://github.com/sofiyanhaadi/synthlog/actions/workflows/clean-clone.yml/badge.svg?branch=main)](https://github.com/sofiyanhaadi/synthlog/actions/workflows/clean-clone.yml)
[![Release](https://img.shields.io/github/v/release/sofiyanhaadi/synthlog)](https://github.com/sofiyanhaadi/synthlog/releases)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](#install)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/sofiyanhaadi/synthlog/blob/main/LICENSE)

Synthetic vendor security logs for SIEM testing: YAML in, vendor-format log lines out.

synthlog generates security logs in the format of real products (FortiGate, PAN-OS, Check Point,
Cisco ASA, Windows Security, Sysmon, Trend Micro Vision One and more) and sends them to a SIEM, so you can
test pipelines, decoders, parsers and detection rules when the real product is not in your lab.

**Status:** pre-release (0.x), installed from GitHub. Formats and commands may still change.

> [!IMPORTANT]
> For labs and test systems you own or are authorized to test. Fake security events sent to a
> production SIEM can open real tickets and trigger automated responses. See
> [Responsible use](#responsible-use).

## Why

- A SIEM content team rarely has every product its customers run. Decoders and rules for a
  firewall you do not own are hard to test without its logs.
- Real logs from clients cannot be shared or committed, and public samples are few and static.
- An attack seen by several products (firewall, IPS, Windows, EDR) should produce log lines that
  agree on IPs, users, hosts and times, so correlation rules can be tested end to end, with a
  record of which lines are malicious.

## What it does

It has two modes:

- **Mode 1, `fire` and `replay`:** send many events of one profile (or a weighted mix of
  profiles) at a given rate, with optional edge cases, or replay a sample file with fresh
  timestamps. Use it to test ingestion, parsing and load.
- **Mode 2, `run`:** play a scenario (attack steps, benign red herrings, background noise)
  against a described environment. Every device that would see an activity writes its own log
  line with the same IPs, users, hosts and times. Each run writes ground truth that labels
  every line.

## What it is and is not

- It is a deterministic CLI. The same seed and the same synthlog version give the same output.
- There is no LLM inside synthlog, and no API key, account or telemetry. An LLM agent (Claude
  Code, Codex and similar) can operate it through the bundled skill, but the tool works the
  same without one.
- It only sends over the network to the target you name with `--out`. Without `--out`, `fire`
  and `replay` print to stdout and `run` writes files in its run folder.
- It is for lab use against systems you are authorized to test. See [Responsible use](#responsible-use).
- It does not run attacks, create packets or pcaps, or produce working exploits or malware.
  Attack payloads are plain strings inside log fields.
- It does not check whether your SIEM raised an alert. You compare the alerts with the run's
  `GROUND_TRUTH.md` yourself.

## Install

Python 3.11 or newer is required.

synthlog is installed straight from this repository with [pipx](https://pipx.pypa.io/), which
needs `git` on your `PATH`:

```
pipx install git+https://github.com/sofiyanhaadi/synthlog
synthlog version
```

To update to the latest `main`, reinstall (`pipx upgrade` does not see new commits while the
version number stays the same):

```
pipx install --force git+https://github.com/sofiyanhaadi/synthlog
```

To install a release, name its tag. Releases are listed on the
[Releases page](https://github.com/sofiyanhaadi/synthlog/releases):

```
pipx install git+https://github.com/sofiyanhaadi/synthlog@v0.2.0
```

To keep one exact build of `main`, for example across a team, install a commit:
`pipx install git+https://github.com/sofiyanhaadi/synthlog@<commit>`.

For development, from a clone:

```
git clone https://github.com/sofiyanhaadi/synthlog
cd synthlog
python -m venv .venv
. .venv/bin/activate          # Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
```

### Samples

Sample logs from other projects are not part of this repository. Download them once:

```
synthlog samples fetch              # the packages the bundled profiles use
synthlog samples fetch --all        # every package in the manifest
synthlog samples fetch --only fortinet_fortigate
```

Samples go to `$SYNTHLOG_HOME/samples/` together with the upstream `LICENSE.txt` and a
`SOURCE.md` (URL, commit, download date). Generating logs from the bundled profiles does not
need them. `profile validate`, `profile scaffold` from Elastic references and `samples resolve`
do. A few small synthetic samples (fictional organization, documentation IP ranges) are in
[`samples/`](https://github.com/sofiyanhaadi/synthlog/blob/main/samples/README.md).

## Quick start

All state lives under `SYNTHLOG_HOME` (default `~/.synthlog`). To keep it somewhere else:

```
export SYNTHLOG_HOME=~/work/synthlog-home     # PowerShell: $env:SYNTHLOG_HOME = "..."
```

### Mode 1: fire logs from a profile or a stream

Look at what would be sent first. `--dry-run` prints the plan and a few sample lines and sends
nothing:

```
synthlog fire fortinet.fortigate.utm_ips -n 5 --dry-run
```

Fire one profile. `--out` decides where the lines go:

```
synthlog fire fortinet.fortigate.utm_ips -n 100                     # stdout (default, '-')
synthlog fire fortinet.fortigate.utm_ips -n 100 --out file:out      # files in a folder
synthlog fire fortinet.fortigate.utm_ips -n 100 --edge-cases 5% --out "syslog://192.0.2.10:514?proto=udp"
synthlog fire fortinet.fortigate.traffic --rate 200/s --duration 15m --out "syslog://192.0.2.10:514?proto=tcp"
synthlog fire fortinet.fortigate.utm_ips -n 100 --out "https://siem.example.com:8088/ingest?token_env=SIEM_TOKEN"
synthlog fire fortinet.fortigate.utm_ips -n 100 --out @wazuh-lab    # named target in synthlog.yaml
```

`--out` forms: `-`, `file:<dir>`, `syslog://host:port?proto=udp|tcp` (TCP also takes
`&framing=lf|octet`), `http(s)://host:port/path` (NDJSON; `&batch=N`, `&token_env=NAME`),
`wazuh-agent://host:port` (as a registered Wazuh agent, see
[Send as a Wazuh agent](#send-as-a-wazuh-agent)), and `@name` for a target defined in the
workspace's `synthlog.yaml`. Tokens are read from the environment variable you name, never from
a file. Relative `file:` paths are relative to the active workspace.

Fire a weighted mix from a stream file. The example workspace has a stream with six profiles
from FortiGate, PAN-OS and Check Point:

```
synthlog -w examples/workspaces/examplecorp fire --stream dc-firewalls -n 1000 --dry-run
synthlog -w examples/workspaces/examplecorp fire --stream dc-firewalls -n 1000 --out file:out
```

Replay a sample file with new timestamps:

```
synthlog samples resolve <ref>        # print the local path of a sample reference
synthlog replay PATH --profile panw.panos.traffic --retime now --out file:out
```

Every `fire`, `replay` and `run` writes a `run.json` with the counts, rate, errors and the
profile versions it used. All commands take `--json`.

### Mode 2: run a scenario

The example workspace `examplecorp` describes a small company and a scenario `log4shell-dmz`:
Log4Shell against a DMZ web server (seen by FortiGate and PAN-OS), then an encoded PowerShell
command on a finance laptop (Sysmon and Vision One), plus a benign red herring and background
traffic.

```
synthlog -w examples/workspaces/examplecorp scenario check scenarios/log4shell-dmz.yaml
synthlog -w examples/workspaces/examplecorp run log4shell-dmz --dry-run
synthlog -w examples/workspaces/examplecorp run log4shell-dmz --mode backfill
```

`scenario check` validates the file and prints a routing table: which device logs which
activity with which profile. `--mode backfill` renders the whole timeline at once with the
scenario's own timestamps. Without `--out` the lines are written to files in the run folder.
`--mode realtime --speed 10x --out "syslog://..."` plays it in wall-clock time instead.

To keep your changes apart from the repository, copy the example first:
`synthlog workspace init mylab --from examples/workspaces/examplecorp`.

A run folder is `<workspace>/runs/<run id>/` and contains:

| File | Content |
|---|---|
| `GROUND_TRUTH.md` | Which events are malicious, benign or background, with the steps, MITRE technique ids and expected alerts |
| `manifest.jsonl` | One record per generated line, with its label, device and scheduled time |
| `scenario.resolved.yaml` | The scenario and environment after defaults were applied |
| `run.json` | Counts per device, target, seed, profile versions and hashes, warnings, lateness (realtime) |
| `logs/<device>.log` | The lines, when the target is `file:` |

### Send as a Wazuh agent

Wazuh applies its Windows rules only to events that arrive from an agent. synthlog can send as
one over the network; nothing is installed or changed on the manager except one agent record.
Windows Security and Sysmon events were tested this way against Wazuh 4.9.0
([rules that fired](docs/compatibility.md#the-agent-path)).

Register an agent once. Its key goes to a new file that you name; synthlog never prints it:

```
synthlog wazuh-agent enroll wazuh.example.com --name synthlog-lab --key-file ~/synthlog-lab.key --ca-cert manager.pem
```

`--ca-cert` takes the manager's enrollment certificate. `--insecure` skips the check (lab only),
and `--password-env NAME` names the variable with the enrollment password if there is one. Then
send as that agent:

```
synthlog fire microsoft.windows.security -n 20 --out "wazuh-agent://wazuh.example.com:1514?key_file=~/synthlog-lab.key"
```

Without `key_file`, the key is read from the environment variable `WAZUH_AGENT_KEY` (or the one
named by `?key_env=NAME`). All devices of a run share the one agent. Do not use the key of a
real agent: the manager accepts one sender per key. More in
[docs/compatibility.md](docs/compatibility.md#the-agent-path).

## Workspaces

A workspace is one folder per simulated infrastructure: environment, streams, scenarios,
product defaults, named targets and run history. Changing one workspace does not touch another.

```
synthlog workspace init infra-a --description "HQ: FortiGate perimeter, PAN-OS in the DC"
synthlog workspace init infra-b --from infra-a      # independent copy, without runs/
synthlog workspace list
synthlog workspace show infra-a                     # contents, overrides, profiles changed since the last run
synthlog -w infra-a fire --stream dc-firewalls --dry-run
```

The active workspace comes from `--workspace/-w`, then `SYNTHLOG_WORKSPACE`, then the current
folder (or a parent) that holds `synthlog.yaml`, then a workspace named `default`. Put `-w`
right after `synthlog`. References between files stay inside the workspace folder. The home
folder is `SYNTHLOG_HOME`, default `~/.synthlog`. `workspace forget NAME` only removes a name
from the list and never deletes files.

## Using it with an agent

```
synthlog skill install --target claude --global     # ~/.claude/skills/synthlog/ for Claude Code
synthlog skill install --target agents              # a managed section in AGENTS.md of this folder
synthlog skill show                                 # print SKILL.md; "skill show mode2" prints a reference
```

Re-running `skill install` updates the files in place. Then ask the agent in plain language,
for example "send 1,000 FortiGate IPS logs with 5% edge cases to my lab at 192.0.2.10 over UDP".

What the agent does: finds or creates the right workspace, reads the workspace files so it does
not ask again for products and targets, writes profile, environment, stream and scenario YAML,
runs the check commands, shows a `--dry-run` and sends. What it does not do (rules in the skill,
and enforced where the tool can):

- It never approves a profile. `profile approve` refuses to run outside an interactive terminal.
- Before sending to anything other than stdout, a file or localhost, it shows the dry-run and
  waits for your yes.
- It does not pick products on its own and asks per SOC domain when the request is unclear.
- Values that do not come from a sample are marked `verified: false`.
- It does not write working exploits or malware, and reads samples only from the samples
  folder or paths you name. Anything an agent reads goes to its model provider, so do not point
  it at real client logs without thinking about that.

## Supported products

Library profiles that are approved (`synthlog profile list --json`):

| Vendor / product | Log type | Profile id | Representations | Notes |
|---|---|---|---|---|
| Check Point Firewall | firewall | `checkpoint.firewall.firewall` | default | Log Exporter format |
| Check Point Firewall | ips | `checkpoint.firewall.ips` | default | Log Exporter format |
| Cisco ASA | Connections (302013-302016, 302020, 302021, 106023) | `cisco.asa.traffic` | default | Free-text messages; no NAT is modeled |
| Fortinet FortiGate | traffic | `fortinet.fortigate.traffic` | default | |
| Fortinet FortiGate | utm/ips | `fortinet.fortigate.utm_ips` | default | IPS signatures per CVE, see the skill's `ips-signatures` guide |
| Microsoft Windows | Security (4624, 4625, 4648, 4672, 4720) | `microsoft.windows.security` | `xml`, `wazuh_eventchannel` | Over syslog these do not reach Wazuh's Windows rules; send them [as a Wazuh agent](#send-as-a-wazuh-agent) ([why](docs/compatibility.md#windows-events)) |
| Microsoft Windows | Sysmon (1, 3, 11) | `microsoft.windows.sysmon` | `xml`, `wazuh_eventchannel` | Same as Security |
| Palo Alto Networks PAN-OS | threat/vulnerability | `panw.panos.threat` | default | |
| Palo Alto Networks PAN-OS | traffic | `panw.panos.traffic` | default | |
| Trend Micro Vision One | alert | `trendmicro.vision_one.alert` | default | Collected through the vendor API in production; see below |

The catalog lists about 360 products by SOC domain, most of them with samples only and no
profile yet:

```
synthlog catalog domains
synthlog catalog list --domain firewall_ngfw
synthlog catalog search fortinet
```

Each product shows a status: `approved`, `validated`, `draft`, `stale` (approved, then edited)
or `samples_only`. For products without an approved profile, an agent or a person can build a
draft from samples with `synthlog profile scaffold`. See [CONTRIBUTING.md](https://github.com/sofiyanhaadi/synthlog/blob/main/CONTRIBUTING.md).
Vision One logs are produced as JSON lines; in production the SIEM pulls them from the vendor
API, so the ingest path you test differs.

## Profile lifecycle

A profile is a YAML file that describes one log type of one product. It moves through three
states:

1. `draft`: written by hand or by `profile scaffold` from sample lines.
2. `validated`: `profile validate ID --mark` rendered events and compared them with the
   samples (envelope, field names and order, column count, timestamps), and the profile passed.
3. `approved`: a human reviewed it and ran `profile approve ID`. This needs an interactive
   terminal and asks for a reviewer name; a handle is fine. The command stores a hash of the
   file. If an approved profile is edited later it is flagged and refused until it goes through
   the cycle again.

`fire`, `replay` and `run` use approved profiles only, unless you pass `--allow-draft`.
`profile validate --wazuh URL` can also check decoding against a Wazuh manager's `/logtest`
API, with credentials taken from the `WAZUH_API_USER` and `WAZUH_API_PASSWORD` environment
variables (see [docs/compatibility.md](https://github.com/sofiyanhaadi/synthlog/blob/main/docs/compatibility.md)).

## Responsible use

- Use synthlog only in labs and test systems that you own or are authorized to test. Sending
  fake security events to a production SIEM can trigger real alerts, tickets and automated
  responses.
- The tool sends only to the target given in `--out`. Check the host and port before you run.
- Attack payloads, such as JNDI lookup strings or encoded PowerShell commands, are inert text
  inside log fields. Nothing is executed and no network connection to those hosts is made.
- Some security products may flag files that contain attack-like strings, such as JNDI lookups
  or encoded commands. The sample files, golden test output and generated logs in this
  repository are inert and use documentation address ranges and fictional names. If your
  endpoint protection quarantines a file after cloning or after a run, that is why.
- All defaults use private (RFC 1918) or documentation address ranges and `example.com`.
  Do not add real client data to profiles, environments or scenarios.

## Documentation

| Document | What it covers |
|---|---|
| [`skills/synthlog/SKILL.md`](https://github.com/sofiyanhaadi/synthlog/blob/main/skills/synthlog/SKILL.md) | How an agent operates synthlog: rules, start of every task, choosing products |
| [`skills/synthlog/references/`](https://github.com/sofiyanhaadi/synthlog/tree/main/skills/synthlog/references) | Step-by-step guides: Mode 1, Mode 2, building profiles, IPS signatures. Also readable with `synthlog skill show NAME` |
| [`docs/compatibility.md`](https://github.com/sofiyanhaadi/synthlog/blob/main/docs/compatibility.md) | Tested SIEM version, decoders per profile, Python and OS support |
| [`samples/README.md`](https://github.com/sofiyanhaadi/synthlog/blob/main/samples/README.md) | The synthetic samples kept in this repository |
| `synthlog schema profile\|environment\|stream\|scenario\|workspace` | JSON Schema of every file type |

## Getting help and contributing

- **Bug or wrong output:** open an issue with the command, `synthlog version` and, if you can,
  a minimal file that reproduces it.
- **A product or log type you need:** open an issue first. Say which product and version, which
  log type, and where redistributable or synthetic samples can come from. `synthlog catalog
  search NAME` shows whether it is already known.
- **A new or improved profile:** see [CONTRIBUTING.md](https://github.com/sofiyanhaadi/synthlog/blob/main/CONTRIBUTING.md).
- **A security problem in synthlog:** report it privately, see [SECURITY.md](https://github.com/sofiyanhaadi/synthlog/blob/main/SECURITY.md).

## Acknowledgements

synthlog is inspired by two projects:

- [EvidenceForge](https://github.com/Cisco-Talos/EvidenceForge) by Cisco Talos (MIT license).
  The activity-first scenario model, observation routing and ground-truth bundle are inspired
  by its design concepts. No EvidenceForge code is used or included.
- [elastic/integrations](https://github.com/elastic/integrations) (Elastic License 2.0).
  Its pipeline-test sample logs are the reference that the vendor profiles are checked against.
  They are downloaded at runtime by `synthlog samples fetch` at a pinned commit, with their
  license file, and are not included in this repository.

Each profile records the samples it came from as `source@version:path`. See
[THIRD_PARTY.md](https://github.com/sofiyanhaadi/synthlog/blob/main/THIRD_PARTY.md).

Product and brand names are the property of their respective owners. synthlog is not affiliated
with or endorsed by Cisco, Elastic, Wazuh, or any vendor whose log formats it imitates,
including Fortinet, Palo Alto Networks, Check Point, Microsoft and Trend Micro.

## License

Apache License 2.0. See [LICENSE](https://github.com/sofiyanhaadi/synthlog/blob/main/LICENSE) and [NOTICE](https://github.com/sofiyanhaadi/synthlog/blob/main/NOTICE). Other documents:
[CONTRIBUTING.md](https://github.com/sofiyanhaadi/synthlog/blob/main/CONTRIBUTING.md), [SECURITY.md](https://github.com/sofiyanhaadi/synthlog/blob/main/SECURITY.md),
[THIRD_PARTY.md](https://github.com/sofiyanhaadi/synthlog/blob/main/THIRD_PARTY.md), [docs/compatibility.md](https://github.com/sofiyanhaadi/synthlog/blob/main/docs/compatibility.md).
