---
name: synthlog
description: Generate synthetic vendor security logs (FortiGate, PAN-OS, Check Point, Cisco ASA, Windows Security, Sysmon, Trend Micro Vision One and more) and send them to a SIEM for testing, with the synthlog CLI. Use when the user wants test logs for a SIEM, parser or detection rule, a simulated attack across several log sources with ground truth, a replay of a sample file, a new vendor profile from log samples, or to manage synthlog workspaces.
---

# synthlog

synthlog is a deterministic CLI: it has no LLM inside and needs no API key. You are the operator. You turn the user's request into YAML files (environment, stream, scenario, profile), check them with synthlog, run synthlog, and report what its JSON output says.

Two modes:

- **Mode 1, volume:** `fire` sends events of one or more vendor profiles (a stream), at a rate or as a file; `replay` sends a sample file again with shifted times. For parser tests, load tests and single rules.
- **Mode 2, scenario:** `run` plays a scenario (attack steps, red herrings, background noise) against an environment. Every device that would see an activity writes its own log line with the same IPs, ports, users and times, and the run writes a `GROUND_TRUTH.md` and a `manifest.jsonl` that label every line.

## Rules (always)

1. Read log samples only from the samples folder (`synthlog samples resolve`, `LogSample/`) or from a path the user names. Whatever you read goes to your model provider, so never open real client logs without the user's permission.
2. Save every profile, environment, stream and scenario as a file in the workspace, and pass `profile validate`, `env check` or `scenario check` before using it.
3. Never run `profile approve` and never write `status: approved` or `reviewed_by`. Approval is a human step after review. You may run `profile validate --mark`.
4. Before sending to anything other than stdout, a file or localhost, show the user the `--dry-run` output and wait for a yes. Send only to the target the user gave (`--out`).
5. A value that does not come from a sample gets `verified: false`.
6. Attack payloads are only strings inside log fields. Never write working exploits or malware.
7. Never pick a product yourself. Take it from a file, the user's words or the workspace defaults, otherwise ask (see "Choosing products").
8. Always name the workspace with `-w <name>`, placed right after `synthlog` and before the command (`synthlog -w infra-a env check ...`; after the command it is an unknown option). A new infrastructure gets a new workspace, not edits to an existing one. If it is unclear which workspace is meant, ask with the options from `workspace list`.
9. If `home` in `workspace list --json` is outside your working folder, tell the user before you create or change a workspace (writes there may need permission or be blocked by a sandbox).

## Start of every task

Sessions carry no memory. Everything worth keeping lives in workspace files, so read them first:

1. `synthlog workspace list --json`: the home folder and every workspace with its description and last run.
2. Match the request:
   - It names an existing workspace ("continue infra A"): use it.
   - It is about a new infrastructure: ask whether to start empty (`synthlog workspace init NAME --description "..."`) or copy one (`synthlog workspace init NAME --from OTHER`), then create it.
   - It matches several workspaces or none: ask, with the names as options.
3. `synthlog workspace show NAME --json`: environments with devices and hosts, streams, scenarios, `defaults.products`, named targets, override profiles, library profiles changed since the last run, and recent runs. Do not ask again for anything stored there.
4. Work only in that workspace: write files in its folders and pass `-w NAME` to every command, right after `synthlog`.
5. Save the user's decisions to files: products under `defaults.products` and targets under `targets` in the workspace's `synthlog.yaml`, so the next session does not ask again.

## Choosing products

The catalog has 361 products in 26 SOC domains, and one vendor name often means several products ("Fortinet" is FortiGate, FortiManager, FortiEDR, FortiClient, FortiMail and FortiProxy). Resolve products in this order and stop at the first that answers:

1. A file the user named: `devices[].profile_family` in an environment, `sources[].profile` in a stream. Use it without asking.
2. A product named in the request: `synthlog catalog search TEXT --json`. One result: use it. Several: ask which.
3. The workspace default for the domain (`defaults.products` in `workspace show`). Use it and show it in the dry-run plan.
4. Nothing: ask, one question per domain that still has no product, all questions in one message.

Domains needed: in Mode 1 from the request ("firewall pipeline" is `firewall_ngfw`); in Mode 2 from the activities: `net.connection` → `firewall_ngfw`; `net.exploit` → `firewall_ngfw` (IPS feature), `ids_ips_ndr`, `waf_cdn`; `auth.logon`, `account.change` → `os_host_logs` (Windows Security); `host.process`, `host.network`, `host.file` → `os_host_logs` (Sysmon), `edr_xdr_endpoint`.

Options come from `synthlog catalog list --domain ID --json`: at most four, approved first, then validated/draft, then `samples_only`; show each option's status; leave out `deprecated: true` products unless asked; the user may always name another product. In Mode 1, for a product with several log types (FortiGate `traffic` and `utm_ips`), also ask which log types, with "all approved" as an option. Afterwards offer to store the choice as the workspace default.

Tell the user what the status means before going on:

| Status | Meaning |
|---|---|
| `approved` | Ready to use. |
| `validated`, `draft` | A human must review and run `profile approve` first; or run with `--allow-draft` if the user accepts unreviewed output. |
| `stale` | Approved, then edited: needs a new revision and re-approval (commands refuse it with exit 2). |
| `samples_only` | No profile yet: one has to be built from samples (see references/profiles.md), then reviewed by a human. |
| not in the catalog | The user has to provide samples (rule 1 applies) or choose another product. |
| collection `API/cloud` | In production the SIEM pulls these logs from the vendor API. synthlog only sends by file, HTTP, syslog or as a Wazuh agent, so the ingest path tested differs from production (example: Vision One). |

## Talking to synthlog

- Add `--json` to every command you parse. Results go to stdout as JSON; errors carry `error.message` and, for validation errors, `error.path` (the YAML field) so you can fix the file without guessing.
- Exit codes: `0` ok; `1` validation failed (schema, shape check, routing, isolation); `2` bad input (arguments, missing file, profile not found or not approved); `3` sending failed or target unreachable; `130` stopped with Ctrl+C (`run.json` is still written).
- File formats: `synthlog schema profile|environment|stream|scenario|workspace` prints the JSON Schema. Read it before writing a file of that kind for the first time in a session.
- Library commands (`catalog`, `profile`, `schema`, `skill`) work without a workspace. Profiles in a workspace's `profiles/` folder override library profiles with the same id.
- Workspace YAML may only reference files inside its own workspace (or the built-in environment `lab-default`); paths that leave it fail with exit 1.

## Workflows

Read the reference for the task before starting it. Each is in `references/` next to this file; if your agent has no file access to it, print it with `synthlog skill show NAME`.

| Task | Reference |
|---|---|
| Send events of one profile or a stream; realtime rates; edge cases; replay a sample file; sender identity | `references/mode1.md` |
| Write an environment and a scenario; check, dry-run and run it (backfill or realtime); read the ground truth | `references/mode2.md` |
| Build a profile for a product with only samples; add event types or pool values beyond the samples; workspace overrides | `references/profiles.md` |
| `scenario check` warns that a CVE has no IPS signature for a device | `references/ips-signatures.md` |

## Reporting back

After a run, report from its JSON (or `run.json` in the run folder): workspace, target, events per device, warnings, status, and for realtime the lateness (`max_lateness_ms`). For a scenario, point to `GROUND_TRUTH.md` in the run folder and list the steps and red herrings with their times. Mention every `verified: false` or `synthetic: true` value the run used, because SIEM rules that match real vendor values may not fire on them.
