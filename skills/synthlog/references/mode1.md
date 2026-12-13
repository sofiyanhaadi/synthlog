# Mode 1: send events of profiles, streams and sample files

Use Mode 1 for parser tests, decoder and single-rule tests, and load tests. Events are random but valid for the profile, and the same `--seed` always gives the same output.

## 1. Check the profiles

```
synthlog profile list --json
synthlog profile show fortinet.fortigate.utm_ips --json
```

`fire` only uses `approved` profiles. A draft or validated profile needs a human `profile approve`, or `--allow-draft` when the user accepts unreviewed output. Profile ids are `vendor.product.log_type` (for example `panw.panos.threat`); `profile show` lists its event types.

## 2. One profile

```
synthlog -w infra-a fire fortinet.fortigate.utm_ips -n 1000 --out - --dry-run --json
synthlog -w infra-a fire fortinet.fortigate.utm_ips -n 1000 --out @wazuh-lab --json
```

- `-n/--count` events, timestamps from `--start` (ISO 8601, default now) every `--interval` seconds.
- `--event TYPE` locks the event type (names from `profile show`).
- `--edge-cases 5%` puts values from the profile's `edge_cases` (long strings, odd characters, boundary values) into that share of events, to test parsers.
- `--representation NAME` picks another output form of the profile, for example `wazuh_eventchannel` for Windows events in the JSON the Wazuh agent sends.
- `--seed N` makes the run repeatable.
- A single profile renders as the built-in lab device (for FortiGate `devname="FGT-LAB-01"`), even with `-w`; `--env` only swaps in the devices' `source_ip`. When the logs should carry the workspace's own device (hostname, serial, interfaces), write a stream with `environment: ENV` and `device: ID` (section 3), even for one profile.

## 3. A stream (several profiles mixed)

A stream is a file in the workspace's `streams/` folder (schema: `synthlog schema stream`):

```yaml
id: dc-firewalls
description: FortiGate and PAN-OS traffic with IPS and threat logs
environment: lab-default          # or an environment in environments/ for its devices' source_ip
sources:
  - {profile: fortinet.fortigate.traffic, device: fgt-dc-01, weight: 40}
  - {profile: fortinet.fortigate.utm_ips, device: fgt-dc-01, weight: 5}
  - {profile: panw.panos.traffic, device: pa-dc, weight: 30}
  - {profile: panw.panos.threat, device: pa-dc, weight: 5}
edge_cases: 2%
seed: 7
```

```
synthlog -w infra-a fire --stream dc-firewalls -n 1000 --dry-run --json
```

Weights are relative. With a stream, lock event types per profile: `--event fortinet.fortigate.utm_ips:utm_ips_signature`.

## 4. Realtime (paced)

```
synthlog -w infra-a fire --stream dc-firewalls --rate 500/s --duration 5m --out @wazuh-lab --dry-run
```

- `--rate` (`500/s`, `30000/m`, or a plain number per second) sends in wall-clock time; events carry their send time, so `--start` is refused. A realtime run needs `--count` or `--duration` and stops at the first reached.
- `--pattern steady|burst|diurnal`: burst is 5x for 10 s every minute; diurnal is a 24 h sine with `--rate` as the mean.
- `run.json` reports events per 10-second window and the worst lag. SIEM correlation rules that count events in a time window (Wazuh `frequency`/`timeframe`) need realtime, because they use arrival time.

## 5. Replay a sample file

```
synthlog samples resolve elastic-integrations@7500e656:packages/panw/data_stream/panos/_dev/test/pipeline/test-panw-panos-threat-sample.log --json
synthlog -w infra-a replay PATH --profile panw.panos.threat --retime now --out - --dry-run
```

- Without `--profile` only `--retime off` is allowed: the lines go out byte for byte.
- With `--profile`, `--retime now` (default) or `--retime 2026-12-01T08:00:00Z` moves every time field of every line by the same shift, so order and gaps between lines stay as in the file.
- `--loop` sends the file again and again (needs `--count`, or `--rate` with `--count`/`--duration`); every pass is later than the one before.

## 6. Where the logs go

`--out` is required for anything other than stdout:

| `--out` | Meaning |
|---|---|
| `-` | stdout (default for `fire`) |
| `file:DIR` | one file per device in DIR |
| `syslog://HOST:PORT?proto=udp` | syslog over UDP; `proto=tcp` also takes `&framing=lf` or `&framing=octet` |
| `https://HOST:PORT/PATH` | NDJSON over HTTP; `&batch=N`, `&token_env=NAME` (the token is read from that environment variable, never written in a file) |
| `wazuh-agent://HOST:1514` | as a registered Wazuh agent; the key comes from `WAZUH_AGENT_KEY`, or `?key_env=NAME`, or `?key_file=PATH` (see section 8) |
| `@NAME` | a named target from `targets` in the workspace's `synthlog.yaml` |

Rule 4 applies: for any target that is not stdout, a file or localhost, show the `--dry-run` output and wait for the user's yes. Never invent a target; store one the user gave under `targets` so later sessions can use `@NAME`.

## 7. Sender identity

By default the SIEM sees this machine as the sender of every line. With `--identity bind`, each device sends from its own `source_ip` (from `--env FILE` or the stream's environment); those addresses must exist on this machine. Check first:

```
synthlog -w infra-a doctor --identity --env examplecorp --json
```

## 8. Notes for Wazuh

- Windows events sent over syslog (XML) are received but do not reach the Windows rules: Wazuh builds those from agent EventChannel input. Use `--representation wazuh_eventchannel` only when the user's ingest path expects that JSON.
- To reach the Windows rules, send with `--out wazuh-agent://HOST:1514` and the default `xml` representation. It needs a registered agent. `synthlog wazuh-agent enroll HOST --name NAME --key-file PATH` registers one and saves its key. This adds an agent record on the manager, so ask the user first, every time. Never read, print or copy the key file or the key variable, and never use the key of a real agent.
- `run.json` has `sink.confirmed` for this target. `false` means the manager did not acknowledge the end of the session: tell the user that events may be missing. Each run also raises Wazuh's own rule 506 (agent stopped), which is not part of the test data.
- Over UDP a busy manager may drop some events; compare `run.json` with the manager's counters rather than assuming loss is a synthlog bug.
- `synthlog profile validate PROFILE --wazuh URL` sends rendered samples to the Wazuh `/logtest` API (credentials from `WAZUH_API_USER` and `WAZUH_API_PASSWORD`; never ask for or type the password yourself).
