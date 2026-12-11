# Compatibility

## Wazuh

Tested with Wazuh 4.9.0 via the `/logtest` API and syslog input. Decoder and rule names were also
checked against the Wazuh 4.14 ruleset. Other versions are likely to work where those decoders
and rules are unchanged, but have not been tested.

synthlog does not contain Wazuh files. `profile validate --wazuh URL` sends sample lines and
rendered lines to the manager's `PUT /logtest` endpoint (the `<PRI>` header is dropped first,
as Wazuh does before analysis) and passes when the decoder named in the profile's
`validation.wazuh` block matched. Credentials come from `WAZUH_API_USER` and
`WAZUH_API_PASSWORD`. `synthlog doctor --wazuh URL` checks the login and `/logtest`.

### Decoders expected per profile

| Source | Decoder name(s) checked | Note |
|---|---|---|
| FortiGate (`traffic`, `utm/ips`) | `fortigate-firewall-v5` or `fortigate-firewall-v6` | Wazuh picks the version from the log content: generated lines with a serial that starts with `FG` match v5, anonymized samples match v6. Either is accepted. |
| PAN-OS (`traffic`, `threat/vulnerability`) | `paloalto` | |
| Check Point (`firewall`, `ips`) | `checkpoint-smart1` | Log Exporter format |
| Windows Security and Sysmon, `wazuh_eventchannel` | `json` | The `win.system.*` fields must be decoded. See below. |
| Trend Micro Vision One | none | Wazuh has no decoder for it; the JSON is only decoded generically. The profile sets no decoder. |

### Windows events

Wazuh's built-in Windows rules need the internal `windows_eventchannel` decoder, which only
runs on events that arrive through an agent's Windows event channel queue. `/logtest` cannot
reach it, so Windows events sent by synthlog over syslog or to a file are decoded as plain
`json` and do not reach the Windows rules. Getting them to the Windows rules needs the agent
path, which synthlog does not implement in v1.

For Windows profiles `validate --wazuh` therefore does two things: it checks that `/logtest`
decodes the line as `json` with the expected fields, and it reads the expected rule
definitions from `GET /rules` and tests their field conditions against the decoded fields
(`rules_check: definition`). Rule ids recorded in the Windows Security profile, as facts only:

| Event id | Rule id |
|---|---|
| 4624 | 60106 |
| 4625 | 60122 |
| 4672 | 67028 |
| 4720 | 60109 |

4648 has no rule of its own. The rule ids for Sysmon events in the Sysmon profile were
written from memory and have not been confirmed against a manager yet.

### Rules that fired in the project's own lab demo

A realtime run of the example scenario `log4shell-dmz` (`--speed 10x`, syslog over UDP, about
2,650 lines over 12 minutes) was compared with the manager's alerts. Maximum send lateness was
101 ms. Rule ids, as facts only:

| Scenario part | Rule ids that fired |
|---|---|
| `s1-exploit` (Log4Shell against the DMZ web server), FortiGate IPS log | 81628 |
| `s1-exploit`, PAN-OS threat log | 64504 |
| Background firewall traffic | 81618 and 81619 (81619 is a frequency rule, because all background traffic came from one source) |
| `rh-1` (benign red herring) | 1002, three times; a generic rule, an expected false positive |

The Windows logons, the encoded-PowerShell Sysmon event and the Vision One alert did not fire
any rule in this demo: Windows events over syslog do not reach the Windows rules (see above),
and Wazuh has no Vision One rules.

## Python

synthlog requires Python 3.11 or newer. CI runs the test suite on 3.11, 3.12 and 3.13.

## Operating systems

CI runs the test suite on Windows, Linux and macOS (the GitHub-hosted `*-latest` runners), and a
clean-clone job installs synthlog with `pipx` and runs the example scenario on Windows and Linux.

`--identity bind` (sending each device from its own source IP) needs those addresses to exist
on the sending machine. Check with `synthlog doctor --identity`, which also prints the command
that adds a missing address on your OS. Linux and Windows answer on all of `127.0.0.0/8`; macOS
answers only on `127.0.0.1` until you add aliases (`sudo ifconfig lo0 alias 127.0.0.2 up`).
