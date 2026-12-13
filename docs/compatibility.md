# Compatibility

## Wazuh

Tested with Wazuh 4.9.0 via the `/logtest` API, syslog input and the agent protocol. Decoder and
rule names were also checked against the Wazuh 4.14 ruleset. Other versions are likely to work
where those decoders and rules are unchanged, but have not been tested.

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
| Cisco ASA (`traffic`) | `cisco-asa` | Which fields are read depends on the message. See [below](#cisco-asa). |
| Windows Security and Sysmon, `wazuh_eventchannel` | `json` | The `win.system.*` fields must be decoded. See below. |
| Trend Micro Vision One | none | Wazuh has no decoder for it; the JSON is only decoded generically. The profile sets no decoder. |

### Cisco ASA

Every message of the profile was run through `/logtest` of a Wazuh 4.9.0 manager. All of them
get the `cisco-asa` decoder, but Wazuh does not read the addresses of every message:

| Message | Fields decoded | Rule id (level) |
|---|---|---|
| 106023, TCP or UDP | addresses, ports, protocol, action | 64004 (3) |
| 106023, ICMP | none | 64004 (3) |
| 302013, 302014, 302016 | interfaces, addresses, ports, connection number | 64005 (0) |
| 302015, 302020 | message id only | 64005 (0) |
| 302021 | none | 64005 (0) |

- Only the denies raise an alert. Ten of them within two minutes also raise 64031 (level 10, a
  frequency rule).
- `src_ip` and `dst_ip` follow the order in the message. For an outbound connection the ASA names
  the outside server first, so Wazuh reports the server as `src_ip`.
- A security group tag after the address (an edge case of the profile) ends up in the port field,
  and 302013 then has no decoded fields.

### Windows events

Wazuh's built-in Windows rules need the internal `windows_eventchannel` decoder, which only
runs on events that arrive through an agent's Windows event channel queue. `/logtest` cannot
reach it, so Windows events sent by synthlog over syslog or to a file are decoded as plain
`json` and do not reach the Windows rules. Getting them to the Windows rules needs the
[agent path](#the-agent-path).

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

4648 has no rule of its own. The Sysmon profile records the base rules 61603 (event 1), 61605
(event 3) and 61613 (event 11), read from the Wazuh 4.9.0 ruleset. They are level 0: they raise
no alert themselves, only the more specific rules below them do.

### The agent path

`--out wazuh-agent://HOST:1514` sends as one registered agent over TCP (AES). The message
format follows Wazuh 4.9.0.

One event of each Windows Security type and 12 Sysmon events were sent to a Wazuh 4.9.0 manager
this way. Rule ids of the alerts, as facts only:

| Events sent | Rule ids that fired |
|---|---|
| 4624, network and RDP logon | 92652, 92653 |
| 4625, bad password and unknown user | 60122, twice |
| 4672 | 67028 |
| 4720 | 60109 |
| 4648 | none, as expected |
| Sysmon 11 (3 events) | 92213, three times |
| Sysmon 1 (5 events) and 3 (4 events) | none |

Windows Security 4624 raised the more specific rules instead of 60106. The Sysmon 1 and 3 events
matched no rule above the level 0 base rules. Lines of other products
were tested on this path only against a simulated manager.

| Line | Sent as |
|---|---|
| Windows event in XML (`xml`, the default representation) | event channel queue, with the message text and the XML, as an agent on Windows sends it |
| Any other line | log file queue, location `synthlog-<device id>`, without the syslog `<PRI>` |

- `synthlog wazuh-agent enroll` registers the agent (TCP 1515). That adds an agent record on the
  manager, which stays until you remove it there. A key from the Wazuh dashboard or API works too.
- The agent reports version v4.0.0, because a manager refuses agents newer than itself, and the
  name `synthlog` as its operating system. It shows as disconnected after each run, and the end
  of each run raises one alert of its own, rule 506 ("Wazuh agent stopped").
- At the end of a run synthlog asks the manager for an acknowledgement. `run.json` records it as
  `sink.confirmed`; without it the run ends with a warning. The acknowledgement says that the
  manager read the events, not that a rule matched.
- Whatever the manager sends to the agent (shared configuration, commands) is ignored.
- Expect about 200 events per second. Use syslog for load tests.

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
