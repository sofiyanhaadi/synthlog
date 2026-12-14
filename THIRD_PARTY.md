# Third-party sources

synthlog does not copy third-party code or sample files into this repository. This file lists
what it is inspired by, what it downloads at runtime, what it is tested against, and the short
third-party texts and values it does hold. The last column of the table says, for each source,
what is in the repository.

| Name | URL | License | Pinned version | How synthlog uses it | In this repository |
|---|---|---|---|---|---|
| EvidenceForge (Cisco Talos) | https://github.com/Cisco-Talos/EvidenceForge | MIT | none (design concepts only) | Inspired the activity-first scenario model, observation routing and the ground-truth bundle. No code, text or data is used. | No |
| elastic/integrations | https://github.com/elastic/integrations | Elastic License 2.0, except files or folders that state another license | commit `7500e6561f49711a3e801cfc60e8dc80d80f8e4a` | Pipeline-test sample logs are downloaded at runtime by `synthlog samples fetch` into `$SYNTHLOG_HOME/samples/`, with the upstream `LICENSE.txt` and a `SOURCE.md` (URL, commit, download date). Profiles are built from them and checked against them (`profile validate`). | No sample content (see note) |
| Windows and Sysmon event message templates (Microsoft) | none (read from an installed system) | Microsoft's text; no separate license | Windows Security auditing events 4624, 4625, 4648, 4672, 4720; Sysmon events 1 (v5), 3 (v5), 11 (v2) | `src/synthlog/data/windows_messages.json` holds the message templates of these events and the `%%n` parameter strings they use, read with `wevtutil`. They fill the `message` field of the Wazuh EventChannel representation, the same text Windows writes for each event. | Yes: that file, and the rendered text in `samples/windows/wazuh_eventchannel/` and in test output |
| Version information of Windows programs (Microsoft) | none (read from an installed system) | Microsoft's text; no separate license | Windows 11 files read on 14 December 2026; version numbers set to build 17763 | `src/synthlog/data/windows_files.json` lists the original file name, description, product, company and version of common Windows programs. They fill the fields Sysmon event 1 takes from a program's version resource. Entries with `verified: false` were not read from a file. No program is copied. | Yes: that file, and the rendered values |
| FortiGuard Encyclopedia (Fortinet) | https://www.fortiguard.com/encyclopedia | Fortinet's terms of use | pages read on 9 December 2026 | IPS signature names, IDs, CVEs and risk ratings in the FortiGate IPS profile, each entry with the URL of its page. No page text is copied. | Yes: identifiers only, in `profiles/fortinet/fortigate/utm_ips.yaml` |
| Wazuh | https://wazuh.com | GPLv2 | tested with 4.9.0 via the `/logtest` API, syslog and the agent protocol; decoder and rule names checked against the 4.14 ruleset | Test target only. `profile validate --wazuh` sends rendered lines to a manager's API and reads which decoder matched. The `wazuh-agent` target speaks the agent protocol; its format was read from the 4.9.0 source and the code was written for synthlog. No Wazuh code, file, decoder or rule text is included. | No |

Note on elastic/integrations: the repository holds no sample content from that project. It
holds facts derived from the upstream package metadata, namely a list of package and sample
file names (`src/synthlog/samples/manifest.json`) and a catalog of product names mapped to SOC
domains (`src/synthlog/catalog/data/soc_mapping.csv`). Field values in the profiles and test
fixtures are written for synthlog, taken from synthlog's own samples, or read from the vendor
(FortiGuard, Microsoft Learn); a value that no vendor source confirms is marked
`synthetic: true`. One Vision One detection model name, "Credential Dumping via Mimikatz", was
first seen in those samples; synthlog keeps it as a plain description of the activity, with its
own alert text.

Each profile also records where its samples came from as `source@version:path`, for example
`elastic-integrations@7500e656:packages/...` for a downloaded sample or `synthlog:samples/...`
for a synthetic one made by this project.

Product names and logos belong to their owners. synthlog is not affiliated with or endorsed by
Cisco, Elastic, Wazuh or any vendor whose log format it imitates.

Python dependencies (typer, pydantic, PyYAML, httpx, tzdata) are installed by pip under their
own licenses and are not vendored.

If third-party code is ever copied into the repository, its copyright header stays in the
file and its license text is added to this document.
