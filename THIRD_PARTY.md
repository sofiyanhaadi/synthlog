# Third-party sources

synthlog does not copy third-party code or sample files into this repository. This file lists
what it is inspired by, what it downloads at runtime, and what it is tested against. None of
the sources below is included in the repository.

| Name | URL | License | Pinned version | How synthlog uses it | In this repository |
|---|---|---|---|---|---|
| EvidenceForge (Cisco Talos) | https://github.com/Cisco-Talos/EvidenceForge | MIT | none (design concepts only) | Inspired the activity-first scenario model, observation routing and the ground-truth bundle. No code, text or data is used. | No |
| elastic/integrations | https://github.com/elastic/integrations | Elastic License 2.0, except files or folders that state another license | commit `7500e6561f49711a3e801cfc60e8dc80d80f8e4a` | Pipeline-test sample logs are downloaded at runtime by `synthlog samples fetch` into `$SYNTHLOG_HOME/samples/`, with the upstream `LICENSE.txt` and a `SOURCE.md` (URL, commit, download date). Profiles are built from them and checked against them (`profile validate`). | No (see note) |
| Wazuh | https://wazuh.com | GPLv2 | tested with 4.9.0 via the `/logtest` API and syslog; decoder and rule names checked against the 4.14 ruleset | Test target only. `profile validate --wazuh` sends rendered lines to a manager's API and reads which decoder matched. No Wazuh file, decoder or rule text is included. | No |

Note on elastic/integrations: the repository holds facts derived from the upstream package
metadata, namely a list of package and sample file names (`src/synthlog/samples/manifest.json`)
and a catalog of product names mapped to SOC domains (`src/synthlog/catalog/data/soc_mapping.csv`).
It holds no sample content from that project. Each profile records where its samples came from
as `source@version:path`, for example `elastic-integrations@7500e656:packages/...` for a
downloaded sample or `synthlog:samples/...` for a synthetic one made by this project.

Product names and logos belong to their owners. synthlog is not affiliated with or endorsed by
Cisco, Elastic, Wazuh or any vendor whose log format it imitates.

Python dependencies (typer, pydantic, PyYAML, httpx, tzdata) are installed from PyPI under
their own licenses and are not vendored.

If third-party code is ever copied into the repository, its copyright header stays in the
file and its license text is added to this document.
