# Contributing to synthlog

Thanks for helping. The most useful contribution is usually a **profile**: one YAML file that
describes one log type of one product (for example FortiGate `utm/ips` or PAN-OS `traffic`),
with a golden test. Bug reports, fixes and documentation are welcome too.

Out of scope: real client logs or data of any kind, working exploits or malware, and files
copied from a SIEM (rulesets, decoders, test files). Security problems in synthlog itself go to
[SECURITY.md](SECURITY.md), not to a public issue.

## Contents

1. [Before you start](#before-you-start)
2. [Development setup](#development-setup)
3. [Profiles](#profiles)
4. [Checks to run before a pull request](#checks-to-run-before-a-pull-request)
5. [Golden tests](#golden-tests)
6. [Code changes](#code-changes)
7. [Pull requests](#pull-requests)
8. [Review and approval](#review-and-approval)
9. [License of contributions](#license-of-contributions)
10. [Releasing (maintainers)](#releasing-maintainers)

## Before you start

- **Open an issue first** for a new product or log type, or for a change to how a profile
  renders. Say which product and version, which log type, where the samples come from (see
  [Sample data](#sample-data)), and what you want to test with it. Agreeing on this first
  saves a pull request that has to start over.
- **Check what exists.** `synthlog catalog search NAME` shows whether the product is known and
  whether a profile exists; `synthlog profile list` shows the profiles and their status.
- **Look at a similar approved profile** under `profiles/`, for example one with the same body
  format, and follow its conventions.

## Development setup

Python 3.11 or newer.

```
git clone <repository-url> synthlog
cd synthlog
python -m venv .venv
. .venv/bin/activate          # Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
synthlog samples fetch        # sample logs used by profile validation (downloaded, not in the repo)
```

## Profiles

### File name and id

One file per log type: `profiles/<vendor>/<product>/<log_type>.yaml`, with
`id: vendor.product.log_type` matching the path (lowercase, underscores). The golden test
output is named after the id: `tests/golden/<id>.seed7.log`.

### Required and common keys

`synthlog schema profile` prints the full JSON Schema. The keys a reviewer looks at first:

| Key | Required | Content |
|---|---|---|
| `id`, `vendor`, `product`, `log_type` | yes | Identity; `id` matches the file path |
| `provenance` | yes | `samples` as `source@version:path` references, never local paths; optional `select` to keep one kind of sample line |
| `format` | yes | Envelope (none, PRI, RFC 3164, RFC 5424) and body: `kv`, `csv`, `json`, `xml`, `cef` or `leef` |
| `fields` | yes | Every output field in order, and how it gets its value |
| `version_ref` | recommended | Product version the format matches |
| `revision`, `status` | recommended | Start at revision 1, `status: draft` |
| `event_types` | recommended | The kinds of event the product writes, with weights |
| `pools` | when needed | Real values (signatures, applications, models) with `verified` and `source` |
| `edge_cases` | recommended | Real but awkward values for parser tests |
| `observes` | for scenarios | Which scenario activities this log type records |
| `validation` | optional | What a SIEM is expected to decode, for `profile validate --wazuh` |

Free-text formats whose wording changes per message id (Cisco ASA style) cannot be modeled yet.
Open an issue instead.

### Building one from samples

```
synthlog profile scaffold SAMPLE [SAMPLE ...] --id vendor.product.log_type
```

Each `SAMPLE` is a reference such as `elastic-integrations@7500e656:packages/...` (downloaded by
`samples fetch`) or `synthlog:samples/...`. The scaffold writes a draft with the envelope, body
format, field order, value types, timestamp formats and the values it saw. You complete event
types, the mapping of fields to scenario activity attributes, pools, edge cases and `observes`.
`synthlog skill show profiles` is a longer guide.

### Sample data

- Upstream samples are referenced, never copied: `samples fetch` downloads them at a pinned
  commit.
- A synthetic sample you add under `samples/` uses fictional names (`example.com`, EXAMPLECORP),
  documentation addresses (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and private ranges.
- No real client data anywhere: no real public IP addresses, host names, user names, serial
  numbers or log lines. Sanitize anything taken from a real device before it leaves that device.

### Values that do not come from a sample

- A value taken from documentation rather than a sample has `verified: false` and a `source`
  saying where it comes from.
- A value you invented (for example a signature id no vendor publishes) has `synthetic: true`,
  `verified: false` and `source: synthetic`, all three. SIEM rules that match real values will
  not fire on it, and `run.json` lists where such values were used.
- Attack payloads are inert strings inside log fields. No working exploits or malware.

## Checks to run before a pull request

Required, in this order:

1. `ruff check .`
2. `ruff format --check .`
3. `synthlog profile validate ID` for every profile you added or changed (shape check against
   its samples). Add `--mark` to move a draft to `validated`.
4. `pytest -q` (unit, golden and integration tests; no SIEM or network needed: sockets to
   anything but loopback are blocked).

Optional, when you have them:

5. `synthlog profile validate ID --wazuh URL` against a lab Wazuh manager. Credentials come
   from `WAZUH_API_USER` and `WAZUH_API_PASSWORD`.
6. `pytest -m wazuh` (live Wazuh tests, needs `SYNTHLOG_WAZUH_URL` and the same credentials)
   and `pytest -m perf` (slow throughput and pacing checks).

`tests/unit/test_repo_hygiene.py`, part of step 4, fails on personal paths, unexpected e-mail
addresses, CGNAT addresses and attribution wording other than "inspired by" in the
attribution documents.

## Golden tests

A golden test renders 50 events with seed 7 from a fixture copy of the profile and compares
them byte for byte with a stored file. To add one:

1. Copy the profile to `tests/fixtures/profiles/<vendor>/<product>/<log_type>.yaml`.
2. In `tests/golden/test_golden.py`, add a test next to the existing ones (copy
   `test_fortigate_utm_ips_seed7`) with the profile id, the fixture path and the output path.
3. Generate the output once: `SYNTHLOG_UPDATE_GOLDEN=1 pytest tests/golden`.
4. Read the new `.log` file. It becomes the reference, so check that it looks like the real
   product's output.

Never edit a golden file by hand. After an intended rendering change, regenerate it the same way
and review the diff in the pull request.

## Code changes

- Code, messages, comments and docstrings are in English. Public functions have type hints.
  Data is modeled with Pydantic. All randomness goes through a passed `random.Random(seed)`.
- Layers: `cli/` over `services/` over the engine packages (profiles, render, scenario,
  workspace, output, validate, catalog). A CLI module parses arguments, calls one function in
  `services/`, and prints text or `--json`; it may import only `synthlog.services`,
  `synthlog.models`, `synthlog.errors`, other `synthlog.cli` modules, the standard library and
  `typer`. `tests/cli/test_layers.py` enforces this. `services/` functions return Pydantic
  models and print nothing.
- Every command keeps `--json` output and the exit codes 0 (ok), 1 (validation), 2 (input),
  3 (send) and 130 (interrupted).
- Add tests with the change. A bug fix comes with a test that fails without it.

## Pull requests

- One topic per pull request, with its tests. Link the issue (`Closes #123`).
- Commit subjects in the imperative and specific, for example "Add Check Point IPS profile",
  not "update".
- In the description: what changed, which product and version the format comes from, where the
  samples come from, and how you tested it. For a profile, paste the `profile validate` output.
- Do not add real names, e-mail addresses, personal folder names or lab IP addresses to any
  file. A handle is fine for credit.

Checklist to copy into the description:

```
- [ ] Issue linked
- [ ] ruff check and ruff format --check pass
- [ ] pytest -q passes
- [ ] profile validate passes for each added or changed profile (output pasted)
- [ ] Golden test added or regenerated, and the output read
- [ ] Samples are referenced upstream or synthetic; no client data
- [ ] Values not from samples are verified: false; invented ones synthetic: true
- [ ] Profile status is draft or validated; revision raised if it changed
```

## Review and approval

`fire`, `replay` and `run` use only approved profiles. Approval is a maintainer step: after
review, a maintainer runs `synthlog profile approve ID` in an interactive terminal, which
records the reviewer and a hash of the file. Do not set `status: approved` or write
`reviewed_by` yourself; submit the profile as `draft` or `validated`.

To change an approved profile: raise `revision`, set `status: draft`, remove the `reviewed_by`
line, make the change, validate again and ask for a new review.

## License of contributions

synthlog is licensed under the Apache License 2.0. By submitting a contribution you agree that
it is licensed under the same terms (section 5 of the license). There is no separate
contributor agreement.

## Releasing (maintainers)

Releases are published by `.github/workflows/release.yml` with PyPI trusted publishing, so no
API token is stored anywhere.

One-time setup:

1. On PyPI and on TestPyPI, add a trusted publisher (for a new project, a "pending" publisher)
   with owner `sofiyanhaadi`, repository `synthlog`, workflow `release.yml` and environment
   `pypi` (TestPyPI: `testpypi`).
2. In the GitHub repository settings, create the environments `pypi` and `testpypi`. Adding a
   required reviewer to `pypi` makes every release wait for a manual approval.

Each release:

1. Set `__version__` in `src/synthlog/__init__.py` (for example `0.1.0`), commit and push.
2. Optional rehearsal: run the Release workflow by hand (Actions, Release, Run workflow). It
   builds, checks and publishes to TestPyPI. TestPyPI refuses a version it already has.
3. Tag and push: `git tag v0.1.0` then `git push origin v0.1.0`. The workflow checks that the
   tag equals the package version, builds, checks the wheel and publishes to PyPI.
4. Create a GitHub release for the tag with the notes of the change.
