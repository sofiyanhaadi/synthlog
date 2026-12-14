# Vendor profiles: building, extending and overriding

A profile (`vendor.product.log_type`, for example `fortinet.fortigate.utm_ips`) describes one log type of one product: the envelope (syslog header or none), the body format (KV, CSV, JSON, XML, CEF, LEEF, text), the fields and how each gets its value, event types, pools of real values, edge cases, and `observes` (which Mode 2 activities it logs). Schema: `synthlog schema profile`. The approved profiles in the library are the best examples; `synthlog profile show ID --json` gives the path of each.

## Lifecycle

`draft` → `validated` (`profile validate --mark`, you may run it) → `approved` (`profile approve`, a human only, in an interactive terminal; it records the reviewer and a hash of the file). `fire`, `replay` and `run` use only approved profiles unless `--allow-draft`.

Never write `status: approved` or a `reviewed_by` line. To change an approved profile: raise `revision` by one, set `status: draft`, delete the `reviewed_by` line, make the change, run `profile validate ID --mark`, and ask the user to review and run `synthlog profile approve ID`. An approved profile whose file changed is refused until then.

## New profile for a product with only samples

Supported bodies are `kv`, `csv`, `json`, `xml`, `cef`, `leef` and `text`, after an optional syslog header. `text` is for free-text messages whose wording changes per message (Cisco ASA `%ASA-6-302013: Built outbound TCP connection ...`, many Linux daemons): each event type has a template with `{field}` placeholders. Do not force free text into a one-column CSV. If the samples fit none of these (for example one event spread over several lines), tell the user and offer what works today: `replay` of the sample file as is (`--retime off`), a `raw` block in a scenario step, or another product.

1. Find the samples (rule 1: only from the samples folder or a path the user names). `synthlog catalog search TEXT --json` gives the Elastic package and its data streams; the files are under `packages/<package>/data_stream/<stream>/_dev/test/pipeline/` and `synthlog samples resolve REF` prints the local path. Run `synthlog samples fetch` first if they are missing.
2. Scaffold a draft; it reads the samples so you do not have to read hundreds of raw lines:

   ```
   synthlog profile scaffold elastic-integrations@7500e656:packages/<package>/data_stream/<stream>/_dev/test/pipeline/<file> --id vendor.product.log_type --version-ref "<product version>" --json
   ```

   `--select key=value` keeps only sample lines of one kind (for example `type=utm`). With `--override` the draft goes to the active workspace's `profiles/`; use it by default. Without it the draft goes to the library's `profiles/_drafts/`, which only works in a source checkout or when `library:` in the home's `config.yaml` points to a writable folder: an installed package refuses (exit 2), because its library is read-only. The draft has the envelope, body format, field order, value types, timestamp formats, values seen (pool candidates with `verified: true` and their source), and fields seen in only one sample.

   Free-text samples give one event type and one template per kind of message (at most 20, the most common ones). With Cisco-style tags the event type is named after the message ID (`m302013`), and `--select message_id=302013` keeps one ID; lines whose start is laid out differently are left out and counted in a warning. Fields are named after the word in front of them (`m302013.bytes`, `m302013.to_ip`): rename them to what they mean in both `fields` and the template, and check that a word that was the same in every sample (`inside`, `TCP`) should really be fixed text. A field that repeats in a template repeats its value.

   CEF and LEEF samples give one event type per event ID (at most 20, the most common ones), each with its own name, severity, `csNLabel` values and keys. Select one ID with `--select deviceEventClassId=ID` (CEF) or `--select eventId=ID` (LEEF). Read the warnings: a severity the CEF standard does not allow is replaced in the draft, and a header field is renamed when a key has the same name. Values that belong together inside an event type (an action and its outcome) are still drawn separately; tie them with `set` or a `pool`.
3. Complete what needs understanding:
   - event types (`event_types`: name, weight, `include` field groups, `set` overrides) for the kinds of events the product writes;
   - how each field gets its value: `const`, `gen` (time, counter, uuid, int, hex, ip...), `from` (environment, device, host, user, activity values), `pool` with `attr` and `match`, `template`, `enum`, plus `default`, `map`, `omit_empty`;
   - `observes`: which Mode 2 activities this log type records (`activity`, optional `when`, `event_type`, `set`);
   - `activity.conn.*` for a connection-tracking firewall: `direction` (inbound, outbound), `outer.*` (the less trusted side) and `inner.*` (each `ip`, `port`, `intf`), and `id`, `bytes`, `duration`, which all records of one connection share. Any firewall can take the volume of a scenario from `sent`, `received`, `sent_packets`, `received_packets`, `packets` and `elapsed` (see `observes` in `fortinet.fortigate.traffic`);
   - `mode1` on an event type: attributes the made-up activity of a single-profile run must have for that message, for example `{proto: udp, conn.inner.port: 53}`; a scenario's activity is never changed. `cisco.asa.traffic` uses both;
   - `edge_cases`: real but awkward values (very long, special characters, empty) for parser tests;
   - `provenance.samples` as `source@version:path` references, never local paths.
4. `synthlog profile validate ID --json` compares rendered lines with the samples (envelope, key set and order, column count, JSON keys, XML validity, timestamp formats, edge cases). Fix what it names until it passes, then `--mark`. With a Wazuh API the user gives: `--wazuh URL` also checks that the expected decoder handles samples and rendered lines.
5. Tell the user the profile is ready for review: what came from samples, what is `verified: false`, which event types exist. They approve it.

## Values beyond the samples

When the user needs an event type or a pool value no sample shows (a documented status code, another signature, another detection model):

- add it with `verified: false` and a `source` naming where it comes from (for example a vendor documentation page title);
- a value that is invented, not taken from any real source, is `synthetic: true`, `verified: false`, `source: synthetic` (all three, or the profile is rejected), named after the vendor's naming pattern;
- tell the user, because SIEM rules that match real vendor values will not fire on invented ones.

## Workspace overrides

A profile file in a workspace's `profiles/` with the same id as a library profile replaces it in that workspace only (`profile list` marks the source). Use overrides for infrastructure-specific variants (another firmware version) and for on-demand pool entries such as IPS signatures. An override goes through the same draft → validated → approved cycle. `workspace show` lists the overrides of a workspace.
