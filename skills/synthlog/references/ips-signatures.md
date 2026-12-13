# IPS signatures on demand

IPS and threat logs carry the vendor's own signature for an exploit: FortiGate writes `attackid=51006 attack="Apache.Log4j.Error.Log.Remote.Code.Execution"`, PAN-OS writes `Apache Log4j Remote Code Execution Vulnerability(91991)`. Profiles ship a seed of signatures (`ips_signatures` in `fortinet.fortigate.utm_ips`, `threats` in `panw.panos.threat`, each entry keyed by `cve`). For any other CVE, `scenario check` warns that a device's profile has no entry, and `run` falls back to empty signature fields. Fill the gap like this.

## 1. Look the CVE up at the vendor

- Fortinet: the FortiGuard Encyclopedia (IPS section), searched by CVE. Use the signature name and ID shown on the page.
- Palo Alto Networks: Threat Vault, searched by CVE. It may require a login.

synthlog never goes online for this; you do, with the user's browser or fetch tools. If a page requires a login, shows a CAPTCHA or bot check, or cannot be opened, do not try to get around it: ask the user to look it up and paste the name, ID and severity, or go to step 3.

## 2. Write a verified entry into a workspace override

Never edit the library profile for this. In the workspace (`-w NAME`):

1. Copy the library profile file (`synthlog profile show ID --json` gives `summary.path`) into the workspace's `profiles/` folder, keeping its file name. If an override already exists, edit that one.
2. Raise `revision`, set `status: draft`, delete the `reviewed_by` line.
3. Add an entry next to the existing ones, with the same keys they have. FortiGate example:

   ```yaml
   - cve: CVE-YYYY-NNNNN
     name: Vendor.Product.Signature.Name       # exactly as on the vendor page
     id: 12345                                 # exactly as on the vendor page
     service: web                              # FortiGate only, see below
     severity: high
     msg: "<group>: Vendor.Product.Signature.Name"
     verified: true
     source: "https://<vendor page URL>"
   ```

   `service` (FortiGate): `web` when the attack goes over HTTP(S), else a short name such as `smb`. Mode 1 only makes web connections, so it draws only `web` entries; an entry without `service` is never drawn there. Mode 2 picks the entry by its CVE and ignores `service`.

   `verified: true` only when you read the name and the ID on the vendor's page yourself (or the user pasted them from it). Anything you inferred (severity from CVSS, the `msg` group prefix) is noted in a YAML comment.
4. `synthlog -w NAME profile validate ID --mark --json`, then `synthlog -w NAME scenario check SCENARIO --json` to confirm the warning is gone.
5. Ask the user to review and approve the override (`synthlog -w NAME profile approve ID`), or to run with `--allow-draft`.

## 3. Not found: a synthetic entry

If the vendor has no signature for the CVE or you cannot read it, add an entry that is clearly invented:

```yaml
- cve: CVE-YYYY-NNNNN
  name: Vendor.Product.Plausible.Name.Following.The.Vendor.Pattern
  id: 99999901                    # outside the range the vendor uses, where possible
  severity: high
  synthetic: true
  verified: false
  source: synthetic
```

All three markers are required together. Tell the user plainly: SIEM rules that match the real signature name or ID will not fire on this event, so a missing alert there is not a detection miss. `run.json` and `GROUND_TRUTH.md` list the events that used synthetic entries.

The same procedure applies to other pools keyed by a value the scenario names, for example Vision One detection models (`models` in `trendmicro.vision_one.alert`).
