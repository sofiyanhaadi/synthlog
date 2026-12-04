# Synthetic samples

These files are hand-made, synthetic log samples that ship with synthlog. They describe a
fictitious organization (`EXAMPLECORP`, domain `example.com`). Every host, user, account
and SID is invented. IP addresses are private (RFC 1918) or documentation ranges
(`203.0.113.0/24`, `198.51.100.0/24`). The files are safe to share.

They fill gaps in the public Elastic pipeline-test corpus (see `synthlog samples fetch`)
and are referenced as `synthlog:samples/<path>`.

## Scenario

All events belong to one story on 2026-11-30 (UTC).

1. **Log4Shell against a DMZ portal.** An external client (documentation range) sends JNDI
   exploit strings (callback `203.0.113.77:1389`) to the DMZ web server `portal.example.com`
   (`10.10.50.20`). The attempt is seen by three network
   products and one XDR product:
   - `checkpoint/firewall/ips-log4shell.log`
   - `fortinet_fortigate/log/utm-ips-log4shell.log`
   - `panw/panos/threat-vulnerability-log4shell.log`
   - `trend_micro_vision_one/alert/v1-alert-encoded-powershell.log` (encoded PowerShell alert)
2. **Windows endpoint attack chain.** On `FIN-LT-0231` an attacker reuses admin
   credentials, creates a local account, drops a payload, adds persistence (Run key,
   service key, scheduled task, WMI consumer), loads an unsigned driver, disables
   Defender protection, and finally moves to `SRV-FILE-01` over RDP. The `windows/`
   folder holds one file per event; `windows/_index.json` lists them in time order with
   host, channel, event ID and a short note.

## File formats

- The vendor `.log` files are raw one-line log records as the product would emit them.
- The Windows `.json` files use the Winlogbeat / Elastic Agent shape:
  `{"events": [{"@timestamp": ..., "event": {...}, "winlog": {...}}]}`. `winlog.*` holds the
  parsed fields, and `event.original` holds the raw Windows event XML, which you can use
  when a consumer expects XML instead of the Beats format.
