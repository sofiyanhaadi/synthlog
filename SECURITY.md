# Security policy

## Supported versions

synthlog is pre-release. Only the latest version on the default branch gets security fixes.

| Version | Supported |
|---|---|
| latest 0.x | yes |
| older | no |

## Reporting a vulnerability

Report security problems privately, not in a public issue. Use GitHub private vulnerability
reporting: open the repository's **Security** tab and choose **Report a vulnerability**.

Please include:

- the version (`synthlog version`) and your operating system;
- the command you ran and what happened;
- the impact as you see it;
- if possible, a minimal file (profile, environment, stream or scenario) that reproduces it,
  with no real data in it.

This is a volunteer project, so there is no fixed response time. You will get an
acknowledgement, then a fix or an explanation. Fixes are disclosed in the release notes once a
fixed version is available, with credit to the reporter if they want it.

## Scope

In scope: the `synthlog` command-line tool and its skill installer. For example:

- reading or writing outside a workspace folder (path traversal, links);
- unsafe handling of YAML or of values taken from a file;
- a way around the rule that `profile approve` runs only in an interactive terminal;
- sending to a host the user did not name in `--out`;
- credentials written to a file or log.

Out of scope (use a public issue for ordinary bugs):

- The generated logs themselves. They are inert text. A log line that contains an attack
  string, such as a JNDI lookup, is not a vulnerability, and neither is a security product
  flagging such a file.
- Vulnerabilities in the SIEMs, products or projects that synthlog sends logs to or imitates.
  Report those to their vendors.
- Use against systems you are not authorized to test.

## Boundaries for contributions

- No working exploit code or malware. Payloads are strings inside log fields only.
- No real client data: no real IP addresses, host names, user names or logs. Use documentation
  and private address ranges and `example.com`.
- No credentials, tokens or private keys in the repository. Pass secrets through environment
  variables.
