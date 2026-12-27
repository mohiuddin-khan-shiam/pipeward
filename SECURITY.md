# Security Policy

## Supported Versions

| Version | Supported |
| --- | :---: |
| `0.1.x` | Yes |

## Reporting a Vulnerability

If you discover a security issue in `pipeward` (for example, unsafe YAML parsing, HTML escaping flaws in the HTML reporter, or command execution paths), please report it privately via GitHub Security Advisories:

https://github.com/mohiuddin-khan-shiam/pipeward/security/advisories/new

Please include:

- A description of the vulnerability and its potential impact
- Minimal reproduction steps or sanitized workflow YAML
- Affected `pipeward` and Python versions

Do **not** open a public issue for security vulnerabilities and never submit real credentials or secrets.

## Design Guarantee

`pipeward` uses `yaml.SafeLoader` exclusively, performs zero shell execution, makes zero network calls during scanning, and escapes all untrusted text in HTML and SARIF outputs.
