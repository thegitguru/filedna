# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `1.0.x` | ✅ |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report security issues privately using GitHub Security Advisories (**Security → Advisories → Report a vulnerability**) on [thegitguru/filedna](https://github.com/thegitguru/filedna/security/advisories).

Include:
- A clear description of the vulnerability and impact.
- Minimal reproduction steps or proof of concept.
- Whether the issue affects the CLI, local server, hosted Vercel deployment, or frontend.

## Security Design Principles

- **Static-only analysis**: FileDNA never executes untrusted files.
- **Session isolation**: Local server `POST` requests enforce matching `Host`/`Origin` headers and a per-session `X-FileDNA` token.
- **Bounded scanning**: Local folder scans respect `FILEDNA_SCAN_ROOTS` and size/depth/file-count caps.
- **SSRF protection**: Server-side `/api/fetch-url` allows only public HTTPS destinations with IP pinning.
- **Strict CSP**: Web UI enforces a restrictive Content Security Policy.
