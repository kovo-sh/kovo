# Security Policy

Kovo is a security tool, so we hold its own boundaries to a high bar. Thank you for helping keep Kovo and its users safe.

## Reporting a Vulnerability

**Please do not report security vulnerabilities through public GitHub issues, discussions, or pull requests.**

Report privately through either channel:

- **Preferred:** [Open a private GitHub Security Advisory](https://github.com/kovo-sh/kovo/security/advisories/new)
- **Email:** [security@kovo.sh](mailto:security@kovo.sh)

### What to include

- **Affected version or commit:** release tag (e.g. `v0.0.3`), image digest, or commit SHA, plus deployment mode (Docker Compose or from source) and host OS.
- **Reproduction steps:** a minimal, step-by-step reproduction, including any relevant configuration, lab file (`.kovo/lab.compose.yml`) without its secrets, and scope settings.
- **Impact:** which boundary is affected and how, for example:
  - **Host Request Broker:** a request that reaches a host outside the lab, such as a live site, or rate-limit evasion
  - **Local lab:** a way out of the app's containers to your computer, or a scan that starts against an address that is not local
  - **Worker isolation:** escape from the `--network=none` / UID `10001` container, or network egress that bypasses the broker
  - **Persona vault:** test credentials, cookies, or tokens exposed to the model, logs, reports, or workers
  - **Authentication:** bootstrap or session bypass on the Kovo web UI or API
- Any suggested mitigation, if you have one.

Please never include real third-party credentials or data in your report.

### What to expect

- **Acknowledgement within 48 hours** of your report.
- An initial assessment and severity estimate, followed by regular updates while we work on a fix.
- **Coordinated disclosure:** once a patched release is available, we publish a GitHub Security Advisory (with a CVE where appropriate) and credit you, unless you prefer to stay anonymous.

Please give us a reasonable chance to release a fix before any public disclosure.

## Security Architecture & Scope

Kovo's guardrails are enforced by the host, not by prompts. In-scope security boundaries include:

- **Local targets only:** Kovo tests an app that runs on your computer, normally a private copy that it starts from your source code. A scan of any other address, or without source code, is refused before the first request.
- **Air-gapped workers:** agent workers run in hardened `--read-only --network=none --cap-drop=ALL` containers as UID `10001`, with no secrets and no raw sockets.
- **Host Request Broker scope wall:** every outbound request is mediated by the host broker, which enforces the scope allowlist and RPS rate limits. Requests to your live site, third parties and any other host outside the scope are blocked.
- **Opaque persona vault:** test-account credentials and sessions stay sealed on the host. The broker injects them into requests to the app under test; the model and workers only see opaque placeholders.
- **Fail-closed bootstrap auth:** the web UI requires a one-time bootstrap secret that sets an `HttpOnly`, `SameSite=Lax` session cookie. A link on another site can open a Kovo page, but another site cannot call the API or change anything with that session. Unauthenticated requests fail closed with `401`.

See [ARCHITECTURE.md](ARCHITECTURE.md) and [docs/DOCKER.md](docs/DOCKER.md) for details.

**Generally out of scope:** findings that require an already-compromised host or Docker daemon, vulnerabilities in your own target applications discovered _by_ Kovo, and issues in third-party LLM providers.

## Authorized Use Policy

Kovo is built for defensive security testing. It scans only apps that run on your own computer. **Only test software that you own or have explicit written authorization to test.** You are responsible for complying with all applicable laws and agreements when running Kovo.

## Previous Security Disclosures

Published advisories are listed on [GitHub Security Advisories](https://github.com/kovo-sh/kovo/security/advisories).

| Date | Advisory | Summary | Fixed in |
| ---- | -------- | ------- | -------- |
| —    | —        | —       | —        |

_No published security advisories yet. Published advisories will be archived here and on GitHub Security Advisories._
