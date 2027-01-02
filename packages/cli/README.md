# @kovo-sh/cli

Launch [Kovo](https://github.com/kovo-sh/kovo) on your machine and run headless security scans from a
terminal or CI. The CLI starts the hardened Docker Compose stack (the `kovo` server plus a
`docker-socket-proxy` sidecar with `EXEC=0`) and drives scans through the server's Web-RPC.

This works from Kovo 0.0.7 on. Until npm has that version, use
[the installer](https://github.com/kovo-sh/kovo/blob/main/docs/llms-install.md):

```sh
npx @kovo-sh/cli setup     # install Kovo, its sandbox and your app's lab, step by step
```

On Windows, type `npx.cmd`, `npm.cmd` and, after a global npm install, `kovo.cmd`: PowerShell's default settings do not run
the scripts npm installs under the plain names.

This needs Node.js >= 20.11 and no Docker: setup brings its own sandbox where it needs one. It first installs Kovo into
`~/.kovo` and puts a `kovo` command on the PATH of new terminals, so Kovo keeps working when npm empties its cache or you
switch Node.js versions. Then it goes on with the setup in the same call. In the terminal that is already open, call it as
`~/.kovo/bin/kovo`, or on Windows as `C:\Users\<you>\.kovo\bin\kovo.cmd`. When your Windows user folder has a space or a sign
such as `&` in its name, that is `& "$HOME\.kovo\bin\kovo.cmd"` in PowerShell and `"%USERPROFILE%\.kovo\bin\kovo.cmd"` in cmd.

A newer Kovo, or one installed from a git branch, is kept, and setup says so. `npx @kovo-sh/cli@next setup` installs the
newest prerelease. Only start labs for apps whose code you trust. If you installed Kovo earlier, run
[the installer](https://github.com/kovo-sh/kovo/blob/main/docs/llms-install.md) again to get the newest version.

To run Kovo on your own Docker without installing it:

```sh
npx @kovo-sh/cli up        # start Kovo and print a one-time sign-in link
# or install it globally
npm i -g @kovo-sh/cli
kovo doctor                # check Node, Docker, compose, stack files, health, and isolation
```

This needs Node.js >= 20.11, Docker Engine 26.0 or newer, and its plugins Docker Compose 2.24.4 or newer and buildx 0.13.0 or
newer (0.17.0 with Docker Compose 2.40.1 or newer).

## Commands

| Command                                                                                                 | What it does                                                                                                                                                                                                                                                                                                                     |
| ------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `kovo up [--port 8000] [--bind 127.0.0.1] [--tag vX.Y.Z] [--pull] [--no-wait] [--timeout 180] [--json]` | Writes `docker-compose.yml` and `docker/chromium-seccomp.json` into the Kovo home, pulls the pinned `kovo` and `kovo-worker` images, starts the stack, waits for `/health`, and prints a sign-in link.                                                                                                                           |
| `kovo upgrade [--tag vX.Y.Z] [--force] [--url <url>] [--no-wait] [--timeout 180] [--json]`              | Moves an existing stack to the version of this CLI, in place. For a newer Kovo, see [Upgrading](#upgrading). It refuses while a scan is at work (unless you pass `--force`), refreshes the stack files, pulls the pinned `kovo` and `kovo-worker` images if they are missing, recreates the containers, and waits for `/health`. |
| `kovo down [--volumes] [--json]`                                                                        | Stops the stack, every running lab, and Kovo's own virtual machine or WSL distro. Lab containers and all data are kept, and the next `kovo up` or `kovo setup` starts the labs again. `--volumes` deletes your scan data.                                                                                                        |
| `kovo status [--url <url>] [--json]`                                                                    | Shows `docker compose ps` and the `/health` result.                                                                                                                                                                                                                                                                              |
| `kovo logs [--service kovo\|docker-proxy] [--follow] [--tail <n>] [--json]`                             | Shows or follows container logs.                                                                                                                                                                                                                                                                                                 |
| `kovo login [--url <url>] [--token <hex>] [--json] [--no-save]`                                         | Creates a one-time sign-in link that expires after 5 minutes and saves the CLI session to `session.json` (mode `0600`).                                                                                                                                                                                                          |
| `kovo doctor [--url <url>] [--json]`                                                                    | Shows a PASS/WARN/FAIL table and exits 1 if any required check fails.                                                                                                                                                                                                                                                            |
| `kovo scan [--origin <url>] [...]`                                                                      | Scans the app in its lab: starts a run, waits for it to finish, and can write SARIF or Markdown reports.                                                                                                                                                                                                                         |
| `kovo runs list \| inspect <run-id> \| export <run-id>`                                                 | Lists runs, prints a run summary with verified findings and those seen live but not proven, or exports a report as `sarif`, `markdown`, or `json`.                                                                                                                                                                               |
| `kovo guide [<page>] [--json]`                                                                          | Prints the guide a coding agent follows after the install, or one of its pages. It ships with the CLI, so it needs no network and no setup.                                                                                                                                                                                      |
| `kovo mcp [--url <url>] [--token <hex>]`                                                                | Runs a stdio MCP server so coding agents (Claude Code, Cursor, Windsurf, Antigravity, …) can read, fix, verify, and triage Kovo findings. See [Coding agents (MCP)](#coding-agents-mcp).                                                                                                                                         |

Every command accepts `--dir <path>` (the Kovo home) and `--help`.

### Scanning in CI

```sh
kovo up
kovo lab boot --json                                 # until its status is "ok" and it has no data.job
kovo scan --fail-on high --sarif kovo.sarif
```

Run both commands in the folder of your app. Kovo scans only an app that it runs in a lab from its source code: it refuses a
staging or production address.

A scan changes data in the lab: it also edits, deletes and uploads, with and without test accounts. Kovo tests nothing outside the
lab, but the app may itself call a real service that its lab file allows in test mode.
`--tier 2` limits it to reads and `POST`, and `--tier 1`, which takes no test accounts, to reads. It sends each address about
5 requests a second, as a scan from the dashboard does; `--max-rps` sets another number.

Before the first scan of an app, `kovo scan --json` starts nothing and returns one question for the user: whether to start a scan that
spends at most $25, or the amount of `--budget-usd`. `--yes` says that the user has agreed. With `CI` set, it does not ask.

Exit codes of `kovo scan`:

- `0`: the run completed with no verified findings at or above `--fail-on` (default `high`).
- `2`: the run has verified findings at or above `--fail-on`.
- `1`: an error, timeout, auth failure, or incomplete run.
- `3`: the scan waits for a person: a yes to the first scan, an approval in the dashboard, a spent budget, or a pause.
- `8`: invalid arguments, or an address outside Kovo's labs.

Findings that Kovo saw on the running app and judged, but did not prove, never change the exit code. They are in the report and
in `data.liveVerified` of `--json`.

Before you scan, configure an AI model in Kovo Settings. Open the link from `kovo login` to do this.

## Coding agents (MCP)

`kovo mcp` is a zero-dependency [Model Context Protocol](https://modelcontextprotocol.io) server on
stdio (JSON-RPC 2.0, one message per line). It talks to your running Kovo server over the same
Web-RPC the web UI uses, so run `kovo up` (or point `--url` at a remote server) and `kovo login`
first. stdout carries protocol messages only; diagnostics go to stderr.

| Tool                  | What it does                                                                                                                                                                                                                                                        |
| --------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `kovo_list_findings`  | Lists confirmed findings from `runId`, the latest run of `projectId`, or the most recent run. Filters: `severity` (minimum), `status` (`confirmed` \| `all`), `limit`.                                                                                              |
| `kovo_get_finding`    | Returns finding details, code locations, structured proof (replay verdict, oracle facts such as signed-URL upload policy fields or X-Forwarded-For quota progression, composite hop chain), a redacted cURL reproduction, retest history, and a Markdown fix brief. |
| `kovo_verify_fix`     | Re-runs the finding's recorded replay spec on the Kovo server (Verify Fix) and waits for the verdict: `fixed: true`, `fixed: false` (still vulnerable), or `null` (inconclusive, pending, or queued with `wait: false`).                                            |
| `kovo_triage_finding` | Sets the triage status (`open`, `confirmed_by_operator`, `accepted_risk`, `false_positive`, `fixed`) and an optional note.                                                                                                                                          |

Every tool result is secret-redacted: `Authorization`, `Cookie`/`Set-Cookie`, API-key and CSRF
headers, bearer tokens and JWTs, and secret-bearing query parameters (`token=`, `key=`, `signature=`,
`X-Goog-Signature=`, …) are replaced with `[redacted]`. Authenticated steps in the cURL repro use a
`<session for persona …>` placeholder rather than a real credential.

**Claude Code**

```sh
claude mcp add kovo -- npx -y @kovo-sh/cli mcp
```

**Cursor** (`~/.cursor/mcp.json` or `.cursor/mcp.json`), **Windsurf** (`~/.codeium/windsurf/mcp_config.json`),
and **Antigravity** (_Manage MCP Servers → View raw config_) all use the same `mcpServers` entry:

```json
{
  "mcpServers": {
    "kovo": { "command": "npx", "args": ["-y", "@kovo-sh/cli", "mcp"] }
  }
}
```

The server uses the session that `kovo login` saved to `~/.kovo/session.json` (mode `0600`). For a
remote server, add `"--url", "https://kovo.example.com"` to `args` and run `kovo login --url …` once.
Avoid putting `KOVO_TOKEN` in a shared or committed MCP config file.

A typical loop: _"List my high-severity Kovo findings, fix the top one, then verify the fix."_ The
agent calls `kovo_list_findings`, uses the fix brief from `kovo_get_finding`, deploys your change
to the scanned environment, and calls `kovo_verify_fix`. `KOVO_MCP_POLL_MS` sets how often
`kovo_verify_fix` polls for the verdict (default 3000 ms).

## Environment

| Variable                      | Default                                   | Purpose                                                                  |
| ----------------------------- | ----------------------------------------- | ------------------------------------------------------------------------ |
| `KOVO_HOME`                   | `~/.kovo`                                 | Holds the stack files, CLI state, and `session.json`.                    |
| `KOVO_URL`                    | saved session, or `http://127.0.0.1:8000` | Kovo server for `scan`, `runs`, and `login`.                             |
| `KOVO_TOKEN`                  | saved session                             | Owner session token (64 hex characters) for a remote server.             |
| `KOVO_PORT`, `KOVO_BIND_HOST` | `8000`, `127.0.0.1`                       | Port and bind address for `kovo up`.                                     |
| `KOVO_DISABLE_UPDATE_CHECK`   | unset                                     | Set to `1` to turn off the update hint in `kovo doctor` / `kovo status`. |
| `KOVO_OFFLINE`                | unset                                     | Set to `1` to allow only a local model, and no target or update lookups. |
| `KOVO_ZDR_MODE`               | unset                                     | Set to `1` to redact reports, exports and alerts for zero retention.     |

`kovo up` and `kovo upgrade` never touch the Docker volumes, `.env`, or `compose.override.yml` in the Kovo
home. If you edit one of the CLI-managed stack files, it is backed up before the CLI resyncs it.

The sandbox Kovo installs on macOS and Windows shares no folders with your computer, so `compose.override.yml` cannot
mount one there. On Windows it also cannot name other files, such as an `env_file`.

## Upgrading

```sh
npx @kovo-sh/cli@latest upgrade               # when you run Kovo with npx
npm install -g @kovo-sh/cli@latest && kovo upgrade   # when you installed it globally
KOVO_VERSION=<vX.Y.Z> docker compose up -d    # Compose-only installs (run in the directory with docker-compose.yml)
```

On Windows, type `npx.cmd` and `npm.cmd`: PowerShell's default settings do not run them without `.cmd`.

If you used the install script, run its line again instead, then `kovo setup`: it replaces the CLI, and setup moves
the server along. If you used `npx @kovo-sh/cli setup`, run `npx @kovo-sh/cli@latest setup` again (`@next` for a
prerelease): it does both.

When there is a Kovo in `~/.kovo/cli`, `npx @kovo-sh/cli@latest upgrade` does both too: it updates that Kovo, which then
moves the server. `up` and `lab boot` do the same. A newer Kovo, or one from a git branch, is kept and runs the command
itself. If the upgrade then stops, such as for a running scan, run the same line again later. npx cannot update a Kovo from
`npm install -g`: when npm finds one of another version, nothing is changed, and the answer names the line to run.

`kovo upgrade` of an installed Kovo moves the server to the version of that CLI, so update the CLI first. When the
server has that version already, it says so and names the command that gets a newer Kovo for the way yours was
installed (in `remediation` with `--json`). It does not say whether there is a newer one. For a prerelease,
use `@next` in place of `@latest` in the lines above.

It asks the running server for its scans first and stops with exit code 1 if one is at work. Wait for it
(`kovo wait <run-id>`), or pass `--force` to upgrade anyway, which interrupts it. A scan that only waits for you,
such as a paused one, is kept: the upgrade goes on, and its answer names the command that goes on with the scan.
An older server may not tell the two apart. Then a paused scan needs `--force` too.

`kovo setup` asks the same before it replaces an older server. While a scan is at work, it leaves the server as it is and names the
command that waits for the scan; the same setup then goes on. `kovo setup --force` does not wait, and interrupts the scan. A paused
scan is kept, also on an older server. `kovo up` and `kovo lab boot` do not ask: they replace an older server at once.

To roll back, go back to the previous CLI, which brings its server along. `kovo upgrade --tag <previous tag>` does
not do it: a CLI refuses a server of another version, and the running one stays as it is.

```sh
npx @kovo-sh/cli@<X.Y.Z> upgrade                        # when you only run Kovo with npx
npm install -g @kovo-sh/cli@<X.Y.Z> && kovo upgrade     # when you installed it globally
kovo uninstall && npx @kovo-sh/cli@<X.Y.Z> setup        # when Kovo is in ~/.kovo/cli (your data is kept)
```

If the newer Kovo changed the form of the database, an older server refuses to open it. Run `kovo upgrade --back` first:
Kovo saved a copy before it changed the database, and this puts the copy back and names the line that installs the
version before. What you did in Kovo since the update is not in the copy, so this refuses for a paused scan too, unless
you pass `--force`.
When that version will not find the key of your AI model, Kovo says so first, and afterwards where to give it again.

In text mode, `kovo doctor` and `kovo status` print a one-line hint when a newer release exists. The
check is one anonymous GitHub API request with a 1.5 s limit. It never changes the exit code and
stays silent when you are offline, use `--json`, run in CI, or pipe the output.

## Security and provenance

- **Zero runtime dependencies.** The package uses only Node.js built-ins and has no install scripts.
- **Pinned images.** Each CLI release pins `ghcr.io/kovo-sh/kovo` and `ghcr.io/kovo-sh/kovo-worker` to
  the release tag it shipped with (`@kovo-sh/cli@X.Y.Z` runs `vX.Y.Z`). `--tag` takes
  another tag only for an image of that same version.
- **Isolation.** The `kovo` container never mounts `/var/run/docker.sock`. Worker containers are
  spawned only through `docker-socket-proxy` with `EXEC=0`, and `kovo doctor` checks this.
- **Provenance.** Releases are published from GitHub Actions with npm Trusted Publishing (OIDC) and
  SLSA build provenance. No long-lived npm token is involved. To verify the package, run
  `npm audit signatures`.
- **Secret handling.** Session secrets are saved only to `session.json` with owner-only permissions,
  and they are redacted from error output.

## License

Apache-2.0
