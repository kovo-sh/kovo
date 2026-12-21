# Install Kovo (guide for coding agents)

You are a coding agent. The user asked you to install Kovo. Follow these steps in order.

Kovo is an open-source, self-hosted defensive security testing tool. It tests apps the user owns, inside a
sandboxed local lab. The user does not need Node, Docker or any other tool installed first.

Kovo always installs into `~/.kovo` in the user's home folder, whatever your working directory is. It needs no
admin rights for that (Windows asks once later, only to turn on WSL).

## Source

This guide installs the **onboarding prototype** from `main`, not the kovo.sh release. Use exactly these values;
you do not need the user to tell you anything else:

- `<base>` = `https://raw.githubusercontent.com/kovo-sh/kovo/main`
- `KOVO_INSTALL_REF` = `main`

<!-- Release: change <base> to https://kovo.sh and drop KOVO_INSTALL_REF here and in the step 1 commands. -->

## Ground rules

- **The user cannot see Kovo's output.** Coding agents collapse tool output, so only text you write in your own
  reply reaches the user. Whenever Kovo gives a link or a command the user must act on (sign-in link, dashboard
  link, credits page, admin command), write it out in full in your own reply.

- Kovo owns setup progress, not you. It saves progress in `~/.kovo/setup-state.json`. Never edit that file.
- Pass `--json`. Each command prints exactly one `kovo.agent/v1` JSON envelope on stdout. Never parse stderr.
- Branch on the envelope `status` (or the exit code; they always agree). `message` text is advisory.
- When `remediation[].command` is set, it is an exact `kovo …` command. Run it as written.
- Never put secrets on argv, and never ask the user to paste a key into the chat. Kovo handles sign-in itself.
- Every `kovo setup --json` call returns quickly. Kovo never blocks a call waiting for the user (the OpenRouter
  sign-in and the Windows permission prompt run in the background), so call it again whenever it asks you to check
  back.
- Only one `kovo setup` runs at a time. If you started one and lost it (for example your tool call was killed),
  do not start another blindly: run `kovo status --json` first.
- Only test apps the user owns or is authorized to test.

## Step 1: run the installer

Use `<base>` and `KOVO_INSTALL_REF` from the Source section above.

macOS or Linux:

```sh
curl -fsSL https://raw.githubusercontent.com/kovo-sh/kovo/main/install/install.sh \
  | KOVO_INSTALL_REF=main sh -s -- --no-setup
```

Windows (PowerShell):

```powershell
$oldKovoNoSetup = $env:KOVO_INSTALL_NO_SETUP
$oldKovoRef = $env:KOVO_INSTALL_REF
try {
  $env:KOVO_INSTALL_NO_SETUP = '1'
  $env:KOVO_INSTALL_REF = 'main'
  irm https://raw.githubusercontent.com/kovo-sh/kovo/main/install/install.ps1 | iex
} finally {
  $env:KOVO_INSTALL_NO_SETUP = $oldKovoNoSetup
  $env:KOVO_INSTALL_REF = $oldKovoRef
}
```

Kovo uses the installed Node 20.11+ (with its npm) when there is one, or else downloads its own pinned copy into
`~/.kovo`, checked against a pinned SHA-256 hash, with no admin rights either way. The installer then puts the Kovo
CLI into `~/.kovo/cli` and a `kovo` command on PATH:

- By default it installs `@kovo-sh/cli` from the npm registry (`https://registry.npmjs.org`) at the exact version of
  the `latest` release, with npm's integrity check, install scripts off, and `npm audit signatures`.
- With `KOVO_INSTALL_REF` set (as above), it downloads that git ref's source from GitHub instead.

Which server image runs: an npm install runs the server image released with its CLI version
(`ghcr.io/kovo-sh/kovo:v<version>`). A `KOVO_INSTALL_REF` install runs the image built from the same commit as its
CLI (`ghcr.io/kovo-sh/kovo:sha-<7 hex>`); on a branch whose commit has no image yet, it runs the nearest published
one and warns. The CLI checks the running server after every start and stops with an `error` envelope naming both
versions if they differ; run its `remediation[].command` (`kovo up --pull --json`). `kovo status --json`
(`data.server`) and `kovo doctor` report the pair. The CLI and its server move together: on a git install,
`kovo upgrade` refuses, and upgrading means running the installer from step 1 again.

If the install fails, the installer stops with an error and changes nothing; it never switches to the other source.
If the error names an npm setting such as `min-release-age` or `before`, tell the user: that setting in their own npm
config hides a release this new, and Kovo does not override it.

The PATH change only applies to new shells. **In this session, call Kovo by its absolute path:**

- macOS or Linux: `~/.kovo/bin/kovo` (for example `~/.kovo/bin/kovo setup --json`)
- Windows: `$HOME\.kovo\bin\kovo.cmd` (for example `& "$HOME\.kovo\bin\kovo.cmd" setup --json`)

Every `kovo …` command below means that absolute path in this session. Lines Kovo asks the USER to type in their own
terminal (an envelope's `remediation[].command`) already fit the user's shell: for example
`source ~/.bashrc && kovo setup --key-prompt` when the installer's PATH block is in that file. Relay them verbatim;
the absolute path above is the general fallback.

### Setting up on a remote machine

Over SSH (a dev VM, a cloud box), the browser sign-in cannot finish: it returns to `localhost` on the Kovo machine,
not on the computer running the browser. Kovo detects this, starts no browser sign-in, and returns `needs_human`
with `data.remote: true` and `data.signInUrl: null`. Relay these steps to the user in full, in your own reply:

1. Create a key at https://openrouter.ai/settings/keys.
2. Run this one line in your own terminal (not through the agent). It asks for the key without showing it and saves
   it to Kovo. Copy it from `remediation[0].command`: it already fits the user's shell (for example
   `source ~/.zshrc && kovo setup --key-prompt`). General fallback:
   - macOS or Linux: `~/.kovo/bin/kovo setup --key-prompt`
   - Windows (PowerShell): `& "$HOME\.kovo\bin\kovo.cmd" setup --key-prompt`
3. Tell the agent when it is done; the agent then runs `kovo setup --json` again.

The exact line is also `remediation[0].command`: the USER runs it, never you. Do not run `--key-prompt` yourself
(without a terminal it only returns `needs_human`), never ask the user to paste the key into the chat, and never pipe
a key the user pasted. Fallback if the user cannot run it: add `export OPENROUTER_API_KEY=<key>` to the shell profile
and restart the agent from a new shell. If the user forwards the sign-in port themselves, run
`kovo setup --json --browser-signin` to use the browser sign-in anyway.

**What the user will see:** a few lines of download progress, then "installed Kovo CLI". No prompts.

## Step 2: run `kovo setup --json` until it says `ok`

```sh
kovo setup --json
```

Setup is a resumable step machine. It runs these steps in order, and skips the ones already done:

`preflight` → `runtime` → `start` → `model_key` → `app` → `lab_boot` → `ready`

Each run moves as far as it can, then stops with one status. Read the status, act, and run `kovo setup --json`
again. Repeat until the status is `ok` and `data.complete` is `true`.

The envelope says each fact once: `message` says why setup stopped, `remediation` lists the fixes, and `data.next`
names the step and its `command`. `data.done` and `data.pending` list step names. `kovo setup --json --full` (or
`kovo status --json --full`) adds every step's record and details; you rarely need it.

Some `remediation[].command` values say `kovo setup --json --resume`. That is the same as `kovo setup --json`:
setup always resumes from the first unfinished step, and `--resume` only says so explicitly. Run it as written.

| Exit | `status`          | What to do                                                                                |
| ---- | ----------------- | ----------------------------------------------------------------------------------------- |
| `0`  | `ok`              | `data.complete` is `true`: setup is done, go to step 5. Otherwise: still working (below). |
| `3`  | `needs_human`     | Tell the user the one action in plain words. Re-run `kovo setup --json` (below).          |
| `4`  | `env_missing`     | Run `remediation[].command`. Re-run `kovo setup`.                                         |
| `5`  | `lab_boot_failed` | Fix the lab file (step 4). Re-run `kovo lab boot --json`, then `kovo setup --json`.       |
| `8`  | `usage`           | You typed the command wrong. Fix it and re-run.                                           |
| `1`  | `error`           | Show the user `message` and `remediation`. Re-run once. If it fails again, stop.          |

### Work in progress: `ok` with `data.job.kind` = `running`

Preparing the Windows sandbox, starting Kovo and booting the lab can take several minutes. That work runs in the background, so no
`kovo setup --json` or `kovo lab boot --json` call blocks for longer than about 30 seconds. While it is still
working, the call returns status `ok` (exit `0`) with `data.job.kind` = `running` and `data.complete` = `false`. The
message says what it is doing, for example "Starting the app in the lab: building web (step 2 of 6)".
`data.job.progress` holds the same `label`, `step` and `total`, and `data.next.kind` is `running`. This is not
`needs_human`: do not ask the user anything. Wait about 30 seconds and run the same command again (it is in
`remediation[].command`). Each run reports the latest progress and, once the work is finished, the final result
(`ok`, or `lab_boot_failed` with logs). Only one boot of a lab runs at a time. `kovo setup` and `kovo lab boot`
share it, so running either one again only checks on the boot that is already running.

On Windows, when `data.job.progress.label` says "Windows is installing updates first; this can take a while", the
WSL install is waiting for Windows Update or another installer to finish. Tell the user once, in plain words:
"Windows is installing updates first, so this step can take a while (sometimes 20 minutes or more). Nothing is stuck;
you can keep using the computer." Then keep checking every 30 seconds as usual; do not repeat it on every check.

### `needs_human`: what to tell the user

Say one short sentence. Do not explain internals. The common cases:

- **Admin dialog (Windows).** "Windows will ask for admin permission once, to turn on WSL. Please click Yes within
  about 2 minutes; the dialog closes by itself after that." The call returns at once while the dialog is open: `message` says "Waiting for you to approve the Windows
  permission prompt", `data.job.kind` is `running` and `data.next.kind` is `running`. The rest of the step runs in
  the background after the user clicks Yes. Wait about 30 seconds and run `kovo setup --json` again (`kovo status
  --json` shows the same progress).
- **OpenRouter sign-in.** Always write the link in your reply: "Sign in to OpenRouter and approve Kovo:
  <data.signInUrl> (a browser tab may already be open)." Never say only that a browser opened: you cannot know
  whether it did. The link stays valid for 15 minutes. Wait about 20 seconds, then run `kovo setup --json` again: it
  answers "Waiting for the OpenRouter sign-in" (still `needs_human`, same link) until the user has approved Kovo,
  and then continues by itself. Keep checking back; you do not need to ask the user to tell you when they are done.
  If the link expired or the sign-in failed, the next run returns a fresh `data.signInUrl`: write that new link out
  in full again.
- **Remote session (`data.remote` is `true`).** See "Setting up on a remote machine" above.
- **OpenRouter rejected the key.** "OpenRouter rejected that key. Please sign in again, or paste a different key."
  Run `kovo setup --json` for a fresh sign-in link. If the user has a key, they can pipe it in themselves:
  `kovo setup --json --key-stdin` reads it from stdin (never put it on argv or in the chat).
- **OpenRouter has no credit for the key.** Kovo keeps the key (no new sign-in) and setup goes on to the app and
  the lab; only a scan needs credit. Every envelope then carries a `model_credit_low` warning, and `data.modelCredit`
  holds `cause`, `amountUsd` and the `url` that fixes it. Tell the user the warning text. `cause` is `balance` or
  `free_tier` ("Add credit on OpenRouter", https://openrouter.ai/settings/credits) or `key_limit` (the key's
  spending limit chosen when approving Kovo is too low: raise it at https://openrouter.ai/settings/keys, or run
  `kovo setup --json --model-key` and pick a higher limit). The next `kovo setup --json`, `kovo status --json` or
  `kovo scan` checks again and clears the warning once the key can pay; `kovo scan` stops with the same message
  until then.
- **The user wants to add the key later.** Run `kovo setup --json --skip-model-key`. The other steps still run.
  `kovo status --json` then shows `model_key` as `skipped` with the command that finishes it
  (`kovo setup --json --model-key`). The user can also add the key in the dashboard.
- **Setup is already running.** `data.setupRun.kind` is `already_running`, with the step it is on. Do not start
  another one. Wait a few seconds and run `kovo status --json` until it no longer says setup is running, then
  continue with `kovo setup --json`.
- **Restart now or later.** "Your computer needs a restart to finish setup. Restart now, or later; Kovo will pick up
  where it left off." If they restart later, keep going with other work, and resume after the restart (step 3).
- **Virtualization is off in BIOS/UEFI.** "Hardware virtualization is turned off. Please turn it on in your
  computer's BIOS/UEFI settings, then restart." Kovo cannot do this for the user.

Use the envelope's `message` if it describes a case not listed here.

**What the user will see:** at most one admin dialog (Windows only), one browser sign-in page, and maybe a restart
prompt. Nothing else asks them for input.

### What each step does

- `preflight`: checks the OS, disk space and virtualization support.
- `runtime`: sets up the sandbox runtime. Linux starts a small Kovo-owned VM (QEMU and an Alpine guest with Docker,
  in `~/.kovo`); on a desktop session it needs no password. The first download and boot run in the background.
  Windows creates a hidden Kovo-owned WSL2 distro named `kovo`. macOS installs the Colima, Lima and docker binaries
  into `~/.kovo/runtime/mac` and boots a Colima VM (profile `kovo`) whose files and data disk live in `~/.colima`,
  not in `~/.kovo`. If an earlier install left that VM behind, setup reuses it and says so: the runtime step's
  `data.runtimeNotice` explains that the old Kovo data is kept. Tell the user that sentence.
- Linux without usable KVM (no `/dev/kvm`, or an ssh-only login): Kovo falls back to Docker on this machine (it
  reuses a working Docker, or installs rootless Docker, which may need one root step) and `message` says why.
  `kovo setup --runtime native --json` picks that path on purpose; `kovo setup --runtime vm --json` switches back.
  After a reboot, the next `kovo setup --json` or `kovo up` restarts the VM.
- `start`: starts the Kovo server in containers.
- `model_key`: one-click OpenRouter sign-in. The default model is OpenRouter `deepseek/deepseek-v4.1-flash-1017`.
  The sign-in continues in the background; `--skip-model-key` moves on without a key. A key without credit is
  saved with a `model_credit_low` warning and setup continues.
- `app`: picks the app to test (step 4).
- `lab_boot`: boots the app's lab in the sandbox, connects Kovo to it and gives Kovo a read-only copy of the code
  (step 4).
- `ready`: finishes setup. It opens no browser: setup ends in the chat, and the dashboard waits until the user asks.
  The first scan follows in the chat (step 5).

## Step 3: after a restart, or in a new session

Always check progress first:

```sh
kovo status --json
```

It reports the current step and what it is waiting for. Then continue with `kovo setup --json` (step 2). Never start
over, and never re-run the installer just to resume.

After a restart, Kovo's sandbox engine, server and the app's lab are stopped even though earlier steps are done.
`kovo status --json` checks that they actually answer. If Kovo does not, `data.live.kind` is `down`. If Kovo
answers but the lab app does not, `data.live.kind` is `lab_down`. In both cases `next.command` is
`kovo setup --json`. Run it: setup starts the engine and Kovo again and restarts the recorded lab, checking that the
app answers from Kovo's network before it reports ready. Then it continues where it stopped. The restart runs in the
background, so you may get "work in progress" answers first (step 2). If the lab cannot be restored, setup returns
`lab_boot_failed`: run `kovo lab boot --json` as in step 4. `kovo up` also starts Kovo's managed engine by itself.

If `kovo status --json` says setup is running (`next.kind` is `running`), another `kovo setup` is still working.
Wait a few seconds and check again.

**What the user will see:** nothing. Setup continues where it stopped.

## Step 4: choose the app and boot the lab

When setup reaches the `app` step, it stops with `needs_human` and asks which app to test. The user's prompt does
not name the app; you find it with them:

1. If your working directory is inside a git repo, offer that repo first: "Should Kovo test this repo,
   `<repo name>`?"
2. If there is no git repo, or the user says no, ask for one of:
   - a folder on this computer,
   - a GitHub URL (Kovo clones it into `~/.kovo/apps/`),
   - the URL of an app that is already running (only as a last resort; see "Testing a live app" below).
3. Always confirm the final choice with the user before you boot it ("Kovo will test `<app>`. OK?"). Never pick an
   app and boot it without that yes.

Pass the user's choice back to `kovo setup --json` using `--app-current`, `--app-folder <path>`,
`--app-github <url>`, or `--app-url <url>`.

If the app needs a lab file, write `<repo>/.kovo/lab.compose.yml`: a Docker Compose file that starts the app and
its dependencies (database, cache). Read the repo's README, Dockerfile and existing compose files to write it.
Relative paths in it are relative to `<repo>/.kovo/` (so the repo root is `..`).

**Seed test data with a one-shot service.** When the app has its own seed or migration command, run it in a service
that waits for a healthy database, runs once and exits, and make the app wait for it to finish:

```yaml
services:
  db:
    image: postgres:16
    environment: { POSTGRES_PASSWORD: lab }
    healthcheck: { test: ['CMD-SHELL', 'pg_isready -U postgres'], interval: 2s, retries: 30 }
  seed:
    build: ..
    command: ['npm', 'run', 'db:seed'] # the app's own seed command
    environment: { DATABASE_URL: 'postgres://postgres:lab@db:5432/postgres' }
    depends_on: { db: { condition: service_healthy } }
  web:
    build: ..
    environment: { DATABASE_URL: 'postgres://postgres:lab@db:5432/postgres' }
    depends_on: { seed: { condition: service_completed_successfully } }
```

`kovo lab boot` treats a service that another service depends on with `condition: service_completed_successfully`
as a one-shot: exiting 0 means done. A seed that exits non-zero fails the boot, and its log tail is in
`data.services`. Make the seed safe to run again (it runs on every boot), or let it skip data that already exists.

A seed that signs accounts up through the running app has no service waiting on it: make it wait for the app
(`depends_on: { web: { condition: service_healthy } }`, or retry until the app answers) and mark it with the label
`sh.kovo.one-shot: 'true'` (`labels: { sh.kovo.one-shot: 'true' }`). `kovo lab boot` then waits for it to exit once
the app answers: exiting 0 means done, and any other exit fails the boot with its log tail in `data.services`.

### The lab lives in the repo

Write the whole lab setup into `<repo>/.kovo/`, so the user or a teammate can boot the same lab again from a fresh
clone:

- `lab.compose.yml`: the lab file (committed).
- Seed files the lab file runs, such as `seed.sql` or `seed.sh` for test data (committed).
- `emulate.config.json`: the Emulate seed, if the app uses Emulate (committed; see below). Kovo writes `emulate/`
  next to it.
- `lab.json`: the real external services the app still needs (committed; see below).
- `.env.example`: the variable names from `.env` with empty values, so the next person knows what to fill in
  (committed).
- `.env`: secrets and test-mode keys for real services, and nothing else. **Never committed.**

Put secrets only in `.kovo/.env` and reference them from the lab file: `env_file: .env` on the services that need
them (relative to `.kovo/`), or `${NAME}`. Never paste a secret value into any other file. Use test-mode keys only
(for example `sk_test_...`), never live keys, and never point the lab at an account where a test could destroy data.

Variables like `${DATABASE_URL}` in the lab file come only from the repo's own `.env.example` and `.env` (in the
repo root) and from `.kovo/.env`, in that order (later files win). Kovo never passes the host's environment to the
lab, so a variable that is not in those files is empty. Put lab-only values that are not secrets directly in the lab
file instead of asking the user to export them.

On every `kovo lab boot`, Kovo:

- writes `.kovo/.gitignore` with `.env` and `runs/` lines if they are missing (the repo's root `.gitignore` is never
  touched);
- never copies `.kovo/.env` into Kovo's copy of the code, and replaces its values with `[NAME from .kovo/.env]` in
  everything it reports;
- refuses to boot (`data.stage` `validate`, `data.fixBy` `compose_file`) when a file under `.kovo/` that git would
  commit contains a value from `.kovo/.env`. `message` names the variable and the file: remove the value from
  that file and reference the variable instead. If the value is not a secret (such as a fake Emulate key), delete
  it from `.kovo/.env` and keep it in that file;
- refuses to boot when git tracks `.kovo/.env` itself. Ask the user to run `git rm --cached .kovo/.env`.

### External services

Never let the lab call a real third-party service when a fake can answer. Try these in order, per service:

1. **Sign-in and email: Kovo's own fakes.** Kovo runs its own OpenID Connect sign-in provider (issuer
   `http://mock-idp:8080`) and mail catcher (SMTP `mock-smtp:2525`), and its proofs rely on their records. Point
   the app's OIDC sign-in (for example a Google, Microsoft or Okta login through an OIDC library) and its outgoing
   email at those names. Never add Emulate, Mailpit or any other fake for sign-in or email: one fake per service.
   These two names answer only while a Kovo scan runs: Kovo starts them for each scan and stops them after it. During
   `kovo lab boot` they do not exist (`mock-idp` does not resolve, and `mock-smtp:2525` gives no banner), so the app
   must start without contacting them. Use the app's own settings to fetch OIDC discovery on first sign-in instead
   of at startup, and to skip any SMTP check at startup. If the app cannot start without reaching them, leave OIDC
   sign-in or email unset in the lab, boot without it, and tell the user which feature the scan cannot cover.
2. **Other vendor APIs: Emulate.** [Emulate](https://github.com/vercel-labs/emulate) fakes vendor APIs offline,
   inside the lab. Kovo allows only the Emulate services it can check for accepting bogus credentials: `github`
   (REST API and OAuth apps), `stripe`, `slack` and `clerk`. For any other vendor, use step 4. Use Emulate only
   when the app's SDK can be pointed at it with config or env alone (a base URL or host setting); never patch app
   code.
3. **Anything else local: a stand-in container**, such as a database or object store, when neither Kovo nor
   Emulate covers it.
4. **Last resort: the real service in test mode.** Use test-mode keys in `.kovo/.env` and list the host in
   `.kovo/lab.json`. Never use anything a test could damage.

Point the build at the fakes too. Values the framework inlines into client code (Next.js `NEXT_PUBLIC_*`) are fixed
at build time: pass those fake URLs and keys as `build.args` in the lab file (the Dockerfile reads them with `ARG`),
not only as runtime `environment`. The fakes do not run while images build, so a vendor call the build itself makes
(such as prerendering a page that fetches vendor data) cannot reach them; see "Faked vendor hosts" below for what
to do.

#### Emulate

Kovo writes `.kovo/emulate/` (a pinned `emulate@0.15.0` image behind Kovo's compatibility layer) on every
`kovo lab boot` once the seed below exists. Do not edit it; commit it with the rest of `.kovo/`. You write the seed
and the compose service.

Add the service to `lab.compose.yml` next to the app. Name the service `emulate`, list in `--service` only the services the
app uses, and mount the seed read-only:

```yaml
services:
  emulate:
    build: ./emulate
    command:
      [
        'start',
        '--host',
        '0.0.0.0',
        '--seed',
        '/cfg/emulate.config.json',
        '--service',
        'github,stripe',
      ]
    volumes:
      - ./emulate.config.json:/cfg/emulate.config.json:ro
    read_only: true
    tmpfs: [/tmp]
    cap_drop: [ALL]
    security_opt: ['no-new-privileges:true']
    healthcheck:
      test:
        [
          'CMD',
          'node',
          '-e',
          "fetch('http://127.0.0.1:4001/rate_limit').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))",
        ]
      interval: 2s
      retries: 30
  app:
    build: ..
    env_file: .env
    environment:
      GITHUB_API_URL: http://emulate:4001
      STRIPE_API_URL: http://emulate:4009
    depends_on:
      emulate: { condition: service_healthy }
```

Write the seed as JSON in `.kovo/emulate.config.json`. Kovo checks this file; it has no YAML parser, so a YAML seed is
refused. In it, **every service sets `"strict_scopes": true`**, a pinned `port` and `"baseUrl": "http://emulate:<port>"`.
Stripe also needs `api_keys` set to the fake key the app uses. A fake key that only Emulate accepts is not a secret:
write it in the lab file and the seed directly and keep it out of `.kovo/.env` (`.env` is for real test-mode keys).
Kovo refuses a lab whose committed files repeat a value from `.kovo/.env`. Without `strict_scopes`, Emulate answers an unknown or
bogus token as its first seeded user. That fabricates cross-account access, which would be a false finding, so
`kovo lab boot` refuses such a lab. Seed at least two users per service (two personas), give Stripe objects
explicit ids, and set OAuth `redirect_uris` to the app's exact `http://app:<port>/...` callbacks. Every value in
the seed is a made-up fake, never a real credential:

```json
{
  "github": {
    "port": 4001,
    "baseUrl": "http://emulate:4001",
    "strict_scopes": true,
    "users": [
      { "login": "alice", "name": "Alice Owner", "email": "alice@example.test" },
      { "login": "mallory", "name": "Mallory Other", "email": "mallory@example.test" }
    ],
    "oauth_apps": [
      {
        "client_id": "Iv1.labclient",
        "client_secret": "lab_fake_secret",
        "name": "Lab App",
        "redirect_uris": ["http://app:3000/callback/github"]
      }
    ]
  },
  "stripe": {
    "port": 4009,
    "baseUrl": "http://emulate:4009",
    "strict_scopes": true,
    "api_keys": ["sk_test_emulated"],
    "products": [{ "id": "prod_lab", "name": "Lab Widget" }],
    "prices": [
      { "id": "price_lab", "product_name": "Lab Widget", "currency": "usd", "unit_amount": 1500 }
    ]
  }
}
```

Point the app at Emulate through its own settings where it has them: Octokit `baseUrl`, the OAuth authorize and
token URLs, or the SDK's base URL env var. stripe-node has no base-URL env var, and needs none: Kovo routes the API
host of every vendor it fakes to Emulate inside the lab (see "Faked vendor hosts" below), so an app that calls
`https://api.stripe.com` reaches the fake unchanged. Emulate also seeds extra default users (`admin`, `ghost`); they
are not app data.

Never give a lab service a dotted name that looks like a public host: no network alias, `hostname`,
`container_name` or service name such as `api.stripe.com`, `github.com` or `my-app.clerk.accounts.dev`. Kovo's
server joins the lab network and would resolve that name to your container too. `kovo lab boot` refuses any dotted
name unless it ends in `.test`, `.internal` or `.localhost` (for example `stripe.lab.test`); a name without a dot,
such as `emulate`, is always fine. A hardcoded host of a vendor Kovo fakes needs nothing (Kovo routes it); for any
other hardcoded host with no setting to change it, use step 4 for that service.

After the app answers, `kovo lab boot` checks every service in `--service` from Kovo's own container on the lab
network: it sends a random credential Kovo never seeded, shaped like the vendor's keys, to a route that needs one
(`github` `GET /user`, `stripe` `GET /v1/customers`, `slack` `POST /api/auth.test`, `clerk` `GET /v1/users`). Only a
401 or 403 (for Slack, `invalid_auth`) passes. A service that answers 2xx accepts any credential, so every
cross-account finding against it would be made up: the boot fails (`data.stage` `health`) and names the service.
Any other answer, or no answer, also fails the boot. A service Kovo cannot check is refused before the
lab starts.

Clerk: `CLERK_API_URL` points the backend SDK at Emulate. The publishable key encodes the host of the frontend API,
so encode a dotted lab name (such as `clerk.lab.test`) and add it as a network alias of the `emulate` service
(`networks: { default: { aliases: [clerk.lab.test] } }`); never encode a real Clerk host. Repos sometimes commit a
real Clerk key in `.env`: set both keys explicitly in the lab file (build args and `environment`) so the fakes win.

Restarting or recreating `emulate` resets all its data and tokens: sign every user in again afterwards. Do not
rebuild or restart it while Kovo is scanning (`docker compose up --build app` recreates it too; add `--no-deps`).

#### Vendor choice: fake, test mode or off

For each vendor Kovo fakes (`github`, `stripe`, `slack`, `clerk`), list in `.kovo/lab.json` `"vendors"` the features
the app code calls:

```json
{ "vendors": { "stripe": { "uses": ["checkout_sessions", "subscriptions"] } } }
```

Fill `uses` from the app code yourself; use `other` for a call no feature id names. If an id is wrong,
`kovo lab boot --json` refuses the file and lists the vendor's feature ids. Leave out `use` and `decidedBy`: Kovo
records them. When every listed feature works through Kovo's fake, the boot records `"use": "fake"` and does not ask;
the ready message says so in one line (`Stripe: using Kovo fake; ask to use your test account instead`), and
`data.vendors` lists each vendor with the features the lab does not test.

Otherwise the boot answers `needs_human` with one question per vendor in `data.vendorQuestions`: Kovo's fake (and
what it lacks), the vendor's test mode, or off, with a recommendation. Relay each question to the user as written
and wait. Run the command of the option they pick, `kovo lab vendor <name> --use fake|test|off`, then boot again.
Never pick test mode for the user, and never ask for a key in chat: `--use test` asks the user for the test key at a
hidden prompt in their own terminal (it refuses live keys), saves it to `.kovo/.env` and lists the vendor hosts under
`externalServices`, so the user runs that command themselves.

#### Faked vendor hosts (transparent mode)

For every vendor whose decision is `"use": "fake"`, the lab's name server answers the vendor's API host
(`api.stripe.com`, `api.github.com`, `slack.com`, `api.clerk.com`) with `kovo-egress`, which sends HTTPS for it to
the `emulate` service. There, Kovo's layer presents a certificate for that host from a certificate authority Kovo
created for this lab, and hands the request to the matching fake. The app needs no base URL and no code change: an SDK
with its own HTTP agent and one that honours `HTTPS_PROXY` both reach the fake. The ready message lists each route
(`Routed inside the lab: api.stripe.com -> Kovo fake Stripe`), as does `data.vendors[].routes`. The CA's private key
stays in Kovo's own folder, never in the repo; do not copy any certificate into the repo.

Every lab service trusts that CA: Kovo mounts it read-only at `/etc/kovo/lab-ca.pem` and sets
`NODE_EXTRA_CA_CERTS` to it, and sets `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE` and `CURL_CA_BUNDLE` to
`/etc/kovo/ca-bundle.pem` (the public roots plus the lab CA, so real hosts listed below keep working). That covers
Node, Bun, Python (`requests`, `httpx`, `ssl`), curl, Go, Ruby, PHP and .NET on Linux. Other stacks need one line in
the lab file, never a change that turns TLS checks off:

- Java (JVM): run `keytool -importcert -noprompt -cacerts -storepass changeit -alias kovo-lab -file
  /etc/kovo/lab-ca.pem` before the app in the service's `command` (or `entrypoint`), or build a trust store from it
  and pass `-Djavax.net.ssl.trustStore=...` in `JAVA_TOOL_OPTIONS`.
- Deno: set `DENO_CERT: /etc/kovo/lab-ca.pem`.
- Anything with its own CA setting: point it at `/etc/kovo/lab-ca.pem` (adds the lab CA) or `/etc/kovo/ca-bundle.pem`
  (replaces the system store).

Only HTTPS on port 443 is routed to a fake; plain HTTP to a faked host is blocked. Kovo's own server and scan browser
never trust the lab CA. Kovo delivers the CA through a short-lived `kovo-trust` service and a volume each service
mounts read-only, so it works in `read_only: true` services; do not name a service or volume `kovo-trust`.

Build-time vendor calls: images build before Emulate starts, so the fakes are not reachable while images build. A
build step that calls a faked vendor host (for example prerendering a page that fetches vendor data) is blocked,
never sent to the real vendor, and listed in `data.blockedHosts` with `"phases": ["build"]`. A faked host cannot also be
listed in `externalServices`; `kovo lab boot` refuses that. What happens next depends on the build:

- If the build keeps going (it logs the failed fetch and renders the page later), nothing to do.
- If the build fails, a fake URL in `build.args` does not help either (no fake runs during the build). Pick, in
  order: render the vendor-backed pages at request time instead of at build time, or skip prerendering them, using a
  build option the framework already has (check its build docs and the app's build config; never an app code
  change); the app's prebuilt image instead of `build:`; or ask the user whether to use the vendor's test mode
  instead (`kovo lab vendor <name> --use test`, which the user runs).
- Pass such a build option through a build arg: a `build.args` value in the lab file that the Dockerfile reads with
  `ARG` and sets for the build command.

#### Real services in test mode

List every real host the lab app still calls in `.kovo/lab.json`. Keys go in `.kovo/.env` only:

```json
{ "externalServices": [{ "name": "Maps", "host": "maps.example.com", "mode": "test" }] }
```

`mode` must be `"test"`. `kovo lab boot --json` returns the list in `data.externalServices`. A host only the image
build downloads from (never the running app) goes in `buildHosts` instead, as bare host names:
`{ "buildHosts": ["downloads.example.com"] }`. A lab reaches only hosts someone allowed: its own services, Kovo's
fakes, the hosts listed here, and while images build, `buildHosts` and package registries (npm, PyPI, Go, crates,
RubyGems, Maven, NuGet, Debian/Ubuntu/Alpine mirrors, with the download and CDN hosts they serve files from). Kovo makes the lab networks internal, each on a fixed private subnet, and adds its own `kovo-egress`
service, the only way out and the lab's name server: every app service gets `HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY`
(and `NODE_USE_ENV_PROXY=1` for Node), and compose `dns:` pointing at `kovo-egress` (Kovo replaces any `dns:` in the
lab file, and refuses a lab network that sets its own subnet in `ipam.config`). Lab service names still resolve as usual. A listed host
resolves to `kovo-egress`, which forwards HTTPS by its TLS name and plain HTTP by its Host header to the real host
without decrypting it, so SDKs with their own HTTP agent (for example stripe-node) work with a listed host too. Any
other name does not resolve. Ports the lab publishes are served by `kovo-egress`. `kovo lab boot --json` lists each
refused host, whether looked up or requested through the proxy, in `data.blockedHosts`
(`[{ "host", "count", "phases": ["build" | "runtime"], "via" }]`, one entry per host, `via` listing how it was
refused: `proxy` (a proxy request), `dns` (a name lookup), `tls` or `http` (a direct connection)) without failing the
boot, and `data.blockedSummary` says what they mean: after a ready boot, that they did not stop it; after a failed
one, that one may be why, with the hosts ordered by their latest attempt first. Point the app at a fake, or list the
host here if the app really needs it. Images build the same way: Kovo builds them with its own Docker buildx builder
on a sealed build network whose only way out and name server is a build `kovo-egress`, so a build step that ignores
the proxy settings is blocked and reported too (`"phases": ["build"]`). Base images do not go through that gate:
before the build, the engine pulls every image the Dockerfiles name (`FROM`, `COPY --from=<image>`,
`RUN --mount=from=<image>`) on its normal network, so any registry works, and the sealed build reads them from there;
`data.baseImageRegistries` lists the registries pulled from. An image reference must resolve from the Dockerfile
text or a `build.args` value that is not secret: one using a build arg whose value comes from `.kovo/.env` is refused.
If buildx cannot set the builder up, the boot fails with Docker's own error lines
instead of building with open network access. When a build fails because the gate blocked a host of one of those
registries that Kovo's list misses, `data.fixBy` is `kovo`, not `compose_file`. Kovo's own server and scan browser keep
their normal name lookups, and Kovo's own probes only ever target the app.

### Boot the lab

Kovo checks the file before it starts anything, and refuses:

- `privileged`, `cap_add`, `devices`, and `network_mode`, `pid` or `ipc` set to `host`;
- any mount of the Docker socket (`docker.sock`);
- bind mounts, build contexts and env files outside the repo;
- `external` volumes or networks (the lab gets its own);
- an `emulate` service (or one built from `.kovo/emulate/`) without `--host 0.0.0.0`, without `--service`, or not
  seeded from a read-only `.kovo/emulate.config.json` in which every service sets `strict_scopes: true` (see
  "Emulate" above), or that lists a service other than `github`, `stripe`, `slack` or `clerk` in `--service`;
- a dotted network alias, `hostname`, `container_name` or service name, unless it ends in `.test`, `.internal` or
  `.localhost`;
- published ports bound to anything but `127.0.0.1` (write `"127.0.0.1:3000:3000"`, not `"3000:3000"`). Kovo
  reaches the app over the lab network, so the app does not need a published port at all; `expose` is enough.
  On the Linux Kovo VM, Kovo forwards each `127.0.0.1` port from this computer's `127.0.0.1`, so
  `http://127.0.0.1:3000` opens the app as with a local engine. `data.hostPorts` lists the forwarded ports.
  On Windows, WSL forwards the lab's published `127.0.0.1` ports to Windows, so `http://127.0.0.1:3000` opens the
  app in a Windows browser too.

Then boot it:

```sh
kovo lab boot --json
```

Kovo builds and starts the lab in the sandbox and connects the Kovo server to the lab network. It gives the app's
entry service a lab-unique name (for example `http://shop-0123abcd-web:3000` for service `web`), checks that the
app answers HTTP from Kovo's network under that name,
registers it as a Kovo project and copies the code to Kovo
(files git tracks, plus untracked files `.gitignore` does not exclude; never `.git` or ignored build output).
The first boot also enables local-lab targets on the Kovo server (the `KOVO_ALLOW_LOCAL_LAB=1` consent) and
restarts it once; later boots skip that.

The boot runs in the background. Until it finishes, each call returns status `ok` with `data.job.kind` =
`running` and the current stage. Wait about 30 seconds and run `kovo lab boot --json` again (step 2,
"Work in progress"). Do not edit the lab file while a boot is still running. The next call reports the final result.

Loop until it returns `ok` without `data.job`:

1. Read `data.stage` (`validate`, `build`, `start`, `health` or `register`), `data.fixBy`, `message`, and
   `data.logs` in the envelope. On `validate`, `message` names the line of the lab file to change.
2. If `data.fixBy` is `compose_file`, fix `<repo>/.kovo/lab.compose.yml` (wrong port, missing env var, missing
   service, failed migration, an app listening on `127.0.0.1` instead of `0.0.0.0`) and run `kovo lab boot --json`
   again. If it is `kovo`, the problem is in Kovo itself: run the `remediation[].command`, or show the user
   `message`. When the app does not answer, `message` says which address the lab name resolves to inside Kovo and
   which address the app's container has. If they match, the app is not listening on that port. If they differ,
   it is a Kovo networking problem (`fixBy` is `kovo`), not your lab file. If it is `sandbox_memory`, the build or
   the app ran out of memory in Kovo's sandbox; the lab file is not wrong. `message` gives the sandbox's and the
   host's memory and the fixes in order: make the build lighter (the app's prebuilt image, or skip optional build
   steps), else give the sandbox more memory where the message says the user can.
3. If the status is `needs_human`, several services publish ports and Kovo does not know which one is the app.
   Pick the right one from `data.candidates` and run that `remediation[].command`
   (`kovo lab boot --json --service <name> --port <n>`). Ask the user only if you cannot tell.

The lab always runs inside Kovo's sandbox, never directly on the host. Do not run the app's code on the host
yourself. `kovo lab down --json` stops the lab and removes its containers, network and volumes.

`kovo lab boot` and `kovo lab down` act on `--repo <path>` when given; else on the git repo holding the current
directory when it has a `.kovo/` lab; else on the app `kovo setup` selected. `data.labRepo` names the repo used
(`source` is `flag`, `cwd` or `setup_app`), and every `kovo lab …` `remediation[].command` already carries
`--repo` when that repo is not the setup app, so run it as given.

When `kovo lab boot --json` returns `ok` (with `data.health` and no `data.job`), run `kovo setup --json` again.

Then suggest that the user commit the lab setup. Ask, and never commit for them: "Kovo's lab setup is in `.kovo/`.
Do you want to commit it so anyone can boot the same lab? Secrets stay in `.kovo/.env`, which git ignores."

**What the user will see:** one question about which app to test. Then you working on the lab file, if needed. The
app holds only the data your lab file seeds (see the one-shot seed above), so seed the test data and accounts there.

### Test accounts (personas)

The most serious bugs, such as one user reading or changing another user's data, only show up when Kovo is signed
in. Kovo calls a test account a persona. Never use the user's own real account. Run these in the app's repo: they
act on the lab's project (or pass `--project <id>`). For a second app, also pass `--repo <path>` to `kovo lab boot`
and `kovo lab down`: without it they act on the app chosen in setup, not the current directory.

**Pick the accounts from the app's code.** Before asking for anything, read the app's sign-in code, its user, role
and organization models, and its seed data. Learn whether the app has tenants (organizations, teams, workspaces) and
roles (admin and member, owner and viewer):

- No roles: two accounts in different tenants. In an app without tenants, two separate users, each with its own
  `--tenant` (for example `--tenant user-a` and `--tenant user-b`).
- Roles: three accounts: an admin and an ordinary member in tenant A, and a member in tenant B. This covers one
  tenant reaching into another, a member doing what only an admin may, and two people in the same tenant. Give each
  account its role with `--privilege viewer|member|editor|admin|owner`.
- Roles but no tenants: two accounts with different roles (for example an admin and a member), both with the same
  `--tenant` (for example `--tenant app`), each with its `--privilege`.

Tell the user in one plain sentence which accounts and why, for example: "I'll test with three accounts, an admin
and a member in one organization and a member in another, so Kovo can check that nobody reaches data or actions they
should not." Testing every role in every tenant is a later, opt-in deep scan.

**Create the accounts in the lab when you can.** The lab app is a throwaway copy. When the lab's seed (the
`seed.sql` or `seed.sh` your lab file runs, or the Emulate seed) can create the accounts, create them there with
made-up, lab-only passwords instead of asking the user. Like a fake Emulate key, a made-up lab password is not a
secret: it lives in the committed seed, never in `.kovo/.env`. Pass it on stdin, never as a `kovo` argument:
`printf '%s' '<lab password>' | kovo persona add --handle ada --tenant org-a --privilege admin --kind login --email
ada@app-a.test --secret-stdin --json`. Ask the user for accounts only when the lab cannot create them (for example
sign-in through a real identity provider). If the app requires a verified email, mark the accounts verified in the
seed: Kovo's mail fake does not exist at boot, so a verification email never arrives.

Sign-in through a third-party provider that is not OIDC (such as GitHub OAuth or Clerk) goes through Emulate
(step 2 of "External services"), seeded with the same users. When Kovo cannot sign in such an account (`kovo
persona test` is not `ok`), fall back to a cookie account: `kovo persona add --kind cookie`, with the signed-in
session cookie given as any other secret (below).

```sh
kovo persona list --json
```

`data.personas` lists the accounts the project already has. `data.coverage` says whether they cover the pairs
above: `covered`, or `thin` with `data.coverage.missing` (`cross_tenant`, `privilege`) and a one-line
`data.coverage.hint`. Two accounts with different roles in one tenant are `covered` with
`data.coverage.notApplicable: ["cross_tenant"]`: right for an app with roles but no tenants; an app with tenants still
needs a member in another tenant. Each account must be a different user: two handles that sign in with the same
email are listed in `data.coverage.accounts.duplicates` and count once. Kovo cannot tell cookie, token or
`--storage-state` accounts apart, so it lists them in `data.coverage.accounts.unconfirmed`: make sure each one is a
different user. A thin set never blocks a scan: add the missing account if you can, else tell the user in one
sentence what the scan cannot check. Add each missing account. A real secret (password, cookie, token) is never an
argument, and never ask for it in chat:

- Email and password: `kovo persona add --handle alice --tenant org-a --privilege member --kind login --email
  alice@example.com --json`
- Cookie header, bearer token, or an API key header: `--kind cookie`, `--kind bearer`, or
  `--kind header --header-name X-Api-Key` instead of `--kind login --email …`
- Sign-in page: Kovo opens the app root (`data.origin`) to sign in. When the sign-in page is anywhere else, pass
  its absolute URL on the lab origin: `data.origin` from `kovo lab boot --json` plus the page's path, e.g.
  `--login-url "<data.origin>/account/login"`. A URL on any other origin (such as the compose service name
  `http://web:3000`) is refused.
- Sign-in through SSO, OAuth or MFA: ask the user to sign in once in their own browser and export Playwright's
  `storageState.json`, then run `kovo persona add --handle bob --tenant org-b --storage-state <file> --json`.

Without a secret, `kovo persona add` returns `needs_human` (exit 3) with the same command ending in `--secret-prompt`
in `remediation[].command`. Give that line to the user in full: they run it in their own terminal and type the secret
at a hidden prompt. Never run `--secret-prompt` yourself. Use `--secret-stdin` only for a made-up lab password (above)
or when the secret is already in a file the user named (`kovo persona add … --secret-stdin --json < <file>`).

Then check that each account signs in:

```sh
kovo persona test alice --json
```

- `ok`: Kovo signed in.
- `inconclusive` (exit 7): the page looked the same signed out. Ask the user for a page that only signed-in users can
  open and retry with `--verify-path /<path>`.
- `error` with `data.check.outcome` `refused`: Kovo would not send the secret to that address, so the secret is fine.
  Do not remove the account. Plain `http://` sign-in only works on a local-lab project at a lab address (the lab
  service name such as `http://app:3000`, `localhost`, or a private IP). Anywhere else, the app needs `https://`.
  `message` says which rule refused it.
- `error` with `data.check.outcome` `rejected`: the app refused the account (wrong or expired secret, or a challenge
  such as a CAPTCHA blocked the form). Fix the account in the seed if needed, then run `kovo persona remove <handle>
  --json` and add it again.
- `error` with any other outcome: the sign-in failed for another reason. Read `message` and follow
  `remediation`: for `expired`, check the sign-in page (`--login-url`) and retry with `--verify-path /<path>`; the
  secret is not the first suspect.

Scan signed in by passing every account:

```sh
kovo scan --persona ada --persona alice --persona bob --json
```

`kovo scan` in the repo uses the lab's project. Its envelope lists the project's accounts in
`data.personas.available`, the ones it signed in as in `data.personas.approved`, and their pairs in
`data.personas.coverage` (as above). A scan without `--persona` runs signed out.

### Testing a live app (last resort)

Kovo tests apps in this order. Move down only when the step above failed:

1. A local lab with fakes (Kovo's sign-in and email fakes, Emulate).
2. A local lab with some real services in test mode (`.kovo/lab.json`).
3. A live deployment: staging, or production only if there is no staging and the user explicitly allows it.

Propose step 3 only after you tried steps 1 and 2 and they failed; tell the user why.

The first `kovo scan --origin <url> --json` against a live app (any URL that is not a lab Kovo booted) starts
nothing. It returns `needs_human` (exit 3) with `data.question`. Write that question to the user word for word, in
full, and wait for their own answer. Never answer it yourself, never guess staging or production, and never infer
permission from earlier messages. The question ends with a second choice, which you also relay word for word:

> Should Kovo ask you about every risky request (review all), or approve the low-risk ones itself and ask you only
> about the rest (auto)?

Wait for the user's own answer. Never pick review or auto yourself, and never take it from earlier messages. Auto
still asks the user before any request that may delete data, send email or text messages, make a payment, or change
an account, role or permission. Then record their answers with the matching `remediation` command (`--approvals
review` for "review all", `--approvals auto` for "auto"):

- staging: `kovo target confirm <url> --environment staging --owner-confirmed --approvals review|auto --json`
- production: `kovo target confirm <url> --environment production --owner-confirmed --approvals review|auto
  --staging-unavailable "<the user's reason>" --json`. Replace the placeholder with the user's own reason why staging
  is not available.

A confirmation recorded before Kovo asked about approvals is not enough: the next scan asks the question again.

A live app must be a public HTTPS name without a port (such as `https://staging.example.com`). Kovo answers any other
live URL, such as `http://127.0.0.1:5173`, with `usage` (exit 8) before asking: run that app in Kovo's lab instead.

Run `kovo scan --origin <url> --json` again afterwards. Kovo keeps one confirmed app: confirming another URL replaces
it, so a new URL asks again. With auto, `kovo runs inspect <run-id> --json` lists every request Kovo approved itself
in `data.autoApproved` (with `decidedBy` and `riskLevel`); show that list to the user after the run. Live scans default to 10 requests per second (`--max-rps`) and the quick spend preset
($10, unless the user picks another). Production scans run read-only and refuse `--tier 3`; on staging Kovo may
create and change test data. Sign in only with test accounts made for the test, never the user's own real account.

## Step 5: done, with the first scan in the chat

Setup ends here in the chat, not in the dashboard. When `kovo setup --json` returns `ok`:

1. Tell the user: "Kovo is installed and your app is running in its lab."
2. Tell the user the scan's spend cap in plain words:
   "Kovo will spend at most $25 on OpenRouter for this scan; say quick ($10) or deep ($50) to change it."
   Pass their answer as `--budget quick|standard|deep` to `kovo scan` (a custom amount is `--budget-usd <n>`, never
   with `--budget`). The `kovo scan --json` envelope reports the choice in `data.budget` (`preset` and `usd`). A user
   who starts a later scan in the dashboard instead can pick the matching `$10`, `$25` or `$50` budget chip.
3. Set up the test accounts as "Test accounts (personas)" in step 4 describes: pick them from the app's code, create
   them in the lab or ask for them, and check each with `kovo persona test`.
4. Run the first scan with every account: `kovo scan --persona ada --persona alice --persona bob --json`. It waits
   for the run to finish; handle the waits below. Do not mention approval questions to the user before a lab scan:
   Kovo approves the lab's risky requests itself.
5. Summarise the result in the chat: the number of verified findings by severity (`data.findings.bySeverity`), the
   top few (`data.verifiedFindings` is sorted by severity) each with its route and a one-line impact from the
   report, and the `data.export.report` path. If there are findings, offer to fix them together: add Kovo's MCP
   server (`kovo mcp`) to this coding agent; it lists findings and re-checks each fix.
6. Last, mention the dashboard once, as optional: "To browse the full evidence, ask me for a dashboard link." Never
   push it or make it the finish line.

When a scan of the lab app finishes, Kovo writes readable results into the repo, in `.kovo/runs/<run-id>/`
(gitignored): `report.md` (summary and one section per finding: severity, route, proof, how to reproduce),
`findings.json`, `findings.sarif` (SARIF 2.1.0) and `run.json` (status, budget, spend). Secrets are redacted; the
full evidence stays in the dashboard. `kovo scan --json` reports the result in `data.export`: when `data.export.kind`
is `written`, give the user the `data.export.report` path in your reply. To (re)write any run, use
`kovo runs export <run-id> --json` (its `data.export.report` is the path); add `--repo <path>` when `data.export.kind` is
`skipped` and the user names the repo.

A waiting `kovo scan --json` also stops with `needs_human` (exit 3) when the run waits for the user, and the run keeps
waiting meanwhile. `data.hold.kind` says why: `budget_paused` (the spend cap is used up), `paused`, or, on a live app
only, `awaiting_approval` (Kovo wants to send a risky request to the app; each step is in `data.pendingApprovals`).
Scans of Kovo's own lab never stop for approvals: Kovo approves those requests itself, because the lab is a
throwaway copy of the app (its hard safety limits still refuse, never ask). A lab scan can still stop for the spend
cap or a pause. Approval stops happen only on a live app, as set by the user's review all or auto answer. So never
tell the user, before a lab scan, that you will pass on approval questions or that Kovo may ask about risky requests.

When a scan stops, relay `message` to the user word for word and wait for their own answer;
never approve a step or raise a budget on your own. Then run the matching `remediation[].command` (also in
`data.nextCommands`):
`kovo runs approve <run-id> <approval-id> --json` (that one request, once),
`kovo runs approve <run-id> <approval-id> --scope route --json` (only when the user also allows similar requests to
the same route for a while), or `kovo runs deny <run-id> <approval-id> --json`,
`kovo runs budget <run-id> --budget-usd <n> --resume --json`, or `kovo runs resume <run-id> --json`;
`kovo runs stop <run-id> --json` ends the run and keeps its findings. Check on the run with
`kovo runs inspect <run-id> --json`: its `data.hold` and `data.nextCommands` give the next step, and once it ends,
`kovo runs export <run-id> --json` writes the report.

### If the user asks for the dashboard

Setup never opens the dashboard and spends no sign-in link. On this computer, only when the user asks for the
dashboard, run `kovo login --json` and give the user the one-time sign-in link in its `message` (it expires in a few
minutes; run it again for a fresh one). Never say the dashboard is open, and never give the bare dashboard URL
(`data.dashboardUrl`) alone: it needs that sign-in link.

In a remote (SSH) session (`data.remote` is `true`), setup opens no browser and spends no sign-in link: the dashboard
runs on the server, and one-time links expire in minutes. `data.signInUrl` is `null` and `data.forwardCommand` holds
the exact port-forward command (for example `ssh -N -L 8000:127.0.0.1:8000 -p 2222 ryan@10.0.0.5`). Only when the
user asks for the dashboard, relay these steps in full, in this order:

1. On your own computer (not this server), in a new terminal, run `data.forwardCommand` and leave it running. If
   that address is not the one you use to SSH in (NAT, jump host, an `~/.ssh/config` alias), use your usual SSH
   host instead. If local port 8000 is busy, free it: sign-in only works on the same local port.
2. Then tell me, and I will get a fresh one-time sign-in link.
3. Open that link in your own browser.

Editors with remote support (VS Code Remote-SSH, Cursor, JetBrains Gateway) forward the port automatically; then
skip step 1. Only after the user says the forward runs, run `kovo login --json` and relay its link. Never bind the
dashboard beyond `127.0.0.1` and never suggest a third-party tunnel service.

**What the user will see:** a one-sentence note on which test accounts Kovo uses, the spend cap, then the first
scan's result in the chat: verified findings by severity, the top few, and the path to the full report.

## Uninstall

```sh
kovo uninstall --json
```

This removes the labs, stops the stack and removes the `kovo` command while keeping Kovo data. Use `kovo uninstall --purge --json` to
also remove Kovo data and its managed sandbox (on Linux, the Kovo VM and its disk; on macOS, the `kovo` Colima VM and
its data disk in `~/.colima`). An existing Docker installation is kept. Without `--purge`, the next install reuses
the old sandbox and its data.
