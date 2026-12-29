# Install Kovo (guide for coding agents)

You are a coding agent. The user asked you to install Kovo. Follow these steps in order.

Kovo is an open-source, self-hosted defensive security testing tool. It tests apps the user owns, inside a sandboxed
local lab. The user does not need Node, Docker or any other tool installed first. Kovo always installs into `~/.kovo`
in the user's home folder, whatever your working directory is. It needs no admin rights, with two exceptions: Windows
asks once, for WSL (not when WSL 2 already works), and on Linux without KVM access an admin may have to run a one-time
sandbox script (step 2).

## Source

This guide installs the **onboarding prototype** from `main`, not the kovo.sh release. Use exactly these values:

- `<base>` = `https://raw.githubusercontent.com/kovo-sh/kovo/main`
- `KOVO_INSTALL_REF` = `main`

<!-- Release: change <base> to https://kovo.sh and drop KOVO_INSTALL_REF here and in the step 1 commands. -->

Situational details live in reference pages under `docs/llms-install/`. Each step below links the one it needs, as
a raw URL to fetch at that moment.

## Ground rules

- **The user cannot see Kovo's output.** Coding agents collapse tool output, so only text you write in your own reply
  reaches the user. Whenever Kovo gives a link or a command the user must act on (sign-in link, dashboard link,
  credits page, admin command), write it out in full in your own reply.
- Kovo owns setup progress, not you. It saves progress in `~/.kovo/setup-state.json`. Never edit that file.
- Pass `--json`. Each command prints exactly one `kovo.agent/v1` JSON envelope on stdout. Never parse stderr.
- Branch on the envelope `status` (or the exit code; they always agree). `data.message` carries the situational steps
  (the envelope has no top-level `message`).
- When `remediation[].command` is set, it is an exact `kovo …` command. Run it as written (one that updates Kovo
  is an installer or npm line instead), except a line Kovo says the user runs in their own terminal (a hidden key or secret prompt): relay this in full, never run it yourself.
  For a line with `sudo`, `doas`, `su` or `pkexec`, only `adminLine` in `data` says who runs it (step 2, "One-time sandbox script").
- An entry whose `command` is `null` is something to do first, usually by the user or an admin of this computer: write its
  `remediation[].message` out in full in your reply and wait until they say it is done. Only then run the `command` of
  a later entry; running that one first only brings the same answer again.
- Never put secrets on argv, and never ask the user to paste a key, password or token into the chat.
- Kovo never blocks waiting for the user, so call `kovo setup --json` again whenever it asks you to check back. A call
  that checks on work already running, or on a finished setup, returns within a few seconds. A call that starts long
  work (preparing the sandbox, starting Kovo, booting the lab) waits up to about 25 seconds for it, and the first check
  of Kovo and the lab after a restart or an update can take as long. Only one `kovo setup` runs at a time: if you lost one (for example your tool call was
  killed), run `kovo status --json` before starting another.
- Only test apps the user owns or is authorized to test. Never run the app's code on the host yourself.

## Step 1: run the installer

**WSL.** If you work inside WSL, use the Linux command below there, and keep the app in that system's own folders (such as
`~/app`, not `/mnt/c/…`). If you are on Windows and the app is inside a WSL system such as Ubuntu
(`\\wsl.localhost\Ubuntu\…`), do not install Kovo in Windows: open that system with `wsl -d Ubuntu` and install Kovo there.

macOS or Linux:

```sh
curl -fsSL https://raw.githubusercontent.com/kovo-sh/kovo/main/install/install.sh \
  | KOVO_INSTALL_REF=main sh -s -- --no-setup
```

No `curl`? Use `wget -qO-` in place of `curl -fsSL`.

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

If the installer fails, show the user its error and read "The installer" in
https://raw.githubusercontent.com/kovo-sh/kovo/main/docs/llms-install/troubleshooting.md (it covers npm's `min-release-age`).

The installer may take an older commit while the newest one's server images are still building. The first
`kovo setup --json` then has an `install_behind` warning. It is not an error: mention it to the user once and carry on with
setup. To update later, run `data.install.updateCommand` in a shell.

**Then go on in the guide of the installed version.** This page on `main` can describe a newer Kovo than the one you just installed.
The installer names the address of the right guide in its last lines, and `data.guide` in every `kovo setup --json` and
`kovo status --json` answer is the same address. Open it now and go on there with the rest of step 1. The links in that guide and in its
reference pages still say `main`: before you open one, put the version from `data.guide` (a commit, or a release tag such as `v1.2.3`) in
the place of `main`. Only the installer commands above keep `main`. If Kovo names no address, or the address does not open, stay on
this page.

The PATH change only applies to new shells. On macOS and Linux the installer adds `export PATH="$HOME/.kovo/bin:$PATH"`
to `~/.profile` and, where used, `~/.bashrc`, `~/.bash_profile`, `~/.zprofile` and `~/.zshrc` (fish:
`~/.config/fish/conf.d/kovo.fish`, its own line); to undo it, delete the block from `# >>> kovo >>>` to `# <<< kovo <<<`.
**In this session, call Kovo by its absolute path:**

- macOS or Linux: `~/.kovo/bin/kovo` (for example `~/.kovo/bin/kovo setup --json`)
- Windows: `$HOME\.kovo\bin\kovo.cmd` (for example `& "$HOME\.kovo\bin\kovo.cmd" setup --json`)

Every `kovo …` command below means that absolute path in this session. Lines Kovo asks the USER to type in their own
terminal already fit the user's shell (for example `source ~/.bashrc && kovo setup --key-prompt`): relay them verbatim.

## Step 2: run `kovo setup --json` until it says `ok`

```sh
kovo setup --json
```

Setup is a resumable step machine: `preflight` → `runtime` → `start` → `model_key` → `app` → `lab_boot` → `ready`.
Each run moves as far as it can, then stops with one status. Read it, act, and run `kovo setup --json` again until the
status is `ok` and `data.complete` is `true`. `data.message` says why setup stopped, `remediation` lists the fixes, and
`data.next` names the step and its `command`. A `kovo setup --json --resume` command is the same as
`kovo setup --json`; run it as written.

| Exit | `status`          | What to do                                                                                |
| ---- | ----------------- | ----------------------------------------------------------------------------------------- |
| `0`  | `ok`              | `data.complete` is `true`: setup is done, go to step 5. Otherwise: still working (below). |
| `3`  | `needs_human`     | Tell the user the one action in plain words. Re-run `kovo setup --json` (below).          |
| `4`  | `env_missing`     | Run `remediation[].command`. An entry without one comes first: the user does it. Re-run.  |
|      |                   | An installer line there means that Kovo's Node.js is gone: run it, then the same command. |
| `5`  | `lab_boot_failed` | Fix the lab file (step 4). Re-run `kovo lab boot --json`, then `kovo setup --json`.       |
| `10` | `lab_file_needed` | Not a failure: the lab file is not written yet. Write it (step 4), then boot the lab.     |
| `11` | `rate_limited`    | Not a failure: the app is throttling sign-ins (step 5). Wait, then test again.            |
| `8`  | `usage`           | You typed the command wrong. Fix it and re-run.                                           |
| `1`  | `error`           | Show the user `data.message` and `remediation`. Re-run once. If it fails again, stop.     |

**Work in progress.** Long work (the Windows sandbox, starting Kovo, booting the lab) runs in the background: the call
returns `ok` with `data.job.kind` = `running`, `data.complete` = `false` and the progress in `data.message`. This is not
`needs_human`: do not ask the user anything. Wait about 30 seconds and run the same command again. On Windows, when
the progress says "Windows is installing updates first; this can take a while", tell the user once, in plain words,
that this can take 20 minutes or more and nothing is stuck; do not repeat it on every check.

**`needs_human`: what to tell the user.** Say one short sentence; do not explain internals. Use `data.message` for any
case not listed here.

- **Admin dialog (Windows).** "Windows will ask for admin permission once, to turn on WSL. Please click Yes within
  about 2 minutes; the dialog closes by itself after that." Then keep checking every 30 seconds.
- **OpenRouter sign-in.** Explain first, then the link: relay `data.message` word for word, with the full
  `data.signInUrl` in it. Kovo opens no browser; never open the link for the user unless they ask. Wait about 20 seconds
  and run `kovo setup --json` again until the sign-in is approved; you do not need to ask the user to tell you. If a
  later run returns a fresh `data.signInUrl`, write that new link out in full again. Every answer of setup and status
  says in `data.modelKey.kind` where the key stands: at the first `received` (Kovo saves it as soon as it runs) or
  `saved`, tell the user at once that their key arrived, and do not offer the sign-in again.
- **Remote session (`data.remote` is `true`).** The user creates a key and runs one line in their own terminal: relay
  `data.message` and `remediation[0].command` in full. Never run `--key-prompt` yourself, never ask the user to paste
  the key into the chat, and never pipe a key the user pasted. Details: "Setting up on a remote machine (SSH)" in
  https://raw.githubusercontent.com/kovo-sh/kovo/main/docs/llms-install/troubleshooting.md.
- **Low credit (a `model_credit_low` or `model_credit_below_cap` warning).** It comes right after the key step, in the
  first envelope once the key is saved, and stays in later ones. Tell the user its text and link then, once; do not
  wait for the end of setup. Setup goes on; only a scan needs credit.
- **The user wants to add the key later.** Run `kovo setup --json --skip-model-key`.
- **Setup is already running** (`data.setupRun.kind` is `already_running`). Do not start another: poll
  `kovo status --json` until it is no longer running, then continue with `kovo setup --json`.
- **Restart now or later.** "Your computer needs a restart to finish setup. Save your work in other apps first: if you
  choose Restart now, Windows restarts at once. Restart now, or later; Kovo will pick up where it left off." Always
  include the part about saving, also when you offer the two choices as buttons. If they restart later, resume after
  the restart (step 3).
- **Virtualization is off in BIOS/UEFI.** "Hardware virtualization is turned off. Please turn it on in your
  computer's BIOS/UEFI settings, then restart." Kovo cannot do this for the user.
- **One-time sandbox script (Linux without KVM access).** Kovo wrote `enable-sandbox.sh`, and it must run once with admin
  rights. Relay the numbered list of changes in `data.message` (also in `data.sandboxScript.changes`, each with its
  `undo`) first, so the user knows what it does. Then `data.sandboxScript.adminLine.kind` says who runs its line:
  - `agent_after_yes`: ask the user, and wait for a clear yes to those changes: "Shall I start it? A system box on the
    screen of this computer will then ask for an administrator's password. The box names only a script,
    `enable-sandbox.sh`: that is Kovo's. You can also run it yourself in a terminal." After the yes, run `adminLine.command`
    exactly as written, with the longest time limit your tool has. If the user prefers to run it, is not at that screen,
    or the line does not finish, say why and give them `adminLine.ifItFails.command` for their own terminal.
  - `user_in_terminal`: the user, or someone with admin rights on this computer, runs it. Copy the `remediation[].message`
    text, with its full `sudo sh …/enable-sandbox.sh` line (or `doas sh …`, or `su - -c 'sh …'` on a computer without
    `sudo`), into your reply word for word: keep the quotes, and never swap one form for another.
    Never run a `sudo`, `doas` or `su` line yourself, even if it would need no password.

  Never ask for the admin or root password, and never type or pipe one. The script finished when its last line starts with
  "Kovo: done." (or asks for a restart: relay that); running it a second time is safe. Then run `kovo setup --json`. If the text also offers the `kvm` group
  route, the user picks one; details: "The one-time sandbox script (Linux)" in
  https://raw.githubusercontent.com/kovo-sh/kovo/main/docs/llms-install/troubleshooting.md.

- **Sandbox notice.** If `data.runtimeNotice` is set (an earlier macOS install left its VM in `~/.colima`, Kovo uses the
  Docker the user already has, or Kovo stops when the user logs out of Linux), tell the user that sentence.

**What the user will see:** at most one admin dialog (Windows, or a Linux desktop without KVM access), one OpenRouter link to
click, and maybe a restart prompt. On other Linux computers without KVM access, maybe one admin command to run. Nothing else asks them for input.

## Step 3: after a restart, or in a new session

Always check progress first with `kovo status --json`. Its `data.guide` is the guide to go on with (step 1). Then run
its `next.command` (usually `kovo setup --json`; if `next.kind` is `running`, wait a few seconds and check again).
When `data.live.kind` is `down` or `lab_down`, that one setup call restarts Kovo and then the lab, in the background
when it takes longer than the call: check `kovo status --json` until `next.kind` is no longer `running`. If something
could not be restored, status names a `next.command` again: run it, and it says why and what to do. Never start over,
and never re-run the installer just to resume.

## Step 4: choose the app and boot the lab

When setup reaches the `app` step, it stops with `needs_human` and asks which app to test. Find it with the user:

1. If your working directory is inside a git repo, offer that repo first: "Should Kovo test this repo,
   `<repo name>`?"
2. If there is no git repo, or the user says no, ask for a folder on this computer, a GitHub URL (Kovo clones it into
   `~/.kovo/apps/`), or, only as a last resort, the URL of an app that is already running.
3. Always confirm the final choice with the user before you boot it ("Kovo will test `<app>`. OK?"). Never pick an
   app and boot it without that yes.

Pass the choice back with `kovo setup --json` plus `--app-current`, `--app-folder <path>`, `--app-github <url>` or
`--app-url <url>`. Before you pass `--app-url`, read https://raw.githubusercontent.com/kovo-sh/kovo/main/docs/llms-install/live-app.md
(a live app is the last resort).

To test another app later, run the same command with the new choice; no reset is needed. The sandbox and the model key
stay, and the lab of the app before is stopped with its data kept. While a scan runs, Kovo refuses the change.

If the app needs a lab file, write `<repo>/.kovo/lab.compose.yml`, a Docker Compose file that starts the app and its
dependencies. Secrets go only in `.kovo/.env`.

- **Before writing the lab file, read** https://raw.githubusercontent.com/kovo-sh/kovo/main/docs/llms-install/lab-file.md
- Before pointing the app at any third-party service (sign-in, email, payments, other vendor APIs), read
  https://raw.githubusercontent.com/kovo-sh/kovo/main/docs/llms-install/external-services.md
- For a service that Kovo has nothing for, a small server of your own can answer in the lab:
  https://raw.githubusercontent.com/kovo-sh/kovo/main/docs/llms-install/own-stand-ins.md
- When the app uses Supabase, also read https://raw.githubusercontent.com/kovo-sh/kovo/main/docs/llms-install/supabase.md
- When the app has sign-in, also read the test-accounts page (step 5) first, so the lab seed creates the test
  accounts.

Then boot it, and repeat until it returns `ok` without `data.job`:

```sh
kovo lab boot --json
```

- `ok` with `data.job.kind` = `running`: the boot is still going. Wait about 30 seconds and run it again. Do not edit
  the lab file while a boot is running.
- A first image build can take over 30 minutes: keep polling `kovo lab boot --json` while it reports progress.
- `lab_file_needed`: `.kovo/lab.compose.yml` does not exist yet. Write it as above, then boot again.
- `lab_boot_failed`: read `data.stage`, `data.fixBy`, `data.message` and `data.logs`. If `data.fixBy` is `compose_file`,
  fix the lab file and boot again; for any other value (`this_computer`, `build_hosts`, `network`, `sandbox_memory`,
  `kovo`), follow `data.message` and `remediation`. The lab-file page ("When the boot fails") explains each case.
- The app itself fails, at boot, at a sign-in or on a page: read its log with `kovo lab logs --json` (add a service
  name, `--tail <n>` or `--since 10m`) before you change anything.
- `needs_human` with `data.candidates`: several services publish ports. Pick the app's one and run that
  `remediation[].command` (`kovo lab boot --json --service <name> --port <n>`). Ask the user only if you cannot tell.
  Kovo remembers the choice: later boots need no flags.
- `needs_human` with `data.vendorQuestions`: relay each question to the user as written and wait. Never pick test
  mode for the user (external-services page, "Vendor choice").

When it returns `ok` without `data.job`, run `kovo setup --json` again. If the `ok` `data.message` asks you to offer the
user a commit of `.kovo/` (Kovo asks only when the app is a git repo), ask, and never commit for them.

## Step 5: done, with the first scan in the chat

Setup ends here in the chat, not in the dashboard. When `kovo setup --json` returns `ok` with `data.complete`:

1. Tell the user: "Kovo is installed and your app is running in its lab."
2. Tell the user the scan's spend cap in plain words:
   "Kovo will spend at most $25 on OpenRouter for this scan; say quick ($10) or deep ($50) to change it."
   Pass their answer as `--budget quick|standard|deep` to `kovo scan` (a custom amount is `--budget-usd <n>`, never
   with `--budget`). `data.budget` in the scan envelope reports it. A user who starts a later scan in the dashboard
   can pick the matching `$10`, `$25` or `$50` budget chip. If an envelope's `warnings[]` holds
   `model_credit_below_cap`, the user's OpenRouter balance is below that cap: the scan still starts and stops when
   credit runs out. Tell the user its text in your reply (it names the credits link and the exact lower-cap command),
   and let them choose: add credit, or run the scan with the lower cap.
3. Set up the test accounts: **read** https://raw.githubusercontent.com/kovo-sh/kovo/main/docs/llms-install/test-accounts.md
   Pick the accounts from the app's code, create them in the lab or ask for them, and check each with
   `kovo persona test <handle> --json`. `rate_limited` is not an `error`: keep the account, wait as `data.message` says,
   then run `remediation[].command`.
4. Run the first scan with every account: `kovo scan --persona ada --persona alice --persona bob --json`. Do not
   mention approval questions to the user before a lab scan: Kovo approves the lab's risky requests itself.
5. Summarise the result in the chat: the number of verified findings by severity (`data.findings.bySeverity`), the
   top few (`data.verifiedFindings` is sorted by severity) each with its route and a one-line impact, and the
   `data.export.report` path when `data.export.kind` is `written`, with what its "Not tested" section names. If there are findings, offer to fix them together:
   add Kovo's MCP server (`kovo mcp`) to this coding agent; it lists findings and re-checks each fix.
6. Last, mention the dashboard once, as optional: "To browse the full evidence, ask me for a dashboard link." Never
   push it or make it the finish line.

**When a scan stops** (`needs_human`, exit 3: `data.hold.kind` `budget_paused`, `paused`, or `awaiting_approval` on a
live app), relay `data.message` to the user word for word and wait for their own answer; never approve a step or raise a
budget on your own. Then run the matching `remediation[].command`. `kovo runs inspect <run-id> --json` shows the run.

**If the user asks for the dashboard.** Setup never opens the dashboard. Only when the user asks, you
run `kovo login --json` and give them the one-time sign-in link in its `data.message` (it expires in minutes; run it
again for a fresh one). Never say the dashboard is open, and never give the bare dashboard URL alone. In a remote
session (`data.remote` is `true`), first relay the port-forward steps in "The dashboard in a remote (SSH) session" in
https://raw.githubusercontent.com/kovo-sh/kovo/main/docs/llms-install/troubleshooting.md.

## Uninstall

`kovo uninstall --json` removes the `kovo` command; it stops the labs, and keeps them, their data and Kovo's data.
`kovo uninstall --purge --json` also removes the labs, all that data and Kovo's managed sandbox (on macOS, the `kovo`
Colima VM and its disk in `~/.colima`). `data.message` names what is still on the computer afterwards and why, for example the
`.kovo/` folder of each app Kovo ran, or WSL: tell the user, and delete none of it unless they ask. On Linux it can answer
`needs_human`, because system files of the sandbox script are left: name them to the user, and follow `data.adminLine` by the
rules of the "One-time sandbox script" in step 2 (its script is `.kovo-uninstall-root.sh`).

To only free the memory Kovo uses, run `kovo down`: it stops Kovo and every running lab and keeps their data. The next
`kovo setup --json` or `kovo up` starts them again.
