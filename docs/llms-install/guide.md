# The Kovo guide (for coding agents)

Kovo is installed. This guide has everything after the installer, and it belongs to exactly this Kovo. Details are on pages
of their own: a step names the one it needs as `kovo guide <page>`, so run that at that moment. Read the guide and each page
once: they do not change while this Kovo is installed.

If you stop before the end, for whatever reason, tell the user: "Run `kovo setup` in your own terminal; it leads through the rest."

## Ground rules

- **The user cannot see Kovo's output.** Coding agents collapse tool output, so only text you write in your own reply
  reaches the user. Whenever Kovo gives a link or a command the user must act on (sign-in link, dashboard link,
  credits page, admin command), write it out in full in your own reply.
- **A yes to one question is a yes to that one only.** A yes to a key is no yes to an app, and neither is one to a scan: ask each
  question by itself, and wait for its answer.
- **Show the user where setup stands.** `data.overview` of an answer is Kovo's drawing of it: the steps of setup, or the parts of a
  scan. So copy `data.overview` as it is into your reply, in a code block, when `data.overviewNote` says so. Else leave it out, and
  never draw a version of your own.
- Kovo owns setup progress, not you. It saves progress in `~/.kovo/setup-state.json`. Never edit that file.
- Pass `--json`. Each command prints exactly one `kovo.agent/v1` JSON envelope on stdout. Never parse stderr. Only
  `kovo guide` is for reading: leave `--json` out there.
- Branch on the envelope `status`. An exit code other than 0 means that something failed. `needs_human` and
  `lab_file_needed` are the normal next step and end with 0: repair nothing then. Only `kovo scan` ends with 3 on
  `needs_human` and with 2 when it has findings, so that a build stops. `data.message` carries the situational steps (the envelope
  has no top-level `message`).
- When `remediation[].command` is set, it is an exact `kovo …` command. Run it as written (one that updates Kovo
  is an installer or npm line instead), except a line Kovo says the user runs in their own terminal (a hidden key or secret prompt): relay this in full, never run it yourself.
  For a line with `sudo`, `doas`, `su` or `pkexec`, only `adminLine` in `data` says who runs it (step 2, "One-time sandbox script").
- An entry whose `command` is `null` is something to do first, usually by the user or an admin of this computer: write its
  `remediation[].message` out in full in your reply and wait until they say it is done. Only then run the `command` of
  a later entry; running that one first only brings the same answer again.
- Never put secrets on argv, and never ask the user to paste a key, password or token into the chat.
- **Waiting.** When an answer names `kovo wait --json`, run it: it waits for whatever goes on now, Kovo's own work and what the
  user does outside this chat, and ends as soon as there is something for you to do. It prints nothing before that, has no time
  limit, and changes nothing. If your tool can run a command in the background and tells you when it ends, do that (Claude Code:
  `run_in_background`): some of these tools show only one line of what you write before a further command, so start the wait first and
  write the text for the user last, as the end of your turn. Else write the text first, and then run the wait in
  the foreground with the longest time limit your tool allows, and again when it was cut off: that harms nothing. If your
  tool comes back while the command still runs, do not end your turn: wait on it again, until it ends. Codex: poll the running
  command with empty input and the longest wait (`write_stdin`, `yield_time_ms` 300000). Never end the turn with "I'll
  continue" while it runs: nothing would wake you. If the user writes meanwhile, answer, then wait on it again in the same turn.
  Its answer is that of `kovo status --json` with what happened, or after a scan that of `kovo scan --json`: go on with its
  `data.next.command`, or its `remediation`. `data.stillGoingOn` lists what is not over yet: run it again for that.
- No other setup command waits for the user, and setup and lab boot do not wait for long work either. A call
  that checks on work already running, or on a finished setup, returns within a few seconds. A call that starts long
  work (preparing the sandbox, starting Kovo, booting the lab) waits up to about 25 seconds for it, and the first check
  of Kovo and the lab after a restart or an update can take as long. Only one `kovo setup` runs at a time: if you lost one (for example your tool call was
  killed), run `kovo status --json` before starting another.
- Only test apps the user owns or is authorized to test. Never run the app's code on the host yourself.

## How to call `kovo`

The PATH change only applies to new shells. On macOS and Linux the installer adds `export PATH="$HOME/.kovo/bin:$PATH"`
to `~/.profile` and, where used, `~/.bashrc`, `~/.bash_profile`, `~/.zprofile` and `~/.zshrc` (fish:
`~/.config/fish/conf.d/kovo.fish`, its own line); to undo it, delete the block from `# >>> kovo >>>` to `# <<< kovo <<<`.
**In this session, call Kovo by its absolute path:**

- macOS or Linux: `~/.kovo/bin/kovo` (for example `~/.kovo/bin/kovo setup --json`)
- Windows: `$HOME\.kovo\bin\kovo.cmd` (for example `& "$HOME\.kovo\bin\kovo.cmd" setup --json`)

Every `kovo …` command in this guide and its pages means that absolute path in this session. Lines Kovo asks the USER to type in their own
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
| `0`  | `needs_human`     | Tell the user the one action in plain words. Re-run `kovo setup --json` (below).          |
| `0`  | `lab_file_needed` | The lab file is not written yet. Write it (step 4), then boot the lab.                    |
| `4`  | `env_missing`     | Run `remediation[].command`. An entry without one comes first: the user does it. Re-run.  |
|      |                   | An installer line there means that Kovo's Node.js is gone: run it, then the same command. |
| `5`  | `lab_boot_failed` | Fix the lab file (step 4). Re-run `kovo lab boot --json`, then `kovo setup --json`.       |
| `11` | `rate_limited`    | The app is throttling sign-ins (step 5): not tested yet. Wait, then test again.           |
| `8`  | `usage`           | You typed the command wrong. Fix it and re-run.                                           |
| `1`  | `error`           | Show the user `data.message` and `remediation`. Re-run once. If it fails again, stop.     |

**Work in progress.** Long work (the Windows sandbox, starting Kovo, booting the lab) runs in the background: the answer
has `data.job.kind` = `running` and the progress in `data.message`. With `ok`, do not ask the user anything, and never
promise a link for later. With `needs_human`, the same answer asks for the model key (below). Run its `next.command`,
`kovo wait --json`. Once the sandbox is ready, Kovo downloads its server and starts it without another call; the steps after that
wait for your next `kovo setup --json`. On Windows, when the progress says "Windows is installing updates first; this can take a while",
tell the user once, in plain words, that this can take 20 minutes or more and nothing is stuck; do not repeat it on every check.

**`install_behind` in `warnings`.** The installer may take an older commit while the newest one's server images are still
building. It is not an error: mention it to the user once and carry on with setup. To update later, run
`data.install.updateCommand` in a shell.

**`needs_human`: what to tell the user.** Say one short sentence; do not explain internals. Use `data.message` for any
case not listed here.

- **Admin dialog (Windows).** "Windows will ask for admin permission once, to turn on WSL. Please click Yes within
  about 2 minutes; the dialog closes by itself after that." Then run `kovo wait --json`.
- **OpenRouter sign-in.** As soon as an answer has `data.signInUrl`, also while Kovo still downloads or starts, relay
  `data.message` word for word: what goes on, what the link is for, the full link. Leave out a last paragraph that starts with
  "Agent:". Never open the link for the user unless they ask. Then wait. Write a fresh link out in full again.
- **An OpenRouter key that is there already.** Kovo uses one from `OPENROUTER_API_KEY`, or that its server has already, without a
  question: tell the user the sentence in `data.message` that says which one, with its command for another key. When Kovo
  asks whether it may use a key that another tool saved, ask the user exactly that, and run the command in `remediation`
  that fits their answer; never answer for them. It asks the same way about a key of another provider in the environment.
- **Another provider than OpenRouter.** Setup offers OpenRouter, because it is one click, and says once that Kovo also works with
  DeepInfra, Fireworks, Together or Parasail. Do not ask about it yourself. When the user prefers one, run
  `kovo setup --json --model-provider deepinfra` (or `fireworks`, `together`, `parasail`; `openrouter` goes back), also after setup is
  complete. For Fireworks and Together, `--model-region us` keeps the model on computers in the United States. There is no
  sign-in: the user makes a key and types it into one line in their own terminal. Relay `data.message` and
  `remediation[0].command` in full, then wait (next point). The key never goes into the chat. After a change, tell the user the
  sentence that says which model stays in Kovo, switched off. Details: "Another provider than OpenRouter" in
  `kovo guide troubleshooting`.
- **Waiting for the key.** The user needs the link (or the line for a typed key) in full in your reply: with a wait in the
  background, start it first and write the text with the link last, as the end of your turn; else write the text first and then wait.
  `kovo wait --json` ends by itself when the key is there, was refused, or the link has ended, and when Kovo's own work is
  over, whichever is first. If the same answer also asks the user about the app or a restart, do not wait: they reply in
  the chat anyway. Every answer of wait, setup and status says in `data.modelKey.kind` where the key stands: at the first `received` (Kovo saves it as
  soon as it runs) or `saved`, tell the user at once, and only once, that their key arrived.
- **A sign-in link that shows a code (`remediation[0].command` has `--signin-code <code>`).** Kovo gives one in a remote session. Relay
  `data.message` in full and end your turn: do not wait, the user answers in the chat, and Kovo works on meanwhile until its server
  runs. `kovo status --json` has the same link and command while the code is awaited, also with `ok`. Once they have pasted the code, run
  `kovo setup --json --signin-code <code>` with it at once; the code works once, for 10 minutes. The answer says that the key is there,
  or why not, with a new link. When the user says that a normal link leads nowhere (a container, a remote desktop), run
  `kovo setup --json --signin-code` without a code for such a link.
- **The code may go into the chat; a key never.** A code is worth nothing without a secret that stays on this computer. A key works for
  everybody who has it: never ask for one in the chat, and never pipe a key the user pasted. When the user pastes a key, do not use or
  repeat it: tell them to delete it at https://openrouter.ai/settings/keys.
- **The line for a typed key (`kovo setup … --key-prompt`).** The user runs it in their own terminal. Never run `--key-prompt` yourself.
  Details: "Setting up on a remote machine (SSH)" in `kovo guide troubleshooting`.
- **Low credit (a `model_credit_low` or `model_credit_below_cap` warning).** It comes right after the key step, in the
  first envelope once the key is saved, and stays in later ones. Tell the user its text and link then, once; do not
  wait for the end of setup. Setup goes on; only a scan needs credit.
- **The user wants to add the key later.** Run `kovo setup --json --skip-model-key`.
- **Setup is already running** (`data.setupRun.kind` is `already_running`). Do not start another: run
  `kovo wait --json`, then continue with `kovo setup --json`.
- **Restart now or later.** "Your computer needs a restart to finish setup. Save your work in other apps first: if you
  choose Restart now, Windows restarts at once. Restart now, or later; Kovo will pick up where it left off." Always
  include the part about saving, also when you offer the two choices as buttons. Tell them too: "After the restart, the
  Kovo setup window says how to get back to this chat." If they restart later, resume after the restart (step 3).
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
    Never run a `sudo`, `doas` or `su` line yourself, even if it would need no password. Then run `kovo wait --json`: it ends
    when the script has ended.

  Never ask for the admin or root password, and never type or pipe one. The script finished when its last line starts with
  "Kovo: done." (or asks for a restart: relay that); running it a second time is safe. Then run `kovo setup --json`. If the text also offers the `kvm` group
  route, the user picks one; details: "The one-time sandbox script (Linux)" in
  `kovo guide troubleshooting`.

- **Sandbox notice.** If `data.runtimeNotice` is set (an earlier macOS install left its VM in `~/.colima`, Kovo uses the
  Docker the user already has, or Kovo stops when the user logs out of Linux), tell the user that sentence.

**What the user will see:** at most one admin dialog (Windows, or a Linux desktop without KVM access), one OpenRouter link to
click, and maybe a restart prompt. On other Linux computers without KVM access, maybe one admin command to run. Nothing else asks them for input.

## Step 3: after a restart, or in a new session

A message like "Kovo is running. Continue the Kovo setup." or "continue the Kovo setup" means this step: after Windows
restarted, Kovo's own window went on with setup and sent the user back to you.

Always check progress first with `kovo status --json`. Its `data.guide` names this guide for an agent that has not read it;
you have. Then run its `next.command` (usually `kovo setup --json`; if `next.kind` is `running`, it is `kovo wait --json`).
When `data.complete` is `true`, run `kovo setup --json` all the same: it answers within seconds, and step 5 goes on from there.
When `data.live.kind` is `down`, `lab_down` or `lab_part_off`, that one setup call restarts what is off, in the background
when it takes longer than the call: then its `next.command` is `kovo wait --json`. If something
could not be restored, the answer names a `next.command` again: run it, and it says why and what to do. Never start over,
and never re-run the installer just to resume.

When `data.live.kind` is `lab_stopped`, nothing is broken: the lab was stopped with `kovo lab stop`. Ask the user before you
start it again with `kovo lab boot --json`.

## Step 4: choose the app and boot the lab

When setup reaches the `app` step, it stops with `needs_human` and asks which app to test. Find it with the user:

1. If your working directory is inside a git repo, offer that repo first: "Should Kovo test this repo,
   `<repo name>`?"
2. If there is no git repo, or the user says no, ask for a folder on this computer or a GitHub URL (Kovo clones it into
   `~/.kovo/apps/`). Kovo needs the app's code and runs it in a lab: it does not scan an app that runs already,
   on this computer or anywhere else.
3. Always confirm the final choice with the user before you boot it ("Kovo will test `<app>`. OK?"). Never pick an
   app and boot it without that yes.

Pass the choice back with `kovo setup --json` plus `--app-current`, `--app-folder <path>` or
`--app-github <url>`.

To test another app later, run the same command with the new choice; no reset is needed. The sandbox and the model key
stay, and the lab of the app before is stopped with its data kept. While a scan runs, Kovo refuses the change.

If the app needs a lab file, write `<repo>/.kovo/lab.compose.yml`, a Docker Compose file that starts the app and its
dependencies. Secrets go only in `.kovo/.env`.

- **Before writing the lab file, read** `kovo guide lab-file`
- When the app's database is neither Postgres nor SQLite, also read `kovo guide databases`
- Before pointing the app at any third-party service (sign-in, email, payments, other vendor APIs), read
  `kovo guide external-services`
- For a service that Kovo has nothing for, a small server of your own can answer in the lab:
  `kovo guide own-stand-ins`
- When the app uses Supabase, also read `kovo guide supabase`
- When the app signs people in with Firebase, also read `kovo guide firebase`
- When the app uses Neon, as its database or to sign people in (Neon Auth), also read `kovo guide neon`
- When the app signs people in with WorkOS (AuthKit), also read `kovo guide workos`
- When the app signs people in with Auth0, also read `kovo guide auth0`
- When the app's own server runs Better Auth (`better-auth` in its `package.json`), also read `kovo guide better-auth`
- When the app has sign-in, also read `kovo guide test-accounts` (step 5) first, so the lab seed creates the test
  accounts. It says when `kovo guide test-accounts-more` is needed, too.

Then boot it, and repeat until it returns `ok` without `data.job`:

```sh
kovo lab boot --json
```

- `ok` with `data.job.kind` = `running`: the boot is still going. Run `kovo wait --json`, then `kovo lab boot --json`
  again: it says how the boot ended. Do not edit the lab file while a boot is running.
- A first image build can take over 30 minutes; the wait has no limit.
- `lab_file_needed`: `.kovo/lab.compose.yml` does not exist yet. Write it as above, then boot again.
- `lab_boot_failed`: read `data.stage`, `data.fixBy`, `data.message` and `data.logs`. If `data.fixBy` is `compose_file`,
  fix the lab file and boot again; for any other value (`this_computer`, `build_hosts`, `network`, `sandbox_memory`,
  `kovo`), follow `data.message` and `remediation`. "When the boot fails" on the lab-file page explains each case.
- The app itself fails, at boot, at a sign-in or on a page: read its log with `kovo lab logs --json` (add a service
  name, `--tail <n>` or `--since 10m`) before you change anything.
- `needs_human` with `data.candidates`: several services publish ports. Pick the app's one and run that
  `remediation[].command` (`kovo lab boot --json --service <name> --port <n>`). Ask the user only if you cannot tell.
  Kovo remembers the choice: later boots need no flags.
- `needs_human` with `data.vendorQuestions`: relay each question to the user as written and wait. Never pick test
  mode for the user (external-services page, "Vendor choice"). When they type a test key in their own terminal, run
  `kovo wait --json` after you gave them the line: it ends when the key is there.

When it returns `ok` without `data.job`, run `kovo setup --json` again.

## Step 5: done, with the first scan in the chat

Setup ends here in the chat, not in the dashboard. When `kovo setup --json` returns `ok` with `data.complete`:

1. Tell the user: "Kovo is installed and your app is running in its lab."
2. Look in the app's code whether anybody signs in to the app at all. If nobody does, open neither page about test accounts, tell the
   user that the scan needs none, and leave `--persona` out of the next command. Else set up the accounts: **read**
   `kovo guide test-accounts`
   Pick the accounts from the app's code, create them in the lab or ask for them, and check each with
   `kovo persona test <handle> --json`. `rate_limited` is not an `error`: keep the account, wait as `data.message` says,
   then run `remediation[].command`.
3. Do not ask about a scan or a budget yourself: `kovo scan` gives you the question with the sums.
   Run the first scan with every account: `kovo scan --persona ada --persona alice --persona bob --json --no-wait`. It starts nothing
   yet: ask the user the question in `data.question`, also when they have named a budget before, wait for the answer, and start nothing
   without a yes. Then run
   the command in `remediation` that fits it: they pass the answer as `--budget quick|standard|deep` (a custom amount is
   `--budget-usd <n>`, never with `--budget`). Only a first scan asks. A user who starts a later scan in the dashboard
   can pick the matching `$10`, `$25` or `$50` budget chip.
   Run it in the app's folder and leave `--origin` out: a scan covers every address of the lab's project (the app, its API, the
   gateway of Supabase or Firestore), and in a lab `--origin` only says which lab. `data.target.covers` lists them. When
   `data.target.notCovered` is not empty, tell the user which addresses the scan leaves out and why.
   A scan changes data in the lab: it also edits, deletes and uploads, with and without accounts. Kovo tests nothing outside the lab,
   but the app may itself call a real service that `.kovo/lab.json` allows in test mode, and change data there. Tell the user so
   with the question; `data.changes` says it of a scan that has started. Only when they want less, add `--tier 2` (reads and POST) or
   `--tier 1` (only reads, without `--persona`).
   Tell the user the text of each entry in `warnings[]`. `model_credit_below_cap`: the user's OpenRouter balance is below that cap, and
   the scan still starts and stops when credit runs out; let them choose: add credit, or the lower cap it names.
   `budget_too_small`: a budget depends on the model's prices, since it must pay for the first calls and for judging what they
   find. The scan starts all the same.
   Do not mention approval questions to the user before a lab scan: Kovo approves the lab's risky requests itself.
4. The command answers as soon as the scan has started. Then run `kovo wait <run-id> --json` with its `data.runId`: it ends with the
   scan. If your tool cuts it off before, the scan goes on: run the same wait again. Do not start the scan again.
   **When the user says stop, run `kovo runs stop <run-id> --json` at once**: ending the wait does not end the scan, which goes on
   spending. The answer says what was spent and found until then.
   `data.overview` of these answers shows where the scan stands. Copy it as you do in setup, and at the end beside the findings. If
   the wait runs in the background, `kovo status --json` has the overview meanwhile: look when the user asks or you have your turn anyway.
5. Summarise the result in the chat: the number of verified findings by severity (`data.findings.bySeverity`), the
   top few (`data.verifiedFindings` is sorted by severity) each with its `route` and a one-line impact, and the
   `data.export.report` path when `data.export.kind` is `written`. Two parts of that report say what the scan leaves open: "Not tested"
   names the services that the lab does not have and the addresses that the scan did not cover, "Found but not requested" the
   routes that Kovo never called. A report without such a part has nothing to say there.
   Tell the user about the findings in `data.liveVerified` too, also when nothing else was found: Kovo saw them on the running app
   and judged them, but did not prove them, so never call them proven. If there are findings, offer to fix them together:
   add Kovo's MCP server (`kovo mcp`) to this coding agent; it lists findings and re-checks each fix.
6. End with the one link to the dashboard, also after a stop: `data.dashboardLink.url` of the scan's last answer. It signs the user in and opens this
   scan. Say that it works once, for 24 hours, and until when (`data.dashboardLink.expiresAt`, in the user's own time). Then write
   it as a link of its own on the last line of your reply: "Open the full results: …". Never give a second dashboard link beside
   it. In a remote session it is not this link: see "The dashboard" below.

**When a scan stops** (`needs_human`, exit 3: `data.hold.kind` `budget_paused` or `paused`), relay `data.message` to
the user word for word and wait for their own answer; never raise a budget on your own. Then run the matching
`remediation[].command`, and `kovo wait <run-id> --json` for the rest of the scan. `kovo runs inspect <run-id> --json`
shows the run.

**The dashboard.** Setup never opens the dashboard, and you give no link to it before a scan unless the user asks: then
run `kovo login --json` and give them the link in its `data.message`. After a scan, when the link was used, is too old or
could not be made (`data.dashboardLink` is `null`), run `kovo login --run <run-id> --json` and give them its new
`data.dashboardLink.url`, which works once, for 24 hours. Never say the dashboard is open, and never give the bare dashboard
URL: it opens nothing in a browser that is not signed in. In a remote session (`data.remote` of setup is `true`), first relay
the port-forward steps in "The dashboard in a remote (SSH) session" in `kovo guide troubleshooting`, also at the end of a scan,
and only then a fresh link.

## Uninstall

`kovo uninstall --json` removes the `kovo` command; it stops the labs, and keeps them, their data and Kovo's data.
`kovo uninstall --purge --json` also removes the labs, all that data and Kovo's managed sandbox (on macOS, the `kovo`
Colima VM and its disk in `~/.colima`). `data.message` names what is still on the computer afterwards and why, for example the
`.kovo/` folder of each app Kovo ran, or WSL: tell the user, and delete none of it unless they ask. On Linux it can answer
`needs_human`, because system files of the sandbox script are left: name them to the user, and follow `data.adminLine` by the
rules of the "One-time sandbox script" in step 2 (its script is `.kovo-uninstall-root.sh`).

To only free the memory Kovo uses, run `kovo down`: it stops Kovo and every running lab and keeps their data. Kovo's own
virtual machine (on Windows its WSL distro) stops too, unless something that is not Kovo's runs in it; the answer says so.
The next `kovo setup --json` or `kovo up` starts them again, which then takes a little longer.
