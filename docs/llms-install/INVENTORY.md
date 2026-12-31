# Install guide inventory

Every instruction from the former single-page `docs/llms-install.md` (878 lines), one per line, with exactly one home:

- `start`: the page on the web, `docs/llms-install.md`: everything until Kovo is installed.
- `core`: the guide `docs/llms-install/guide.md`, which ships with the CLI (`kovo guide`): everything after that. No sentence is in both.
- `ref:<page>`: a reference page `docs/llms-install/<page>.md` (`kovo guide <page>`).
- `cli:<file>`: a CLI message in `packages/cli/src/<file>`; the agent reads it in the envelope when the case happens.
- `dropped:<reason>`: removed on purpose; listed for review.

Each `«…»` is a pinned phrase that must appear in the home (whitespace-insensitive).
`tests/llms-install-inventory.test.mjs` checks every pin.

Line format: `- <id> [<home>] <instruction> «pin» «pin» …`

## Intro and source

- IN-01 [start] Follow the steps in order. «Follow these steps in order»
- IN-02 [start] The user needs no tool installed first. «The user does not need Node, Docker or any other tool installed first.»
- IN-03 [start] Kovo installs into `~/.kovo` whatever the working directory; only Windows asks for admin, once. «Kovo always installs into `~/.kovo`» «Windows asks once, for WSL»
- SRC-01 [dropped:only the two installer commands need the address, and they hold it; every other link is now `kovo guide <page>`] The base URL is main on raw GitHub.
- SRC-02 [start] The install ref is main. «KOVO_INSTALL_REF=main» «from `main`, not the kovo.sh release»
- SRC-03 [start] Use exactly these lines; ask the user nothing else. «Use exactly these lines»
- SRC-04 [start] Release note for maintainers. «<!-- Release: change the address in both commands to https://kovo.sh and drop KOVO_INSTALL_REF. -->»

## Ground rules

- GR-01 [core] The user cannot see Kovo's output: write every link or command they act on in your own reply. «**The user cannot see Kovo's output.**» «write it out in full in your own reply»
- GR-02 [core] Kovo owns progress; never edit the state file. «It saves progress in `~/.kovo/setup-state.json`. Never edit that file.»
- GR-03 [core] One JSON envelope on stdout; never parse stderr. «Each command prints exactly one `kovo.agent/v1` JSON envelope on stdout. Never parse stderr.»
- GR-04 [core] Branch on `status`; an exit code other than 0 is a failure. «Branch on the envelope `status`. An exit code other than 0 means that something failed.» «are the normal next step and end with 0: repair nothing then» «Only `kovo scan` ends with 3 on `needs_human` and with 2 when it has findings»
- GR-05 [core] A `remediation[].command` is exact: run it as written. «it is an exact `kovo …` command. Run it as written»
- GR-06 [core] A line the user runs in their own terminal: relay it, never run it. «relay this in full, never run it yourself»
- GR-07 [core] Never put secrets on argv; never ask the user to paste a key into the chat. «Never put secrets on argv, and never ask the user to paste a key»
- GR-08 [core] Which setup calls return within seconds; no other command than `kovo wait` waits for the user. «returns within a few seconds» «waits up to about 25 seconds for it» «No other setup command waits for the user»
- GR-09 [core] One setup at a time; after losing one, check status first. «Only one `kovo setup` runs at a time» «run `kovo status --json` before starting another»
- GR-10 [core] Only test apps the user owns or may test. «Only test apps the user owns or is authorized to test.»
- GR-11 [core] Never run the app's code on the host. «Never run the app's code on the host yourself.»
- GR-13 [core] A yes counts for the question it answers and for nothing else. «A yes to one question is a yes to that one only.»
- GR-14 [core] An agent that stops before the end tells the user how to go on alone. «If you stop before the end, for whatever reason, tell the user: "Run `kovo setup` in your own terminal; it leads through the rest."»
- GR-12 [core] A remediation without a command is for the user, and comes before the command after it. «An entry whose `command` is `null`»

## Step 1: installer

- S1-01 [start] macOS/Linux installer command. «install/install.sh» «| KOVO_INSTALL_REF=main sh -s -- --no-setup»
- S1-02 [start] Windows installer block that restores the env vars. «$env:KOVO_INSTALL_NO_SETUP = '1'» «install/install.ps1 | iex» «$env:KOVO_INSTALL_REF = $oldKovoRef»
- S1-03 [ref:troubleshooting] Node is reused or downloaded pinned and hash-checked. «checked against a pinned SHA-256 hash»
- S1-04 [ref:troubleshooting] Default npm source with integrity checks. «`npm audit signatures`»
- S1-05 [ref:troubleshooting] A git ref installs from GitHub source. «downloads that git ref's source from GitHub instead»
- S1-06 [ref:troubleshooting] Server image matches the CLI; on mismatch run the remediation. «`ghcr.io/kovo-sh/kovo:sha-<commit>`» «`kovo up --pull --json`»
- S1-07 [cli:stack-upgrade.mjs] On a git install, upgrading means re-running the installer it came from. «re-run the installer this Kovo came from»
- S1-25 [ref:troubleshooting] An update that does not work is taken back with one command, after the user's yes. «`kovo upgrade --back --json`» «ask the user, and only after a yes run its `remediation[].command`»
- S1-08 [start] A failed install changes nothing and never switches source. «Nothing was changed then» «never switches to another source by itself»
- S1-09 [start] An npm `min-release-age`/`before` setting can hide a new release; tell the user. «If the error names an npm setting such as `min-release-age` or `before`»
- S1-10 [start] If the installer fails, show the user its error. «If the installer fails, show the user its error»
- S1-11 [core] Call Kovo by its absolute path in this session. «`~/.kovo/bin/kovo`» «`$HOME\.kovo\bin\kovo.cmd`»
- S1-12 [core] User-terminal lines already fit the user's shell; relay them verbatim. «already fit the user's shell» «relay them verbatim»
- S1-13 [start] What the user sees during install. «"installed Kovo CLI"»
- S1-14 [core] An install that skipped newer commits is a typed warning, shown once: mention it once and carry on. «`install_behind`» «mention it to the user once and carry on» «`data.install.updateCommand`»
- S1-15 [start] Inside WSL, or on Windows with the app inside a WSL system: install Kovo in that system, app in its own folders. «If you work inside WSL, use the Linux command below there» «do not install Kovo in Windows: open that system with `wsl -d Ubuntu` and install Kovo there»
- S1-16 [start] After the install, go on in the guide that came with it; the start page is not opened again. «Then run `kovo guide` and go on there» «`~/.kovo/bin/kovo guide`» «`& "$HOME\.kovo\bin\kovo.cmd" guide`» «do not open it again»
- S1-17 [dropped:the guide ships with the installed Kovo, so an install that skipped newer commits has the right one] An install that skipped newer commits points to its own guide.
- S1-24 [start] An agent that cannot help with a security tool says so, and that setup works without an agent. «If you cannot help with a security testing tool, say so»
- S1-18 [start] An older Kovo has no `kovo guide`: its answers name the address. «does not know the command `guide`» «open the address in `data.guide`»
- S1-19 [start] The installer's own errors: no `curl`, and a computer that cannot run the downloaded Node.js. «Use `wget -qO-` in place of `curl -fsSL`» «"This computer cannot run the Node.js that Kovo downloads"»
- S1-20 [ref:troubleshooting] A Node.js that a system update removes later. «`kovo` uses the `node` on PATH»
- S1-21 [core] Read a page when a step names it, and the guide and each page once. «run that at that moment» «Read the guide and each page once»
- S1-22 [cli:guide.mjs] An answer that names the guide says that who has read it goes on. «go on without opening it again»
- S1-23 [start] Tell the user about trusted apps and updating, word for word. «Write these two sentences into your own reply to the user, word for word» «"Only start labs for apps whose code you trust. If you installed Kovo earlier, run the installer again to get the newest version."»

## Remote machine (SSH) key

- RM-01 [cli:openrouter-auth.mjs] Remote: create a key, run one line in their own terminal, and the agent notices. «then run this in your own terminal (not through the agent):» «It asks for the key without showing it and saves it to Kovo. » «Your agent notices when it is done.»
- RM-02 [ref:troubleshooting] General fallback key-prompt lines per OS. «`~/.kovo/bin/kovo setup --key-prompt`» «`& "$HOME\.kovo\bin\kovo.cmd" setup --key-prompt`»
- RM-03 [core] Never run `--key-prompt`, never take the key in chat, never pipe a pasted key. «Never run `--key-prompt` yourself» «never pipe a key the user pasted»
- RM-04 [cli:openrouter-auth.mjs] Fallback: the key in the shell profile, restart the agent. «=<key> to your shell profile»
- RM-05 [cli:openrouter-signin.mjs] A user who forwards the sign-in port can force the browser sign-in. «To forward the sign-in port yourself instead, run kovo setup --json --browser-signin.»
- RM-06 [core] Recognise a remote session. «**Remote session (`data.remote` is `true`).**»
- RM-07 [ref:troubleshooting] Why the browser sign-in cannot finish over SSH. «it returns to `localhost` on the Kovo machine»

## Step 2: setup loop

- S2-01 [core] Run setup; the step order. «`preflight` → `runtime` → `start` → `model_key` → `app` → `lab_boot` → `ready`»
- S2-02 [core] Repeat until `ok` and complete. «until the status is `ok` and `data.complete` is `true`»
- S2-03 [core] What `message`, `remediation` and `data.next` say. «`data.next` names the step and its `command`»
- S2-04 [dropped:self-describing JSON fields (`data.done`, `data.pending`); no agent decision depends on them] `data.done` and `data.pending` list step names.
- S2-05 [ref:troubleshooting] `--full` adds every step's record. «`kovo setup --json --full`»
- S2-06 [core] `--resume` is the same as plain setup. «A `kovo setup --json --resume` command is the same as `kovo setup --json`»
- S2-07 [core] Exit 0 `ok`: done or still working. «`data.complete` is `true`: setup is done, go to step 5.»
- S2-08 [core] Exit 0 `needs_human`: the normal next step is the user's. «Tell the user the one action in plain words.»
- S2-09 [core] Exit 4 `env_missing`. «`env_missing` | Run `remediation[].command`.»
- S2-10 [core] Exit 5 `lab_boot_failed`. «`lab_boot_failed` | Fix the lab file (step 4).»
- S2-45 [core] Exit 0 `lab_file_needed`: the normal next step after the app is chosen. «The lab file is not written yet. Write it (step 4)»
- S2-47 [core] Exit 11 `rate_limited`: the app throttles sign-ins; wait, then test again. «The app is throttling sign-ins (step 5): not tested yet.» «`rate_limited` is not an `error`»
- S2-46 [core] Say what the sandbox script changes. «Relay the numbered list of changes in `data.message`»
- S2-11 [core] Exit 8 `usage`. «You typed the command wrong.»
- S2-12 [core] Exit 1 `error`: show, retry once, then stop. «Re-run once. If it fails again, stop.»
- S2-13 [core] Work in progress: `ok` with a running job; do not ask the user; run `kovo wait`. «`data.job.kind` = `running`» «do not ask the user anything» «Run its `next.command`, `kovo wait --json`.»
- S2-14 [cli:agent-wait.mjs] The message of work in progress says what to run until it is over. «in the background if your tool can do that and tells you when it ends» «it ends as soon as there is something for you to do.» «do not end your turn: wait on it again, until it ends.»
- S2-15 [dropped:same rule as GR-08] No call blocks for longer than about 30 seconds.
- S2-16 [ref:lab-file] One boot of a lab at a time, shared by setup and lab boot. «Only one boot of a lab runs at a time»
- S2-17 [core] Windows updates label: tell the user once. «"Windows is installing updates first; this can take a while"» «tell the user once, in plain words» «do not repeat it on every check»
- S2-18 [core] `needs_human`: one short sentence, no internals. «Say one short sentence; do not explain internals.»
- S2-19 [core] Windows admin dialog sentence. «Please click Yes within about 2 minutes»
- S2-20 [cli:runtime/windows-features.mjs] The waiting message while the dialog is open. «Waiting for you to approve the Windows permission prompt»
- S2-21 [core] Explain the OpenRouter sign-in first, then the link; the user opens it. «Explain first, then the link: relay `data.message` word for word» «never open the link for the user unless they ask»
- S2-22 [cli:cli.mjs] The sign-in link stays valid for 15 minutes. «it continues in the background (15 minutes)»
- S2-23 [core] Relay a fresh link in full. «write that new link out in full again»
- S2-56 [core] A wait in the background starts before the text with the link, one in the foreground after it. «start it first and write the text with the link last, as the end of your turn» «else write the text first and then wait»
- S2-57 [dropped:the guide ships with the installed Kovo, which knows the command] A Kovo without `kovo wait`: check back every 20 seconds.
- S2-61 [core] `kovo wait --json` waits for whatever goes on: in the background if the tool tells when it ends, else in the foreground, again when cut off; never end the turn while it runs. «it waits for whatever goes on now» «If your tool can run a command in the background and tells you when it ends, do that» «Claude Code: `run_in_background`» «again when it was cut off» «do not end your turn: wait on it again, until it ends.» «(`write_stdin`, `yield_time_ms` 300000)» «nothing would wake you» «answer, then wait on it again in the same turn» «`data.stillGoingOn` lists what is not over yet»
- S2-62 [core] The admin script or a vendor's key in the user's own terminal: wait for it. «it ends when the script has ended» «it ends when the key is there»
- S2-60 [core] Copy Kovo's overview into the chat when the answer says so; not on every check. «copy `data.overview` as it is into your reply, in a code block, when `data.overviewNote` says so» «never draw a version of your own»
- S2-75 [cli:overview-block.mjs] The answer says when to show it. «Agent: copy data.overview into your reply now.»
- S2-58 [cli:setup-envelope.mjs] The answer with the link, or the line for the key, tells the agent to write it out, and in which order with the wait. «Agent: the user cannot see the text above until you write it, all of it, with its link or command in full.» «start it first, » «and write the text last, as the end of your turn. Else write the text first, and only then run»
- S2-59 [cli:agent-wait.mjs] While an agent waits, the user reads that it notices by itself, and what to write if nothing happens. «Your agent notices when it is done.» «If nothing happens in the chat within a minute, write there: continue the Kovo setup.»
- S2-24 [cli:openrouter-signin.mjs] The waiting message repeats the link. «Waiting for the OpenRouter sign-in. Sign in and approve Kovo: »
- S2-25 [cli:openrouter-auth.mjs] OpenRouter rejected the key: sign in again or use another key. «OpenRouter rejected that key; sign in again or paste a different key.»
- S2-63 [core] Kovo used a key that was there: tell the user which one, with the command for another. «tell the user the sentence in `data.message` that says which one, with its command for another key»
- S2-64 [core] Kovo asks about a key another tool saved: ask the user, never answer for them. «ask the user exactly that, and run the command in `remediation` that fits their answer; never answer for them»
- S2-65 [ref:troubleshooting] Where Kovo looks for a key, and that it reads no `.env`. «It never reads a `.env` file for this» «Kovo does not see it until the agent is restarted from a new shell»
- S2-66 [ref:troubleshooting] The two answers about a found key. «`kovo setup --json --found-key yes`» «signs in for another key instead, also after Kovo has saved the one it found»
- S2-67 [cli:setup-kept-key.mjs] A refused key is named. «refused the key »
- S2-68 [cli:model-providers.mjs] The answer that asks for the OpenRouter key names the other providers, once. «Kovo also works with » «: say so if you prefer one.»
- S2-69 [core] Another provider: only when the user prefers one; the key is typed in their own terminal. «Do not ask about it yourself.» «`kovo setup --json --model-provider deepinfra`» «`--model-region us` keeps the model on computers in the United States» «The key never goes into the chat.»
- S2-70 [ref:troubleshooting] A change of provider after setup, and the way back. «Until the new key is saved, Kovo goes on with the old one.» «needs no new key»
- S2-71 [ref:troubleshooting] Where Kovo looks for a key of the other four, and when it asks. «when only one of these four providers has a key, it asks whether to use it»
- S2-72 [ref:troubleshooting] No credit warning for them; the scan says what the provider said. «so setup gives no warning about credit»
- S2-73 [cli:model-providers.mjs] A provider nobody tested with a real account: the answer that saves its key says so. «Nobody has tested Kovo with a real »
- S2-74 [ref:troubleshooting] Parasail: which key, who makes it, and what a card is charged. «only an owner of the organization there can make a key» «"Inference-only" is enough for Kovo» «adding a card charges 25 dollars at once» «when 5 dollars are left Parasail charges the card again by itself, up to 25»
- S2-26 [ref:troubleshooting] A user's own key goes in through stdin. «`kovo setup --json --key-stdin` reads it from stdin»
- S2-27 [core] Low credit: the warning comes right after the key step; setup continues; tell the user the warning and its link. «It comes right after the key step» «`model_credit_low`» «only a scan needs credit»
- S2-42 [core] The text lives in `data.message`; the envelope has no top-level `message`. «`data.message` carries the situational steps» «the envelope has no top-level `message`»
- S2-28 [cli:openrouter-auth.mjs] Per-cause fixes for low credit. «Add credit on OpenRouter at » «or run kovo setup --json --model-key and choose a higher limit when you approve Kovo.»
- S2-29 [ref:troubleshooting] Kovo re-checks credit and clears the warning. «clears the warning once the key can pay»
- S2-30 [core] Add the key later. «`kovo setup --json --skip-model-key`»
- S2-31 [ref:troubleshooting] A skipped key shows the command that finishes it. «(`kovo setup --json --model-key`)»
- S2-32 [core] Setup already running: do not start another. «`already_running`» «Do not start another»
- S2-33 [core] Restart now or later. «Restart now, or later; Kovo will pick up where it left off.»
- S2-34 [core] Virtualization off in firmware. «Hardware virtualization is turned off.» «Kovo cannot do this for the user.»
- S2-35 [core] Use `data.message` for unlisted cases. «Use `data.message` for any case not listed here.»
- S2-36 [core] What the user will see during setup. «at most one admin dialog (Windows, or a Linux desktop without KVM access)»
- S2-37 [core] Relay the reused-sandbox notice. «`data.runtimeNotice`» «`~/.colima`»
- S2-43 [core] The one-time sandbox script on Linux: `adminLine` says who runs it; the agent only the box line, only after a yes. «One-time sandbox script (Linux without KVM access).» «wait for a clear yes to those changes» «Never run a `sudo`, `doas` or `su` line yourself, even if it would need no password.» «Never ask for the admin or root password, and never type or pipe one.»
- S2-54 [core] The system's password box: say that it comes and what it names; else the user's line. «will then ask for an administrator's password. The box names only a script» «`adminLine.ifItFails.command`»
- S2-55 [ref:troubleshooting] When the box line does not finish: the reason, then the user's line. «Exit code 126: the user closed the box.» «Exit code 127» «makes no change twice»
- S2-44 [ref:troubleshooting] Who runs the sandbox script, and what to do after. «they pass the line on to someone who is» «run `kovo setup --json` as the same account as before (never with `sudo`)»
- S2-48 [core] The user's root line can be the `sudo`, `doas` or `su` form; relay the form given. «or `su - -c 'sh …'` on a computer without `sudo`» «never swap one form for another»
- S2-49 [ref:troubleshooting] The user bus package, and what runs without it. «No new login or restart is needed after the script» «the `container-limits` row of `kovo doctor` fails»
- S2-50 [ref:troubleshooting] The systemd setting for container limits, and the engine's new start. «starts Kovo's Docker engine again to use it» «Run it only when no scan is running»
- S2-51 [ref:troubleshooting] Scans cannot run on this computer: relay the reason. «Kovo never drops these limits.» «relay the reason and the first `remediation[]` entry»
- S2-52 [ref:troubleshooting] A read-only system gets its package through `rpm-ostree`, or an administrator. «On any other read-only system Kovo does not offer an install that cannot work»
- S2-53 [ref:troubleshooting] Inside a container without the needed user ids: run setup outside it. «Do not run `kovo setup` again inside the container.»
- S2-38 [ref:troubleshooting] What each setup step does. «`preflight`: checks the OS, disk space and virtualization support.» «boots a Colima VM (profile `kovo`)»
- S2-39 [ref:troubleshooting] Linux without KVM falls back to Docker; switch runtimes on purpose. «`kovo setup --runtime native --json`» «`kovo setup --runtime vm --json`»
- S2-40 [ref:troubleshooting] The default model. «`deepseek/deepseek-v4.1-flash-1017`»
- S2-41 [ref:troubleshooting] `ready` opens no browser. «It opens no browser: setup ends in the chat»

## Step 3: resume

- S3-01 [core] Always check progress first. «Always check progress first with `kovo status --json`»
- S3-02 [core] Never start over or re-run the installer to resume. «Never start over, and never re-run the installer just to resume.»
- S3-03 [core] `down`, `lab_down` and `lab_part_off` all lead to setup. «`data.live.kind` is `down`, `lab_down` or `lab_part_off`»
- S3-10 [core] A lab stopped on purpose is no fault; ask before starting it. «When `data.live.kind` is `lab_stopped`, nothing is broken»
- S3-04 [ref:troubleshooting] Setup restarts the engine, Kovo and the lab, checking the app answers. «checking that the app answers from Kovo's network before it reports ready»
- S3-05 [ref:troubleshooting] A lab that cannot be restored returns `lab_boot_failed`. «If the lab cannot be restored, setup returns `lab_boot_failed`»
- S3-12 [ref:troubleshooting] A lab whose app runs while a part of Kovo's is off is not ready; setup starts that part. «it is `lab_part_off`» «Setup starts those parts, and the app keeps running.»
- S3-06 [ref:troubleshooting] `kovo up` starts the managed engine. «`kovo up` also starts Kovo's managed engine by itself.»
- S3-11 [ref:troubleshooting] After an update from the first candidate each lab asks once whose folder it is; only the user answers. «each lab asks this once» «never answer for them» «Only if they say yes, run the `kovo lab boot … --same-app --json` command it gives.»
- S3-13 [ref:troubleshooting] Kovo's Docker was killed: Kovo comes back by itself, the lab with setup; when a container from before stands in the way, relay what helps. «Kovo comes back without a command. The lab needs one: `kovo setup --json`.» «setup alone does not help» «there a restart of the computer helps»
- S3-07 [core] Setup still running: wait for it. «if `next.kind` is `running`, it is `kovo wait --json`»
- S3-09 [core] The message that brings the user back after a Windows restart. «"continue the Kovo setup" means this step»
- S3-08 [dropped:expectation prose with no agent action] After a restart the user sees nothing.

## Step 4: app and lab boot

- S4-01 [core] Offer the current git repo first. «Should Kovo test this repo,»
- S4-02 [core] Else a folder, a GitHub URL or (last resort) a running URL. «Kovo clones it into `~/.kovo/apps/`»
- S4-03 [core] Confirm the choice before booting. «Never pick an app and boot it without that yes.»
- S4-04 [core] Pass the choice with the app flags. «`--app-current`, `--app-folder <path>`, `--app-github <url>` or `--app-url <url>`»
- S4-26 [core] Change the app with the same flags, at any time but during a scan. «run the same command with the new choice» «While a scan runs, Kovo refuses the change.»
- S4-05 [core] Where the lab file goes; secrets only in `.kovo/.env`. «write `<repo>/.kovo/lab.compose.yml`» «Secrets go only in `.kovo/.env`.»
- S4-06 [core] Read the lab-file page before writing the lab file. «**Before writing the lab file, read** `kovo guide lab-file`»
- S4-07 [core] Read the external-services page before pointing the app at any third-party service. «`kovo guide external-services`»
- S4-08 [ref:lab-file] Read the repo's own build files to write the lab file. «Read the repo's README, Dockerfile and existing compose files to write it.»
- S4-22 [ref:lab-file] List every env var the app reads first; leave those of vendors set to off unset, in one pass. «list every environment variable the app reads» «Give one a made-up placeholder (such as `lab-placeholder`) only when the app refuses to build or start without it.»
- S4-30 [ref:lab-file] A secret that only checks incoming requests gets a made-up value; a key that calls out stays unset. «**A secret that only checks incoming requests is different**» «a key the app **sends** to the vendor stays unset»
- S4-31 [ref:lab-file] List each service the lab leaves out, with one word why. «"notCovered"» «add an entry to `.kovo/lab.json` with one word why»
- S4-27 [ref:lab-file] Turn on the parts of the app that are off by default and that the user uses. «switched off by default» «a scan never sees a part that is off»
- S4-28 [ref:lab-file] No Dockerfile: write one in `.kovo/`; a build that reads the database runs when the app starts. «Write one in `.kovo/`» «no lab service runs during a build»
- S4-29 [ref:lab-file] What of `.kovo/` reaches an image: only files whose path is named, so mount test data. «Changing any other file there does not build the app again»
- S4-09 [ref:lab-file] Relative paths are relative to `.kovo/`. «Relative paths in it are relative to `<repo>/.kovo/` (so the repo root is `..`).»
- S4-34 [ref:lab-file] What a scan can prove with which database; keep the app's own. «It cannot prove a change that only the database shows.» «Do not swap the app's database for another»
- S4-35 [ref:databases] One example per database: a health check over the network and a named volume. «The health check must pass only once the database takes writes from other containers.»
- S4-36 [ref:databases] Which databases keep data only in memory, need a memory setting, or cannot make the app's database. «DynamoDB Local and the Firestore emulator keep all data in memory by default» «SQL Server cannot make the app's database by itself»
- S4-37 [ref:databases] SQL Server's licence terms are the user's decision: ask before writing the line. «only the user can decide that, so ask before you write that line»
- S4-38 [ref:databases] The Firestore emulator is empty after a restart: boot with `--force`, which runs the seed again. «`kovo lab boot --force --json`»
- S4-60 [ref:databases] Kovo runs Firestore itself; an emulator of the app's own is only for what that lacks. «**Kovo runs Firestore itself: turn it on as "Firestore" in `kovo guide firebase` says» «asks without a token»
- S4-39 [ref:lab-file] Fresh, made-up data; which page has the database. «never a copy of a real one» «For any other database that runs in a container, read `kovo guide databases`.»
- S4-40 [core] Read the databases page for any database but Postgres and SQLite. «When the app's database is neither Postgres nor SQLite»
- S4-10 [ref:lab-file] Seed with a one-shot service the app waits for; make it re-runnable. «`condition: service_completed_successfully`» «Make the seed safe to run again»
- S4-32 [ref:lab-file] A seed that stops on a filled database runs once per lab data. «`sh.kovo.one-shot: 'once'`» «write no wrapper around it»
- S4-33 [ref:lab-file] Every service such a seed writes to has a named volume; a label names the volumes when Kovo cannot tell. «Every service the seed writes to needs a named volume for its data folder» «sh.kovo.one-shot-data: 'db-data'»
- S4-11 [ref:lab-file] A seed that waits for the app carries the one-shot label. «`sh.kovo.one-shot: 'true'`»
- S4-12 [ref:lab-file] The lab lives in `.kovo/`: what is committed and what never is. «`.env.example`: the variable names from `.env` with empty values» «**Never committed.**»
- S4-13 [ref:lab-file] Secrets only in `.kovo/.env`, test-mode keys only. «Put secrets only in `.kovo/.env` and reference them from the lab file: `env_file: .env`» «Use test-mode keys only»
- S4-14 [ref:lab-file] Where lab variables come from; never the host environment. «Kovo never passes the host's environment to the lab»
- S4-15 [ref:lab-file] Boot writes `.kovo/.gitignore`. «writes `.kovo/.gitignore` with `.env` and `runs/` lines if they are missing»
- S4-16 [ref:lab-file] Reports redact `.kovo/.env` values. «`[NAME from .kovo/.env]`»
- S4-17 [ref:lab-file] A committed file repeating a `.kovo/.env` value is refused. «contains a value from `.kovo/.env`»
- S4-18 [ref:lab-file] A tracked `.kovo/.env` is refused; the user untracks it. «`git rm --cached .kovo/.env`»
- S4-19 [ref:lab-file] Seed the test data and accounts in the lab. «so seed the test data and test accounts there»
- S4-25 [ref:lab-file] Lab data resets on `kovo lab down`: memberships and roles come from the seed or migrations. «`kovo lab down` deletes all lab data» «never by hand in the app»
- S4-20 [core] Relay vendor questions; never pick test mode. «`data.vendorQuestions`» «Never pick test mode for the user»
- S4-21 [core] When the app has sign-in, read the test-accounts page before writing the seed. «When the app has sign-in, also read `kovo guide test-accounts`»
- S4-23 [ref:lab-file] The app's own public URL: name the service and port before the first boot and set the URL in one pass. «kovo lab boot --plan --service web --port 3000 --json» «Set every such variable to `${KOVO_APP_URL}`»
- S4-43 [ref:lab-file] Kovo's variables in place of written addresses, so that `.kovo/` fits every folder. «With them `.kovo/` fits every folder» «`KOVO_HOST_<SERVICE>`» «A boot that finds the address of a lab in another folder»
- S4-44 [ref:lab-file] When to set `secureAddress`, and that the lab stays plain HTTP. «Set `"secureAddress": true` in `.kovo/lab.json` when one of these is true» «names that start with `__Secure-` or `__Host-`» «**Turn off the app's own redirect to HTTPS**»
- S4-45 [ref:lab-file] With it, calls between containers take the plain service name. «**Between containers, use the plain service name.**» «`extra_hosts` does not help» «cannot use `secureAddress`»
- S4-46 [ref:lab-file] Switching it gives the lab another project. «**Decide before the first boot.**» «`lab_project_changed` in `warnings`»
- S4-47 [ref:test-accounts] After a switch, add the accounts again. «with `--login-url` at the new `data.origin`»
- S4-48 [ref:troubleshooting] An app that needs HTTPS, a server that cannot reach another, and the commands of a report. «`crypto.subtle` is undefined» «Give that setting the plain service name» «name the address to write when a log has such a name beside an error» «publish the port that the report names» «take another one in the lab file and in the command»
- S4-42 [ref:lab-file] `--plan` in another repository than the chosen app gives no address, only the command for this folder. «`--plan` gave no address: run the command in `remediation`»
- S4-41 [ref:troubleshooting] A service that is still starting when the start has waited long enough. «run `kovo lab boot --json` again, which goes on with them»
- S4-24 [core] Read the app's own log when it fails at boot, at a sign-in or on a page. «read its log with `kovo lab logs --json`»

## External services (reference)

- EX-01 [ref:external-services] Never call a real service when a fake can answer. «Never let the lab call a real third-party service when a fake can answer.»
- EX-02 [ref:external-services] Kovo's own OIDC and mail fakes; one fake per service. «issuer `http://mock-idp:8080`» «SMTP `mock-smtp:2525`» «no TLS and no login» «one fake per service»
- EX-03 [ref:external-services] The fakes run in every lab, from before the app starts. «inside every lab» «They are up before the app starts and stay up with the lab»
- EX-04 [ref:external-services] Emulate covers only six vendors; config only, never patch code. «`github` (REST API and OAuth apps), `stripe`, `slack`, `clerk`, `aws`» «and `resend` (sending email» «never patch app code»
- EX-05 [ref:external-services] A stand-in container for other local services. «**Anything else local: a stand-in container**»
- EX-06 [ref:external-services] Last resort: the real service in test mode. «**Last resort: the real service in test mode.**»
- EX-07 [ref:external-services] Point the build at the fakes too (build args). «Point the build at the fakes too.» «`NEXT_PUBLIC_*`»
- EX-08 [ref:external-services] Kovo writes `.kovo/emulate/`; do not edit, commit it. «`emulate@0.15.0`» «Do not edit it; commit it with the rest of `.kovo/`.»
- EX-09 [ref:external-services] The `emulate` compose service. «Name the service `emulate`» «'/cfg/emulate.config.json'»
- EX-10 [ref:external-services] Emulate services Kovo refuses. «not seeded from a read-only `.kovo/emulate.config.json`»
- EX-11 [ref:external-services] JSON seed; strict scopes; Stripe keys. «**every service sets `"strict_scopes": true`**» «a YAML seed is refused» «Stripe also needs `api_keys`»
- EX-12 [ref:external-services] A fake Emulate key is not a secret. «A fake key that only Emulate accepts is not a secret»
- EX-13 [ref:external-services] Two users per service, explicit ids, exact redirect URIs. «Seed at least two users per service»
- EX-14 [ref:external-services] Point the app at Emulate through its settings; vendor hosts are routed. «stripe-node has no base-URL env var»
- EX-15 [ref:external-services] Emulate's default users are not app data. «(`admin`, `ghost`)»
- EX-16 [ref:external-services] No dotted public-looking names. «`kovo lab boot` refuses any dotted name unless it ends in `.test`, `.internal` or `.localhost`»
- EX-17 [ref:external-services] The bogus-credential check per fake. «Only a 401 or 403 (for Slack, `invalid_auth`) passes.»
- EX-18 [ref:external-services] Clerk keys encode a lab host. «never encode a real Clerk host»
- EX-19 [ref:external-services] Emulate keeps its data over a restart; never restart it during a scan. «stays when the lab or the computer restarts» «`lab_stand_in_data_lost`» «add `--no-deps`»
- EX-20 [ref:external-services] List vendor features in `lab.json`. «`"vendors"`» «Fill `uses` from the app code yourself»
- EX-21 [ref:external-services] Vendor questions and the command the user runs. «`kovo lab vendor <name> --use fake|test|off`» «it refuses live keys»
- EX-22 [ref:external-services] Faked vendor hosts route inside the lab. «Routed inside the lab: api.stripe.com -> Kovo fake Stripe»
- EX-23 [ref:external-services] Every lab service trusts the lab CA. «`/etc/kovo/lab-ca.pem`» «`NODE_EXTRA_CA_CERTS`» «repeat its value in the lab file»
- EX-24 [ref:external-services] Java and Deno trust lines; never turn TLS checks off. «keytool -importcert» «`DENO_CERT: /etc/kovo/lab-ca.pem`» «never a change that turns TLS checks off»
- EX-25 [ref:external-services] Only HTTPS 443 is routed; `kovo-trust` is reserved. «Only HTTPS on port 443 is routed to a fake» «do not name a service or volume `kovo-trust`»
- EX-26 [ref:external-services] Never copy a certificate into the repo. «do not copy any certificate into the repo»
- EX-27 [ref:external-services] Build-time vendor calls and what to do. «Build-time vendor calls» «Pass such a build option through a build arg»
- EX-28 [ref:external-services] Real hosts in test mode go in `externalServices`. «`mode` must be `"test"`» «`data.externalServices`»
- EX-53 [ref:lab-file] The sign-in browser loads page scripts, styles and fonts from the listed hosts alone. «`externalServices` in `.kovo/lab.json` also decides what Kovo's own sign-in browser may load» «loads nothing that a script asks for»
- EX-29 [ref:external-services] Build-only hosts go in `buildHosts`. «`{ "buildHosts": ["downloads.example.com"] }`»
- EX-30 [ref:external-services] The egress gate. «service, the only way out and the lab's name server» «forwards HTTPS by its TLS name and plain HTTP by its Host header»
- EX-31 [ref:external-services] Refused hosts are reported. «`data.blockedHosts`» «`data.blockedSummary`»
- EX-32 [ref:external-services] Sealed image builds; base images pulled outside. «instead of building with open network access» «`data.baseImageRegistries`»
- EX-33 [ref:external-services] Base image references never come from secrets. «one using a build arg whose value comes from `.kovo/.env` is refused»
- EX-34 [ref:external-services] A host the build gate blocked is fixed in `buildHosts`. «`data.fixBy` is `build_hosts`, not `compose_file`»
- EX-35 [ref:external-services] Point the app's Stripe webhook secret at the lab. «`"webhookSecretEnv": "STRIPE_WEBHOOK_SECRET"`» «"secret_env": "STRIPE_WEBHOOK_SECRET"»
- EX-36 [ref:external-services] Clerk test mode uses the app's own development keys first; how to choose otherwise. «Each boot takes the first keys it finds» «`"keysFrom": "apps/web"`» «`"keysFrom": "kovo"`»
- EX-62 [ref:external-services] Clerk is the exception to "a fake first": test mode with an app Kovo creates; what it needs, covers and does not. «**Clerk is the exception:**» «advise test mode, not the fake» «**It needs** internet» «5 sign-ins started in 10 seconds» «lives 60 seconds» «Kovo keeps the page of each sign-in open»
- EX-63 [ref:external-services] An old Clerk library needs the user's own development keys. «with `@clerk/nextjs` 4, 5 or 6» «asks for the user's own Clerk development keys»
- EX-64 [ref:external-services] In a new Clerk app every account needs an organization. «every user has to belong to one» «give every account a `--tenant` and a `--privilege`»
- EX-65 [ref:external-services] See from the app's code whether it needs Clerk's events, and where Kovo sends them. «a route that calls `verifyWebhook`» «then writes to the app's database» «"webhookUrl": "http://web:3000/api/webhooks/clerk"» «no member until it gets `organizationMembership.created`» «a handler for deletions, sessions, invitations or changes made in Clerk's own dashboard is not tested»
- EX-37 [ref:test-accounts-more] Accounts created in the user's own Clerk instance stay there. «in the user's own Clerk development instance and stays there until they delete it»
- EX-38 [ref:external-services] Seed a recurring price; paid test accounts only through the fake. «`kovo persona subscribe`» «It works only with Kovo's fake»
- EX-39 [ref:external-services] Every vendor feature id, what it covers and whether the fake has it (`tests/llms-install-vendor-ids.test.mjs` compares the table with the code). «| Vendor | Feature id» «with the ids in the table below»
- EX-40 [ref:external-services] Seed Slack; how the app reaches the fake. «"token": "xoxb-lab-bot"» «`http://emulate:4003/api/` works too» «`hooks.slack.com`, which Kovo does not route»
- EX-41 [ref:external-services] Google, Microsoft and OIDC sign-in: `signIn` in the lab file with callback paths and test accounts. «turn on `signIn` in the lab file» «"google": { "redirectUris": ["/auth/google/callback"] }» «set the app's issuer to `http://mock-idp:8080`» «needs its own setting that allows one»
- EX-66 [ref:external-services] The access token names the API's audience, never the client id by itself; rights must be listed; what to do when the API answers 401 after an update. «The API answers 401 since an update of Kovo: set `signIn.oidc.audience` to the audience the API checks.» «The word `"client"` stands for the app's client id» «Any other is left out»
- EX-42 [ref:external-services] The made-up client id and secret come from `.kovo/.env`. «`GOOGLE_CLIENT_ID: ${KOVO_GOOGLE_CLIENT_ID}`»
- EX-67 [ref:external-services] Microsoft's answer as a form, and the apps that need a secure address for it. «cookie of the app comes with that form only when `secureAddress` is set**» «answers "Correlation failed". Do not change the app for it.»
- EX-43 [ref:external-services] What the sign-in fake does not cover. «It does not cover Google One Tap»
- EX-48 [ref:external-services] What a Google account carries; where an app error after the sign-in shows. «Google accounts carry `email_verified`, `name`, `given_name`, `family_name`, `picture`» «read the app's own error with `kovo lab logs --json`»
- EX-44 [ref:external-services] S3 object storage uses the `aws` fake: seeded buckets, one minted key, endpoint setting or real hosts. «Object storage is not one of them: use the `aws` fake.» «KOVO_S3_ACCESS_KEY_ID: ${KOVO_S3_ACCESS_KEY_ID}»
- EX-45 [ref:external-services] Read the email the lab's app sent. «run `kovo lab mail --json`» «`--latest` for only the newest message with its text»
- EX-46 [ref:external-services] Services get no proxy; the fakes' credential checks are in the boot data. «Services get no proxy settings» «`data.credentialChecks`»
- EX-47 [ref:external-services] Mail through Resend uses the `resend` fake: one minted key, no other setting, read with `kovo lab mail`. «RESEND_API_KEY: ${KOVO_RESEND_API_KEY}» «Each email it accepts goes to the lab's mail catcher»
- EX-49 [ref:external-services] Firebase's databases, Storage and Functions: Google's emulators in a container, without `auth`, offline, with the app's own rules and the right database name. «**Use a project id that starts with `demo-`**» «**Make every emulator listen on `0.0.0.0`**» «**Load the app's own rules files**» «A database of any other name has no rules at all»
- EX-50 [ref:external-services] Firebase emulators: a health check each, and data saved regularly. «**Give each emulator a health check**» «a computer restart ends the emulators before they save»
- EX-51 [ref:external-services] Never Firebase's `auth` emulator; and the apps Kovo's browser cannot sign in to yet. «accepts tokens that nobody issued» «Kovo's own browser cannot sign in to an app whose page needs the Realtime Database, or a Firestore that is not Kovo's.»
- EX-52 [ref:external-services] A second address of the app: the boot adds what the lab file names, `kovo lab address` any other container. «kovo lab address http://auth:9000 --json» «Kovo takes only the lab's own containers»
- EX-54 [ref:external-services] A vendor API that nobody fakes: a small server of your own, when the app has an address setting. «For a vendor API that nobody fakes, you can write a small server yourself»
- EX-55 [ref:own-stand-ins] When a stand-in is worth it, and when to leave the service off. «**Write one** when the app stores or shows data of that service per user or per team» «**Leave the service off**» «Never change app code for it.»
- EX-56 [ref:own-stand-ins] How the app reaches it: its address settings and a lab name; Kovo's browsers do not open it, so the seed connects accounts. «Give the stand-in a plain service name» «let the lab's seed connect the accounts» «do not add the stand-in with `kovo lab address`»
- EX-57 [ref:own-stand-ins] Only the calls the app makes, answered as the vendor documents them. «**Only the calls the app makes.**» «**Answers from the vendor's public documentation**»
- EX-58 [ref:own-stand-ins] Refuse a wrong key; keep data per account. «**Refuse a wrong key.**» «Kovo then reports flaws the app does not have» «**Data per account.**»
- EX-59 [ref:own-stand-ins] Stop signal, data over a restart, health check, made-up keys. «**React to the stop signal.**» «**Keep the data over a restart**» «**A health check,**» «**Made-up keys only.**»
- EX-60 [ref:own-stand-ins] Tell the user what the stand-in does not cover. «**Tell the user what it does not cover.**»
- EX-61 [ref:own-stand-ins] The example: consent, code, token, refresh; its locked-down service (`tests/guide-of-the-installed-version.test.mjs` runs the server). «Each works once.» «read_only: true» «cap_drop: [ALL]»

## Supabase (reference)

- SB-01 [core] When the app uses Supabase, read the Supabase page. «When the app uses Supabase, also read `kovo guide supabase`»
- SB-02 [ref:supabase] Kovo runs the stack; never write its services, run the Supabase CLI or use the hosted project. «never write Supabase services in the lab file» «never point the lab at the user's hosted Supabase project»
- SB-03 [ref:supabase] Turn it on with its accounts, or none when the app's own seed makes them; fixed ids for seeded rows. «set `"accounts": []`» «Give an account a fixed `id` when `seed.sql` has rows that belong to it»
- SB-04 [ref:supabase] Copy the app's `config.toml` settings; the rest are defaults, and the ready result says whose. «Read `supabase/config.toml` and copy what it sets» «`from` (`lab.json`,» «`cli-default` or `hosted-default`)»
- SB-21 [ref:supabase] Look in the app's documents for what production sets, above all a confirmed address, which the lab asks for unless they say otherwise. «**Check in the app's documents what production sets.**» «do not copy it»
- SB-22 [ref:supabase] How a new sign-up is confirmed: its mail is in the mail catcher. «open the link of that mail in the lab»
- SB-23 [ref:supabase] What the gateway refuses, as a hosted project does. «the list of tables (`GET /rest/v1/`)»
- SB-24 [ref:supabase] Users' tokens are signed with a key pair; the one sign of an app that needs the legacy JWT secret, and its setting. «**The sign:** the app's own server code passes the JWT secret» «{ "auth": { "legacyJwtSecret": true } }»
- SB-05 [ref:supabase] List what the lab cannot run in `unmapped`; what is not in the lab yet. «in `unmapped`, by its `config.toml` name» «**Not in the lab yet:** Realtime, Edge Functions»
- SB-25 [ref:supabase] Which missing parts the ready message names, and how to find the others in the app's code. «not the app's code» «`.channel(` is Realtime» «Do not mention a part»
- SB-06 [ref:supabase] One Supabase URL, `${KOVO_SUPABASE_URL}`; keys from `.kovo/.env`. «`${KOVO_SUPABASE_URL}` is the one Supabase URL, for the browser and the server alike» «NEXT_PUBLIC_SUPABASE_ANON_KEY: ${KOVO_SUPABASE_ANON_KEY}»
- SB-07 [ref:supabase] Never the CLI's local keys; no `depends_on`. «Never paste the Supabase CLI's local keys» «Do not add `depends_on` for Supabase.»
- SB-08 [ref:supabase] Migrations once each, seed once; an app with its own migrations. «A later boot applies only new migrations.» «`DATABASE_URL: ${KOVO_SUPABASE_DB_URL}`»
- SB-09 [ref:supabase] A failing migration: never edit the SQL; skip it and report it. «Do not edit the app's SQL.» «`supabase.skipMigrations`»
- SB-10 [cli:lab-supabase-migrations.mjs] The boot failure that names the migration and the way on. «could not apply the app's migrations»
- SB-11 [ref:supabase] Google and Microsoft through Supabase. «Supabase's name for Microsoft is `azure`; its `signIn` name is `microsoft`.»
- SB-12 [ref:supabase] The forged-credential checks at every boot. «Any that is accepted fails the boot.»
- SB-13 [ref:lab-file] The stack's names are reserved. «a service, alias or volume named `supabase` or `supabase-…`»
- SB-14 [ref:test-accounts-more] Accounts of a Supabase app come from `supabase.accounts`. «gets its accounts from `supabase.accounts` in `.kovo/lab.json`»
- SB-15 [ref:supabase] GitHub through Supabase uses the GitHub fake and an OAuth app in its seed. «set `"external": ["github"]` and use Kovo's GitHub fake, not `signIn`» «`<data.supabase.url>/auth/v1/callback`»
- SB-16 [ref:supabase] Storage buckets, and the S3 endpoint and keys. «Kovo creates or updates each one after the seed, on every boot.» «`KOVO_SUPABASE_S3_ACCESS_KEY_ID`»
- SB-17 [ref:external-services] The vendor page leads to the Supabase page. «Supabase is not an Emulate service»
- SB-18 [ref:external-services] `github.com` is faked at run time only. «a build that downloads from it may list it in `buildHosts`»
- SB-19 [ref:supabase] A database made from SQL files instead of the migrations, and the newer migrations. «name it in `schemaFiles`» «set `migrationsAfter` to the last version the file holds»
- SB-20 [ref:supabase] The app's own Auth mails. «If `config.toml` sets `auth.email.template.<name>`, copy it» «After you edit a template, boot the lab again.»

## Firebase sign-in (reference)

- FB-01 [core] When the app signs people in with Firebase, read the Firebase page. «When the app signs people in with Firebase, also read `kovo guide firebase`»
- FB-02 [ref:external-services] The vendor page leads to the Firebase page, and leaves the `auth` emulator out. «Turn it on as `kovo guide firebase` says»
- FB-03 [ref:firebase] The app stays as it is; no service of its own, never the real project. «it goes on calling Google's addresses» «never point the lab at the user's real Firebase project»
- FB-04 [ref:firebase] Kovo's browser signs in there by password: the block's accounts, added in one command; without a password, say so. «**Kovo's own browser signs in there with an email and a password.**» «them all with `kovo persona add --all-lab-accounts --json`» «that the scan covers only what a visitor without an account reaches»
- FB-05 [ref:firebase] Copy the app's three public values; never the user's service account key. «the service takes exactly this web key» «**Never copy the user's service account key**»
- FB-06 [ref:firebase] The sign-in methods the lab has; Google not yet. «`google` is refused for now»
- FB-07 [ref:firebase] Accounts are made at the first start only. «`accounts` are made at the lab's first start» «After a change to `accounts`, run `kovo lab down --json`»
- FB-08 [ref:firebase] The app's server finds the lab's service account key at one path. «GOOGLE_APPLICATION_CREDENTIALS: /etc/kovo-firebase/service-account.json»
- FB-09 [ref:firebase] Never the emulator's variable. «**Never set `FIREBASE_AUTH_EMULATOR_HOST`.**» «Kovo refuses to boot such a lab.»
- FB-10 [ref:firebase] The app keeps its `firebase-admin`; what `updateUser` changes, which calls the lab refuses, and that the app is not changed for it. «11, 12, 13 and 14 all work» «A server that checks tokens with a plain JWT library works too» «`updateUser` changes the email address» «**It refuses** a phone number of an account» «tell the user what stays untested»
- FB-11 [ref:firebase] Mail goes to the catcher, and its links open in the lab. «Its links open in the lab» «set it to the lab's address of the app»
- FB-12 [ref:firebase] What the lab does not have, and the emulators for the databases. «**The Realtime Database, Storage and Functions are not part of it**»
- FB-13 [ref:firebase] The checks at every boot. «One that is accepted, or one unclear answer, fails the boot.»
- FB-14 [ref:lab-file] The reserved names. «a service or alias named `kovo-firebase` and a volume named `kovo-firebase-data`» «a service or alias named `kovo-firestore` or `kovo-firestore-emulator`» «or is named `firestore`»
- FB-15 [ref:firebase] What Kovo's browser sends to the service, who renews the session during a scan, and the hand-off after the sign-in, which may leave again to the same address; at Firestore the account's own record, a field of it that is deleted, and what is held back there; the pages of a scan read and listen, and save nothing. «read and listen there, and change nothing yet.**» «stays untested» «**write the account's own record**» «a field of that record may be deleted too (`deleteField()`)» «Kovo waits until each such change is made.» «Still held back are» «Its pages may sign the account in once, read the account and read the project's settings.» «Kovo keeps the page of each sign-in open» «After the sign-in the page may hand its token over to the app» «only to the same address with the same method» «as `Authorization` (`Bearer ...`) or as a value in the body or the query»
- FB-16 [ref:firebase] A page that needs Firestore to sign in works, with a seed for every record but the account's own; one that needs the Realtime Database: no signed-in scan, and what to tell the user. «works, when the lab has Firestore**» «must be there before: let the lab's seed make it» «cannot be signed in to yet.**» «Whether one user can reach the data of another stays untested.»
- FB-17 [ref:firebase] A request that Kovo held back although the account signed in: what the app may lack, and the seed for it. «`data.check.heldBack` lists each one with its reason» «let the lab's seed make it»
- FB-18 [ref:firebase] Firestore in the lab: for which apps to turn it on, and what does not work with it yet. «**Turn it on only when all that asks Firestore is one of these**» «works in a browser and on a server» «pages that the server builds» «or tell the user what stays untested»
- FB-19 [ref:firebase] Its rules file is the app's own; where the text is when the repo has none; never the emulator's variable. «**Never write rules yourself**» «Firebase console, Firestore, Rules» «**Never set `FIRESTORE_EMULATOR_HOST`**»
- FB-20 [ref:external-services] The vendor page leads there for pages and the calls of the app's server, and to Google's emulator for the rest. «"Firestore" in `kovo guide firebase`»
- FB-21 [ref:firebase] The emulator's file is loaded once for all labs and goes with a purge; an access token for Firestore alone. «once for all labs» «opens Firestore and no accounts, as in production»
- FB-22 [ref:firebase] Firestore keeps its data over a stop, what a crash loses, and what starts it empty. «Kovo saves it when a boot is done and when the lab stops» «Another `projectId` starts empty» «A changed rules file keeps the data.» «when saving takes longer than the lab has to stop»
- FB-23 [ref:firebase] Rules that the user pastes go into a file of their own, and how the lab file names it. «as `.kovo/firestore.rules`» «`"firestore": { "rules": ".kovo/firestore.rules" }`»
- FB-24 [ref:firebase] A crash is told at the next start, and the server comes back by itself. «After each of these the next start warns since when changes are lost: tell the user.» «it starts again within seconds and has its data»
- FB-25 [ref:firebase] The service account in one variable, and in three. «FIREBASE_SERVICE_ACCOUNT=» «the project id, the email address and the private key in three variables» «$$(key private_key)»
- FB-26 [ref:firebase] An app that insists on https: what a person sees in their own browser, and which settings help. «**Kovo's own browser is not affected**» «`FORCE_HTTPS` or `COOKIE_SECURE`»
- FB-27 [ref:firebase] A scan tests Firestore by requests at an address of its own, each account with its own token, and Google's address is never the project's; what the check says when Kovo cannot tell whose token an account holds. «**A scan reads and writes there as each test account**» «other token goes there: not a guest's that the page also holds» «Google's own address is never part of the project.» «"No request of a scan goes to ... as this account"»
- FB-28 [ref:firebase] Accounts older than that address are added again; what happens with Supabase beside it, and when the block goes. «**An account has only the addresses it was added with.**» «Firestore is not tested by requests» «A boot without `firestore` takes the address out of the project again» «Firestore is not tested by requests until Kovo's server is updated»
- FB-29 [ref:firebase] The document that a check may name, and when to use it. «Check with it only if the rules let nobody else read it.»

## Neon (reference)

- NE-01 [core] When the app uses Neon, as its database or for sign-in, read the Neon page. «or to sign people in (Neon Auth), also read `kovo guide neon`»
- NE-02 [ref:external-services] The vendor page leads there. «is in `kovo guide neon`»
- NE-03 [ref:neon] Never the user's real project; a plain Postgres, at the container's address for an ordinary client. «**Never point the lab at the user's real Neon project**» «run a plain `postgres` container» «It gets the address of the container»
- NE-13 [ref:neon] Neon's own driver: how to tell it, the block and the address for the app. «**Neon's own driver**: `@neondatabase/serverless`, `drizzle-orm/neon-http`» «{ "neon": { "database": "postgres://app:lab@db:5432/app" } }» «DATABASE_URL: postgresql://app:lab@ep-kovo-lab.us-east-1.aws.neon.tech/app»
- NE-14 [ref:neon] An app with both; which client the migration tools take. «**An app can have both.**» «`drizzle-kit` takes `pg` when it is installed»
- NE-15 [ref:neon] What the driver's part refuses, and whose words those are. «An error that starts with `Kovo refused` comes from the lab» «`authToken` of the driver» «a second database or project at Neon»
- NE-19 [ref:neon] What the image build needs of the driver's address, and what not of Neon Auth's. «at the top of a file needs the variable in the image build too**» «It needs no `NEON_AUTH_BASE_URL`»
- NE-20 [ref:neon] What the log says when the database is full. «that the database has no connection free, start Postgres with more: `command: postgres -c max_connections=300`»
- NE-04 [ref:neon] `secureAddress` belongs to the block, and where the guide says what it changes. «**`secureAddress` is part of it.**» «"secureAddress": true,» «"When the app needs a secure address"»
- NE-05 [ref:neon] The block, the address and the cookie secret for the app. «NEON_AUTH_BASE_URL: https://ep-kovo-lab.neonauth.us-east-1.aws.neon.tech/neondb/auth» «NEON_AUTH_COOKIE_SECRET: ${KOVO_NEON_COOKIE_SECRET}»
- NE-06 [ref:neon] Organizations come from the tenants, roles from the privilege. «Each `tenant` is then one» «every other one is `member`»
- NE-21 [ref:neon] No organization is active after a sign-in. «**After a sign-in no organization is active**, as at Neon» «A scan has to do that first»
- NE-07 [ref:neon] The order of starting; a seed finds accounts and organizations. «**Kovo sets the order.**» «So a seed finds the accounts»
- NE-08 [ref:neon] What a boot refuses. «which may be the user's real one, or with a database outside the lab»
- NE-09 [ref:neon] Whose answers the request ids mark, and the copied cookie that works for 5 minutes. «come from Better Auth and not from the app**» «That is by design»
- NE-10 [ref:neon] What the lab does not have, and the checks at every boot. «Name what the app uses of this to the user as untested» «One that is accepted, or one unclear answer, fails the boot.»
- NE-16 [ref:neon] When a password needs a confirmed address, and which accounts have one. «set `true` when the user's Neon project has "Verify at Sign-up" on» «403 `EMAIL_NOT_VERIFIED`, and a new code by mail» «which `--all-lab-accounts` leaves out»
- NE-17 [ref:neon] Where the mail is, and how an account signs in with a code. «`kovo lab mail --to <address> --latest --json`» «A code has six digits, is good for 5 minutes, three tries and one use» «"via": "mail-code"» «Better Auth takes the password from one whose address was not»
- NE-18 [ref:neon] The link for a new password, and when the lab cannot open it. «**A link for a new password** leads through the app's own `/api/auth`» «The lab cannot open it in two cases»
- NE-11 [ref:lab-file] The reserved names. «a service or alias named `kovo-neon` and a volume named `kovo-neon-packages`»
- NE-12 [ref:test-accounts-more] Where the accounts are. «has its accounts in `neon.auth.accounts` in `.kovo/lab.json`»

Images Kovo pins for Supabase (`SUPABASE_IMAGES` in `packages/cli/src/lab-supabase.mjs`; the versions the Supabase CLI pinned on
2026-12-07): `supabase/postgres` 17.12.0.006 and 15.20.0.006, `supabase/gotrue` v2.199.0, `supabase/storage-api` v1.104.6, `postgrest/postgrest` v16.7,
`kong` 2.8.1.

## WorkOS sign-in (reference)

- WO-01 [core] When the app signs people in with WorkOS, read the WorkOS page. «When the app signs people in with WorkOS (AuthKit), also read `kovo guide workos`»
- WO-02 [ref:external-services] The vendor page leads there, and says that the rest of WorkOS is not in the lab. «Turn it on as `kovo guide workos` says»
- WO-03 [ref:workos] The app stays as it is; never the user's key or environment. «it goes on calling WorkOS's address» «**Never use the user's own API key**»
- WO-04 [ref:workos] An app that signs in from the browser alone needs `secureAddress`; what a person's own browser cannot do yet. «**An app with `authkit-react` or `authkit-js` needs `secureAddress`**» «in their own browser cannot sign in there yet»
- WO-05 [ref:workos] The block: addresses as paths, a public client id, another host name. «A path is one on the app's address in the lab» «`clientId` only when the app has one in its code»
- WO-06 [ref:workos] Tenants are organizations; roles and their permissions. «`owner` and `admin` get the role `admin` there, all others `member`» «with their permissions»
- WO-07 [ref:workos] The two variables, and the app's own address. «WORKOS_API_KEY: ${KOVO_WORKOS_API_KEY}» «NEXT_PUBLIC_WORKOS_REDIRECT_URI: ${KOVO_APP_URL}/callback» «Kovo refuses to boot a lab with another key»
- WO-08 [ref:workos] New accounts need a boot only; changed ones a new lab. «New `accounts` are made at the next boot»
- WO-09 [ref:workos] An access token outlives the sign-out by design. «stays good for up to 5 minutes after the sign-out»
- WO-10 [ref:workos] Which calls of the app's server the lab has, and what an app needs to know of them. «The calls of the app's server that the lab has» «A role must be one of `roles`» «WorkOS also refuses one that is easy to guess; the lab does not» «those of its own sign-in forms»
- WO-11 [ref:workos] The checks at every boot. «One that is accepted, or one unclear answer, fails the boot.»
- WO-12 [ref:test-accounts-more] Accounts of a WorkOS app come from `workos.accounts`. «gets its accounts from `workos.accounts`»
- WO-13 [ref:lab-file] The reserved names. «a service or alias named `kovo-workos` and a volume named `kovo-workos-data`»
- WO-14 [ref:workos] An app with a sign-in form of its own: how to know it, and what to say in the block. «Look in the app's code for `authenticateWithPassword` or `authenticateWithMagicAuth`» «`"signInPage": "app"` makes Kovo's browser use the app's form»
- WO-15 [ref:workos] Codes by mail and the link for a new password. «list the account under `signIn.mail` too» «`passwordResetUrl` is the app's page for a new password»
- WO-16 [ref:workos] An address nobody confirmed is for the app's own step, not for Kovo's accounts. «Kovo cannot sign such an account in with a password»
- WO-17 [ref:workos] An app that fills its tables from WorkOS's events: how to know it, the block, what the boot says. «Look in the app's code for `webhooks.constructEvent`» «Pass it to the service in the lab file» «Fix it and boot again: Kovo sends those once more.»
- WO-18 [ref:workos] The wrong address after the sign-in: how one sees it, and the way without a change of the app. «the last address in the browser is `0.0.0.0` or `localhost`» «npx next start -H ${KOVO_HOST_WEB}»
- WO-19 [ref:workos] The address of a second app service, for every folder. «An address of a second app service has the name the lab file gives it»
- WO-20 [ref:workos] Whose pages may call WorkOS from the browser, how a refused one shows, and that a reload may ask again. «`webOrigins` is WorkOS's list under "Configure CORS"» «has a line with `origin_not_listed`» «a page that is loaded anew may ask for the sign-in again»

## Auth0

- AU-01 [core] When the app signs people in with Auth0, read its page. «When the app signs people in with Auth0, also read `kovo guide auth0`»
- AU-02 [ref:external-services] The vendor page leads there; the plain issuer is for other providers. «Auth0 has a page of its own» «For any other OpenID Connect provider (Okta, Keycloak)»
- AU-03 [ref:auth0] The app stays as it is; never the real tenant or its secret. «it goes on calling its tenant's host» «never use the user's real tenant, client secret or accounts»
- AU-04 [ref:auth0] The block: domain, clients, APIs, and who says whether role-based access is on. «`domain` is the bare host the app calls» «**every account gets every right of that API it asks for**» «ask the user»
- AU-05 [ref:auth0] Roles arrive only in a claim that an Action of the tenant sets. «**Do not invent a name** the app does not read.» «`auth0_sends_no_roles`»
- AU-06 [ref:auth0] The made-up client values, and the app's variables. «`KOVO_AUTH0_<NAME>_CLIENT_ID` and `KOVO_AUTH0_<NAME>_CLIENT_SECRET`» «`APP_BASE_URL` is `${KOVO_APP_URL}`»
- AU-07 [ref:auth0] What the tokens say, and a 401 of the API. «Do not change the API's check.» «so it is no flaw of the app»
- AU-12 [ref:auth0] Signing out: which addresses to list, what counts in them, and that nothing else has to end. «`logoutUris` is Auth0's "Allowed Logout URLs"» «here **the query counts too**» «**The lab's tenant keeps no session of its own**»
- AU-13 [ref:auth0] An app that takes the ID token as a form: its settings, and the cookie that has to come with it. «its entry in `clients` is» «**The app's `SameSite=None` cookie comes with the form only when `secureAddress` is set**» «leave `legacySameSiteCookie` on»
- AU-14 [ref:auth0] The Management API: a client's rights and where they come from, what its calls do, and that accounts are then made at the first start only. «**ask the user when neither says, and do not add rights to make a call work**» «Without `management` a client gets no token for the Management API.» «**With `management`, `accounts` are made at the lab's first start only.**» «403 `insufficient_scope` names the right that is missing.»
- AU-15 [ref:auth0] The page that shows who is signed in, for each library. «`/auth/profile` for `@auth0/nextjs-auth0` 4» «`/api/auth/session` for Auth.js»
- AU-16 [ref:auth0] Organizations and invitations through the Management API: roles of a member, where the link leads, and who can take it. «**The `roles` of an account that is in an organization are its roles there, as a member**» «`loginUri` is Auth0's "Application Login URI"» «**The lab has no sign-up, so the invited address needs an account in `accounts`**» «**Company sign-in (connections, SCIM) and second factors.**» «every other call about them, such as creating, switching on or enrolling, answers 404» «`con_KovoLabUserStore`»
- AU-17 [ref:auth0] An app that signs in from the browser alone needs `secureAddress`; what a person's own browser cannot do yet. «**An app with `@auth0/auth0-react` or `@auth0/auth0-spa-js` needs `secureAddress`**» «in their own browser cannot sign in there yet»
- AU-18 [ref:auth0] Whose pages may read the tenant's answers, how a refused one shows, and that a reload may ask again. «Auth0's "Allowed Origins (CORS)" and "Allowed Web Origins"» «**The address of a callback counts by itself, as at Auth0, and needs no line.**» «`refused (204 origin_not_listed)`» «a page that is loaded anew may ask for the sign-in again»
- AU-08 [ref:auth0] What the lab does not have, and where refused requests show. «Every other address of the tenant answers 404.» «`kovo lab logs kovo-ext --json` shows each request that was refused» «`data.missingTenantCalls`»
- AU-09 [ref:auth0] The checks at every boot. «Anything else fails the boot.»
- AU-10 [ref:test-accounts-more] Its accounts, their provider name and the warning. «`oidc` or `auth0`» «for Auth0 `kovo guide auth0`»
- AU-11 [ref:auth0] Organizations: one for each tenant, or the list with the ids of the app's seed; who is a member, and what a client without one does. «**When the app's seed has ids already, give the list**» «each account is a member of its own» «ask the user what production has»

## Better Auth

- BA-01 [core] When the app's own server runs Better Auth, read its page. «also read `kovo guide better-auth`»
- BA-02 [ref:better-auth] `BETTER_AUTH_URL` is the lab's address; without it a production build's cookies are dropped. «**`BETTER_AUTH_URL` is the lab's address of the app**» «The lab is plain HTTP, so the browser drops them»
- BA-03 [ref:better-auth] Which origins are trusted, and how to add one without a change of the code. «`BETTER_AUTH_TRUSTED_ORIGINS`»
- BA-04 [ref:better-auth] The secret is made up and stays the same. «**`BETTER_AUTH_SECRET` is made up**» «a new one ends every session»
- BA-05 [ref:better-auth] Mail goes to the catcher, Google through `signIn.google`. «Point the mailer they use at Kovo's mail catcher» «`/api/auth/callback/google`»
- BA-06 [ref:better-auth] Three sign-ins in 10 seconds in production; a seed has to wait. «then answers 429 with `X-Retry-After`» «wait 10 seconds after every third one»
- BA-07 [ref:better-auth] What a request without `Origin` says about a guard. «**A request without `Origin` that is refused proves no guard.**» «**One that passes is no flaw of the app.**»
- BA-08 [ref:better-auth] The warning about an old version stops nothing. «`old_better_auth` in `warnings`»
- BA-09 [ref:external-services] Better Auth needs no fake. «Better Auth is no service but a library in the app»
- BA-10 [ref:test-accounts-more] Its accounts come from the seed. «An app that runs Better Auth itself keeps its accounts in its own database»
- BA-11 [ref:better-auth] Cookies that stay `Secure` need `secureAddress`, not a change of the app. «leave the app as it is and set `secureAddress`»

## Lab boot

- BT-01 [ref:lab-file] What Kovo refuses in a lab file. «any mount of the Docker socket (`docker.sock`)» «bind mounts, build contexts and env files outside the repo»
- BT-02 [ref:lab-file] Published ports only on `127.0.0.1`; forwarded ports. «write `"127.0.0.1:3000:3000"`, not `"3000:3000"`» «`data.hostPorts`»
- BT-03 [core] Boot the lab. «kovo lab boot --json»
- BT-04 [ref:lab-file] What a boot does (name, project, code copy, local-lab consent). «`KOVO_ALLOW_LOCAL_LAB=1`» «never `.git` or ignored build output»
- BT-19 [ref:lab-file] A healthy, unchanged lab is not started again without `--force`. «only answers that it is healthy» «add `--force` to start it again anyway»
- BT-05 [core] Do not edit the lab file during a boot. «Do not edit the lab file while a boot is running.»
- BT-06 [core] On failure read stage, fixBy, message and logs. «read `data.stage`, `data.fixBy`, `data.message` and `data.logs`»
- BT-07 [ref:lab-file] What each `fixBy` means. «an app listening on `127.0.0.1` instead of `0.0.0.0`»
- BT-08 [cli:lab-boot-reach.mjs] The unreachable-app message compares the two addresses. «inside Kovo, but »
- BT-09 [cli:lab-boot-diagnostics.mjs] Out of memory: fixes in order. «Fixes, in order: 1) make the lab build lighter»
- BT-20 [ref:troubleshooting] Exit code 137 alone is no lack of memory; boot again before a change of the memory. «It alone does not say that memory ran out» «look at the memory only if the container is killed again and nobody stopped it»
- BT-10 [core] Several published ports: pick the app's one. «`kovo lab boot --json --service <name> --port <n>`» «Ask the user only if you cannot tell.»
- BT-11 [ref:lab-file] `kovo lab down`. «`kovo lab down --json` stops the lab»
- BT-12 [ref:lab-file] Which repo `kovo lab` acts on. «`data.labRepo`» «(`source` is `flag`, `cwd` or `setup_app`)»
- BT-13 [core] After the boot is ok, run setup again. «When it returns `ok` without `data.job`, run `kovo setup --json` again.»
- BT-14 [cli:lab-commit-offer.mjs] Offer to commit `.kovo/` once, only when git has new files there; never commit for the user. «Do you want to commit them, so that anyone can start the same lab? » «(and never commit for them)»
- BT-15 [dropped:the answer at the end of setup asks it itself, once, with the names of the new files] The commit offer comes from the `ok` message, only for a git repo.
- BT-16 [dropped:expectation prose with no agent action] Step 4 "what the user will see".
- BT-17 [ref:lab-file] The first image build learns its hosts; later builds are locked. «first image build may reach any public host, once» «show the user `data.buildHosts.message`»
- BT-18 [ref:lab-file] When to learn build hosts again. «Run `kovo lab boot --learn-build-hosts --json` only when»

## Test accounts (reference)

- PA-01 [ref:test-accounts] Personas; never the user's real account. «Never use the user's own real account.»
- PA-02 [ref:test-accounts] Project and repo flags for persona commands. «`--project <id>`» «also pass `--repo <path>` to `kovo lab boot`»
- PA-03 [ref:test-accounts] Pick the accounts from the app's code. «Before asking for anything, read the app's sign-in code»
- PA-04 [ref:test-accounts] Which accounts for tenants and roles. «`--privilege viewer|member|editor|admin|owner`» «Roles but no tenants»
- PA-05 [ref:test-accounts] Tell the user which accounts in one sentence. «I'll test with three accounts»
- PA-06 [ref:test-accounts] Create the accounts in the lab seed with made-up passwords on stdin. «made-up, lab-only passwords» «--secret-stdin --json»
- PA-07 [ref:test-accounts] Mark accounts verified in the seed. «mark the accounts verified»
- PA-08 [ref:test-accounts-more] Non-OIDC sign-in through Emulate; cookie fallback. «`kovo persona add --kind cookie`»
- PA-09 [ref:test-accounts] `persona list` coverage. «`data.coverage.missing`» «`data.coverage.accounts.duplicates`» «A thin set never blocks a scan»
- PA-10 [ref:test-accounts] Persona kinds. «`--kind header --header-name X-Api-Key`»
- PA-11 [ref:test-accounts] Sign-in page URL on the lab origin. «`--login-url "<data.origin>/account/login"`»
- PA-12 [ref:test-accounts-more] SSO/OAuth/MFA via storage state. «--storage-state <file> --json»
- PA-13 [ref:test-accounts] Never run `--secret-prompt`; stdin only for lab passwords or a named file. «Never run `--secret-prompt` yourself.»
- PA-14 [cli:persona.mjs] The missing-secret message tells the agent to relay the line. «The user (not the agent) runs the line below in their own terminal»
- PA-15 [ref:test-accounts] Test each account. «kovo persona test alice --json»
- PA-16 [cli:persona-sign-in-check.mjs] `inconclusive`: retry with a signed-in page. «Retry with a page only signed-in users can open»
- PA-17 [ref:test-accounts-more] `refused`: the secret is fine; keep the account. «do not remove the account»
- PA-18 [cli:persona-sign-in-check.mjs] `refused`: which origins plain HTTP sign-in works on. «Sign in through the lab origin (http://<service>:<port> on a local-lab project) or an HTTPS origin, »
- PA-19 [cli:persona-sign-in-check.mjs] `rejected`: fix, remove and add again. «The app refused these credentials: if the secret is wrong or expired, remove the persona and add it »
- PA-20 [cli:persona-sign-in-check.mjs] Other outcomes: check the sign-in page first. «--verify-path is a page only signed-in users can open»
- PA-21 [ref:test-accounts] Scan with personas; the scan envelope's persona fields. «`data.personas.approved`» «A scan without `--persona` runs signed out.»
- PA-22 [ref:test-accounts-more] Apps with paid plans: subscribe one account, keep one free. «**Keep one account free**»
- PA-56 [ref:test-accounts] A paid and a free account are a pair of their own in the coverage. «`data.personas[].entitlement`»
- PA-57 [ref:test-accounts] When the second page is needed, too. «Read `kovo guide test-accounts-more` too when:»
- PA-58 [ref:test-accounts-more] What every app with a sign-in needs is on the first page. «of this page, read the section that fits the app, or the problem»
- PA-60 [ref:test-accounts-more] An app that needs a secure address takes its accounts like any other. «takes its accounts like any other once `secureAddress` is set»
- PA-23 [ref:test-accounts-more] Read how the app links a Stripe customer to a user, then pick api or checkout mode. «read the app's code first» «--customer-metadata userId=user_ada» «--checkout-path '/api/checkout?plan=pro'»
- PA-24 [cli:persona-subscribe.mjs] A lab on the user's real Stripe test account is refused, with the reason. «only in its fake Stripe»
- PA-25 [ref:test-accounts-more] Token accounts for an API that ignores cookies: seed a made-up token, name its header and a verify path. «have the lab seed store a made-up token for each user» «--header-name X-Api-Key --verify-path /api/me»
- PA-26 [ref:test-accounts] Coverage counts only accounts whose last test was `ok`, and one user once. «`data.coverage.accounts.notWorking`» «whose `--verify-path` answered the same user id»
- PA-54 [ref:test-accounts-more] An app with its API at a second address: Kovo tries it by itself; how to name it. «**An app with a second address**» «saves the request with its address»
- PA-55 [ref:test-accounts-more] An undecided test takes nothing from an account whose last one was `ok`. «still counts after an `inconclusive` one»
- PA-35 [ref:test-accounts-more] An API that takes only POST: name a read-only request from the app's code. «--verify 'POST /api/auth.info' --verify-body '{}' --verify-read-only» «is your word that it only reads»
- PA-36 [ref:test-accounts] An app that makes its first user the admin: that account signs in first. «Some apps make the first user who ever signs in the admin»
- PA-27 [ref:test-accounts-more] A request Kovo blocked is a Kovo problem, not the URL or the secret. «says Kovo blocked a request the sign-in page needs»
- PA-34 [ref:test-accounts-more] An account added without an origin its sign-in uses: add it again without `--origin`. «says Kovo did not let the page send the credentials to an origin»
- PA-28 [ref:test-accounts] An account that repeats another needs a different user, not a fresh secret. «`data.duplicateOf`»
- PA-31 [ref:test-accounts-more] Accounts of a Google, Microsoft or OIDC app come from `signIn.accounts`, with roles and groups, and sign in from the URL that starts it. «`signIn.accounts`» «with `--login-url` set to the app's own URL that starts that sign-in»
- PA-32 [ref:test-accounts-more] A sign-in page with both a password form and a provider control: a listed account follows the control. «Kovo follows that control, whatever its label»
- PA-33 [ref:test-accounts-more] With several providers on the page, an account's `provider` picks one; Google sends no roles. «give the account a `provider`» «`google_sends_no_roles`»
- PA-29 [cli:persona-sign-in-check.mjs] Signed in, but the page refused the session: what was tried, and token accounts. «The sign-in itself worked, so the sign-in page and the secret are not the problem»
- PA-30 [cli:persona-sign-in-check.mjs] `inconclusive` for a login account: an API that ignores the session needs a token account. «a token account works»
- PA-37 [ref:test-accounts-more] An undecided check never signs in twice; `--fresh` does. «Kovo then reuses the session of its last sign-in instead of signing in again»
- PA-38 [ref:test-accounts] A throttled test is a wait, not an error. «Status `rate_limited` (exit 11) is not an `error`»
- PA-39 [ref:test-accounts] Every account of the lab file in one command, with its tenant and privilege from `persona` there. «kovo persona add --all-lab-accounts» «Kovo does not guess a tenant or privilege» «`supabase.accounts`, `firebase.accounts`, `neon.auth.accounts` or `workos.accounts`»
- PA-40 [ref:test-accounts-more] Admins an app names by Clerk user id: add, set, boot again. «add the account, put its id (`data.clerkUserId` in the answer) in that setting»
- PA-46 [ref:test-accounts-more] Clerk's organizations come from the tenant and the privilege; five members in each. «organization that has the name of its `--tenant`» «allows 5 members in each organization» «remove it and add it again»
- PA-47 [ref:test-accounts-more] The end of a Clerk sign-in needs no change in the app. «a `ClerkProvider` on the page that `--login-url` names is enough» «change nothing in the app for this» «does not warn of that POST»
- PA-48 [cli:persona-sign-in-check.mjs] A session the app refused, of an account in no Clerk organization while Clerk has them on: the likely cause, and how it joins one. «a new Clerk app treats such a user as signed out» «while `uses` of `vendors.clerk` in .kovo/lab.json does not list `organizations`»
- PA-51 [ref:test-accounts-more] When the app's code compares the Clerk role with a word of its own: `--clerk-role`, and what it does in whose Clerk app; permissions are not guessed. «When one is neither `org:admin` nor `org:member`» «--clerk-role org:manager» «Kovo adds no role and leaves members the role they have» «a role that Kovo made has none»
- PA-49 [ref:test-accounts-more] An app with a users table of its own hears of each account; after new lab data the answers of boot and setup name the command that tells it again, until the app took the event. «`data.webhooks.deliveries`» «`clerk_users_not_in_app` in `warnings`» «until the app took `user.created` for it» «run the same `kovo persona add ... --create-in-clerk` command again for each account, without removing it first»
- PA-50 [ref:test-accounts] The first sentence of a test of several accounts counts what Kovo knows; "cannot tell yet" is no failed sign-in. «is no failed sign-in»
- PA-41 [ref:test-accounts-more] A role refusal on a page named for one test keeps the last good one. «that good test stays and the account still counts»
- PA-42 [ref:test-accounts-more] A form behind a button needs no `--login-url`; several forms, or a window over the control. «Kovo presses the page's controls and uses the one that opens the form» «Kovo names them and types nothing» «turn that window off for the lab»
- PA-53 [ref:test-accounts-more] A page with several forms that could be the sign-in: the one that Kovo can fill in completely is the sign-in, the refusal describes them, and the names of the fields pick one. «Kovo takes the one on top» «nothing left to fill in beside the account's email and password» «`--email-field login --password-field secret`» «says into which one Kovo typed»
- PA-43 [ref:test-accounts] An agency with client companies: companies are tenants, staff one `superadmin` inside one of them. «name each **company** as a tenant» «Kovo compares roles only inside one tenant»
- PA-44 [ref:test-accounts] Compare the role the app says with the label. «`data.checks[].appSays`» «get the same answer about themselves»
- PA-45 [ref:test-accounts-more] A mailed-link account on a page that also has a password form. «Kovo sends the one that takes the address alone» «Kovo presses the page's controls, such as a tab, to find that form»
- PA-52 [ref:test-accounts-more] The page behind a mailed link may have one button; what Kovo leaves alone there. «one form without a field, with one button that leads to the app» «it presses nothing and says what the page shows» «a script that signs in by a write of its own does not work»

## Live app (reference)

- LV-01 [ref:live-app] The lab ladder; propose live only after the lab failed. «Propose step 3 only after you tried steps 1 and 2 and they failed»
- LV-02 [ref:live-app] Relay the live question word for word. «Write that question to the user word for word»
- LV-03 [ref:live-app] The approvals question. «Should Kovo ask you about every risky request (review all)»
- LV-04 [ref:live-app] Never pick review or auto. «Never pick review or auto yourself»
- LV-05 [ref:live-app] Auto still asks before destructive requests. «Auto still asks the user before any request that may delete data»
- LV-06 [ref:live-app] Confirm commands for staging and production. «kovo target confirm <url> --environment staging --owner-confirmed --approvals review|auto --json» «--staging-unavailable "<the user's reason>"»
- LV-07 [ref:live-app] A confirmation without approvals is not enough. «A confirmation recorded before Kovo asked about approvals is not enough»
- LV-08 [ref:live-app] Live apps are public HTTPS names. «A live app must be a public HTTPS name without a port»
- LV-09 [ref:live-app] One confirmed app; show auto-approved requests. «`data.autoApproved`»
- LV-10 [ref:live-app] Live defaults and production limits. «10 requests per second (`--max-rps`)» «refuse `--tier 3`»
- LV-11 [ref:live-app] Approval commands. «--scope route --json» «`kovo runs deny <run-id> <approval-id> --json`»
- LV-12 [core] Read the live-app page before `--app-url`. «Before you pass `--app-url`, read `kovo guide live-app`»

## Step 5: first scan

- S5-01 [core] Setup ends in the chat. «Setup ends here in the chat, not in the dashboard.»
- S5-02 [core] Tell the user Kovo is installed. «"Kovo is installed and your app is running in its lab."»
- S5-03 [core] Before the first scan ask the user about its budget, and start nothing without a yes. «Do not ask about a scan or a budget yourself» «ask the user the question in `data.question`, also when they have named a budget before» «start nothing without a yes» «`--budget quick|standard|deep`» «`--budget-usd <n>`»
- S5-25 [cli:run-first.mjs] The question: the spend cap with the provider that is paid, how long the scan takes, and the other two budgets. «Kovo is ready for the first scan of this app. It spends at most $» «also when they have named a budget before» «start nothing without a yes»
- S5-26 [core] The user says stop: `kovo runs stop` at once. «When the user says stop, run `kovo runs stop <run-id> --json` at once» «ending the wait does not end the scan»
- S5-27 [cli:run-stop.mjs] The start of a scan, and a wait that is cut off, say the same. «When the user says stop, run » «ending the wait does not end the scan, which goes on spending.»
- S5-28 [core] Look first whether the app has a sign-in: without one no account page is opened; tell the user. «Look in the app's code whether anybody signs in to the app at all.» «If nobody does, open neither page»
- S5-29 [core] The parts of the report by their names. «"Found but not requested"» «"Not tested"»
- S5-21 [cli:run-first.mjs] Say how long a scan takes. «It runs for up to » «25 minutes, and then Kovo checks what it found, which can take as long again.»
- S5-04 [core] The dashboard budget chips. «pick the matching `$10`, `$25` or `$50` budget chip»
- S5-20 [core] Credit below the scan cap: the scan still starts; tell the user the warning and let them choose. «`model_credit_below_cap`» «the scan still starts and stops when credit runs out»
- S5-23 [core] The rule for the smallest sensible budget; tell the user the warning, the scan still starts. «it must pay for the first calls and for judging what they» «`budget_too_small`»
- S5-05 [core] Set up and test the accounts (test-accounts page). «**read** `kovo guide test-accounts`» «`kovo persona test <handle> --json`»
- S5-06 [core] Run the first scan with every account. «`kovo scan --persona ada --persona alice --persona bob --json --no-wait`» «run `kovo wait <run-id> --json` with its `data.runId`»
- S5-31 [core] A scan covers every address of the lab's project, with or without `--origin`; tell the user what it leaves out. «a scan covers every address of the lab's project» «in a lab `--origin` only says which lab» «When `data.target.notCovered` is not empty, tell the user which addresses the scan leaves out and why»
- S5-24 [core] Copy Kovo's overview of the scan into the chat at the start, when it changed, and at the end; not on every check. «Copy it as you do in setup, and at the end beside the findings» «`kovo status --json` has the overview meanwhile»
- S5-07 [core] Never mention approval questions before a lab scan. «Do not mention approval questions to the user before a lab scan» «Kovo approves the lab's risky requests itself.»
- S5-08 [core] Summarise findings; offer the MCP server. «`data.findings.bySeverity`» «`data.verifiedFindings` is sorted by severity» «`kovo mcp`»
- S5-22 [core] Tell the user about the findings seen live and judged, and never call them proven. «Tell the user about the findings in `data.liveVerified` too, also when nothing else was found» «so never call them proven»
- S5-09 [core] Give the report path. «`data.export.report` path when `data.export.kind` is `written`»
- S5-10 [core] End with the one link to the dashboard, on the last line; say that it works once, for 24 hours, and until when. «End with the one link to the dashboard, also after a stop: `data.dashboardLink.url` of the scan's last answer» «Say that it works once, for 24 hours, and until when» «"Open the full results: …"» «Never give a second dashboard link beside it»
- S5-11 [dropped:a self-describing JSON field; no agent decision depends on it] The scan reports the budget.
- S5-12 [ref:troubleshooting] The files written to `.kovo/runs/<run-id>/`. «`findings.sarif` (SARIF 2.1.0)»
- S5-13 [ref:troubleshooting] Re-export a run, with `--repo` when skipped. «`kovo runs export <run-id> --json`» «add `--repo <path>` when `data.export.kind` is `skipped`»
- S5-14 [core] When a scan stops: relay word for word, never decide for the user. «relay `data.message` to the user word for word and wait for their own answer» «never approve a step or raise a budget on your own»
- S5-15 [cli:run-hold.mjs] The hold's commands (raise the cap, resume, stop keeping findings). «If the user agrees to the higher cap» «Stop the run (keeps its findings)»
- S5-16 [core] No dashboard link before a scan unless the user asks; after one, `kovo login --run` gives the link again, for 24 hours. «Setup never opens the dashboard» «run `kovo login --json`» «run `kovo login --run <run-id> --json`» «which works once, for 24 hours» «Never say the dashboard is open» «never give the bare dashboard URL»
- S5-17 [ref:troubleshooting] Remote dashboard port-forward steps. «`data.forwardCommand`» «use your usual SSH host instead» «never suggest a third-party tunnel service»
- S5-30 [cli:setup-ready.mjs] The end of setup says that `kovo scan` has the question about the budget. «Do not ask about a scan or a budget yourself» «also when they have named a budget before.»
- S5-18 [cli:setup-ready.mjs] The remote ready message points at the forward command. «Only if the user asks for the dashboard, give them the port-forward command in »
- S5-19 [dropped:expectation prose; S5-08 already says what the user gets] Step 5 "what the user will see".

## Uninstall

- UN-01 [core] Uninstall, and purge. «`kovo uninstall --json`» «`kovo uninstall --purge --json`»
- UN-03 [core] Stop Kovo, its labs and its own machine without removing anything. «it stops Kovo and every running lab and keeps their data» «stops too, unless something that is not Kovo's runs in it»
- UN-04 [core] Uninstall can leave system files on Linux: `data.adminLine` says who runs the line. «follow `data.adminLine`»
- UN-02 [ref:troubleshooting] What purge keeps and what a plain uninstall reuses. «An existing Docker installation is kept.» «Without `--purge`, the next install reuses the old sandbox and its data.»
- UN-05 [ref:troubleshooting] A plain uninstall leaves the data in the user's own Docker: where it is, and how to delete it. «`data.kept` lists the same» «Deleting `~/.kovo` does not delete them.» «run `kovo uninstall --purge --json` while Kovo is still installed» «the volumes to look for»
