# What `docs/llms-install/guide.md` must say

## Ground rules

- The user cannot see Kovo's output: write every link or command they act on in your own reply. «**The user cannot see Kovo's output.**» «write it out in full in your own reply»
- Kovo owns progress; never edit the state file. «It saves progress in `~/.kovo/setup-state.json`. Never edit that file.»
- One JSON envelope on stdout; never parse stderr. «Each command prints exactly one `kovo.agent/v1` JSON envelope on stdout. Never parse stderr.»
- Branch on `status`; an exit code other than 0 is a failure. «Branch on the envelope `status`. An exit code other than 0 means that something failed.» «are the normal next step and end with 0: repair nothing then» «Only `kovo scan` ends with 3 on `needs_human` and with 2 when it has findings»
- A `remediation[].command` is exact: run it as written. «it is an exact `kovo …` command. Run it as written»
- A line the user runs in their own terminal: relay it, never run it. «relay this in full, never run it yourself»
- Never put secrets on argv; never ask the user to paste a key into the chat. «Never put secrets on argv, and never ask the user to paste a key»
- Which setup calls return within seconds; no other command than `kovo wait` waits for the user. «returns within a few seconds» «waits up to about 25 seconds for it» «No other setup command waits for the user»
- One setup at a time; after losing one, check status first. «Only one `kovo setup` runs at a time» «run `kovo status --json` before starting another»
- Only test apps the user owns or may test. «Only test apps the user owns or is authorized to test.»
- Never run the app's code on the host. «Never run the app's code on the host yourself.»
- A yes counts for the question it answers and for nothing else. «A yes to one question is a yes to that one only.»
- An agent that stops before the end tells the user how to go on alone. «If you stop before the end, for whatever reason, tell the user: "Run `kovo setup` in your own terminal; it leads through the rest."»
- A remediation without a command is for the user, and comes before the command after it. «An entry whose `command` is `null`»

## Step 1: installer

- Call Kovo by its absolute path in this session. «`~/.kovo/bin/kovo`» «`$HOME\.kovo\bin\kovo.cmd`»
- User-terminal lines already fit the user's shell; relay them verbatim. «already fit the user's shell» «relay them verbatim»
- An install that skipped newer commits is a typed warning, shown once: mention it once and carry on. «`install_behind`» «mention it to the user once and carry on» «`data.install.updateCommand`»
- Read a page when a step names it, and the guide and each page once. «run that at that moment» «Read the guide and each page once»

## Remote machine (SSH) key

- Never run `--key-prompt`, never take the key in chat, never pipe a pasted key. «Never run `--key-prompt` yourself» «never ask for one in the chat» «never pipe a key the user pasted»
- Recognise a link that shows a code, run its command with the code, and do not wait. «**A sign-in link that shows a code» «do not wait, the user answers in the chat» «`kovo setup --json --signin-code <code>`»
- Kovo prepares and starts its server without another call, also while a code is awaited, and `kovo status` has the link then. «Kovo downloads its server and starts it without another call» «Kovo works on meanwhile until its server runs» «`kovo status --json` has the same link and command while the code is awaited, also with `ok`»
- The code may go into the chat, a key never; a pasted key is not repeated. «**The code may go into the chat; a key never.**» «do not use or repeat it»
- Such a link on any computer. «`kovo setup --json --signin-code` without a code»

## Step 2: setup loop

- Run setup; the step order. «`preflight` → `runtime` → `start` → `model_key` → `app` → `lab_boot` → `ready`»
- Repeat until `ok` and complete. «until the status is `ok` and `data.complete` is `true`»
- What `message`, `remediation` and `data.next` say. «`data.next` names the step and its `command`»
- `--resume` is the same as plain setup. «A `kovo setup --json --resume` command is the same as `kovo setup --json`»
- Exit 0 `ok`: done or still working. «`data.complete` is `true`: setup is done, go to step 5.»
- Exit 0 `needs_human`: the normal next step is the user's. «Tell the user the one action in plain words.»
- Exit 4 `env_missing`. «`env_missing` | Run `remediation[].command`.»
- Exit 5 `lab_boot_failed`. «`lab_boot_failed` | Fix the lab file (step 4).»
- Exit 0 `lab_file_needed`: the normal next step after the app is chosen. «The lab file is not written yet. Write it (step 4)»
- Exit 11 `rate_limited`: the app throttles sign-ins; wait, then test again. «The app is throttling sign-ins (step 5): not tested yet.» «`rate_limited` is not an `error`»
- Say what the sandbox script changes. «Relay the numbered list of changes in `data.message`»
- Exit 8 `usage`. «You typed the command wrong.»
- Exit 1 `error`: show, retry once, then stop. «Re-run once. If it fails again, stop.»
- Work in progress: a running job; ask only what the answer asks, promise no link for later; run `kovo wait`. «`data.job.kind` = `running`» «With `ok`, do not ask the user anything, and never promise a link for later.» «the same answer asks for the model key» «Run its `next.command`, `kovo wait --json`.»
- Windows updates label: tell the user once. «"Windows is installing updates first; this can take a while"» «tell the user once, in plain words» «do not repeat it on every check»
- `needs_human`: one short sentence, no internals. «Say one short sentence; do not explain internals.»
- Windows admin dialog sentence. «Please click Yes within about 2 minutes»
- The OpenRouter sign-in as soon as an answer has it, also during a download: explained first, then the link; the user opens it. «As soon as an answer has `data.signInUrl`, also while Kovo still downloads or starts, relay `data.message` word for word» «Never open the link for the user unless they ask»
- Relay a fresh link in full. «Write a fresh link out in full again.»
- A wait in the background starts before the text with the link, one in the foreground after it. «start it first and write the text with the link last, as the end of your turn» «else write the text first and then wait»
- `kovo wait --json` waits for whatever goes on: in the background if the tool tells when it ends, else in the foreground, again when cut off; never end the turn while it runs. «it waits for whatever goes on now» «If your tool can run a command in the background and tells you when it ends, do that» «Claude Code: `run_in_background`» «again when it was cut off» «do not end your turn: wait on it again, until it ends.» «(`write_stdin`, `yield_time_ms` 300000)» «nothing would wake you» «answer, then wait on it again in the same turn» «`data.stillGoingOn` lists what is not over yet»
- The admin script or a vendor's key in the user's own terminal: wait for it. «it ends when the script has ended» «it ends when the key is there»
- Copy Kovo's overview into the chat when the answer says so; not on every check. «copy `data.overview` as it is into your reply, in a code block, when `data.overviewNote` says so» «never draw a version of your own»
- Kovo used a key that was there: tell the user which one, with the command for another. «tell the user the sentence in `data.message` that says which one, with its command for another key»
- Kovo asks about a key another tool saved: ask the user, never answer for them. «ask the user exactly that, and run the command in `remediation` that fits their answer; never answer for them»
- Another provider: only when the user prefers one; the key is typed in their own terminal. «Do not ask about it yourself.» «`kovo setup --json --model-provider deepinfra`» «`--model-region us` keeps the model on computers in the United States» «The key never goes into the chat.»
- Low credit: the warning comes right after the key step; setup continues; tell the user the warning and its link. «It comes right after the key step» «`model_credit_low`» «only a scan needs credit»
- The text lives in `data.message`; the envelope has no top-level `message`. «`data.message` carries the situational steps» «the envelope has no top-level `message`»
- Add the key later. «`kovo setup --json --skip-model-key`»
- Setup already running: do not start another. «`already_running`» «Do not start another»
- Restart now or later. «Restart now, or later; Kovo will pick up where it left off.»
- Virtualization off in firmware. «Hardware virtualization is turned off.» «Kovo cannot do this for the user.»
- Use `data.message` for unlisted cases. «Use `data.message` for any case not listed here.»
- What the user will see during setup. «at most one admin dialog (Windows, or a Linux desktop without KVM access)»
- Relay the reused-sandbox notice. «`data.runtimeNotice`» «`~/.colima`»
- The one-time sandbox script on Linux: `adminLine` says who runs it; the agent only the box line, only after a yes. «One-time sandbox script (Linux without KVM access).» «wait for a clear yes to those changes» «Never run a `sudo`, `doas` or `su` line yourself, even if it would need no password.» «Never ask for the admin or root password, and never type or pipe one.»
- The system's password box: say that it comes and what it names; else the user's line. «will then ask for an administrator's password. The box names only a script» «`adminLine.ifItFails.command`»
- The user's root line can be the `sudo`, `doas` or `su` form; relay the form given. «or `su - -c 'sh …'` on a computer without `sudo`» «never swap one form for another»

## Step 3: resume

- Always check progress first. «Always check progress first with `kovo status --json`»
- Never start over or re-run the installer to resume. «Never start over, and never re-run the installer just to resume.»
- `down`, `lab_down` and `lab_part_off` all lead to setup. «`data.live.kind` is `down`, `lab_down` or `lab_part_off`»
- A lab stopped on purpose is no fault; ask before starting it. «When `data.live.kind` is `lab_stopped`, nothing is broken»
- Setup still running: wait for it. «if `next.kind` is `running`, it is `kovo wait --json`»
- The message that brings the user back after a Windows restart. «"continue the Kovo setup" means this step»

## Step 4: app and lab boot

- Offer the current git repo first. «Should Kovo test this repo,»
- Else a folder or a GitHub URL; no staging or production address. «Kovo clones it into `~/.kovo/apps/`» «it does not scan a staging or production address»
- Confirm the choice before booting. «Never pick an app and boot it without that yes.»
- Pass the choice with the app flags. «`--app-current`, `--app-folder <path>` or `--app-github <url>`»
- Change the app with the same flags, at any time but during a scan. «run the same command with the new choice» «While a scan runs, Kovo refuses the change.»
- Where the lab file goes; secrets only in `.kovo/.env`. «write `<repo>/.kovo/lab.compose.yml`» «Secrets go only in `.kovo/.env`.»
- Read the lab-file page before writing the lab file. «**Before writing the lab file, read** `kovo guide lab-file`»
- Read the external-services page before pointing the app at any third-party service. «`kovo guide external-services`»
- Read the databases page for any database but Postgres and SQLite. «When the app's database is neither Postgres nor SQLite»
- Relay vendor questions; never pick test mode. «`data.vendorQuestions`» «Never pick test mode for the user»
- When the app has sign-in, read the test-accounts page before writing the seed. «When the app has sign-in, also read `kovo guide test-accounts`»
- Read the app's own log when it fails at boot, at a sign-in or on a page. «read its log with `kovo lab logs --json`»

## Supabase (reference)

- When the app uses Supabase, read the Supabase page. «When the app uses Supabase, also read `kovo guide supabase`»

## Firebase sign-in (reference)

- When the app signs people in with Firebase, read the Firebase page. «When the app signs people in with Firebase, also read `kovo guide firebase`»

## Neon (reference)

- When the app uses Neon, as its database or for sign-in, read the Neon page. «or to sign people in (Neon Auth), also read `kovo guide neon`»

## WorkOS sign-in (reference)

- When the app signs people in with WorkOS, read the WorkOS page. «When the app signs people in with WorkOS (AuthKit), also read `kovo guide workos`»

## Auth0

- When the app signs people in with Auth0, read its page. «When the app signs people in with Auth0, also read `kovo guide auth0`»

## Better Auth

- When the app's own server runs Better Auth, read its page. «also read `kovo guide better-auth`»

## Lab boot

- Boot the lab. «kovo lab boot --json»
- Do not edit the lab file during a boot. «Do not edit the lab file while a boot is running.»
- On failure read stage, fixBy, message and logs. «read `data.stage`, `data.fixBy`, `data.message` and `data.logs`»
- Several published ports: pick the app's one. «`kovo lab boot --json --service <name> --port <n>`» «Ask the user only if you cannot tell.»
- After the boot is ok, run setup again. «When it returns `ok` without `data.job`, run `kovo setup --json` again.»

## Step 5: first scan

- Setup ends in the chat. «Setup ends here in the chat, not in the dashboard.»
- Tell the user Kovo is installed. «"Kovo is installed and your app is running in its lab."»
- Before the first scan ask the user about its budget, and start nothing without a yes. «Do not ask about a scan or a budget yourself» «ask the user the question in `data.question`, also when they have named a budget before» «start nothing without a yes» «`--budget quick|standard|deep`» «`--budget-usd <n>`»
- The user says stop: `kovo runs stop` at once. «When the user says stop, run `kovo runs stop <run-id> --json` at once» «ending the wait does not end the scan»
- Look first whether the app has a sign-in: without one no account page is opened; tell the user. «Look in the app's code whether anybody signs in to the app at all.» «If nobody does, open neither page»
- The parts of the report by their names. «"Found but not requested"» «"Not tested"»
- The dashboard budget chips. «pick the matching `$10`, `$25` or `$50` budget chip»
- Credit below the scan cap: the scan still starts; tell the user the warning and let them choose. «`model_credit_below_cap`» «the scan still starts and stops when credit runs out»
- The rule for the smallest sensible budget; tell the user the warning, the scan still starts. «it must pay for the first calls and for judging what they» «`budget_too_small`»
- Set up and test the accounts (test-accounts page). «**read** `kovo guide test-accounts`» «`kovo persona test <handle> --json`»
- Run the first scan with every account. «`kovo scan --persona ada --persona alice --persona bob --json --no-wait`» «run `kovo wait <run-id> --json` with its `data.runId`»
- A scan covers every address of the lab's project, with or without `--origin`; tell the user what it leaves out. «a scan covers every address of the lab's project» «in a lab `--origin` only says which lab» «When `data.target.notCovered` is not empty, tell the user which addresses the scan leaves out and why»
- Tell the user before the first scan that it changes data in the lab, and where the app may reach a real service; limit it only when they want that. «A scan changes data in the lab: it also edits, deletes and uploads» «the app may itself call a real service that `.kovo/lab.json` allows in test mode» «Only when they want less, add `--tier 2`»
- Copy Kovo's overview of the scan into the chat at the start, when it changed, and at the end; not on every check. «Copy it as you do in setup, and at the end beside the findings» «`kovo status --json` has the overview meanwhile»
- Never mention approval questions before a lab scan. «Do not mention approval questions to the user before a lab scan» «Kovo approves the lab's risky requests itself.»
- Summarise findings; offer the MCP server. «`data.findings.bySeverity`» «`data.verifiedFindings` is sorted by severity» «`kovo mcp`»
- Tell the user about the findings seen live and judged, and never call them proven. «Tell the user about the findings in `data.liveVerified` too, also when nothing else was found» «so never call them proven»
- Give the report path. «`data.export.report` path when `data.export.kind` is `written`»
- End with the one link to the dashboard, on the last line; say that it works once, for 24 hours, and until when. «End with the one link to the dashboard, also after a stop: `data.dashboardLink.url` of the scan's last answer» «Say that it works once, for 24 hours, and until when» «"Open the full results: …"» «Never give a second dashboard link beside it»
- No dashboard link before a scan unless the user asks; after one, `kovo login --run` gives the link again, for 24 hours. «Setup never opens the dashboard» «run `kovo login --json`» «run `kovo login --run <run-id> --json`» «which works once, for 24 hours» «Never say the dashboard is open» «never give the bare dashboard URL»
- When a scan stops: relay word for word, never decide for the user. «relay `data.message` to the user word for word and wait for their own answer» «never raise a budget on your own»

## Uninstall

- Uninstall, and purge. «`kovo uninstall --json`» «`kovo uninstall --purge --json`»
- Stop Kovo, its labs and its own machine without removing anything. «it stops Kovo and every running lab and keeps their data» «stops too, unless something that is not Kovo's runs in it»
- Uninstall can leave system files on Linux: `data.adminLine` says who runs the line. «follow `data.adminLine`»
