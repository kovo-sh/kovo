# What `docs/llms-install/troubleshooting.md` must say

## Step 1: installer

- Node is reused or downloaded pinned and hash-checked. «checked against a pinned SHA-256 hash»
- Default npm source with integrity checks. «`npm audit signatures`»
- A git ref installs from GitHub source. «downloads that git ref's source from GitHub instead»
- Server image matches the CLI; on mismatch run the remediation. «`ghcr.io/kovo-sh/kovo:sha-<commit>`» «`kovo up --pull --json`»
- `kovo setup` waits with an update for a scan at work, unless the user wants it to end. «leaves it alone and answers `needs_human`» «ends the scan: run it only when the user asks for that»
- An update that does not work is taken back with one command, after the user's yes. «`kovo upgrade --back --json`» «ask the user, and only after a yes run its last `remediation[].command`»
- Labs that would stay off are settled before the way back. «advise the user to settle those labs first» «The last command goes back all the same»
- What a way back leaves behind: labs that stay off, the newer database, and on Windows files in the sandbox. «Kovo keeps a lab off when it cannot tell that the folder at its path is still the lab's» «run it only when the user asks for that» «stay in Kovo's sandbox until the next update»
- A Node.js that a system update removes later. «`kovo` uses the `node` on PATH»

## Remote machine (SSH) key

- General fallback key-prompt lines per OS. «`~/.kovo/bin/kovo setup --key-prompt`» «`& "$HOME\.kovo\bin\kovo.cmd" setup --key-prompt`»
- Why the normal link cannot finish over SSH. «it returns to `localhost` on the Kovo machine»
- How long the code works, and why it may go through the chat. «ends 10 minutes after the page showed it» «nobody can use it»
- The other link over SSH, for who forwards the port. «`kovo setup --json --browser-signin`»

## Step 2: setup loop

- `--full` adds every step's record. «`kovo setup --json --full`»
- Where Kovo looks for a key, and that it reads no `.env`. «It never reads a `.env` file for this» «Kovo does not see it until the agent is restarted from a new shell»
- The two answers about a found key. «`kovo setup --json --found-key yes`» «signs in for another key instead, also after Kovo has saved the one it found»
- A change of provider after setup, and the way back. «Until the new key is saved, Kovo goes on with the old one.» «needs no new key»
- Where Kovo looks for a key of the other four, and when it asks. «when only one of these four providers has a key, it asks whether to use it»
- No credit warning for them; the scan says what the provider said. «so setup gives no warning about credit»
- Parasail: which key, who makes it, and what a card is charged. «only an owner of the organization there can make a key» «"Inference-only" is enough for Kovo» «adding a card charges 25 dollars at once» «when 5 dollars are left Parasail charges the card again by itself, up to 25»
- A user's own key goes in through stdin. «`kovo setup --json --key-stdin` reads it from stdin»
- Kovo re-checks credit and clears the warning. «clears the warning once the key can pay»
- A skipped key shows the command that finishes it. «(`kovo setup --json --model-key`)»
- When the box line does not finish: the reason, then the user's line. «Exit code 126: the user closed the box.» «Exit code 127» «makes no change twice»
- Who runs the sandbox script, and what to do after. «they pass the line on to someone who is» «run `kovo setup --json` as the same account as before (never with `sudo`)»
- The user bus package, and what runs without it. «No new login or restart is needed after the script» «the `container-limits` row of `kovo doctor` fails»
- The systemd setting for container limits, and the engine's new start. «starts Kovo's Docker engine again to use it» «Run it only when no scan is running»
- Scans cannot run on this computer: relay the reason. «Kovo never drops these limits.» «relay the reason and the first `remediation[]` entry»
- A read-only system gets its package through `rpm-ostree`, or an administrator. «On any other read-only system Kovo does not offer an install that cannot work»
- Inside a container without the needed user ids: run setup outside it. «Do not run `kovo setup` again inside the container.»
- What each setup step does. «`preflight`: checks the OS, disk space and virtualization support.» «boots a Colima VM (profile `kovo`)»
- Linux without KVM falls back to Docker; switch runtimes on purpose. «`kovo setup --runtime native --json`» «`kovo setup --runtime vm --json`»
- The default model. «`deepseek/deepseek-v4.1-flash-1214`»
- `ready` opens no browser. «It opens no browser: setup ends in the chat»

## Step 3: resume

- Setup restarts the engine, Kovo and the lab, checking the app answers. «checking that the app answers from Kovo's network before it reports ready»
- A lab that cannot be restored returns `lab_boot_failed`. «If the lab cannot be restored, setup returns `lab_boot_failed`»
- A lab whose app runs while a part of Kovo's is off is not ready; setup starts that part. «it is `lab_part_off`» «Setup starts those parts, and the app keeps running.»
- The labs of other apps that run without their helpers come back too, after the one of setup, and status names them; one of which nothing runs stays off. «bring such labs back as a whole» «A lab of another app of which nothing runs stays off» «A warning with the code `lab_stays_off` names each lab and its command.»
- A lab that waits for its turn is in nobody's way, and what the user says about it is done at once. «One that still waits for its turn has a warning with the code `lab_waits`.» «`kovo lab boot` starts it at once»
- A file about a lab that this user may not read keeps only that lab off. «That keeps only this lab off.» «`data.live.kind` is `lab_unreadable` then»
- `kovo up` starts the managed engine. «`kovo up` also starts Kovo's managed engine by itself.»
- After an update from the first candidate each lab asks once whose folder it is; only the user answers. «each lab asks this once» «never answer for them» «Only if they say yes, run the `kovo lab boot … --same-app --json` command it gives.»
- Kovo's Docker was killed: Kovo comes back by itself, the lab with setup; when a container from before stands in the way, relay what helps. «Kovo comes back without a command. The lab needs one: `kovo setup --json`.» «setup alone does not help» «there a restart of the computer helps»

## Step 4: app and lab boot

- An app that needs HTTPS, a server that cannot reach another, and the commands of a report. «`crypto.subtle` is undefined» «Give that setting the plain service name» «name the address to write when a log has such a name beside an error» «publish the port that the report names» «take another one in the lab file and in the command»
- A service that is still starting when the start has waited long enough. «run `kovo lab boot --json` again, which goes on with them»

## Lab boot

- Exit code 137 alone is no lack of memory; boot again before a change of the memory. «It alone does not say that memory ran out» «look at the memory only if the container is killed again and nobody stopped it»

## Step 5: first scan

- The files written to `.kovo/runs/<run-id>/`. «`findings.sarif` (SARIF 2.1.0)»
- Re-export a run, with `--repo` when skipped. «`kovo runs export <run-id> --json`» «add `--repo <path>` when `data.export.kind` is `skipped`»
- Remote dashboard port-forward steps. «`data.forwardCommand`» «use your usual SSH host instead» «never suggest a third-party tunnel service»

## Uninstall

- What purge keeps and what a plain uninstall reuses. «An existing Docker installation is kept.» «Without `--purge`, the next install reuses the old sandbox and its data.»
- A plain uninstall leaves the data in the user's own Docker: where it is, and how to delete it. «`data.kept` lists the same» «Deleting `~/.kovo` does not delete them.» «run `kovo uninstall --purge --json` while Kovo is still installed» «the volumes to look for»
