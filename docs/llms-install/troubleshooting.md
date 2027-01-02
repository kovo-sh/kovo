# Troubleshooting and details (Kovo install guide reference)

Read only the section you need, when a step of `kovo guide` names it or when an envelope surprises you.

## The installer

Kovo uses the installed Node 20.11+ (with a working npm) when there is one, or else downloads its own pinned copy into
`~/.kovo`, checked against a pinned SHA-256 hash, with no admin rights either way. The installer then puts the Kovo
CLI into `~/.kovo/cli` and a `kovo` command on PATH:

- By default it installs `@kovo-sh/cli` from the npm registry (`https://registry.npmjs.org`) at the exact version of
  the `latest` release, with npm's integrity check, install scripts off, and `npm audit signatures`.
- With `KOVO_INSTALL_REF` set, it downloads that git ref's source from GitHub instead.

If a system update later removes the Node.js that Kovo found, `kovo` uses the `node` on PATH.

## Which server image runs

An npm install runs the server image released with its CLI version (`ghcr.io/kovo-sh/kovo:v<version>`). A
`KOVO_INSTALL_REF` install runs the image built from the same commit as its CLI (`ghcr.io/kovo-sh/kovo:sha-<commit>`);
on a branch whose commit has no image yet, it runs the nearest published one and warns. The CLI checks the running
server after every start and stops with an `error` envelope naming both versions if they differ; run its
`remediation[].command` (`kovo up --pull --json`). After a reinstall, the next `kovo setup` or `kovo lab boot` moves
a running server to the new CLI's image by itself; only a `--tag` you pass or `KOVO_IMAGE` overrides it.
While a scan is at work on the older server, `kovo setup` leaves it alone and answers `needs_human`: tell the user that the update goes on
after the scan, run the `kovo wait <run-id> --json` of `remediation[]`, then the same command again. The line with `--force`
ends the scan: run it only when the user asks for that. A scan that is only paused is kept, and `warnings` says how to go on with it.
`kovo status --json` (`data.server`) and `kovo doctor` report the pair. The CLI and its server move together: on a git install, `kovo upgrade` never swaps the server alone. While the server
is still the one from before the reinstall, it is an `error` with that same command. It says when
the install is already the newest commit of its ref (`ok`). Otherwise nothing has changed yet: it returns `env_missing` with
`data.complete` `false`, and `remediation[].command` is the installer line for that same ref. Run it, then `kovo setup --json`.

To update a Kovo the installer put in place, run the same installer line again, then `kovo setup --json`: `kovo upgrade`
alone only moves the server to the release of the CLI that is already there. When the server has that version already, its
`data.kind` is `unchanged`, and `remediation[].command` is the line that gets a newer Kovo, if there is one: the installer
line, or the `npx` or `npm` line with `@latest` (`@next` for a prerelease). Its `message` says what finishes the move.
An install made with `KOVO_INSTALL_REF` set to one commit has no update; install a branch or the newest release instead.
When Kovo itself says to update, it prints the exact command for this install.

If `message` says that the new server is still at work on Kovo's database, nothing has failed: run `data.next.command`, which goes
on waiting. Do not go back or stop Kovo then, unless the user asks for it.

If an update does not work, its error says whether the version before can still open Kovo's database; when it cannot,
`remediation[].command` is `kovo upgrade --back --json`, which puts back the copy that Kovo saved before it changed the
database. What was done in Kovo since the update is lost to the older version, so it answers `needs_human` first: ask the
user, and only after a yes run its last `remediation[].command`. Then run the commands it returns, which install and start the version before.
When `message` says that the key of the AI model has to be given again, tell the user that before the yes; the answer after it says where.
That version can start the labs again. Kovo keeps a lab off when it cannot tell that the folder at its path is still the lab's:
relay what `message` says about it. When `kovo lab boot` commands come first in that `remediation[]`, advise the user to settle those labs
first: run each one only after the user confirmed its folder, then go back again. The last command goes back all the same. The lab's data stays, and after the next update the `kovo lab boot` command named there starts it:
run that only after the user confirmed its folder. `message` also has the command that removes the newer database: run it only when the user asks for that.
On Windows it may name files of the user's own containers that stay in Kovo's sandbox until the next update; relay that too.

## Setting up on a remote machine (SSH)

Over SSH (a dev VM, a cloud box), the normal sign-in link cannot finish: it returns to `localhost` on the Kovo machine,
not on the computer running the browser. Kovo detects this and gives a link whose page shows a code. The user opens it on any
device, approves Kovo and pastes the code into the chat; you run `kovo setup --json --signin-code <code>`.

- The code works once and ends 10 minutes after the page showed it; the link itself ends after 15 minutes. A code that has ended, was
  used or is from an earlier link is refused, and the answer has a new link.
- The code may go through the chat: without a secret that only Kovo's process on this computer has, nobody can use it. After a
  restart of the computer that secret is gone, and the next `kovo setup --json` gives a new link.
- In a container or a remote desktop Kovo cannot tell: `kovo setup --json --signin-code` without a code gives such a link anywhere.
  A user who forwards the sign-in port themselves gets the other link over SSH with `kovo setup --json --browser-signin`.
- What looks like a key is not used and not sent: Kovo says so, and the user should delete that key, because others may have read it.

The second way is a key that the user makes and types into one line in their own terminal. `message` has that line, already shaped for
the user's shell. The general fallback for it:

- macOS or Linux: `~/.kovo/bin/kovo setup --key-prompt`
- Windows (PowerShell): `& "$HOME\.kovo\bin\kovo.cmd" setup --key-prompt`

The USER runs it, never you: without a terminal it only returns `needs_human`. Never pipe a key the user pasted. Once
the user has the line, run `kovo wait --json`: it ends when they have typed the key, however long that takes.

## What each setup step does

- `preflight`: checks the OS, disk space and virtualization support.
- `runtime`: sets up the sandbox runtime. Linux starts a small Kovo-owned VM (QEMU and an Alpine guest with Docker, in
  `~/.kovo`); on a desktop session it needs no password. The first download and boot run in the background. Windows
  creates a hidden Kovo-owned WSL2 distro named `kovo`. macOS installs the Colima, Lima and docker binaries into
  `~/.kovo/runtime/mac` and boots a Colima VM (profile `kovo`) whose files and data disk live in `~/.colima`, not in
  `~/.kovo`.
- Linux without usable KVM (no `/dev/kvm`, or an ssh-only login): Kovo falls back to Docker on this machine (it reuses
  a working Docker, or installs rootless Docker, which may need one root step) and `message` says why.
  `kovo setup --runtime native --json` picks that path on purpose; `kovo setup --runtime vm --json` switches back.
  After a reboot, the next `kovo setup --json` or `kovo up` restarts the VM.
- macOS and the Linux Kovo VM: the `runtime` step (and every later `kovo setup --json` or stack command) also lets
  Chromium's sandbox start inside Kovo's own VM. It installs the scoped AppArmor profile `kovo-chromium-userns` there,
  so browser sign-in works. Kovo never changes a Docker engine it does not own (Docker Desktop, OrbStack, your own
  Colima): if `kovo doctor` fails its `apparmor-userns` row there, show the user its hint, which has the root commands.
- `start`: starts the Kovo server in containers. It then launches Chromium with its sandbox in the `kovo` container;
  if that fails, `kovo up` stops with the fix.
- `model_key`: one-click OpenRouter sign-in, or a key of another provider (`--model-provider`, see "Another
  provider than OpenRouter"). A new Kovo with an OpenRouter key gets
  `deepseek/deepseek-v4.1-flash-1214`; a model that Kovo has already stays as it is. The sign-in continues in the background; `--skip-model-key` moves on without a key. A key without credit is saved with a
  `model_credit_low` warning and setup continues.
- `app`: picks the app to test.
- `lab_boot`: boots the app's lab in the sandbox, connects Kovo to it and gives Kovo a read-only copy of the code.
- `ready`: finishes setup. First Kovo starts one real scan worker, runs a trivial command in it and removes it (no model,
  no network). Only when that works does setup say "ready"; see "Scans cannot run on this computer" below. It opens no browser: setup ends in the chat, and the link to the dashboard comes at the end of a scan.

`kovo setup --json --full` (or `kovo status --json --full`) adds every step's record and details; you rarely need it.

## The one-time sandbox script (Linux)

When the account running Kovo cannot use KVM and Kovo has to install rootless Docker, some system settings may need
admin rights. Kovo never uses `sudo` itself: it writes the changes to `~/.kovo/run/enable-sandbox.sh` and setup returns
`needs_human`. `data.message` says what is missing and lists each change the script makes and how to undo it
(`data.sandboxScript.changes` holds the same list), and `remediation[].message` holds the exact line to run.

1. Relay the list of changes. The user can read the script first: `cat ~/.kovo/run/enable-sandbox.sh`. Do not edit it.
2. `data.sandboxScript.adminLine` says who runs the line. Kovo decides it anew at each answer, so read the latest one, and ask
   again if its changes are not the ones the user agreed to.
   - `agent_after_yes`: the desktop of this computer can show its own password box. Tell the user that a system box will
     ask for an administrator's password and that it names only a script (`/usr/bin/sh …/enable-sandbox.sh`), then ask. Only
     after a yes to the listed changes, run `adminLine.command` (it starts with `pkexec`).
   - `user_in_terminal`: relay `remediation[].message` word for word, with the full path. The line starts with `sudo`, `doas`
     or, on a computer without both (common on Debian), `su - -c`; the text says which password it asks for. `adminLine.why`
     says why there is no box: for example ssh, `tmux`, a container, WSL, a locked screen or no desktop. Never run the
     script for the user, even if `sudo` would work without a password.
3. The user can always choose to run it themselves: `adminLine.ifItFails.command` is their line, and `remediation[].message` says
   how to run it. If the user is not an admin on this computer, they pass the line on to someone who is. That person runs it in their own terminal on the
   same computer; the path in it is absolute, so it works from any admin account.
4. When the script is done, run `kovo setup --json` as the same account as before (never with `sudo`). It picks up
   at the `runtime` step. If it asks for the script again, something is still missing or the script failed: relay the
   new text and what the script printed.

**When the `pkexec` line does not finish**, do not start it over and over: tell the user the reason and give them
`adminLine.ifItFails.command` for their own terminal, even when a later answer offers `agent_after_yes` again.

- Exit code 126: the user closed the box. Ask whether they want to go on at all.
- Exit code 127: the user may not do this, or the line could not reach the system (the sandbox your tool runs commands in can
  block that). If your tool can run a command outside its sandbox with the user's permission, start the line that way
  the first time.
- Your tool ended the command: installing packages can take several minutes, so give the line the longest time limit or
  run it as a background command of your tool, never with `nohup` or `&`. The script may still be at work. The second run is
  safe then too: it waits for the package manager and makes no change twice.
- It asks for a password in your tool instead of in a box: end the command. Never type anything there.

The script installs missing packages with the distro's own package manager: `apt-get` (Debian, Ubuntu), `dnf` (Fedora,
RHEL family), `pacman` (Arch), `zypper` (openSUSE) or `emerge` (Gentoo). On Gentoo it fetches the package list only when
there is none, and uses binary packages only when a binary package host is already set up; otherwise it compiles, which
can take several minutes.

On a system whose `/usr` is read-only and that `rpm-ostree` runs (Fedora Silverblue, Kinoite and similar), the script adds
the package with `rpm-ostree install --apply-live` instead of `dnf`. Most of the time that needs no restart. When an update
of the system waits for a restart, the package comes with that restart too: the script's last line then says "Restart the
computer, then run setup again", and so does setup. Relay that, and do not run the script again: only the restart helps. The
undo, `rpm-ostree uninstall`, always needs a restart. On any other read-only system Kovo does not offer an install that cannot work: an
administrator has to install the programs, as below, and usually restart the computer after that.

When the script worked, its last line is "Kovo: done. Go back to your coding agent." Without that line, or
the one about a restart above, it did not finish.

With any other package manager, setup returns `env_missing` and names every missing program at once, with the usual
package names. The first `remediation[]` entry has no `command`: relay it, because an admin has to install those programs.
If Kovo's script can make the other changes, the next entry holds its line for the same admin, and `data.message` lists
the changes. Run `kovo setup --json` only when the user says all of it is done. `kovo doctor` names the same items.

On Arch the script never updates the system. If its package list is out of date, the install fails and the script says
so: the user decides when to run the full update (`pacman -Syu` as root). If that update installed a new kernel, they
restart the computer. Then they run the script again.

If setup says the system was updated and the files of the running kernel are gone, no script can help: the update removed
the kernel modules the sandbox needs. Ask the user to restart the computer, then run `kovo setup --json`; setup carries
on by itself. The same message again means the computer has not restarted yet. If it did restart and still starts the old
kernel, setup says so instead: relay that message, because an administrator has to repair the start of the computer.

One of the changes can be the package `nftables`, on a computer that has neither `iptables` nor `nft` (common on minimal
AlmaLinux, Rocky and RHEL). Docker needs one of them to keep the lab networks isolated. Never hand the user your own
install command for it: relay the script line, which installs it and lets `kovo uninstall` list it later. If
setup says a firewall error remains although a firewall tool is installed, relay that message; do not guess a package.

Another change can be the package with the D-Bus user session bus (`dbus-user-session` on Debian and Ubuntu; minimal
server images lack it). Docker needs that bus to limit each container's memory and CPU. No new login or restart is
needed after the script: the next `kovo setup --json` starts the bus. If Kovo knows no package for it, or the bus does
not start, setup says that scans cannot run, and the `container-limits` row of `kovo doctor` fails: relay its hint.

Another change can be a systemd setting that lets user sessions limit their containers
(`/etc/systemd/system/user@.service.d/kovo-delegate.conf`). Some distros (Rocky, AlmaLinux and RHEL 9 among them) do not
let a normal user limit CPU, and Docker then refuses every scan worker. After the script, the next `kovo setup --json`
starts Kovo's Docker engine again to use it, and brings Kovo and the lab back by itself. It never does that while a scan
has not finished, or while containers that are not Kovo's run in the engine: then `message` says so and `remediation[]` says
what to do. If it has a command that stops the engine: Run it only when no scan is running, then run `kovo setup --json`.

If another systemd setting overrides this one, setup asks for one restart. After that it does not ask again: it says that
scans cannot run and names the file that wins. Relay that; an administrator has to change the file.

Another change can load the kernel module `tun` now and at every start, on a computer that has no `/dev/net/tun`. The
sandbox gets its network through that device.

When a second `remediation[]` entry starts with "Instead of the script", there is another way that skips the script: an
admin gives the account access to KVM. Its command, `kovo setup --runtime vm --json`, works only after the steps in its
text (they include a new login), so never run it before the user says they are done. The user needs only one of the two;
after the script, run plain `kovo setup --json`, not the `--runtime vm` command.

## Kovo runs inside a container (Toolbx, Distrobox)

When `message` says that Kovo runs inside a container that does not allow the user ids its sandbox needs, no script or
password can help, because the limit is set outside the container. Relay the message: the user runs setup in a normal
terminal of the computer, and a coding agent has to run there too. Do not run `kovo setup` again inside the container.
Setup does work inside a container that can use `/dev/kvm` or an existing Docker.

## Scans cannot run on this computer

Every scan worker is a container with a CPU, a memory and a process limit, so that a scan cannot take the whole computer.
Kovo never drops these limits. When `message` says "Scans cannot run on this computer as it is", it also says why (for
example, a kernel without the `cpu` cgroup controller, or no systemd user session). Setup is then not complete, and
retrying alone does not help: relay the reason and the first `remediation[]` entry to the user. When `message` says that a
scan worker did not start, the Docker engine may only be busy: run `kovo setup --json` once more, then `kovo doctor --json`.

A Linux computer that systemd does not run (Alpine and others with OpenRC, runit or s6) cannot limit containers with the
Docker that Kovo installs. Without usable KVM and without a Docker to reuse, setup says so at once and writes no admin
script. `remediation[]` has the two ways out, and the user picks one:

- Turn on or allow KVM. Kovo then uses its own VM. The entry says what is missing on this computer.
- Have an administrator install Docker for the whole computer, start its service and add the user to the group `docker`.
  Kovo then reuses it. Always relay the warning that goes with it: every member of that group has the same power as an
  administrator of the computer.

Run `kovo setup --json` only when the user says that one of them is done, from a new login if a group was changed.

`kovo doctor` has both checks: `container-limits` is what the Docker engine reports, and `scan-worker` starts a real worker.
A `scan_worker_unchecked` warning means that the running server is older than the CLI and has no such check.
`kovo status --json` starts no worker: when the engine, the server or the worker image changed since setup's check, it says
that setup is not complete and `next.command` is `kovo setup --json`.

## The user's own Docker is too old

On a Docker that the user already had, Kovo runs that Docker's own programs. It needs these versions or newer:

- Docker Engine 26.0.
- Docker Compose 2.24.4.
- buildx 0.13.0, or 0.17.0 when Docker Compose is 2.40.1 or newer, because such a Compose refuses an older buildx.

The `docker-api`, `compose` and `buildx` rows of `kovo doctor --json` check them, and `kovo lab boot --json` stops with
`data.fixBy` `this_computer` when Compose is missing, or when Compose or buildx is too old. Tell the user what `message` says.
For programs that are too old there are two ways out:
the user updates Docker with its plugins, or Kovo uses its own Docker in a small VM (`kovo setup --runtime vm --json`, on
Linux with KVM). On macOS, `kovo setup --json` installs Kovo's own Compose and buildx and leaves the user's as they are.

## Kovo's Docker engine runs in the background

On Linux without the Kovo VM, Kovo's own Docker engine normally runs as a systemd user service. When that is not possible,
Kovo starts it as a background process. Scans work the same way, but after a restart the engine is down until the next
`kovo` command. `~/.kovo/logs/setup.log` has the reason, in the line with `engine=background`. The `engine-process` row of
`kovo doctor` describes the engine that is in use, also when that is another Docker on this computer.

## Kovo's Docker on Linux was killed

When the computer runs out of memory, Linux can kill Kovo's Docker. systemd starts it again, and Kovo comes back without a
command. The lab needs one: `kovo setup --json`. Without systemd, that command starts Kovo's Docker again too. The containers
outlive a Docker that was killed, so before the new one starts, each of them, the databases too, gets its own stop signal and its
own stop time to end. The data stays.

If setup says that a container from before still stands in the way, setup alone does not help. Relay the first
`remediation[]` entry, then run `kovo setup --json`. For Kovo's own Docker, that entry stops it, and its next start ends what is
left. Kovo ends nothing in a Docker of the user's own: there a restart of the computer helps.

## A lab container ended with exit code 137

Exit code 137 means that the container was killed. It alone does not say that memory ran out: a container that does not end within its
stop time gets the same code. Kovo asks Docker which of the two it was. Only when `data.fixBy` is `sandbox_memory` did memory run
out: follow `data.message`. When the message says that Docker was asked to end the container, someone or something stopped it: if
nothing else failed, change nothing and run `kovo lab boot --json` again. When it says that Kovo cannot tell, do that first too, and
look at the memory only if the container is killed again and nobody stopped it. Docker keeps only its newest 256 events, so on a
computer with many health checks it soon forgets.

## Logging out of Linux

On Linux the Kovo VM keeps running when the user logs out, so a long scan goes on. For that, Kovo turns on "lingering" for
the user (`loginctl enable-linger`), and the VM runs as `kovo-vm.scope` under the user's own systemd. `kovo uninstall`
turns lingering off again, but only if Kovo turned it on.

When `data.runtimeNotice` says that Kovo stops if the user logs out, this computer refused that or has no systemd for the
user. Everything else works: relay the sentence, and tell the user to stay logged in while a scan runs (locking the
screen is fine). `~/.kovo/logs/setup.log` has the reason, in the line with `vm=background`. With `linger=denied`, an
administrator can run `loginctl enable-linger <user>` once; the next `kovo setup --json` then moves the running VM, without a
restart.

Some computers allow the use of `/dev/kvm` only to the person who is logged in at the screen. A VM that runs keeps it
after a logout. Starting the VM without such a login (over SSH, for example) is then about 12 times slower and can fail;
the message says so.

## After a restart

After a restart, Kovo's sandbox engine, server and the app's lab are stopped even though earlier steps are done.
`kovo status --json` checks that they actually answer. If Kovo does not, `data.live.kind` is `down`. If Kovo answers
but the lab app does not, `data.live.kind` is `lab_down`. If the app runs, but something that Kovo runs beside it in the
lab is off (its network gate, a stand-in for another service, or the lab's Supabase), it is `lab_part_off`, and
`data.live.off` names what is off. A scan would then test a broken app. Setup starts those parts, and the app keeps running.
In all three cases `next.command` is `kovo setup --json`. Run it:
setup starts the engine and Kovo again and restarts the recorded lab, checking that the app answers from Kovo's
network before it reports ready. The restart runs in the background, so you may get "work in progress" answers first.
If the lab cannot be restored, setup returns `lab_boot_failed`: run `kovo lab boot --json`. `kovo up` also starts
Kovo's managed engine by itself.

Docker can start the apps in the labs of other apps again, without their network gate and their stand-ins. `kovo setup` and
`kovo up` bring such labs back as a whole, one after the other in the background, the lab of setup's own app first. Until then
`kovo status --json` has a warning with the code `lab_part_off` for each, and `kovo doctor` a row, with the command that starts
it. A lab of another app of which nothing runs stays off until `kovo lab boot --json` in its app folder, unless `kovo down` or an
update stopped it, or its start was cut off: those come back too. A lab that Kovo may not start, or that could not be restored, is stopped, and its data stays. When there is not enough memory
for all of them, the rest stay off. A warning with the code `lab_stays_off` names each lab and its command.
The warning also says when Kovo may not read a file about the lab: `sudo kovo` leaves such files, so never run `kovo` with `sudo`.
That keeps only this lab off. Relay which file it is and whose, and run `kovo setup --json` once the user has given it back. For the app
that setup tests, `data.live.kind` is `lab_unreadable` then.
One that still waits for its turn has a warning with the code `lab_waits`. Kovo has not started it yet. If Docker has started its app
already, the app runs without what Kovo runs beside it until that turn, and the warning says so. It also says when Kovo cannot use a lab
although its containers run, for example because its last start was cut off. You need not wait for the turn:
`kovo lab boot` starts it at once, and after `kovo lab stop` or `kovo lab down` it stays off. If you boot another lab in its folder
or around it meanwhile, it stays off, and Kovo says so once.

A lab that was stopped with `kovo lab stop` stays stopped, also after a restart or an update: `data.live.kind` is then
`lab_stopped`. It starts with `kovo lab boot --json`, or when the user says yes to `kovo setup` in a terminal.

When `data.live.kind` is `lab_led_elsewhere`, the path of the app leads to another folder than when its lab was last started,
for example through a link that was made since. No command starts that lab, because its data and results belong to the
other app. `message` names both places. Ask the user whether to put the folder back or to test the other folder; the commands
in `remediation` do the rest. With the folder back at its old path the lab goes on with its data; under another path it
starts empty.

`lab_folder_unclear` is about a lab that an older Kovo started without writing down where its folder was. After an update from the
first release candidate of 0.0.7, each lab asks this once, also when nothing about its folder changed. A lab that runs is left running and asks
at its next start. Until then Kovo does not start it: not with setup, not with `kovo up`, not after a restart. This is no failure.
`kovo status` and `kovo setup` answer `needs_human` with the question when they wait for the user's yes; about a lab that may run on, they
put it in `warnings`. Kovo cannot see that a folder was put back, so it asks after that too: then only the user's yes is missing.
`message` names each link on the path of the app, then the place it leads to now. Show the user both, and ask whether that is the
app the lab was started with; never answer for them. `kovo lab boot` asks the same with `needs_human`. Only if they say yes, run the
`kovo lab boot … --same-app --json` command it gives. The lab then goes on with its data and its test accounts, and from then on it
comes back by itself like any other. If they say no, the folder has to be put back first.

Kovo asks in the same way when the last start of the lab used another folder, and the path of the app leads to its own folder
again. `message` names both. Ask the user whether the lab belongs to the app that is there now. If they say yes, the same command
starts it with the data in its volumes; tell them that the other app may have changed that data.

The warning `other_folder` of `kovo lab boot` means that the folder at the app's path was moved there, cloned again or made anew
since the last start. The lab goes on with the data it had. If the user wants it empty, run `kovo lab down --json`, which
deletes the lab's data, and then `kovo lab boot --json`; ask them first.

## An account signed in, but the checked page answered 403

`kovo persona test` with `data.check.outcome` `page_refused` means the sign-in worked and the page named in `message`
refused this account, most likely because of its role. Keep the account and its secret. Test again with `--verify-path`
set to a page that role may open, such as its own profile page. `rejected` means the app refused the credentials.

## Sign-in does not work at the app's 127.0.0.1 address

The address a boot gives after "Open it on this computer at" (such as `http://127.0.0.1:3000`) shows the app, but signing
in through the lab's own sign-in provider gets nowhere there: that provider has a name only inside the lab, which a
browser on this computer cannot look up. Nothing is wrong with the lab file. Kovo's own browsers run inside the lab and
sign in normally, so check a test account with `kovo persona test <handle> --json`.

## The app says it needs HTTPS, or a sign-in in the browser does nothing

Signs of it: `crypto.subtle` is undefined, a library such as `auth0-react` says that it must run on a secure origin, or the browser drops a
cookie whose name starts with `__Secure-` or `__Host-`. Set `"secureAddress": true` in `.kovo/lab.json` and boot again (`kovo guide
lab-file`, "When the app needs a secure address"). If the page then goes to an `https://` address where nothing answers, turn off the app's
own redirect to HTTPS.

## With `secureAddress`, one of the app's servers cannot reach another

The log says "connection refused", or the server gets an answer of its own. `curl` and PHP's curl extension look for every `.localhost` name
in their own container. Give that setting the plain service name, such as `http://api:3001`; `extra_hosts` does not help. When the app has
one setting for the browser and the server, take `secureAddress` out again. `kovo lab boot` (warning `secure_name_between_containers`),
`kovo persona test` and `kovo lab logs` name the address to write when a log has such a name beside an error.

## A command of a report does not reach the app

Outside the lab, no lab address leads to the app, with or without `secureAddress`. Run the commands that repeat a finding on the computer
that runs the lab, and publish the port that the report names (such as `"127.0.0.1:24817:3000"` under `ports`) first, then boot again. The
command leads there with `--connect-to`, so the app sees its own name and port. When something else has that port, take another one in the
lab file and in the command.

## A service needs longer than the start waits

A start waits about 5 minutes for the health checks. When a service is still starting then and none has failed, the answer is
`lab_boot_failed` with `data.fixBy` `kovo`. Its `message` names the service and says how long Kovo waited. The lab file is not
wrong, and the containers go on running: run `kovo lab boot --json` again, which goes on with them. Repeat it while `message`
says the same, and look at `kovo lab logs <service> --json` if the log of that service no longer moves.

A seed that has finished runs again at each boot. The label `sh.kovo.one-shot: 'once'` prevents that (`kovo guide lab-file`,
"Seed test data with a one-shot service").

## An image build prints nothing new

While an image builds, the progress says how long the build has printed nothing (`no new build output for 14 min`). Some
steps are quiet for a while, such as compiling. The line also says what the build's downloads do: data still arrives, no
download is open (the step is computing), or open connections have received nothing for some minutes. Only in that last
case has the download stopped: run `kovo lab down --json`, then `kovo lab boot --json` again. The build cache is kept, so the retry resumes: finished build steps are not repeated, and
only the step that was running starts over. To build from scratch instead, run `kovo lab down --purge --json` first (it
also deletes the keys of a Clerk app Kovo created for the lab).

## An image build cannot reach a host

The first build of a lab learns its hosts; later builds are locked to `buildHosts` in `.kovo/lab.json`. When a boot fails
with `data.fixBy` `build_hosts`, set `buildHosts` to the exact value in `message` and boot again. If the first build
failed halfway, or many hosts changed, fix the build error and run `kovo lab boot --learn-build-hosts --json` once
instead. A host that stays blocked even then has a private address, or is a vendor host the lab fakes.

## OpenRouter key and credit

- A key without credit: Kovo keeps the key (no new sign-in) and setup goes on to the app and the lab; only a scan needs
  credit. Every envelope then carries a `model_credit_low` warning, and `data.modelCredit` holds `cause`, `amountUsd`
  and the `url` that fixes it. Tell the user the warning text. The next `kovo setup --json`, `kovo status --json` or
  `kovo scan` checks again and clears the warning once the key can pay; `kovo scan` stops with the same message until
  then.
- `data.modelKey.kind` in every answer of `kovo setup --json` and `kovo status --json` says where the key stands:
  `missing`; `waiting` (a sign-in link is open); `received` (the provider accepted it, and Kovo saves it as soon as it
  runs); `saved`; `skipped` (the user adds it later); `earlier_install` (Kovo's server can have one from before
  this setup, which setup looks for once Kovo runs); `refused` (the last key did not get into Kovo: `data.message` says why, and
  `data.modelKey.stage` where); `unknown` (setup's own state cannot be read).
- A key that Kovo's server has lost (after a power cut) or that the provider refused: `kovo status --json` says so with
  `data.next.step` `model_key`, `kovo doctor` has a row for it, and `kovo setup --json` asks for a new one by itself. While
  another model still works, setup stays complete and a `model_key_lost` warning names the key and what to run.
- The user repaired a refused key at its provider: run `kovo setup --json`. It tests the saved key once before it asks for
  another one, and goes on when the key works. When the test gets no answer, or no money is left, it asks for nothing and a
  `model_key_not_checked` warning says why; run it again later. Giving Kovo the same key again works, too.
- A key can come at any time, also before Kovo runs, around a Windows restart, or while another setup is at work. Until
  Kovo has saved it, it waits in a file in `~/.kovo` that only the user can read (encrypted on Windows), then that file
  is deleted. A newer key replaces it; "later", a reset and an uninstall delete it.
- Kovo looks for a key that is there already, in this order: `OPENROUTER_API_KEY` in its own environment (on Windows also
  in the user's environment variables), the key Kovo's server has already, then the one OpenCode saved. It never reads a
  `.env` file for this, and it shows at most the last four characters of a key. The variable was set after your agent
  started: on macOS and Linux Kovo does not see it until the agent is restarted from a new shell.
  A key that setup did not put into the server itself counts only in a first setup, until the user says anything about a key.
- A key that another tool saved is used only after `kovo setup --json --found-key yes`. `kovo setup --json --found-key no`
  signs in for another key instead, also after Kovo has saved the one it found. When OpenRouter refuses a found key,
  `data.message` says which one it was, and setup goes on to the next key or the sign-in. A yes is only about the key of the last
  question: ask the user again when setup asks about another one.
- After Kovo has saved a key, `kovo setup --json --model-key` takes a new one from the environment. It never takes the saved one again.
- A user who already has a key can pipe it in themselves: `kovo setup --json --key-stdin` reads it from stdin (never
  put it on argv or in the chat).
- The user wants to add the key later: run `kovo setup --json --skip-model-key`. `kovo status --json` then shows
  `model_key` as `skipped` with the command that finishes it (`kovo setup --json --model-key`). The user can also add
  the key in the dashboard.

## Another provider than OpenRouter

Kovo also works with DeepInfra, Fireworks, Together and Parasail.
`kovo setup --json --model-provider deepinfra` (or `fireworks`, `together`, `parasail`) asks for the key of that provider. There is no browser
sign-in: the user makes a key on the provider's page and types it into `kovo setup --model-provider <name> --key-prompt` in their
own terminal, or pipes it in with `--key-stdin`. Only the key is needed; Kovo knows the address, the model's name and the price.
Never ask for the key in the chat. The dashboard can add one too: Settings, Models, "Add model profile", then the provider's name.

- After setup is complete, the same command changes the provider. Until the new key is saved, Kovo goes on with the old one. Then
  only the new one is used; the others stay in Kovo with their keys, switched off. Going back
  (`kovo setup --json --model-provider openrouter`) needs no new key.
- A new key for the same provider, also after `kovo setup --reset`, takes the place of the one before: the model with the old key is
  switched off, and the answer says so. Models the user added stay on.
- A key that is there already: with `--model-provider`, Kovo uses the one in `DEEPINFRA_API_KEY` (or `DEEPINFRA_TOKEN`),
  `FIREWORKS_API_KEY`, `TOGETHER_API_KEY` or `PARASAIL_API_KEY` without a question. Without it, Kovo first looks for an OpenRouter key;
  when only one of these four providers has a key, it asks whether to use it (`--found-key yes` or `no`). When two have one, it asks
  nothing: ask the user which provider they want.
- Kovo cannot read the balance of an account there, so setup gives no warning about credit. When the money is gone, the answer of the
  scan starts with what the provider said.
- Nobody has tested these four with a real account yet; setup and the dashboard say so. If something does not work, ask the user to
  report it at https://github.com/kovo-sh/kovo/issues.
- Keys are made at https://deepinfra.com/dash/api_keys, https://app.fireworks.ai/settings/users/api-keys,
  https://api.together.ai/settings/api-keys and https://platform.parasail.io/api-keys.
- Fireworks and Together can keep the model on computers in the United States: `--model-region us` beside `--model-provider`, or
  alone when that provider is in use already (`--model-region any` takes it back). In the dashboard it is "United States" under "Where
  the model runs". It costs more, and the same key works for it. DeepInfra and Parasail have no such choice.
- Together takes a first payment of at least 15 dollars; before that no call works. An organization there that is not new may
  store prompts: its admin can switch "Prompt storage" off in the organization's settings.
- Parasail: only an owner of the organization there can make a key. "Inference-only" is enough for Kovo and the better choice; a
  "Read-only" key cannot run models. Tell the user before they add a card: a new account pays in advance, so adding a card charges
  25 dollars at once, and when 5 dollars are left Parasail charges the card again by itself, up to 25.
- "Parasail does not run models for this key": the organization has no payment method yet, or the key is "Read-only".
- "The key was saved, but the account has no credit": add money at the provider, then press "Test" on the model. Fireworks says
  the same of an account it suspended, for example at its monthly spending limit.
- "This DeepInfra key may not run models": the key lacks the `inference` scope. Change its scopes at DeepInfra or make a new key.
- "has no model with this ID": check the model ID of the profile, and at the provider whether the account may use that model.
  It says nothing about the key: Fireworks looks up the model before the key.
- "does not let your account use this model" (Together): the user looks in their account there for a limit or a missing card.

## The dashboard in a remote (SSH) session

In a remote session (`data.remote` is `true`), setup opens no browser and spends no sign-in link: the dashboard runs
on the server, and one-time links expire in minutes. `data.signInUrl` is `null` and `data.forwardCommand` holds the
exact port-forward command (for example `ssh -N -L 8000:127.0.0.1:8000 -p 2222 dev@10.0.0.5`). At the end of a scan, or
when the user asks for the dashboard, relay these steps in full, in this order:

1. On your own computer (not this server), in a new terminal, run `data.forwardCommand` and leave it running. If that
   address is not the one you use to SSH in (NAT, jump host, an `~/.ssh/config` alias), use your usual SSH host
   instead. If local port 8000 is busy, free it: sign-in only works on the same local port.
2. Then tell me, and I will get a fresh one-time sign-in link.
3. Open that link in your own browser.

Editors with remote support (VS Code Remote-SSH, Cursor, JetBrains Gateway) forward the port automatically; then skip
step 1. Only after the user says the forward runs, run `kovo login --run <run-id> --json` (before the first scan
`kovo login --json`) and relay its link: the one in the scan's answer may be used or too old by then. Never bind the
dashboard beyond `127.0.0.1` and never suggest a third-party tunnel service.

## Scan results on disk

When a scan of the lab app finishes, Kovo writes readable results into the repo, in `.kovo/runs/<run-id>/`
(gitignored): `report.md` (summary and one section per finding: severity, route, proof, how to reproduce; the findings
Kovo saw live and judged, but did not prove, have a part of their own), `findings.json` (`level` tells the two apart),
`findings.sarif` (SARIF 2.1.0) and `run.json` (status, budget, spend, proof attempts it could not finish). Secrets are
redacted, and the source lines of a finding are named, not quoted; the full evidence stays in the dashboard. To
(re)write any run, use `kovo runs export <run-id> --json` (its `data.export.report` is the path); add `--repo <path>` when `data.export.kind` is `skipped` and the user names the repo.

## Uninstall details

On Linux, the managed sandbox that `kovo uninstall --purge --json` removes is the Kovo VM and its disk. An existing Docker
installation is kept. Without `--purge`, the next install reuses the old sandbox and its data.

On macOS, `--purge` deletes a Colima VM named `kovo` only when Kovo is known to have made it. Any other one stays, and `message`
names its files and the command that deletes it: ask the user whose VM it is, and never run that command yourself.

Without `--purge`, `message` says where Kovo's data still is, and `data.kept` lists the same. When Kovo ran in a Docker the user
already had, its accounts and scans are in volumes of that Docker, and so is the data of the labs. Deleting `~/.kovo` does not
delete them. If the user wants that data gone, run `kovo uninstall --purge --json` while Kovo is still installed. Afterwards,
install Kovo again and run it then, or give the user the exact `docker` commands from `message`, which name only what is Kovo's. When
Docker did not answer, `message` names the volumes to look for instead.

When Kovo ran in a Docker the user already had, `--purge` removes Kovo's containers, volumes, networks and images from it,
and then checks that Docker lists none of them any more. If something is left, or Docker does not answer, the answer is an
`error` that names it: relay `message` and `remediation[]`, and read what a command deletes before the user agrees to it.
Images that the labs used but the user may have pulled themselves are kept, and `message` names them with their size.
To check whether an older uninstall left Kovo's data in the user's own Docker, run
`docker volume ls --filter name=kovo_kovo_data`: if it lists that volume, install Kovo again and run
`kovo uninstall --purge --json`, which finds and deletes it.

If the one-time sandbox script installed system packages, `--purge` keeps them and `message` names the command that
removes each one. That is optional and not a leftover problem: relay it, and never run it yourself. `needs_human` comes
back only when the script also changed system settings. `remediation[]` names those files and has the line that removes them, and
`data.adminLine` says who runs it, by the same rules as "The one-time sandbox script (Linux)" above: with `agent_after_yes` say that
a system box will ask for an administrator's password and names only a script (`.kovo-uninstall-root.sh`), and start the line only
after a yes; with `user_in_terminal`, or when it does not finish, the user runs it. Its last line is "Kovo: done. The system
changes of Kovo setup are removed, and so is this script." After that the file is gone, so a second run only says that it
cannot open it.

Uninstall takes the Kovo PATH block out of the shell files. A shell file that the installer had to create (such as
`~/.profile`) is deleted too, if nothing else is in it.
