---
id: setup
title: When something goes wrong
subtitle: The problems you are most likely to meet, and what to do.
prevLabel: Everyday use
prevHref: ./setup-everyday.html
nextLabel: Overview
nextHref: ./
---

Two commands help with almost every problem. `kovo status` says what to do next. `kovo doctor` checks each part of Kovo and says how to
repair it.

Your agent can read the longer version of this page with `kovo guide troubleshooting`.

## 1. The terminal does not know `kovo` {#not-found}

**What you see:** "command not found", or in PowerShell that `kovo` is not recognized.

**Why:** a terminal that was open before the install does not know the new command yet.

**What to do:** open a new terminal. Or use the full path. On macOS and Linux:

```sh
~/.kovo/bin/kovo status
```

In PowerShell:

```powershell
& "$HOME\.kovo\bin\kovo.cmd" status
```

## 2. Kovo or the lab is off after a restart {#after-restart}

**What you see:** the dashboard does not open, or `kovo status` says “Kovo is not running” or “The lab app is not running”.

**Why:** the restart stopped the sandbox. Your data is still there.

**What to do:** run `kovo setup`. It starts Kovo and the lab again.

## 3. The app does not start in the lab {#lab-failed}

**What you see:** your agent says that the lab boot failed.

**Why:** the file that starts the app may not be right yet. For example, a setting is missing, the port is wrong, or a
database migration failed.

**What to do:** let your agent go on. It corrects the file and tries again. If it gets stuck, ask it to read the log of the app:

```sh
kovo lab logs
```

A service that needs a long time to start can also stop the first try. Then run `kovo lab boot` again: it goes on where it was.

## 4. A build seems to be stuck {#slow-build}

**What you see:** the progress says “no new build output” and counts the minutes.

**Why:** some steps are quiet for a long time. A first build can take over 30 minutes.

**What to do:** wait as long as the message says that data still arrives or that the step is computing. If it says that the open
connections have received nothing for some minutes, the download has stopped. Then run these two commands. Finished steps are not
repeated, but the lab's data is deleted.

```sh
kovo lab down
kovo lab boot
```

## 5. The sign-in link for the AI model does not work {#sign-in-link}

**What you see:** “That sign-in link has ended.”

**Why:** the link works for 15 minutes.

**What to do:** ask your agent for a new link, or run `kovo setup`.

If Kovo runs on another computer that you reach over ssh, no link can work. Create a key at
[openrouter.ai/settings/keys](https://openrouter.ai/settings/keys) and type it into this command, in your own terminal:

```sh
kovo setup --key-prompt
```

## 6. There is not enough credit at OpenRouter {#credit}

**What you see:** “Your OpenRouter key is saved, but” and then your balance, or that the scan stopped because the credit ran out.

**Why:** you pay OpenRouter for the AI model. Kovo needs at least $0.50 there to start a scan.

**What to do:** add credit at [openrouter.ai/settings/credits](https://openrouter.ai/settings/credits). Kovo notices it at the next
check. If you have less credit than the scan may spend, you can also set a lower limit. This one is $5:

```sh
kovo scan --persona ada --persona bob --budget-usd 5
```

## 7. Windows setup does not go on {#windows}

**What you see:** “The Windows permission prompt was declined or timed out”.

**Why:** Windows closes the permission dialog after about 2 minutes, and that counts as a No.

**What to do:** run `kovo setup` again and click Yes within 2 minutes.

**What you see:** “Windows is installing updates first”.

**What to do:** wait. This can take 20 minutes or more, and nothing is stuck.

**What you see:** “Virtualization is turned off in your PC firmware”.

**What to do:** restart the computer and open its BIOS or UEFI settings. Turn on Intel VT-x or AMD-V (SVM), and run `kovo setup` again.

## 8. Linux needs an administrator {#linux-admin}

**What you see:** Kovo asks you to run a script named `enable-sandbox.sh`.

**Why:** your user cannot use KVM, so Kovo installs Docker for your user. For this, some system settings or packages are missing.

**What to do:** read the list of changes that comes with it. Then run the line that Kovo shows, in your own terminal. If you are not an
administrator of the computer, give the line to somebody who is. The script is finished when it says “Kovo: done.” Then run
`kovo setup`.

It is safe to run the script a second time.

## 9. A test account cannot sign in {#test-account}

**What you see:** your agent says that the test of an account failed.

**Why:** the app refused the password, or it allows only a few sign-ins at a time.

**What to do:** let your agent read the message and correct the account. If the app limits sign-ins, the account is fine: wait, then test
again. This is the command, for an account named `ada`:

```sh
kovo persona test ada
```

You may also try to sign in yourself, at the `127.0.0.1` address of the lab app. If the app uses a sign-in provider such as Google, this
does not work there, and nothing is wrong. Kovo signs in from inside the lab, where it does work.

## 10. Your own Docker is too old {#old-docker}

**What you see:** “This Docker has Docker Compose” and a version, and that Kovo needs a newer one. The same can come for buildx.

**Why:** Kovo uses the Docker that you already had. It needs Docker Engine 26.0, Docker Compose {{NEEDS_COMPOSE}} and buildx
{{NEEDS_BUILDX}}, or newer. With Docker Compose {{BAKING_COMPOSE}} or newer, buildx must be {{NEEDS_BUILDX_TO_BAKE}} or newer.

**What to do:** update Docker. On Linux with KVM, you can let Kovo use its own virtual machine instead:

```sh
kovo setup --runtime vm
```

## Report a problem {#report}

If nothing here helps, open an issue at [github.com/kovo-sh/kovo/issues](https://github.com/kovo-sh/kovo/issues). Issues are public.

Write down:

- what you did, what you expected, and what happened
- your system, for example "Windows 11"
- the version, from `kovo --version`
- the text that `kovo doctor` prints

The file `.kovo/logs/setup.log` in your home folder shows how long each setup step took and why one failed. Add the lines that matter.

Read everything before you send it. Names of folders and apps can be in it.

**Never send these:**

- a key, a password, or a link that signs you in
- the file `.kovo/.env` of your app
- a report or a finding, because it describes a weakness of your app

If you found a security problem in Kovo itself, do not open an issue. Report it privately, as
[Kovo's security policy](https://github.com/kovo-sh/kovo/security/policy) says.
