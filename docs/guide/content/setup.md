---
id: setup
title: Install Kovo
subtitle: What you need, what you do, and how you know that it worked.
prevLabel: Overview
prevHref: ./
nextLabel: What Kovo puts on your computer
nextHref: ./setup-your-computer.html
---

<div class="admonition warn">These pages are for Kovo 0.0.7, which is not out yet. Until then, the install commands here bring its newest test version from GitHub. With Kovo 0.0.6, the steps are different.</div>

Kovo looks for security problems in a web app that you own. It runs on your computer and tests a private copy of the app.
Your coding agent does most of the setup, and you answer a few questions.

Only test apps that you own or have permission to test. Only let Kovo start apps whose code you trust.

## What you need {#needs}

| What            | What Kovo needs                                                                                                          |
| --------------- | ------------------------------------------------------------------------------------------------------------------------ |
| System          | Windows 11, or Windows 10 22H2 (build {{NEEDS_WINDOWS_BUILD}}). macOS {{NEEDS_MACOS}} or newer. Linux.                   |
| Processor       | 64-bit, x86 or ARM.                                                                                                      |
| Memory          | {{NEEDS_MEMORY_GB}} GB or more. With less, Kovo warns you and goes on, but your app may run slowly or run out of memory. |
| Free disk space | About {{NEEDS_DISK_GB}} GB for a new install.                                                                            |
| Internet        | For the downloads, and for the AI model during a scan.                                                                   |
| AI model        | An account at [OpenRouter](https://openrouter.ai) with some credit. Setup gives you a link to connect it.                |
| Git             | Only if your app is a Git repository.                                                                                    |

You do not need Node.js or Docker. Kovo brings what is missing.

On macOS 11 or 12, Kovo works only with a Docker that you already have, such as Docker Desktop or OrbStack.

Some parts of Kovo do not use a proxy yet. If your computer reaches the internet only through one, setup can stop.

## Let your coding agent do it {#agent}

This is the way for most people. Open your coding agent in the folder of your app, and paste this line:

```text
Install Kovo by following https://kovo.sh/llms-install.md
```

Your agent runs the installer and the setup. It passes on every question that only you can answer.

You can stop at any time. Kovo remembers how far it got, so you can say "continue the Kovo setup" later, also in a new chat.

## What you will be asked {#questions}

**Windows: a permission, once.** Windows asks for admin permission to turn on WSL, the part of Windows that runs Linux. Click Yes
within about 2 minutes, because the dialog closes by itself. If WSL 2 already works, there is no dialog.

**Windows: maybe a restart.** Save your work first. You can restart now or later. After the restart, a Kovo window opens when you
sign in. It goes on with the setup and says how to get back to your chat.

**Linux: maybe one admin command.** This can happen when your user cannot use [KVM](./setup-your-computer.html#kvm). Your agent first
shows you each change and how to undo it. Then a system box asks for an administrator's password, or you run the command in your own
terminal.

**A link for the AI model.** Open the link, sign in to OpenRouter and approve Kovo. The link works for 15 minutes, and you can always
get a new one. Kovo stores the key by itself. Never paste a key into a chat.

**Which app to test.** If your agent is in a Git repository, it offers that one first. You can also name a folder or the address of a
public GitHub repository.

**Which test version of a service to use.** This comes only if your app needs something that Kovo's own stand-in for a service cannot
do. See [Connect your app](./setup-your-app.html#services).

## Install it by hand {#by-hand}

You can also do it in a terminal. First install the `kovo` command as your normal user, without `sudo`.

macOS or Linux:

```sh
{{INSTALL_SH}}
```

Windows (PowerShell):

```powershell
{{INSTALL_PS1}}
```

Then open a new terminal in the folder of your app and start the setup:

```sh
kovo setup
```

If you already have Node.js {{NEEDS_NODE}} or newer, one line does both. In PowerShell, type `npx.cmd` instead
of `npx`. Run it in the folder of your app. This way works from Kovo 0.0.7 on, which is not out yet.

```sh
npx @kovo-sh/cli setup
```

Setup asks its questions in the terminal. If it stops, run `kovo setup` again: it goes on where it was.

One part is real work by hand: a file that says how to start your app. A coding agent writes it for you. To write it yourself, run
`kovo guide lab-file` to read how, and then `kovo lab boot` to start the app.

## How you know that it worked {#done}

Your agent tells you that Kovo is installed and that your app is running in its lab. The lab is the private copy of your app.

You can also check it yourself:

```sh
kovo status
```

At the end of setup, it says “Kovo setup is complete.”

Next, your agent creates test accounts and starts the first scan. [Connect your app](./setup-your-app.html#accounts) explains both.

## The dashboard {#dashboard}

Kovo has a dashboard in the browser. You do not need it: your agent tells you the results in the chat.

To look at all the evidence, ask your agent for a dashboard link, or run:

```sh
kovo login
```

The link works once and for 5 minutes. The dashboard is at `http://127.0.0.1:8000`, which only your own computer can open.
