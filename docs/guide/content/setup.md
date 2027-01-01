---
id: setup
title: Install Kovo
subtitle: Paste one line into your coding agent, or install by hand.
prevLabel: Overview
prevHref: ./
nextLabel: Usage
nextHref: ./usage.html
---

Open your coding agent in the folder of your app and paste this line:

```text
Install Kovo by following https://kovo.sh/llms-install.md
```

Your agent installs Kovo, starts a private copy of your app and tells you when it is done. You can stop at any time and say "continue the Kovo setup" later.

## What you will be asked {#install-questions}

- **Connect OpenRouter.** Open the link your agent gives you and approve Kovo. The AI model is paid from your credit at [OpenRouter](https://openrouter.ai).
- **Choose the app to test.** The one in this folder, another folder, or a public GitHub repository. Only test apps that you own or may test.
- **Miscellaneous tasks that may be required for setup:**
  - Windows: a permission, and sometimes a restart.
  - Linux: sometimes one `sudo` command.
  - Apps that use services such as Clerk or Stripe: which test version to use.

## Install by hand {#install-hand}

Run this in the folder of your app. You need Node.js {{NEEDS_NODE}} or newer.

This works from Kovo 0.0.7 on. Until that is out, use the installer below.

:::tabs
== macOS / Linux

```sh
npx @kovo-sh/cli setup
```

== Windows (PowerShell)

```powershell
npx.cmd @kovo-sh/cli setup
```
:::

If npx asks whether to install the package, type `y` and press Enter.

**Without Node.js,** run the installer as your normal user:

:::tabs
== macOS / Linux

```sh
{{INSTALL_SH}}
```

== Windows (PowerShell)

```powershell
{{INSTALL_PS1}}
```
:::

Then open a new terminal in the folder of your app and run `kovo setup`. If it stops, run it again: it goes on where it was.

Setup needs a file that says how to start your app. A coding agent writes it for you. To write it yourself:

1. Read `kovo guide lab-file` and write the file.
2. Run `kovo lab boot` and wait until it says that the lab is healthy.
3. Run `kovo setup` once more.

## System requirements {#requirements}

| What            | What Kovo needs                                                                                         |
| --------------- | ------------------------------------------------------------------------------------------------------- |
| System          | Windows 11 or Windows 10 22H2 (build {{NEEDS_WINDOWS_BUILD}}), macOS {{NEEDS_MACOS}} or newer, or Linux |
| Processor       | 64-bit, x86 or ARM                                                                                      |
| Memory          | {{NEEDS_MEMORY_GB}} GB or more                                                                          |
| Free disk space | About {{NEEDS_DISK_GB}} GB                                                                              |

You do not need Docker: Kovo brings what is missing. On macOS 11 or 12, Kovo works only with a Docker that you already have.

If your computer reaches the internet only through a proxy, setup can stop. Some parts of Kovo do not use one yet.

## Special cases {#special}

### Over ssh {#ssh}

- **OpenRouter:** the link cannot get back to the other computer. Create a key at [openrouter.ai/settings/keys](https://openrouter.ai/settings/keys) and type it into `kovo setup --key-prompt` in your own terminal.
- **Dashboard:** ask your agent for the command that connects it to your browser.
- **Windows on the other computer:** keep the ssh session open. Kovo stops a few minutes after it ends.

### Inside WSL {#wsl}

If your app is in a Linux system in WSL, such as Ubuntu, install Kovo there, with the Linux steps. Keep the app in that system's own folders, such as `~/my-app`, because `/mnt/c` is slow.

### With your own Docker {#docker}

On Windows and Mac, Kovo uses a Docker that is already running at the first setup, such as Docker Desktop. On Linux with KVM, Kovo uses its own virtual machine. To use your Docker there, run `kovo setup --runtime native`; `kovo setup --runtime vm` goes back.

## If setup stops {#if-setup-stops}

Run `kovo status`: it says what to do next.

:::details Your coding agent declines
Some AI models decline security tools, also for your own app. Choose another model in your agent and paste the line again, or [install by hand](#install-hand): `kovo setup` leads through the rest without an agent.

What we tried on 30 December 2026:

| Agent       | Model                         | Result                      |
| ----------- | ----------------------------- | --------------------------- |
| Claude Code | Opus 5.5 (default), Haiku 5.5 | Setup and first scan worked |
| Codex       | GPT-6 Luna                    | Setup and first scan worked |
| Codex       | GPT-6.2 Sol (default)         | Declined both times         |
:::

:::details The terminal does not know `kovo`
Open a new terminal.
:::

:::details You have no OpenRouter account yet
Run `kovo setup --skip-model-key`. Everything works except scans, and you can connect OpenRouter later.
:::

:::details The OpenRouter link has ended
It works for 15 minutes. Ask your agent for a new one, or run `kovo setup`.
:::

:::details Windows: the permission was declined or timed out
Run `kovo setup` again and click Yes within about 2 minutes.
:::

:::details Windows: virtualization is turned off
Turn on Intel VT-x or AMD-V in the BIOS or UEFI settings, then run `kovo setup` again.
:::

:::details Linux: Kovo asks for an administrator
Read the list of changes, then run the line that Kovo shows. When the script says “Kovo: done.”, run `kovo setup`.
:::

:::details Your own Docker is too old
Kovo needs Docker Engine 26.0, Docker Compose {{NEEDS_COMPOSE}} and buildx {{NEEDS_BUILDX}}, or newer. Update Docker.
:::
