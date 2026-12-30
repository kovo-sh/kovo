---
id: setup
title: What Kovo puts on your computer
subtitle: Where Kovo and your app run, where the data is, and what Kovo leaves alone.
prevLabel: Install Kovo
prevHref: ./setup.html
nextLabel: Connect your app
nextHref: ./setup-your-app.html
---

Kovo never runs your app directly on your computer. It runs the app, and itself, in a sandbox: a closed area with its own small
Linux system or its own containers.

## The sandbox on each system {#sandbox}

| Your system       | What Kovo uses                                                                                                       |
| ----------------- | -------------------------------------------------------------------------------------------------------------------- |
| Windows           | Its own small Linux system inside WSL 2, named `kovo`. It is hidden, and it does not touch your other Linux systems. |
| Mac               | Its own small virtual machine.                                                                                       |
| Linux with KVM    | Its own small virtual machine.                                                                                       |
| Linux without KVM | Docker: the one you already have, or else one that Kovo installs for your user only.                                 |

The sandbox uses memory while it runs. To get the memory back, run `kovo down`.

### What KVM is {#kvm}

KVM is the part of Linux that lets a virtual machine run at almost full speed. Kovo can use it when your computer has `/dev/kvm` and
your user may open it.

You do not have to set it up. Without KVM, Kovo uses Docker and tells you why.

### If you already have Docker {#docker}

On Windows and Mac, Kovo looks for a running Docker, such as Docker Desktop or OrbStack, at the first setup. If it finds one, it uses
that Docker and makes no sandbox of its own.

On Linux with KVM, Kovo uses its own virtual machine, also when you have Docker. To use your Docker instead:

```sh
kovo setup --runtime native
```

To go back to the virtual machine:

```sh
kovo setup --runtime vm
```

Kovo stays in the Docker it was set up in, even if you start another one later.

### Over ssh {#ssh}

Kovo also works on a computer that you reach over ssh. Three things are different:

- **The key for the AI model.** The link from OpenRouter cannot get back to the other computer. Create a key at
  [openrouter.ai/settings/keys](https://openrouter.ai/settings/keys). Then run `kovo setup --key-prompt` in your own ssh terminal and
  type the key there. The terminal does not show it.
- **The sandbox.** A user who logs in only over ssh often cannot use KVM. Kovo then uses Docker.
- **The dashboard.** It runs on the other computer. Ask your agent for the command that connects it to your browser.

### Inside WSL {#wsl}

If your app is inside a Linux system in WSL, such as Ubuntu, install Kovo in that system, not in Windows. Use the Linux steps there.

Keep the app in that system's own folders, such as `~/my-app`. Folders under `/mnt/c` are on the Windows drive, and Linux reads them
slowly.

While Kovo is on, that Linux system keeps running, also when you close its windows. `kovo down` ends this.

## Where things are {#places}

| Place                               | What is there                                                                                                                                     |
| ----------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| `.kovo` in your home folder         | The `kovo` command, settings, logs, and apps that Kovo cloned from GitHub. On Windows and Linux, Kovo's own sandbox with your scans is there too. |
| `.colima` in your home folder (Mac) | The files of Kovo's own virtual machine, with your scans.                                                                                         |
| Your own Docker, if Kovo uses it    | Kovo's containers, and volumes with your scans and the data of the labs.                                                                          |
| `.kovo` in the folder of your app   | The files that start the app in its lab, its test keys, and the reports of your scans.                                                            |

On Windows, your home folder is `C:\Users\<your name>`.

Kovo also makes a few small changes elsewhere:

- It adds itself to your PATH, so that new terminals know `kovo`. On macOS and Linux, this is a marked block in your shell files.
- On Windows, it turns on WSL if it was off. During setup, it adds a task that goes on with the setup after a restart, and removes it
  at the end.
- On Linux, its virtual machine keeps running after you log out, so that a long scan can finish.
- On Linux without KVM, setup may need an admin command that adds packages or system settings. Kovo lists them before you run it.

## What leaves your computer {#network}

- During a scan, the AI model reads parts of your code and answers of your app. They go to OpenRouter, with your key.
- Kovo signs in to your test accounts itself. The model gets placeholders in place of passwords, cookies and tokens.
- In a Git repository, the model cannot read files that Git ignores. It also cannot read the test keys in `.kovo/.env`.
- Kovo downloads its own programs and the images that your app needs.
- `kovo status` and `kovo doctor` can ask GitHub whether a newer Kovo is out.

Some apps need more, for example those that sign in with Clerk. [Connect your app](./setup-your-app.html#network) explains what your
app can reach.

## What Kovo never touches {#never}

- **Your real database and services.** The lab cannot reach your computer, so it cannot reach a database that runs there either.
- **Your code.** Kovo puts its own files only into the `.kovo` folder of your app. Your agent changes your code when you ask it to fix
  something.
- **Your own Docker containers.** Kovo removes only what it made itself.
- **Your administrator password.** Kovo never uses `sudo` itself. Never type that password into a chat.
