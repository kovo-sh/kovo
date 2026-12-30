---
id: setup
title: Everyday use
subtitle: Stop and start Kovo, test another app, update it, and remove it.
prevLabel: Connect your app
prevHref: ./setup-your-app.html
nextLabel: When something goes wrong
nextHref: ./setup-help.html
---

You can ask your agent for everything on this page, or type the command yourself.

## What to say, and what to type {#commands}

| What you want                 | Tell your agent                    | Command                                 |
| ----------------------------- | ---------------------------------- | --------------------------------------- |
| See whether Kovo runs         | "Is Kovo running?"                 | `kovo status`                           |
| Stop Kovo and free its memory | "Stop Kovo."                       | `kovo down`                             |
| Start Kovo again              | "Start Kovo."                      | `kovo setup`                            |
| Scan again                    | "Scan my app with Kovo."           | `kovo scan --persona ada --persona bob` |
| See earlier scans             | "Show my Kovo scans."              | `kovo runs list`                        |
| Open the dashboard            | "Give me a dashboard link."        | `kovo login`                            |
| Start the lab with new code   | "Boot the lab again."              | `kovo lab boot`                         |
| Stop only the lab             | "Stop the lab, but keep its data." | `kovo lab stop`                         |
| Empty the lab                 | "Delete the lab's data."           | `kovo lab down`                         |
| Find out what is wrong        | "Run the Kovo doctor."             | `kovo doctor`                           |

Type the `kovo lab` and `kovo scan` commands in the folder of your app. `ada` and `bob` stand for your own test accounts:
`kovo persona list` shows their names.

## Stop and start {#stop}

`kovo down` stops Kovo and every running lab. All data stays. Do it when no scan is running.

If Kovo has a sandbox of its own, that stops too, and its memory is free again. It keeps running only if something that is not Kovo's
runs in it.

`kovo setup` starts everything again. It does not ask the old questions a second time.

A lab that you stopped with `kovo lab stop` stays off until you start it with `kovo lab boot`.

## After a restart of the computer {#restart}

After a restart, Kovo and the lab may be off. Nothing is lost. Run `kovo setup`, or tell your agent "continue the Kovo setup".

## More than one app {#apps}

To test another app, open a terminal in its folder and run:

```sh
kovo setup --app-current
```

You can also name the folder from anywhere:

```sh
kovo setup --app-folder ~/other-app
```

The lab of the first app stops, and its data stays. To go back, choose the first app in the same way. The sandbox and the key for the AI
model are used for all apps.

You cannot change the app while a scan is running.

## Update {#update}

Run the installer again, and then the setup. Your settings and data stay.

macOS or Linux:

```sh
curl -fsSL https://kovo.sh/install.sh | sh -s -- --no-setup
kovo setup
```

Windows (PowerShell):

```powershell
$env:KOVO_INSTALL_NO_SETUP='1'; irm https://kovo.sh/install.ps1 | iex
kovo setup
```

If you installed Kovo with `npx`, this one line does both. In PowerShell, type `npx.cmd`.

```sh
npx @kovo-sh/cli@latest setup
```

`kovo upgrade` alone does not bring a newer Kovo, but it tells you the right command for your install.

## Remove Kovo {#uninstall}

To remove Kovo and keep your data for a later install:

```sh
kovo uninstall
```

To remove Kovo with its sandbox, all labs and all scan data:

```sh
kovo uninstall --purge
```

You cannot undo this. The reports in the `.kovo` folder of your app stay, but the evidence in the dashboard is gone.

Both commands tell you what is still on the computer. These things stay, because only you can decide about them:

- the `.kovo` folder in each app that you tested, with its reports and test keys
- on Windows, WSL
- on Linux, packages that the admin command installed

On Linux, `--purge` may give you one more admin command. It removes the system settings that Kovo's setup added.
