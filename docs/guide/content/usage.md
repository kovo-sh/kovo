---
id: usage
title: Use Kovo
subtitle: Scan your app, fix what Kovo finds, and the commands for every day.
prevLabel: Setup
prevHref: ./setup.html
nextLabel: Roadmap
nextHref: ./roadmap.html
---

## Scan your app {#scan-your-app}

### Test accounts {#accounts}

The most serious problems show up only when somebody is signed in. Can one customer read the invoices of another?

Kovo needs at least two accounts to find out. If your app has roles, add one account for each. Your agent creates them in the lab, with made-up passwords. Never use your own account.

To add an account of your app by hand:

```sh
kovo persona add --handle ada --kind login --email ada@example.com --tenant ada --secret-prompt
```

Type the password when Kovo asks. Add `bob` the same way. Then check that both can sign in:

```sh
kovo persona test ada bob
```

### Run a scan {#scan}

Tell your agent "Scan my app with Kovo", or run this in the folder of your app:

```sh
kovo scan --persona ada --persona bob
```

`ada` and `bob` are your test accounts. A scan runs for up to 25 minutes. Checking what it found can take as long again.

| Budget           | The scan spends at most |
| ---------------- | ----------------------- |
| `--budget quick` | {{BUDGET_QUICK}}        |
| none             | {{BUDGET_STANDARD}}     |
| `--budget deep`  | {{BUDGET_DEEP}}         |

The money goes to OpenRouter. When a scan reaches its limit, it pauses and asks you.

### Read the findings {#findings}

Your agent lists the findings in the chat, the most serious first. The full report is in `.kovo/runs`.

- **Verified:** Kovo proved the problem on the running app.
- **Seen live, but not proven:** Kovo saw it and judged that it is a problem. Check first whether your app is meant to work this way.

### Fix and check {#fix}

1. Ask your agent to fix a finding.
2. Start the lab again with the new code: `kovo lab boot`.
3. Ask your agent to verify the fix. Kovo repeats the proof and says whether the problem is still there. To check a limit on sign-ins, it makes a few wrong password guesses on your test accounts, and a strict limit may lock them.

If a finding has no recorded proof, scan again.

## Everyday use {#everyday}

### Commands {#commands}

You can ask your agent for all of this in your own words, or type the command.

| What you want                              | Command                                                             |
| ------------------------------------------ | ------------------------------------------------------------------- |
| See whether Kovo runs, and what to do next | `kovo status`                                                       |
| Stop Kovo and free its memory              | `kovo down`                                                         |
| Start Kovo again, also after a restart     | `kovo setup`                                                        |
| Open the dashboard                         | `kovo login`, then open the link it prints. It works for 5 minutes. |
| See earlier scans                          | `kovo runs list`                                                    |
| List your test accounts                    | `kovo persona list`                                                 |
| Start the lab with new code                | `kovo lab boot`                                                     |
| Stop the lab and keep its data             | `kovo lab stop`                                                     |
| Delete the lab's data                      | `kovo lab down`                                                     |
| Find out what is wrong                     | `kovo doctor`                                                       |

The link that your agent gives you at the end of a scan works once, for 24 hours. For a new one, ask your agent or run
`kovo login --run <run-id>`.

Type the `kovo lab` and `kovo scan` commands in the folder of your app.

### Test another app {#apps}

Open a terminal in the folder of the other app and run:

```sh
kovo setup --app-current
```

Each app needs its own lab file. The first app's lab stops, and its data stays. Go back the same way. You cannot change the app while a scan is running.

### Update {#update}

Your settings and data stay. Until Kovo 0.0.7 is out, or if you installed without Node.js, run [the installer](./setup.html#install-hand) again and then `kovo setup`. Otherwise:

:::tabs
== macOS / Linux

```sh
npx @kovo-sh/cli@latest setup
```

== Windows (PowerShell)

```powershell
npx.cmd @kovo-sh/cli@latest setup
```
:::

If the new version does not work, run `kovo upgrade --back`. Kovo asks first, puts back the copy of its database from before the update, and shows the command that installs the version before. What you did in Kovo since the update is lost to the older version.

### Remove Kovo {#remove}

Choose one. This keeps your data for a later install, which is several GB:

```sh
kovo uninstall
```

Kovo asks whether to delete the data too. Press Enter to keep it.

This deletes the data too. Kovo does not ask again, and you cannot undo it:

```sh
kovo uninstall --purge
```

Both leave the `.kovo` folder in your apps, with its reports. On Windows, WSL stays. On Linux, packages that an admin command installed stay.

## How Kovo runs your app {#how}

### The lab {#lab}

The lab is a private copy of your app. Kovo tests this copy, never the app that your users see.

Your agent writes `.kovo/lab.compose.yml`, a Docker Compose file that starts your app and its database. You can commit the `.kovo` folder, so that your team can start the same lab. Git leaves out the secrets in `.kovo/.env`.

Kovo needs the source code of your app to start the lab. It refuses to scan any address outside its labs, such as your staging or production site.

### Databases {#databases}

The lab starts your app's own kind of database, empty, and fills it with made-up data. Any database that runs in a container works, for example Postgres, MySQL, MariaDB, SQLite or MongoDB.

Never use a copy of your real data.

### Outside services {#services}

In the lab, a stand-in usually answers in place of other companies' services. No real payment is made and no real email is sent.

| Service                                   | In the lab                                                                             |
| ----------------------------------------- | -------------------------------------------------------------------------------------- |
| Email                                     | Kovo catches every message. `kovo lab mail` shows them.                                |
| Google, Microsoft, OpenID Connect sign-in | A stand-in with made-up accounts                                                       |
| {{LAB_STAND_INS}}                         | A stand-in for the most used features                                                  |
| Supabase                                  | Supabase's own database, sign-in, storage and data API, run in the lab                 |
| Clerk                                     | Clerk's real test mode, for sign-in only. It needs the internet, but no Clerk account. |
| Firebase sign-in                          | A stand-in for accounts with an email and a password                                   |
| Anything else                             | Your agent writes a small stand-in, uses the service's test mode, or leaves it out     |

**Not covered yet:**

- **Supabase:** Realtime, Edge Functions and image transformations
- **Clerk:** sign-in with Google or another provider
- **Firebase:** sign-in with Google or a mailed link, and apps whose pages use Firestore directly

The report lists what was left out under “Not tested”.

### What the lab can reach {#lab-network}

The running lab reaches only the internet hosts listed in `.kovo/lab.json`. Your agent adds what the app needs. The lab cannot reach your computer, not even a server on `localhost`.

The first build may download from any public host. Later builds reach only the hosts it used and the common package registries.

### Where Kovo runs {#sandbox}

Kovo and your app run in a sandbox, never directly on your computer.

| Your system       | What Kovo uses                                            |
| ----------------- | --------------------------------------------------------- |
| Windows           | Its own small Linux system in WSL 2, named `kovo`         |
| Mac               | Its own small virtual machine                             |
| Linux with KVM    | Its own small virtual machine                             |
| Linux without KVM | Your Docker, or one that Kovo installs for your user only |

If a Docker is already running on Windows or Mac at the first setup, Kovo uses that instead.

### Where files are {#places}

| Place                               | What is there                                                               |
| ----------------------------------- | --------------------------------------------------------------------------- |
| `.kovo` in your home folder         | The `kovo` command, settings, logs, and usually the sandbox with your scans |
| `.colima` in your home folder (Mac) | The virtual machine with your scans                                         |
| `.kovo` in the folder of your app   | The files that start the lab, its test keys, and the reports                |

Your app's own folder stays where it is. If you gave Kovo a GitHub address, it puts the app into `.kovo/apps` in your home folder. After you change code, `kovo lab boot` starts the lab with it.

Kovo also adds itself to your PATH. On Windows, it turns on WSL if it was off.

### What leaves your computer {#privacy}

- During a scan, the AI model reads parts of your code and answers of your app. They go to OpenRouter, with your key.
- The model never gets passwords, cookies or tokens of your test accounts. It sees placeholders.
- In a Git repository, the model cannot read files that Git ignores. It never reads the test keys in `.kovo/.env`.

Kovo never touches your real database, your own Docker containers or your code. Your agent changes code only when you ask it to.

## Help {#help-section}

### Common problems {#use-help}

Start with `kovo status`, which says what to do next, or `kovo doctor`, which checks each part of Kovo.

:::details Kovo is off after a restart
Run `kovo setup`. Nothing is lost.
:::

:::details The app does not start in the lab
Let your agent go on: it corrects the lab file and tries again. If it gets stuck, ask it to read `kovo lab logs`.
:::

:::details A build seems to be stuck
A first build can take over 30 minutes. Wait as long as the message says that data still arrives or that the step is computing. If it says that nothing has arrived for some minutes, run `kovo lab down` and `kovo lab boot`. This deletes the lab's data.
:::

:::details There is not enough credit
Kovo needs at least $0.50 at OpenRouter to start a scan. Add credit at [openrouter.ai/settings/credits](https://openrouter.ai/settings/credits), or set a lower limit, such as `--budget-usd 5`.
:::

:::details A test account cannot sign in
Let your agent read the message and correct the account. If the app limits sign-ins, wait and test again.
:::

### Report a problem {#report}

Open an issue at [github.com/kovo-sh/kovo/issues](https://github.com/kovo-sh/kovo/issues) with what happened, your system, and the output of `kovo --version` and `kovo doctor`.

Issues are public. Never send a key, a password, a sign-in link, `.kovo/.env` or a finding. Report a security problem in Kovo itself [privately](https://github.com/kovo-sh/kovo/security/policy).
