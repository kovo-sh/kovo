---
id: setup
title: Connect your app
subtitle: The private copy of your app, its test accounts, and the first scan.
prevLabel: What Kovo puts on your computer
prevHref: ./setup-your-computer.html
nextLabel: Everyday use
nextHref: ./setup-everyday.html
---

## The lab {#lab}

The lab is a private copy of your app that runs in Kovo's sandbox. Kovo tests this copy, not the app that your users see.

Your agent sets it up. It reads your code and writes a file that says how to start the app and its database:
`.kovo/lab.compose.yml`. It is a Docker Compose file. Kovo then starts the app, and your agent corrects the file until the app answers.

At the end, your agent may ask whether to commit the `.kovo` folder. Then your teammates can start the same lab. Secrets are in
`.kovo/.env`, and Kovo tells Git to leave that file out.

If a lab cannot run your app, Kovo can also test a live one. This is the last resort. Kovo first asks you whether it is a staging or a
production app, and whether you own it or may test it.

## What the lab can reach {#network}

The running lab reaches nothing on the internet, unless a host is on its list. The list is in `.kovo/lab.json`, so you can read it.
Your agent adds only what the app needs.

There is one difference while the app is being built. The first build may download from any public host, and Kovo writes down which
ones it used. Later builds can reach only those and the common package registries.

The lab cannot reach your computer, not even a server that runs there on `localhost`.

## Databases {#databases}

The lab starts your app's own kind of database, empty, and fills it with made-up data. Never use a copy of your real data.

Any database that runs in a container works, for example Postgres, MySQL, MariaDB, SQLite or MongoDB.

All tests of a scan use this one database. Kovo can prove a problem when the answers of your app show it. It cannot prove a change that
only the database shows.

## Outside services {#services}

Your app may call other companies' services. In the lab, a stand-in usually answers in
their place, so no real payment is made and no real email is sent.

| Service                                          | In the lab                                                                                                                                 |
| ------------------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------ |
| Email                                            | Kovo catches every message, and nobody receives it. `kovo lab mail` shows them.                                                            |
| Sign-in with Google, Microsoft or OpenID Connect | Kovo has a stand-in with made-up accounts.                                                                                                 |
| {{LAB_STAND_INS}}                                | Kovo has a stand-in for the most used features. If your app needs another one, your agent asks you what to do.                             |
| Supabase                                         | Kovo runs Supabase's own database, sign-in, storage and data API in the lab. It never uses your hosted project.                            |
| Clerk                                            | The lab uses Clerk's test mode, with your development keys or a test app that Kovo creates. This needs the internet, but no Clerk account. |
| Anything else                                    | Your agent can write a small stand-in, use the service's own test mode, or leave it out.                                                   |

These parts are not covered yet:

- **Supabase:** Realtime, Edge Functions and image transformations.
- **Clerk:** sign-in with Google or another provider. Clerk's webhooks cannot reach the lab, so Kovo itself tells your app about the
  users, organizations and memberships it creates. Webhooks about deletions, sessions, invitations and changes made in Clerk's own
  dashboard are not covered.
- **Firebase:** Kovo's test accounts sign in with an email and a password, but not yet with Google or a mailed link. Kovo does not test
  signing up or changing an account. Google's emulators can stand in for Firestore and the other databases, but Kovo cannot yet sign in
  to an app whose pages use Firestore or the Realtime Database directly.

The report names what was left out, under “Not tested”.

## Test accounts {#accounts}

The most serious problems show up only when somebody is signed in. For example: can one customer read the invoices of another?

Kovo needs at least two test accounts for this, because it uses one to try to reach the data of the other. If your app has roles, such
as admin and member, a third account shows whether a member can do what only an admin may.

Your agent picks the accounts from your code and creates them in the lab, with made-up passwords. Never use your own real account.

Before the scan, Kovo checks that each account can sign in. You can do this too. With accounts named `ada` and `bob`:

```sh
kovo persona test ada bob
```

If your agent cannot create an account, it gives you a command that asks for the password in your own terminal. Do not write the
password in the chat.

## The first scan {#scan}

Your agent starts the scan and tells you the spending limit first. The money goes to OpenRouter, for the AI model.

| Say     | The scan spends at most |
| ------- | ----------------------- |
| quick   | {{BUDGET_QUICK}}        |
| nothing | {{BUDGET_STANDARD}}     |
| deep    | {{BUDGET_DEEP}}         |

This is a limit, not a price. When the scan reaches it, it pauses and asks you.

A scan runs for up to 25 minutes. Then Kovo checks what it found, which can take as long again.

By hand, a quick scan with two accounts is:

```sh
kovo scan --persona ada --persona bob --budget quick
```

## Read what it found {#findings}

Your agent lists the findings in the chat, the most serious first. There are two kinds:

- **Verified:** Kovo proved the problem on the running app.
- **Seen live, but not proven:** Kovo saw it on the running app and judged that it is a problem. Check first whether your app is meant to
  work this way.

The report is in the folder of your app, in `.kovo/runs`. It names each finding with the address in your app, the proof, and how to
repeat it. Git leaves this folder out.

## Fix it and check the fix {#fix}

1. Ask your agent to fix a finding. Your agent can read the findings directly when you add Kovo to it as an MCP server. Ask it to add
   `kovo mcp`.
2. Let it start the lab again, so that the lab runs the new code: `kovo lab boot`.
3. Ask it to verify the fix, or click **Verify fix** at the finding in the dashboard.

Kovo then repeats the recorded proof and says whether the problem is still there. This works for verified findings that have a recorded
proof. For all others, scan again after the fix.
