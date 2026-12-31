# Writing the lab file (Kovo install guide reference)

Read this before you write `<repo>/.kovo/lab.compose.yml`. It belongs to step 4 of
`kovo guide`. For third-party services the app calls (sign-in, email, payment and other vendor APIs), also read
`kovo guide external-services`.

## The lab file

`<repo>/.kovo/lab.compose.yml` is a Docker Compose file that starts the app and its dependencies (database, cache).
Read the repo's README, Dockerfile and existing compose files to write it. Relative paths in it are relative to
`<repo>/.kovo/` (so the repo root is `..`).

The lab always runs inside Kovo's sandbox, never directly on the host. Do not run the app's code on the host yourself.

## List every environment variable first

Many apps refuse to build or start when a variable is missing, and each boot shows only the first one. Before the first
boot, list every environment variable the app reads (search the code for `process.env`, `import.meta.env`, `os.environ`
and the like, plus `.env.example` and the framework's config files), at build time and at run time. Then set them all in
the lab file in one pass: lab values for the database and other lab services, the vendor variables Kovo's vendor choice
gives (`.kovo/.env`, or the Clerk keys a boot names). Pass the build-time ones as `build.args` too. One complete list
saves a boot per missing variable.

**Leave the variables of a vendor set to `off`, and of every other service the lab does not run, unset**: many apps turn
an integration on as soon as its variable has any value. Give one a made-up placeholder (such as `lab-placeholder`) only
when the app refuses to build or start without it.

**A secret that only checks incoming requests is different**: a webhook's signing secret, a verify token, the key of a cron or
callback route. Without it the app's own code refuses every request, and the scan cannot test what is behind it. Give it a
made-up value, also when the vendor is off. How to tell them apart: a key the app **sends** to the vendor stays unset; a secret
the app **compares** with what it receives gets a value. Put a made-up one directly in the lab file, not in `.kovo/.env`. If one
variable does both, or the vendor's integration turns on with it, leave it unset and list the service as below.

Look too for parts of the app that are switched off by default (feature switches, in settings or in the database), and
turn on the ones the user uses, in the lab file or the seed: a scan never sees a part that is off.

## Name what the lab does not have

Kovo knows only the services it runs itself. For **each** other service the app uses and the lab leaves out (a messaging or search
API, a payment provider without a fake, an AI model), add an entry to `.kovo/lab.json` with one word why:

```json
{
  "notCovered": [
    { "name": "WhatsApp", "why": "off" },
    { "name": "Algolia", "why": "unsupported" }
  ]
}
```

`why` is a word of your own: `off` for one you switched off, `unsupported` for one nothing in the lab can stand in for. Do not list
what is in `vendors`, `signIn`, `externalServices`, the `supabase`, `firebase`, `neon` or `workos` block: Kovo reports those itself. The ready
message of `kovo lab boot`, the closing message of `kovo setup`, `data.vendors` (`use` is `not_covered`) and the scan's `report.md`
then name each as untested. When the app's main purpose is
on the list, tell the user before the scan.

**The app's own public URL** (such as `APP_URL`, `FRONTEND_URL` or `NEXTAUTH_URL`) must be the address Kovo opens, or
sign-in redirects, cookies and links lead away from the lab. Every folder has an address of its own, so write Kovo's variable in
its place, never the address itself. Kovo fills it in at every boot:

```yaml
services:
  web:
    build:
      context: ..
      args:
        NEXT_PUBLIC_API_URL: http://${KOVO_HOST_API}:4000
    environment:
      APP_URL: ${KOVO_APP_URL}
      CORS_ALLOWED_ORIGINS: ${KOVO_APP_URL},http://${KOVO_HOST_API}:4000
```

| Variable              | What it is                                                                                                       |
| --------------------- | ---------------------------------------------------------------------------------------------------------------- |
| `KOVO_APP_URL`        | the address Kovo opens the app at, such as `http://shop-0123abcd-web:3000`, without a `/` at the end             |
| `KOVO_HOST_<SERVICE>` | the name of a service's container, in capitals with `_` for any other character: `KOVO_HOST_MY_API` for `my-api` |
| `KOVO_SUPABASE_URL`   | the address of the lab's Supabase, when `.kovo/lab.json` turns it on                                             |

With them `.kovo/` fits every folder: a teammate's clone boots the same files and gets its own addresses. They work wherever the lab file
or an env file takes a `${...}`, in `build.args` too. Do not set them yourself: Kovo uses its own value and says so.

Tell Kovo before the first boot which service is the app and which port it listens on in its container (the lab file need not
exist yet):

```sh
kovo lab boot --plan --service web --port 3000 --json
```

It starts nothing, later boots keep the service and port, and `data.origin` is the address. Set every such variable to `${KOVO_APP_URL}`,
allowed-origin lists such as `CORS_ALLOWED_ORIGINS` too, in the same pass as the other variables (and in `build.args` when the build
reads them), then boot with the `remediation[].command` it returns. Without `--plan`, a boot asks for the service and port when the lab
file uses `KOVO_APP_URL` and has several ports. The address changes with the service's name, its port and the folder, and the variable
with it. Put it directly in the lab file, not in `.kovo/.env`: Kovo hides every value of that file in what it reports.

A boot that finds the address of a lab in another folder (`http://shop-89abcdef-web:3000`) in a setting or a build argument starts
nothing: `message` names each place and the variable to write there.

When `message` begins with "This is about", the current folder is another repository than the app chosen in setup, and `--plan` gave no
address: run the command in `remediation`, which asks for this folder. The other `kovo lab` commands begin so too, but they
did act on the chosen app; their message has the command for this folder.

**The address of a second container that the browser calls** (an API or a sign-in service, such as `NEXT_PUBLIC_API_URL`) follows the
same rule: service `api` on port 4000 is `http://${KOVO_HOST_API}:4000`. Every service has that name in
the browser and inside the lab, and no other lab has it. The plain name (`http://api:4000`) is for calls between containers
only: another lab can have an `api` too, so Kovo does not test the app at it. See "A second address of the app" in the
external-services page.

A project of an older Kovo may still have a plain name. While another running lab has that name too, Kovo starts no scan, sign-in
or retest of the project, from the dashboard or from the CLI, and pauses a run that is due to go on. It does the same when Docker does
not answer. The message names the address, the other lab and two ways out:

- Take the address out of the project in the dashboard, then run `kovo lab boot --force --json` in this app's folder. The container gets a
  name of its own, and both labs keep running.
- Stop the other lab with `kovo lab down --repo <its folder> --json`. This deletes that lab's data, so ask the user first.

Then start the scan again, or resume the paused run. A lab also does not start while a running scan tests a name that it has.

## When the app needs a secure address

The lab is plain HTTP, and at its usual address the browser gives a page less than it does over HTTPS. Set `"secureAddress": true` in
`.kovo/lab.json` when one of these is true:

- the app signs in in the browser, with a library such as `auth0-react` or `authkit-react`;
- its code, or a library in the page, uses `crypto.subtle` or passkeys;
- a library gives its cookies names that start with `__Secure-` or `__Host-`;
- the server or a script in the page sets a cookie with the attribute `Secure`, which the browser drops at the usual address;
- a page has a `Content-Security-Policy` with `upgrade-insecure-requests`, in a header or a `<meta>`: at the usual address the browser then
  asks for its scripts over HTTPS, where nothing answers, and buttons do nothing.

Kovo's own browser gets by without it when the cookie or the policy comes in a header of the server, but not when a script or a `<meta>` in
the page sets it. The user's browser never does.

```json
{ "secureAddress": true }
```

Kovo then opens the app at a name that ends in `.localhost` (such as `http://web.shop-0123abcd.localhost:3000`). Browsers take it for a
secure address, and it is still plain HTTP. `--plan` gives the new address, and `KOVO_APP_URL`, `KOVO_HOST_<SERVICE>` and
`KOVO_SUPABASE_URL` have the new names, so a lab file that uses them needs no other change. An address that is written out does.

- **Turn off the app's own redirect to HTTPS** (a setting such as `FORCE_HTTPS`): nothing answers there.
- **Between containers, use the plain service name.** Only an address that the browser sees gets the new form. Where one of the app's
  servers calls another, write `http://api:3001`, not `http://${KOVO_HOST_API}:3001`. `curl` and PHP's curl extension take every
  `.localhost` name for their own container, whatever the network says, and `extra_hosts` does not help:

  ```yaml
  services:
    web:
      environment:
        PUBLIC_API_URL: http://${KOVO_HOST_API}:3001 # the browser calls it
        INTERNAL_API_URL: http://api:3001 # the server calls it
  ```

- An app that has one setting for both, and calls through `curl` or PHP's curl extension, cannot use `secureAddress`.

**Decide before the first boot.** A lab that turns the setting on or off later gets another Kovo project, because its address is another
one: the test accounts and findings stay in the old project. The boot says so (`lab_project_changed` in `warnings`) and names the command
that adds the accounts again.

## When the app has no Dockerfile

Write one in `.kovo/`, not in the app's own folders, and build the whole app folder with it:
`build: { context: .., dockerfile: .kovo/Dockerfile }`. For a Next.js app with npm:

```dockerfile
FROM node:22-slim
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build
CMD ["npm", "start"]
```

If the app has no `.dockerignore`, list `node_modules`, `.next` and `.git` in `.kovo/Dockerfile.dockerignore`.

**When the build reads the app's database** (pages rendered at build time), it fails: no lab service runs during a build.
Build when the app starts instead: leave out `RUN npm run build`, set `command: ['sh', '-c', 'npm run build && npm start']`
on the service, and let it wait for the seed with `depends_on`. That build counts toward the 5 minutes a lab has to start.

An image gets a file in `.kovo/` only when the Dockerfile, the lab file or the app's code names its path
(`.kovo/build.sh`), and never `.env`, `lab.json` or the lab file. Changing any other file there does not build the app
again, so mount test data and seed scripts (`./seed.sql:/seed.sql:ro`) instead of running them from the image.

## The app's database

Use the database the app itself uses: any that runs in a container starts in a lab. Use a fresh database with made-up data, never a
copy of a real one.

| Database                                        | In a lab                         | What a scan can prove       | Private copy for a scan         |
| ----------------------------------------------- | -------------------------------- | --------------------------- | ------------------------------- |
| Postgres, MySQL, MariaDB, SQLite                | yes                              | what the app's answers show | not in a lab of `kovo lab boot` |
| MongoDB, Firestore, Elasticsearch and any other | yes, when it runs in a container | what the app's answers show | no                              |

So a scan works on the lab's own data, whichever database it is. It can prove that one account reads, changes or deletes what belongs to
another when the app's answers show it. It cannot prove a change that only the database shows. Do not swap the app's
database for another to get more out of a scan. The ready message names where the lab's data is (`data.database`), and the scan's
`report.md` repeats what that means under "Not tested".

The next section starts Postgres. For any other database that runs in a container, read `kovo guide databases`.

## Seed test data with a one-shot service

When the app has its own seed or migration command, run it in a service that waits for a healthy database, runs once
and exits, and make the app wait for it to finish:

```yaml
services:
  db:
    image: postgres:16
    environment: { POSTGRES_PASSWORD: lab }
    healthcheck: # -h: over the network, because the socket answers too early
      { test: ['CMD-SHELL', 'pg_isready -h 127.0.0.1 -U postgres'], interval: 2s, retries: 30 }
  seed:
    build: ..
    command: ['npm', 'run', 'db:seed'] # the app's own seed command
    environment: { DATABASE_URL: 'postgres://postgres:lab@db:5432/postgres' }
    depends_on: { db: { condition: service_healthy } }
  web:
    build: ..
    environment: { DATABASE_URL: 'postgres://postgres:lab@db:5432/postgres' }
    depends_on: { seed: { condition: service_completed_successfully } }
```

`kovo lab boot` treats a service that another service depends on with `condition: service_completed_successfully`
as a one-shot: exiting 0 means done. A seed that exits non-zero fails the boot, and its log tail is in
`data.services`. Make the seed safe to run again (it runs on every boot), or let it skip data that already exists.

**When the app's own seed stops on a filled database**, write no wrapper around it. Give the service the label
`sh.kovo.one-shot: 'once'` (`labels: { sh.kovo.one-shot: 'once' }`): once it has exited 0, Kovo does not run it again while the lab
keeps the data the seed wrote. A seed that failed runs again at the next boot. To run a changed seed, or one that filled only half of
the database before it failed, run `kovo lab down --json` first (it deletes the lab's data).

Every service the seed writes to needs a named volume for its data folder
(`volumes: ['db-data:/var/lib/postgresql/data']`, and `db-data:` under the top-level `volumes`). Kovo counts each service that the seed
waits for (`depends_on`) or names in its settings, and those that they name in turn. If one of them, such as a cache, has no named volume
or keeps a folder in memory, Kovo does not start the lab, because it cannot tell what a restart would lose. If the seed writes nothing
that matters there, name the volumes it does fill in a second label of the seed:
`labels: { sh.kovo.one-shot: 'once', sh.kovo.one-shot-data: 'db-data' }` (more than one: `'db-data, uploads'`).

Keep the app's data (such as a database file) in a named volume, not in memory (`tmpfs`): a computer restart would
empty it.

Files the lab writes into a mounted folder of the app (such as `../data`) stay through every boot and restart, also when
the app's own files changed: Kovo replaces such a file only when the app itself has a new version of it.

A seed that signs accounts up through the running app has no service waiting on it: make it wait for the app
(`depends_on: { web: { condition: service_healthy } }`, or retry until the app answers) and mark it with the label
`sh.kovo.one-shot: 'true'` (`labels: { sh.kovo.one-shot: 'true' }`). `kovo lab boot` then waits for it to exit once
the app answers: exiting 0 means done, and any other exit fails the boot with its log tail in `data.services`. With `'once'` instead
of `'true'`, it runs once per lab data, as above.

The app holds only the data your lab file seeds, so seed the test data and test accounts there (see
`kovo guide test-accounts`).

`kovo lab down` deletes all lab data, and the next boot starts from the seed. Create every membership and role a test
account relies on in the lab's seed or migrations, never by hand in the app (such as by accepting an invite): one made in
the app is gone after `kovo lab down`, while `kovo persona test` still shows the tenant and role the account was added with.

## The lab lives in the repo

Write the whole lab setup into `<repo>/.kovo/`, so the user or a teammate can boot the same lab again from a fresh
clone:

- `lab.compose.yml`: the lab file (committed).
- Seed files the lab file runs, such as `seed.sql` or `seed.sh` for test data (committed). With Kovo's Supabase, list a
  lab-only `.kovo/seed.sql` in `supabase.seed` of `lab.json` as `../.kovo/seed.sql`, its path from the `supabase` folder.
- `emulate.config.json`: the Emulate seed, if the app uses Emulate (committed). Kovo writes `emulate/` next to it.
- `lab.json`: vendor choices, the `supabase`, `firebase`, `neon` and `workos` blocks, the real external services the app still needs and
  what the lab does not have (committed).
- `.env.example`: the variable names from `.env` with empty values, so the next person knows what to fill in
  (committed).
- `.env`: secrets and test-mode keys for real services, and nothing else. **Never committed.**

Put secrets only in `.kovo/.env` and reference them from the lab file: `env_file: .env` on the services that need
them (relative to `.kovo/`), or `${NAME}`. Never paste a secret value into any other file. Use test-mode keys only
(for example `sk_test_...`), never live keys, and never point the lab at an account where a test could destroy data.
A lab with a live Stripe or Clerk key (`sk_live_...`) does not start: Kovo names the variable, and the line in `.kovo/.env`.

Variables like `${DATABASE_URL}` in the lab file come only from the repo's own `.env.example` and `.env` (in the
repo root) and from `.kovo/.env`, in that order (later files win). Kovo never passes the host's environment to the
lab, so a variable that is not in those files is empty. Only `KOVO_APP_URL`, `KOVO_HOST_<SERVICE>` and `KOVO_SUPABASE_URL` come
from Kovo itself. Put lab-only values that are not secrets directly in the lab file instead of asking the user to export them.

On every `kovo lab boot`, Kovo:

- writes `.kovo/.gitignore` with `.env` and `runs/` lines if they are missing (the repo's root `.gitignore` is never
  touched);
- never copies `.kovo/.env` into Kovo's copy of the code, and replaces its values with `[NAME from .kovo/.env]` in
  everything it reports;
- refuses to boot (`data.stage` `validate`, `data.fixBy` `compose_file`) when a file under `.kovo/` that git would
  commit contains a value from `.kovo/.env`. `message` names the variable and the file: remove the value from that
  file and reference the variable instead. If the value is not a secret (such as a fake Emulate key), delete it from
  `.kovo/.env` and keep it in that file;
- refuses to boot when git tracks `.kovo/.env` itself. Ask the user to run `git rm --cached .kovo/.env`.

## What Kovo refuses in a lab file

Kovo checks the file before it starts anything. It stops a lab that still runs when it refuses its file (the data stays). It refuses:

- `privileged`, `cap_add`, `devices`, and `network_mode`, `pid` or `ipc` set to `host`;
- any mount of the Docker socket (`docker.sock`);
- `sysctls` that turn IPv6 on (`net.ipv6.conf.….disable_ipv6: 0`): lab networks have no IPv6;
- bind mounts, build contexts and env files outside the repo;
- any other file outside the repo that Compose would read for the lab file (`include`, `extends`, `label_file`), also through a link.
  When the app is one folder of a git repository, such a file or an env file may be anywhere in that repository;
- `external` volumes or networks (the lab gets its own);
- a volume that is not a plain one, a folder of the app or `tmpfs` (another `driver`, type or option), and a `security_opt` other than
  `no-new-privileges:true`;
- network settings that Kovo makes itself: a `driver` other than `bridge`, any `driver_opts` (such as a bridge name or
  `enable_icc`), `enable_ipv6`, and a fixed `ipv4_address` for a service. Several networks and aliases are fine;
- a lab network that sets its own subnet in `ipam.config`, a service or volume named `kovo-trust`, and a service named
  `kovo-ext`, `mock-idp` or `mock-smtp` (Kovo's own mail catcher and sign-in provider, in every lab);
- a service, alias or volume named `supabase` or `supabase-…`: Kovo runs Supabase itself (see
  `kovo guide supabase`);
- a service or alias named `kovo-firebase` and a volume named `kovo-firebase-data`: Kovo's Firebase sign-in service (see
  `kovo guide firebase`), and with it a service that sets `FIREBASE_AUTH_EMULATOR_HOST`;
- a service or alias named `kovo-firestore` or `kovo-firestore-emulator`, and a volume named `kovo-firestore-emulator` or
  `kovo-firestore-data`: Kovo's Firestore (same page), and with it a service that sets `FIRESTORE_EMULATOR_HOST`
  or is named `firestore`;
- a service or alias named `kovo-neon` and a volume named `kovo-neon-packages`: Kovo's Neon (see `kovo guide neon`), and with it
  a `NEON_AUTH_BASE_URL` that is not the lab's;
- a service or alias named `kovo-workos` and a volume named `kovo-workos-data`: Kovo's WorkOS sign-in service (see
  `kovo guide workos`), and with it a service whose `WORKOS_API_KEY` or `WORKOS_CLIENT_ID` is not the lab's;
- an `emulate` service that breaks the Emulate rules in the external-services page;
- a dotted network alias, `hostname`, `container_name` or service name, unless it ends in `.test`, `.internal` or
  `.localhost`;
- published ports bound to anything but `127.0.0.1` (write `"127.0.0.1:3000:3000"`, not `"3000:3000"`). Kovo
  reaches the app over the lab network, so the app does not need a published port at all; `expose` is enough.
  On the Linux Kovo VM, Kovo forwards each `127.0.0.1` port from this computer's `127.0.0.1`, so
  `http://127.0.0.1:3000` opens the app as with a local engine. `data.hostPorts` lists the forwarded ports.
  On Windows, WSL forwards the lab's published `127.0.0.1` ports to Windows, so `http://127.0.0.1:3000` opens the
  app in a Windows browser too.

## What a boot does

Kovo builds and starts the lab in the sandbox and connects the Kovo server to the lab network. It gives the app's
entry service a lab-unique name (for example `http://shop-0123abcd-web:3000` for service `web`), checks that the app
answers HTTP from Kovo's network under that name, registers it as a Kovo project and copies the code to Kovo (files
git tracks, plus untracked files `.gitignore` does not exclude; never `.git` or ignored build output). The first boot
also enables local-lab targets on the Kovo server (the `KOVO_ALLOW_LOCAL_LAB=1` consent) and restarts it once; later
boots skip that. Do not edit the lab file while a boot is still running. Only one boot of a lab runs at a time:
`kovo setup` and `kovo lab boot` share it, so running either one again only checks on the boot that is already
running. Once the lab is healthy and nothing it is made of changed, `kovo lab boot --json` only answers that it is healthy;
add `--force` to start it again anyway, with every service. A boot that ended while no command waited for it is held to the same: when the
app's files changed since, `kovo lab boot --json` starts it again with them. When they changed while the boot ran, its answer says that the
lab runs the app as it was before, and names the command that starts it with the changes. A failed boot is always told first. A boot also starts each service again that mounts a file you changed
(`./stand-in.js:/app/stand-in.js:ro`). Data stays in both cases. When files in `.kovo/` changed after setup started (or after the lab last
booted), `kovo setup` does not boot the lab on its own: finish writing them, then run `kovo lab boot --json`.

The lab cannot reach this computer: not its services, not other containers' published ports, on any Docker engine. Kovo
checks that from inside the lab before the app starts, and stops the boot (`data.fixBy` `kovo`) if this computer answers.
So `host.docker.internal` or this computer's address never works in the lab file: run what the app needs as a lab
service. Lab containers also have no raw sockets (`NET_RAW`), so `ping` may fail in them: use another healthcheck. A lab
that an older Kovo booted gets this at its next start, which makes its containers anew and runs its seed again (volumes
stay).

If a service takes 10 seconds to stop, its program ignores the stop signal: set `init: true` on that service, unless its image has an
init of its own that must be process 1 (s6-overlay, systemd), which would not start then.

`kovo lab down --json` stops the lab and removes its containers, network and volumes. It also stops a boot that is still
running: the next call then returns `ok` with `data.job.kind` `cancelled` (nothing failed), and the one after boots again.

Kovo runs one lab at a time of two whose app folders lie one inside the other. The exception is Kovo's own Windows sandbox: each app has
a copy of its own there, so both may run. Two apps side by side in one repository can run together, and so can one lab for the whole
repository. `kovo lab stop --app-folder <path> --json` stops a lab and keeps its data until
`kovo lab boot` starts it again, the lab's Firestore included. Only what a service holds in memory alone is lost, and `message` names it.
A lab that Kovo stopped starts only through Kovo, which checks its folder first. `docker start` and
Docker Desktop's start button then answer with an error about the "Memoryswap limit" (or that the network
`kovo:start-this-lab-with-kovo-lab-boot` was not found), and start nothing. Do not change that limit or make that network; run
`kovo lab boot --json`. Before you go back to an older Kovo, start the lab with the newer one: the older one does not put the limit back.

`kovo lab boot` and `kovo lab down` act on `--repo <path>` when given; else on the git repo holding the current
directory when it has a `.kovo/` lab; else on the app `kovo setup` selected. `data.labRepo` names the repo used
(`source` is `flag`, `cwd` or `setup_app`), and every `kovo lab …` `remediation[].command` already carries `--repo`
when that repo is not the setup app, so run it as given.

## When the boot fails

Read `data.stage` (`validate`, `build`, `start`, `health` or `register`), `data.fixBy`, `message`, and `data.logs` (what each
service logged since this start, without lines of earlier ones).
On `validate`, `message` names the line of the lab file to change.

- `data.fixBy` `compose_file`: fix `<repo>/.kovo/lab.compose.yml` (wrong port, missing env var, missing service,
  failed migration, an app listening on `127.0.0.1` instead of `0.0.0.0`) and run `kovo lab boot --json` again.
- `data.fixBy` `this_computer`: a program Kovo needs, such as `git`, is missing on this computer, or the user's
  Docker is too old or has an image that cannot be used; the lab file is not wrong. Ask the user to do what `message` says, then boot again.
- `data.fixBy` `kovo`: the problem is in Kovo itself: run the `remediation[].command`, or show the user `message`.
  When the app does not answer, `message` says which address the lab name resolves to inside Kovo and which address
  the app's container has. If they match, the app is not listening on that port. If they differ, it is a Kovo
  networking problem, not your lab file.
- `data.fixBy` `build_hosts`: Kovo's sealed build blocked a download; the lab file is not wrong. Set `buildHosts` in
  `.kovo/lab.json` to the value `message` gives and boot again. If the log shows some other error, fix that instead.
  See "Build hosts" below.
- `data.fixBy` `network`: the connection to an image registry broke. Change nothing and boot again.
- `data.fixBy` `sandbox_memory`: the build or the app ran out of memory in Kovo's sandbox; the lab file is not
  wrong. Follow the fixes in `message` in order.
- `data.blockedHosts` and `data.blockedSummary`: hosts the lab tried to reach and was refused; see the
  external-services page.

## Build hosts

You do not need to work out which hosts the image build downloads from. While `.kovo/lab.json` has no `buildHosts`, the
first image build may reach any public host, once (never a private address, this computer or another lab). Kovo writes
the hosts it used into `buildHosts` and returns them in `data.buildHosts.learned`: show the user
`data.buildHosts.message`. Commit the file with the rest of `.kovo/`.

Every later build reaches only that list and the common package registries. To allow one more host, add it to
`buildHosts`. Run `kovo lab boot --learn-build-hosts --json` only when the list is out of date in several places: the
first build failed before it finished, or the Dockerfile or its dependencies changed a lot. It opens one more build and
adds the hosts that build used. Remove a host the build does not need (such as telemetry) from the list yourself. The
running lab never learns: hosts the app calls go in `externalServices`.

## Outside hosts the sign-in page needs

`externalServices` in `.kovo/lab.json` also decides what Kovo's own sign-in browser may load. A page that takes a script
from a public host (a script CDN, a vendor's SDK) shows its buttons, but they do nothing while Kovo blocks that script.
`kovo persona test` then names the hosts first. List each one the sign-in needs, and leave out analytics and ads:

```json
{ "externalServices": [{ "name": "Script CDN", "host": "cdn.example.com", "mode": "test" }] }
```

Then run `kovo lab boot --json` and test the account again. From exactly the listed hosts, and only over https, the
sign-in browser loads the scripts, styles and fonts that the page's own files name (its HTML, style sheets and module
imports). It loads nothing from a private address or a `.local` or `.internal` name. It sends no cookie, credential or data there, opens no page there, and loads nothing that a script asks for: a
script tag that another script adds stays blocked. When the sign-in needs such a script, serve it from the app in the
lab, or add the account with `--storage-state <file>`.
