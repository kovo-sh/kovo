# What `docs/llms-install/lab-file.md` must say

## Step 2: setup loop

- One boot of a lab at a time, shared by setup and lab boot. «Only one boot of a lab runs at a time»

## Step 4: app and lab boot

- Read the repo's own build files to write the lab file. «Read the repo's README, Dockerfile and existing compose files to write it.»
- List every env var the app reads first; leave those of vendors set to off unset, in one pass. «list every environment variable the app reads» «Give one a made-up placeholder (such as `lab-placeholder`) only when the app refuses to build or start without it.»
- A secret that only checks incoming requests gets a made-up value; a key that calls out stays unset. «**A secret that only checks incoming requests is different**» «a key the app **sends** to the vendor stays unset»
- List each service the lab leaves out, with one word why. «"notCovered"» «add an entry to `.kovo/lab.json` with one word why»
- Turn on the parts of the app that are off by default and that the user uses. «switched off by default» «a scan never sees a part that is off»
- No Dockerfile: write one in `.kovo/`; a build that reads the database runs when the app starts. «Write one in `.kovo/`» «no lab service runs during a build»
- What of `.kovo/` reaches an image: only files whose path is named, so mount test data. «Changing any other file there does not build the app again»
- Relative paths are relative to `.kovo/`. «Relative paths in it are relative to `<repo>/.kovo/` (so the repo root is `..`).»
- What a scan can prove with which database; keep the app's own. «It cannot prove a change that only the database shows.» «Do not swap the app's database for another»
- Fresh, made-up data; which page has the database. «never a copy of a real one» «For any other database that runs in a container, read `kovo guide databases`.»
- Seed with a one-shot service the app waits for; make it re-runnable. «`condition: service_completed_successfully`» «Make the seed safe to run again»
- A seed that stops on a filled database runs once per lab data. «`sh.kovo.one-shot: 'once'`» «write no wrapper around it»
- Every service such a seed writes to has a named volume; a label names the volumes when Kovo cannot tell. «Every service the seed writes to needs a named volume for its data folder» «sh.kovo.one-shot-data: 'db-data'»
- A seed that waits for the app carries the one-shot label. «`sh.kovo.one-shot: 'true'`»
- The lab lives in `.kovo/`: what is committed and what never is. «`.env.example`: the variable names from `.env` with empty values» «**Never committed.**»
- Secrets only in `.kovo/.env`, test-mode keys only. «Put secrets only in `.kovo/.env` and reference them from the lab file: `env_file: .env`» «Use test-mode keys only» «does not start: Kovo names the variable»
- Where lab variables come from; never the host environment. «Kovo never passes the host's environment to the lab»
- Boot writes `.kovo/.gitignore`. «writes `.kovo/.gitignore` with `.env` and `runs/` lines if they are missing»
- Reports redact `.kovo/.env` values. «`[NAME from .kovo/.env]`»
- A committed file repeating a `.kovo/.env` value is refused. «contains a value from `.kovo/.env`»
- A tracked `.kovo/.env` is refused; the user untracks it. «`git rm --cached .kovo/.env`»
- Seed the test data and accounts in the lab. «so seed the test data and test accounts there»
- Lab data resets on `kovo lab down`: memberships and roles come from the seed or migrations. «`kovo lab down` deletes all lab data» «never by hand in the app»
- The app's own public URL: name the service and port before the first boot and set the URL in one pass. «kovo lab boot --plan --service web --port 3000 --json» «Set every such variable to `${KOVO_APP_URL}`»
- Kovo's variables in place of written addresses, so that `.kovo/` fits every folder. «With them `.kovo/` fits every folder» «`KOVO_HOST_<SERVICE>`» «A boot that finds the address of a lab in another folder»
- When to set `secureAddress`, and that the lab stays plain HTTP. «Set `"secureAddress": true` in `.kovo/lab.json` when one of these is true» «names that start with `__Secure-` or `__Host-`» «sets a cookie with the attribute `Secure`» «a `Content-Security-Policy` with `upgrade-insecure-requests`» «**Turn off the app's own redirect to HTTPS**»
- With it, calls between containers take the plain service name. «**Between containers, use the plain service name.**» «`extra_hosts` does not help» «cannot use `secureAddress`»
- Where Kovo's own browser needs it too. «but not when a script or a `<meta>` in the page sets it»
- Switching it gives the lab another project. «**Decide before the first boot.**» «`lab_project_changed` in `warnings`»
- `--plan` in another repository than the chosen app gives no address, only the command for this folder. «`--plan` gave no address: run the command in `remediation`»

## External services (reference)

- The sign-in browser loads page scripts, styles and fonts from the listed hosts alone. «`externalServices` in `.kovo/lab.json` also decides what Kovo's own sign-in browser may load» «loads nothing that a script asks for»

## Supabase (reference)

- The stack's names are reserved. «a service, alias or volume named `supabase` or `supabase-…`»

## Firebase sign-in (reference)

- The reserved names. «a service or alias named `kovo-firebase` and a volume named `kovo-firebase-data`» «a service or alias named `kovo-firestore` or `kovo-firestore-emulator`» «or is named `firestore`»

## Neon (reference)

- The reserved names. «a service or alias named `kovo-neon` and a volume named `kovo-neon-packages`»

## WorkOS sign-in (reference)

- The reserved names. «a service or alias named `kovo-workos` and a volume named `kovo-workos-data`»

## Lab boot

- What Kovo refuses in a lab file. «any mount of the Docker socket (`docker.sock`)» «bind mounts, build contexts and env files outside the repo»
- Published ports only on `127.0.0.1`; forwarded ports. «write `"127.0.0.1:3000:3000"`, not `"3000:3000"`» «`data.hostPorts`»
- A boot answers for the app as it is now, also when nobody waited for its end. «when the app's files changed since, `kovo lab boot --json` starts it again with them» «the lab runs the app as it was before»
- What a boot does (name, project, code copy). «gives the app's entry service a lab-unique name» «never `.git` or ignored build output»
- A healthy, unchanged lab is not started again without `--force`. «only answers that it is healthy» «add `--force` to start it again anyway»
- What each `fixBy` means. «an app listening on `127.0.0.1` instead of `0.0.0.0`»
- `kovo lab down`. «`kovo lab down --json` stops the lab»
- Which repo `kovo lab` acts on. «`data.labRepo`» «(`source` is `flag`, `cwd` or `setup_app`)»
- The first image build learns its hosts; later builds are locked. «first image build may reach any public host, once» «show the user `data.buildHosts.message`»
- When to learn build hosts again. «Run `kovo lab boot --learn-build-hosts --json` only when»
