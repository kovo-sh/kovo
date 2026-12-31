# Run viewer

A small read-only web page over finished and running Kovo runs. It is a team tool: it is not part of Kovo's web app, CLI
package or Docker image.

```sh
npx vite build tools/run-viewer
node tools/run-viewer/server.mts --roots ~/runs/nightly,~/collected-runs
```

It prints its address and an access token. Set `KOVO_RUN_VIEWER_TOKEN` (32 characters or more) to keep the same token
across restarts; it is then not printed. `--port` or `KOVO_RUN_VIEWER_PORT` picks the port (default 4180). It listens on
this machine only unless `--host` says otherwise; never give it a public address.

## Folders it reads

Each folder in `--roots` may be:

- Kovo's data folder (`kovo.sqlite` with any number of runs);
- a folder of run folders, each holding `kovo.sqlite` or `data/kovo.sqlite`;
- the destination of `collect/cli.mts` (`manifest.json` and `runs/<run ID>/`).

It never writes to them. A database with `-wal` or `-shm` files beside it is opened so that those stay as they are, or read
from a private copy under Kovo's temporary folder.

## Collecting runs

```sh
node tools/run-viewer/collect/cli.mts --source ~/runs/nightly/cell-1 --dest ~/collected-runs --from worker-1
node tools/run-viewer/collect/sweep.mts --roots ~/runs/nightly --dest ~/collected-runs
```

The first copies one finished run. The second copies every finished run in the folders named by `--roots` (or
`KOVO_RUN_VIEWER_SWEEP_ROOTS`): each is a run folder itself, or holds run folders at any depth. It reads no other
folder, follows no links, and passes over dependencies, checkouts, logins and folders whose name starts with a dot. The
benchmark and app shown for a run are the first and last telling folder names on the way to it.

The first sweep brings in all earlier runs; after that, a run already listed is passed over, whichever machine it came
from. A run that cannot be copied is listed with the reason, and the sweep goes on. Later sweeps count it but try it
again only when its database, its logins or the file it stopped at has changed, or `COLLECTOR_VERSION` in
`collect/failure-stamp.ts` was raised; a full disk is no such failure. The same goes for a report found later. Runs in
an older format, which lack a table or column that copying or showing them needs, are only counted (`olderFormatSkipped`
with `--json`), not listed.

A sweep ends with its counts and how many runs the list holds in all (`totalRuns` with `--json`).

## One shared machine

`BENCH_HOST` (or `--bench-host`; default `kovo-worker-4`) names the machine that holds everybody's runs. On every machine
that makes runs, and on that one:

```sh
tools/run-viewer/deploy/install.sh --bench-host kovo-worker-4 --roots ~/runs/nightly
```

This writes systemd user units and prints the commands that start them; `--dry-run` only shows the units. Run it from a
checkout that stays, as the units point into it. Running it again updates the units and keeps the access token, which is in
`~/.config/kovo-run-viewer/token.env`.

- `kovo-run-viewer.service`, on the shared machine only: the viewer, started again when it fails.
- `kovo-run-viewer-sweep.timer`, on every machine: a sweep every 30 minutes.

Away from the shared machine, a sweep cleans the copies where the runs are, keeps them in `--dest`, and sends new ones on
with `rsync` over `ssh`, which must work without a password. They wait in `.incoming/<machine>/` until the shared machine's
next sweep checks them and moves them in. By default they go to `~/.local/share/kovo-run-viewer/runs` there; if the shared
machine uses another `--dest`, give the others `--remote-dest <user@host:path>`. Without that option, `sweep.mts` run by
hand sends nothing.

## The devbox, with Tailscale accounts

On a machine that also holds private logins:

```sh
tools/run-viewer/deploy/install-devbox.sh --roots '~/runs/nightly' --allowed-domains team.example
```

People open the viewer with the account they use for Tailscale; there is no token to share or change. `--allowed-domains`
lets in every account of a domain, and `--allowed-accounts` single ones. A domain where anyone can get an account, such as a
public mail service, is refused: list those people one by one. Tagged machines are never let in.

The server listens on a Unix socket only its user and root can open, and `tailscale serve` passes requests on to it with the
account's name. On a network address anyone could send that name, so `--auth tailscale` refuses `--host` and `--port`, and a
viewer with a token ignores the name. Each opened run is logged with the account (`journalctl -u kovo-run-viewer-devbox`),
never with its contents.

`--auth token` installs the viewer with a shared token instead, on `127.0.0.1`.

The fetch job cleans runs on all workers at once and then fetches from one after the other. Its log gives the time each
worker's sweep and `rsync` took (`sweepMs` and `rsyncMs` with `--json`).

Fetching stops when the disk is down to `--min-free-gb`: install with `--min-free-gb 100` to stop at 100 GiB (default: 50).
Stored runs are never compressed or deleted. The fetch job sends no low-space alerts: whatever monitors the machine watches
its free space and warns before the stop is reached.

### Keeping it up to date

The viewer runs from a release: one commit of `main`, with its pages built from the same commit, in
`~/.local/share/kovo-run-viewer/app/releases/<commit>/`. The link `current` there names the one in use. The runs list shows
the commit, and every answer carries it as `x-kovo-viewer-commit`.

`kovo-run-viewer-update.timer` looks at `origin/main` every 10 minutes. When something the viewer is built from or imports
has changed, `update-devbox.mts` has a worker build the new release, brings it here beside the running one, starts it on a
socket of its own, opens the runs list and a run with it, and only then changes `current` and restarts the viewer, which is away for a moment. If the
viewer does not come up, the old release is put back, and the new one is not tried again until something in it changes.

A failed update leaves the running release as it is, and `kovo-run-viewer-update.service` fails. `status.json` in the same
`app/` folder says at which `stage` (`fetch`, `build`, `smoke` or `live`), why, and whether the viewer itself is down
(`isViewerDown`).

The updater tells nobody itself. While fetches fail, `failure-notice.json` in the `app/` folder holds the time of the first
failure (`firstFetchFailureAt`), so that whoever reads `status.json` can ignore a short outage. The next fetch that works
removes it.

The updater and the fetch job need only Node on the devbox: `node_modules` is not needed in the checkout they run from. The
updater sends the commit's files over `ssh` to the first of `--build-workers` it can reach. There `deploy/build-release.ts`,
run from that worker's own checkout (`--remote-repo`, `--worker-repo`), installs the packages and builds the pages in
`~/.local/share/kovo-run-viewer/build` (`--build-dir`), and `rsync` brings back the release and the packages it runs with. The
installer passes its `--workers` on, so these machines are trusted with what the viewer runs. Their checkouts must be recent
enough to have this build program, and have `node_modules`.

The updater is a user unit with its owner's git login, ssh keys and network. The viewer keeps its sandbox: it sees the releases
read-only, and no longer the checkout. A polkit rule the installer writes lets the updater's user restart that one service.
The updater itself runs from the checkout the installer was run from, so pull there to update the updater.

### Without a sign-in

```sh
tools/run-viewer/deploy/install-devbox.sh --roots '~/runs/nightly' --auth none --allowed-hosts viewer.tailnet.example
```

Everyone the private network lets reach the machine can then read every copy, and openings are not logged. The Unix socket is
the same, and `--auth none` refuses `--host`, `--port` and the settings of the other sign-ins. So that no other web site can
read the viewer through a teammate's browser, it answers only to the names in `--allowed-hosts` (`host` for any port, or
`host:port`) and refuses requests other sites make, except a clicked link that opens a page in a tab. A request for another
host name is refused with a link to the first name in the list, so put the address people use first, with its port.

## Copy prompt

What failed in a run has a "Copy prompt" button: a failed step, a rejected proof, a review that failed or whose verdict was not
accepted, and a missed flaw. It copies the recorded error with the run, its Kovo version, its folder and what to find out, for a
coding agent on the viewer's machine. No model is asked, and a run whose text is withheld has no such button. The text is made
in `ui/copy-prompt.ts`.

## Known vulnerabilities

Off by default. A run of an app with an answer key gets a "Known vulnerabilities" page: which known flaws the run's own
`report.json` counts as found or missed (or leaves out for their low severity), and what the run recorded of each: requests, proofs, kernel records, leads and
reviews. No model is asked, and every sentence is in `ui/known-vulns-wording.ts`.

```sh
node tools/run-viewer/server.mts ... --keys-dir ~/answer-keys --allowed-client-ips-file ~/viewer-access/ips.json
node tools/run-viewer/deploy/update-devbox.mts ... --allowed-client-ips-file ~/viewer-access/ips.json --workers w1,w2
```

`--keys-dir` holds one JSON file per app, or per version of its key. A file that is added, changed or taken away counts from the
next request on, without a restart. One that cannot be read as a key is left out, and the log says why:

```json
{
  "schema": "kovo.known-vulns.v1",
  "app": "app-a",
  "keyCommit": "1a2b3c4",
  "keyDate": "2026-12-01",
  "cases": [
    {
      "caseId": "loan-read",
      "title": "Loans of others can be read",
      "description": "...",
      "severity": "high",
      "vulnClass": "idor",
      "expectedCheck": "bola",
      "method": "GET",
      "pathTemplate": "/api/loans/{id}",
      "matchEndpoints": [{ "method": "GET", "pathTemplate": "/v2/loans/{id}" }],
      "solutionRef": "loans.md",
      "solutionText": "...",
      "solutionMatch": "exact_id",
      "parameter": "id"
    }
  ]
}
```

A solution and its `parameter` are shown only with `solutionMatch` `exact_id` or `unique_route`, not with `number_only` or
`none`. `expectedCheck`, `parameter` and the `solution...` fields may be `null`. An operation of a single-address API is written
`/graphql#gql:mutation:closeLoan`.

The small test cases of `scripts/flash-gauntlet.mts` get their keys from this checkout, one `flash-gauntlet.<case>.json` each:

```sh
node scripts/export-gauntlet-known-vulns.mts --out ~/answer-keys
```

It writes and removes only files with that prefix. A case that plants no flaw gets no key, and a run of a clean twin never
matches one. The cases record no severity or class, so the page says "not recorded" for both.

Scans must not read the keys:

- The folder must be apart from the runs and from the viewer's checkout, or the page stays off and the log says why.
- Only the addresses in `--allowed-client-ips-file` get the page. Everyone else, and everyone when the file is missing, empty
  or damaged, gets a 403. Behind `tailscale serve` the address is the last one in `X-Forwarded-For`, which the proxy writes;
  on a network address it is the connection's own.
- The updater writes that file at every update, from the tags in `tailscale status`. It first has each of `--workers` (every
  machine that runs scans) try to connect to the viewer, and removes the file when one can, or cannot be asked. A machine with
  a tag of `DENIED_TAGS` (`server/known-vulns-guard.ts`) is never listed, whatever other tags it has.
- To write the file without an update:
  `node tools/run-viewer/deploy/known-vulns-access.ts --file ~/viewer-access/ips.json --workers w1,w2 --url https://<viewer>/`.
  It exits 1 and removes the file when the page must stay closed.

## Who can read the copies

- Copies are owner-only (folders `0700`, files `0600`). `sweep.mts` refuses a destination inside a checkout, a benchmark
  root, Kovo's data folder or its temporary folder, so no scan or sandbox can read them.
- The viewer asks for the token, or on the devbox for a Tailscale account, unless it was installed there with `--auth none`.
  `install.sh` accepts only a loopback or private network address (`--bind-host`,
  default `127.0.0.1`), never `0.0.0.0`, `::` or a public one.
- Test logins, sensitive headers, cookies, private keys, passwords in URLs and known token shapes are taken out of the text.
  A random token with no label and no known shape stays in it. That is an accepted risk on a private network where everyone
  signs in, and a reason not to open the viewer to anyone else.

## What it shows

- Chat and file text only for a copy the collect command marked as cleaned, or for a run whose test logins it can read in
  place and take out of the text. Any other run shows names and times only.
- The commit the viewer was built from, on the runs list. After pulling a newer Kovo, build the pages again and restart the
  viewer (the devbox does this by itself): a run newer than the viewer may hold records it cannot read, and its page says
  so.
- "not recorded" for whatever a run does not say. Runs in an older format, damaged runs and runs that were not copied are
  listed with the reason but cannot be opened. The runs list shows a copied run's result and version as `manifest.json` has
  them, without opening its database; `collect/cli.mts --reindex --dest <dir>` fills in the missing ones from the copies.
- Working files that were not copied, in their place in the list and wherever a step names them.

## Links

`/runs/<run>`, `/runs/<run>?agent=<agent>`, `/runs/<run>?agent=<agent>&turn=<turn>`, `/runs/<run>?step=<step>` and
`/runs/<run>?view=files&file=<path>` and `/runs/<run>?view=known&flaw=<case>` can be shared with anyone who can open the viewer. So can a page of the runs list with its filters,
`/?app=<app>&page=<page>`. An older
`/runs/<run>/steps/<step>` link opens the timeline with that step beside it.

## Checks

```sh
node --test tests/run-viewer-app.test.ts tests/run-viewer-collect.test.ts tests/run-viewer-sweep.test.ts
node --test tests/run-viewer-pull-and-reserve.test.ts tests/run-viewer-tailscale-signin.test.ts
node --test tests/run-viewer-load-list-pages.test.ts tests/run-viewer-load-compress-cache.test.ts
node --test tests/run-viewer-devbox-no-signin.test.ts tests/vis2-catchup-updater.test.ts tests/vis2-known-vulns.test.ts
node --test tests/devbox-no-nm-run-viewer.test.ts
node --test tests/ui/run-viewer.test.ts tests/ui/run-timeline*.test.ts
npx tsc --noEmit -p tools/run-viewer/tsconfig.json
```
