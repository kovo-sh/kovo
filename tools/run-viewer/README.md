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

## What it shows

- Chat and file text only for a copy the collect command marked as cleaned, or for a run whose test logins it can read in
  place and take out of the text. Any other run shows names and times only.
- "not recorded" for whatever a run does not say. Runs in an older format, damaged runs and runs that were not copied are
  listed with the reason but cannot be opened.
- Working files that were not copied, in their place in the list and wherever a step names them.

## Links

`/runs/<run>`, `/runs/<run>?agent=<agent>`, `/runs/<run>?agent=<agent>&turn=<turn>`, `/runs/<run>/steps/<step>` and
`/runs/<run>?view=files&file=<path>` can be shared with anyone who has the token. So can a filtered list.

## Checks

```sh
node --test tests/run-viewer-app.test.ts
npx tsc --noEmit -p tools/run-viewer/tsconfig.json
```
