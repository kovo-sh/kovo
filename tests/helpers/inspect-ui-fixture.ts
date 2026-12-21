/**
 * Fixtures for `kovo inspect serve`'s React UI host tests: a seeded data dir, and a fixture `vite build` output with
 * the exact layout the host mounts (`<build>/client/assets/*` + `<build>/server/server.js`). Its `inspectEntry` reads
 * the run through the real `getAppRuntime()` / `store()` registries the SSR server functions use, so a page that renders
 * proves the host bound its read-only runtime there. Its default entry and `initialize()` throw: inspect serve must never
 * reach them (the real ones call `startupRecover()` + `execution().start()`).
 */
import { createHash, randomUUID } from 'node:crypto'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { newRun } from '../../src/domain.ts'
import { Store } from '../../src/server/store.ts'

export interface InspectUiDataDir {
  readonly dir: string
  readonly dataDir: string
  readonly runId: string
  readonly sessionId: string
  readonly goal: string
}

/** A data dir with one project, one run (`goal`), and one worker session. */
export function seedInspectDataDir(t: { after(fn: () => void): void }): InspectUiDataDir {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-inspect-ui-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const dataDir = join(dir, 'data')
  const goal = `inspect-ui-goal-${randomUUID()}`
  const store = new Store(dataDir)
  try {
    const project = store.createProject({
      requestId: randomUUID(),
      name: 'inspect',
      seeds: ['https://app-a.inspect-ui.example'],
      environment: 'public',
    })
    const run = store.run(
      store.createRun(
        newRun.parse({ requestId: randomUUID(), projectId: project.id, goal, capabilityTier: 2 }),
      ).id,
    )
    const worker = store.makeWorker(run, 'investigation', run.candidates[0], 'inspect', 'test')
    store.event(run.id, 'inspect.fixture', 'fixture event', { n: 1 })
    return { dir, dataDir, runId: run.id, sessionId: worker.sessionId, goal }
  } finally {
    store.close()
  }
}

const moduleUrl = (rel: string) => pathToFileURL(join(import.meta.dirname, '..', '..', rel)).href

/** The fixture client script; `GET /assets/app.js` must serve it verbatim. */
export const FIXTURE_CLIENT_JS = 'console.log("inspect-ui-fixture-client")\n'

/** Write a fixture build under `<dir>/build` and return that build dir. */
export function writeInspectUiBuild(dir: string): string {
  const buildDir = join(dir, 'build')
  mkdirSync(join(buildDir, 'client', 'assets'), { recursive: true })
  mkdirSync(join(buildDir, 'server'), { recursive: true })
  writeFileSync(join(buildDir, 'client', 'assets', 'app.js'), FIXTURE_CLIENT_JS)
  writeFileSync(
    join(buildDir, 'server', 'server.js'),
    `import { getAppRuntime } from ${JSON.stringify(moduleUrl('src/server/app-runtime.ts'))}
import { store } from ${JSON.stringify(moduleUrl('src/server/store.ts'))}
const html = body => new Response('<!doctype html><html><head><script type="module" src="/assets/app.js"></script></head>'
  + '<body>' + body + '</body></html>', { headers: { 'content-type': 'text/html; charset=utf-8', 'set-cookie': 'fixture=1' } })
export const inspectEntry = {
  fetch(request) {
    const { pathname } = new URL(request.url)
    const db = store()
    if (pathname === '/_serverFn/state') {
      return Response.json({ readOnly: db.readOnly, sameStore: db === getAppRuntime().store, dataDir: process.env.KOVO_DATA_DIR })
    }
    if (pathname === '/_serverFn/write') {
      db.client.exec("CREATE TABLE inspect_write_probe (id INTEGER)")
      return Response.json({ wrote: true })
    }
    const runId = pathname.startsWith('/runs/') ? decodeURIComponent(pathname.slice('/runs/'.length)) : null
    const run = runId === null ? null : db.run(runId)
    return run ? html('<main data-run-id="' + run.id + '">' + run.goal + '</main>') : html('<main>index</main>')
  },
}
export default { fetch() { throw new Error('inspect serve used the default SSR entry') } }
export function initialize() { throw new Error('inspect serve called initialize()') }
`,
  )
  return buildDir
}

/** SHA-256 of every `*.sqlite*` file in `dataDir` (a new `-wal` / `-shm` shows up as a new key). */
export function sqliteDigests(dataDir: string): Record<string, string> {
  return Object.fromEntries(
    readdirSync(dataDir)
      .filter(f => f.includes('.sqlite'))
      .sort()
      .map(f => [
        f,
        createHash('sha256')
          .update(readFileSync(join(dataDir, f)))
          .digest('hex'),
      ]),
  )
}

/** Every entry name directly in `dataDir` (a new `oob-relay.sqlite` or sidecar dir shows up here). */
export const dataDirEntries = (dataDir: string): string[] =>
  existsSync(dataDir) ? readdirSync(dataDir).sort() : []
