// Regression for post-merge P0 pmr-265d062772b6: the UI's inspect dev mode probes `/api/inspect/capabilities` on the
// page's own origin, so it is live only if one origin serves BOTH the React UI and `/api/inspect/*`. That origin is
// `kovo inspect serve` (`scripts/lib/inspect-ui-host.ts`); normal `kovo serve` has no `/api/inspect/*` route, so the
// probe 404s there and the dev chrome stays hidden. This spawns the real `kovo inspect serve` CLI over a fixture build
// (`build/client` + `build/server/server.js` layout) and checks both on one origin, plus the static `kovo serve` side.
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import { test } from 'node:test'
import { spawnDisposable } from './helpers/disposable.ts'
import {
  dataDirEntries,
  seedInspectDataDir,
  sqliteDigests,
  writeInspectUiBuild,
} from './helpers/inspect-ui-fixture.ts'

const ROOT = join(import.meta.dirname, '..')
const SRC = join(ROOT, 'src')
const SERVER = join(SRC, 'server')
const CLI_NODE_FLAGS = [
  '--disable-proto=delete',
  '--enable-experimental-regexp-engine-on-excessive-backtracks',
  '--regexp-backtracks-before-fallback=10000',
]

function walk(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap(e => {
    const p = join(dir, e.name)
    if (e.isDirectory()) return p === SERVER ? [] : walk(p)
    return e.name.endsWith('.ts') || e.name.endsWith('.tsx') ? [p] : []
  })
}

test('kovo inspect serve serves the React /runs/<runId> app and /api/inspect/capabilities on one origin', async t => {
  const f = seedInspectDataDir(t)
  const buildDir = writeInspectUiBuild(f.dir)
  const digests = sqliteDigests(f.dataDir)
  const entries = dataDirEntries(f.dataDir)
  const { child } = spawnDisposable(
    t,
    process.execPath,
    [...CLI_NODE_FLAGS, 'scripts/cli.ts', 'inspect', 'serve', '--port', '0'].concat([
      '--data-dir',
      f.dataDir,
      '--ui-build',
      buildDir,
    ]),
    {
      cwd: ROOT,
      env: { ...process.env, NODE_ENV: 'test', KOVO_ALLOW_UNHARDENED_NODE_FOR_TEST: '1' },
      stdio: ['ignore', 'pipe', 'pipe'],
    },
  )
  const exited = new Promise<number | null>(r => child.once('close', code => r(code)))
  let stderr = ''
  let stdout = ''
  child.stderr?.on('data', chunk => (stderr += chunk))
  const origin = await new Promise<string>((resolveUrl, rejectUrl) => {
    child.stdout?.on('data', chunk => {
      stdout += chunk
      const found = /listening on (http:\/\/127\.0\.0\.1:\d+) /.exec(stdout)
      if (found) resolveUrl(found[1]!)
    })
    void exited.then(code => rejectUrl(new Error(`serve exited ${code}: ${stderr}`)))
  })

  const page = await fetch(`${origin}/runs/${f.runId}`)
  assert.equal(page.status, 200)
  assert.match(page.headers.get('content-type') ?? '', /^text\/html/)
  assert.ok((await page.text()).includes(f.goal), 'SSR rendered the run from the read-only Store')
  const caps = await fetch(`${origin}/api/inspect/capabilities`)
  assert.equal(caps.status, 200)
  const body = await caps.json()
  assert.equal(body.devMode, true)
  assert.equal(body.mode, 'inspect-serve')
  assert.equal(new URL(caps.url).origin, new URL(page.url).origin, 'one origin')
  for (const path of [`/runs/${f.runId}`, '/_serverFn/state', '/api/inspect/capabilities']) {
    assert.equal((await fetch(`${origin}${path}`, { method: 'POST' })).status, 405, `POST ${path}`)
  }

  child.kill('SIGTERM')
  assert.equal(await exited, 0, stderr)
  assert.match(stdout, new RegExp(`React UI from ${buildDir.replaceAll('/', '\\/')}`))
  assert.deepEqual(sqliteDigests(f.dataDir), digests, 'SQLite SHA-256 unchanged, no -wal / -shm')
  assert.deepEqual(dataDirEntries(f.dataDir), entries)
})

test('normal kovo serve has no /api/inspect/* route; only the dev-mode module references it', () => {
  const routes = readdirSync(join(SRC, 'routes'))
  assert.deepEqual(
    routes.filter(r => r.startsWith('api.inspect')),
    [],
    'no src/routes inspect route',
  )
  assert.equal(readFileSync(join(ROOT, 'scripts/serve.ts'), 'utf8').includes('/api/inspect'), false)
  const referencing = walk(SRC)
    .filter(file => readFileSync(file, 'utf8').includes('/api/inspect/'))
    .map(file => relative(ROOT, file))
  assert.deepEqual(
    referencing,
    ['src/components/run/dev-mode.tsx'],
    'one UI path to /api/inspect/*',
  )
})
