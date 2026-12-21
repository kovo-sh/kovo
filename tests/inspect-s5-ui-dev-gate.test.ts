/**
 * INSPECT-S5 React host: `kovo inspect serve` mounts the built read-only React UI (`inspect-ui-host.ts`) on the same
 * origin as `/api/inspect/*`, so the UI's dev-mode probe (`src/components/run/dev-mode.tsx`: same-origin
 * `/api/inspect/capabilities`, `devMode: true`) turns on there and only there.
 *
 * - SSR renders through the bundle's `inspectEntry` over the bound read-only runtime: the page reads the run through the
 *   real `getAppRuntime()` / `store()` registries, a write fails with SQLITE_READONLY, and the DB stays SHA-256-identical
 *   with no `-wal` / `-shm` / `oob-relay.sqlite`.
 * - Only `GET` / `HEAD` pass (`POST` / `PUT` to pages and `/_serverFn` -> `405`); `set-cookie` never leaves SSR.
 * - Closing unbinds the runtime and restores `KOVO_DATA_DIR`; a process that already holds a runtime for the dir fails
 *   closed; a missing or stale bundle keeps the JSON API and answers UI routes `503` with the rebuild command.
 */
import assert from 'node:assert/strict'
import { mkdirSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { resolveInspectScratch, startInspectServer } from '../scripts/lib/inspect-serve.ts'
import { getAppRuntime } from '../src/server/app-runtime.ts'
import {
  dataDirEntries,
  FIXTURE_CLIENT_JS,
  seedInspectDataDir,
  sqliteDigests,
  writeInspectUiBuild,
  type InspectUiDataDir,
} from './helpers/inspect-ui-fixture.ts'

const start = (f: InspectUiDataDir, uiBuildDir: string) =>
  startInspectServer({
    dataDir: f.dataDir,
    host: '127.0.0.1',
    port: 0,
    overlay: { kind: 'none' },
    scratch: resolveInspectScratch(f.dataDir, undefined),
    uiBuildDir,
  })

test('inspect serve: React UI + /api/inspect on one origin over the read-only runtime; non-GET -> 405', async t => {
  const f = seedInspectDataDir(t)
  const buildDir = writeInspectUiBuild(f.dir)
  const digests = sqliteDigests(f.dataDir)
  const entries = dataDirEntries(f.dataDir)
  const envBefore = process.env.KOVO_DATA_DIR
  const server = await start(f, buildDir)
  let closed = false
  t.after(() => (closed ? undefined : server.close()))
  assert.deepEqual(server.ui, { kind: 'react', buildDir })

  const page = await fetch(`${server.url}/runs/${f.runId}`)
  assert.equal(page.status, 200)
  assert.match(page.headers.get('content-type') ?? '', /^text\/html/)
  assert.equal(page.headers.get('set-cookie'), null, 'no cookie ever leaves inspect serve')
  const html = await page.text()
  assert.ok(html.includes(`<main data-run-id="${f.runId}">${f.goal}</main>`), html)

  const caps = await fetch(`${server.url}/api/inspect/capabilities`)
  assert.equal(caps.status, 200)
  const body = await caps.json()
  assert.equal(body.devMode, true)
  assert.equal(body.mode, 'inspect-serve')
  assert.equal(body.readOnly, true)
  assert.deepEqual(body.ui, { kind: 'react', buildDir })

  const asset = await fetch(`${server.url}/assets/app.js`)
  assert.equal(asset.status, 200)
  assert.match(asset.headers.get('content-type') ?? '', /^text\/javascript/)
  assert.equal(await asset.text(), FIXTURE_CLIENT_JS)
  assert.equal((await fetch(`${server.url}/assets/missing.js`)).status, 404)
  const escape = await (await fetch(`${server.url}/assets/..%2F..%2Fserver%2Fserver.js`)).text()
  assert.equal(
    escape.includes('inspectEntry'),
    false,
    'an encoded traversal never reads outside build/client',
  )

  const state = await (await fetch(`${server.url}/_serverFn/state`)).json()
  assert.deepEqual(state, { readOnly: true, sameStore: true, dataDir: f.dataDir })
  const write = await fetch(`${server.url}/_serverFn/write`)
  assert.equal(write.status, 500)
  assert.match(
    (await write.json()).message,
    /readonly/i,
    'an SSR write fails closed on the read-only Store',
  )

  for (const [method, path] of [
    ['POST', `/runs/${f.runId}`],
    ['POST', '/_serverFn/state'],
    ['PUT', '/_serverFn/write'],
    ['DELETE', '/api/inspect/capabilities'],
  ] as const) {
    const res = await fetch(`${server.url}${path}`, { method })
    assert.equal(res.status, 405, `${method} ${path}`)
    assert.equal(res.headers.get('allow'), 'GET, HEAD')
  }

  await server.close()
  closed = true
  assert.equal(process.env.KOVO_DATA_DIR, envBefore, 'KOVO_DATA_DIR restored on close')
  const fresh = getAppRuntime({ dataDir: f.dataDir })
  assert.equal(fresh.hasStore(), false, 'the read-only runtime is unbound on close')
  await fresh.dispose()
  assert.deepEqual(sqliteDigests(f.dataDir), digests, 'SQLite SHA-256 unchanged, no -wal / -shm')
  assert.deepEqual(dataDirEntries(f.dataDir), entries, 'no new file in the data dir')
})

test('inspect serve fails closed when the process already holds a runtime for the data dir', async t => {
  const f = seedInspectDataDir(t)
  const other = getAppRuntime({ dataDir: f.dataDir })
  t.after(() => other.dispose())
  await assert.rejects(start(f, writeInspectUiBuild(f.dir)), /already holds a runtime or Store/)
})

test('a missing or stale UI bundle keeps the JSON API and answers UI routes 503 with the rebuild command', async t => {
  const f = seedInspectDataDir(t)
  const stale = join(f.dir, 'stale')
  mkdirSync(join(stale, 'client'), { recursive: true })
  mkdirSync(join(stale, 'server'), { recursive: true })
  writeFileSync(join(stale, 'server', 'server.js'), 'export default { fetch() {} }\n')
  for (const [buildDir, detail] of [
    [join(f.dir, 'no-build'), /server\.js not found/],
    [stale, /no inspectEntry export \(stale build\)/],
  ] as const) {
    const server = await start(f, buildDir)
    try {
      assert.equal(server.ui.kind, 'missing_bundle')
      const ui = await fetch(`${server.url}/runs/${f.runId}`)
      assert.equal(ui.status, 503)
      const text = await ui.text()
      assert.match(text, detail)
      assert.match(text, /npm run build/)
      const caps = await (await fetch(`${server.url}/api/inspect/capabilities`)).json()
      assert.equal(caps.ui.kind, 'missing_bundle')
      assert.equal((await fetch(`${server.url}/api/inspect/runs`)).status, 200)
    } finally {
      await server.close()
    }
  }
})
