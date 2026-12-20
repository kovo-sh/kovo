/**
 * INSPECT-W12 S5: the UI inspect dev mode is gated solely on `/api/inspect/capabilities`.
 *
 *   1. Against a normal-`kovo serve`-shaped loopback server (no inspect route → 404), a 500, a refused socket, or a
 *      body that is not the `kovo inspect serve` contract, `probeInspectDevMode` stays `off` (fail closed) and every
 *      `src/actions-inspect.ts` action returns `disabled` without sending a single request.
 *   2. Against a real `kovo inspect serve` (`startInspectServer`, 127.0.0.1) over a fixture data dir, dev mode turns
 *      `on` and the unclipped turn, timeline, counterfactual `why` and in-memory overlay actions answer.
 *   3. The read-only page `kovo inspect serve` serves at `/` turns dev mode on solely through its same-origin
 *      `/api/inspect/capabilities` probe; the same page script against a real `kovo serve` (`createKovoLocalServer`,
 *      owner session, no inspect route -> 404) stays off.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import {
  inspectOverlay,
  inspectRunTimeline,
  inspectRunWhy,
  inspectSessionTurn,
  probeInspectDevMode,
} from '../src/actions-inspect.ts'
import type { InspectDevMode } from '../src/actions-inspect.ts'
import { newRun } from '../src/domain.ts'
import { Store } from '../src/server/store.ts'
import { parseHTML } from 'linkedom'
import { loadInspectOverlay } from '../scripts/lib/inspect-overlay.ts'
import { resolveInspectScratch, startInspectServer } from '../scripts/lib/inspect-serve.ts'
import { createKovoLocalServer } from '../scripts/serve.ts'
import { GlobalKillSwitch } from '../src/server/kill-switch.ts'
import { listenOnFreePort } from './helpers/kovo-server.ts'

type TestHost = { after(fn: () => void | Promise<void>): void }

/** A loopback server answering every request with `status` + `body`; counts requests. */
async function stubServer(
  t: TestHost,
  status: number,
  body: string,
): Promise<{ origin: string; hits: string[] }> {
  const hits: string[] = []
  const server = createServer((req, res) => {
    hits.push(`${req.method} ${req.url}`)
    res.writeHead(status, { 'content-type': 'application/json' })
    res.end(body)
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(
    () =>
      new Promise<void>(resolve => {
        server.close(() => resolve())
        server.closeAllConnections()
      }),
  )
  return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, hits }
}

async function assertAllDisabled(mode: InspectDevMode): Promise<void> {
  assert.equal(mode.kind, 'off')
  for (const read of [
    await inspectSessionTurn(mode, 'session-x', 1),
    await inspectRunTimeline(mode, 'run-x'),
    await inspectRunWhy(mode, 'run-x'),
  ]) {
    assert.equal(read.kind, 'disabled')
  }
  assert.equal(inspectOverlay(mode).kind, 'disabled')
}

test('normal kovo serve (no /api/inspect/capabilities) keeps inspect dev mode and every action off', async t => {
  const notFound = await stubServer(t, 404, '{"error":"not_found"}')
  const mode = await probeInspectDevMode(notFound.origin)
  assert.deepEqual(mode.kind === 'off' && mode.reason, 'absent')
  await assertAllDisabled(mode)
  assert.deepEqual(
    notFound.hits,
    ['GET /api/inspect/capabilities'],
    'actions sent no request while off',
  )
})

test('probe fails closed on server errors, foreign capability bodies and refused sockets', async t => {
  const failing = await stubServer(t, 500, '{}')
  const m500 = await probeInspectDevMode(failing.origin)
  assert.equal(m500.kind === 'off' && m500.reason, 'error')
  await assertAllDisabled(m500)

  for (const body of [
    '{"enabled":true}',
    '{"enabled":true,"mode":"serve","readOnly":true,"host":"127.0.0.1","overlay":{"kind":"none"},"routes":[]}',
    '{"enabled":true,"mode":"inspect-serve","readOnly":false,"host":"127.0.0.1","overlay":{"kind":"none"},"routes":[]}',
    'not json',
  ]) {
    const stub = await stubServer(t, 200, body)
    const mode = await probeInspectDevMode(stub.origin)
    assert.equal(mode.kind === 'off' && mode.reason, 'invalid', body)
    await assertAllDisabled(mode)
    assert.equal(stub.hits.length, 1, body)
  }

  const gone = createServer()
  await new Promise<void>(resolve => gone.listen(0, '127.0.0.1', resolve))
  const { port } = gone.address() as AddressInfo
  await new Promise<void>(resolve => {
    gone.close(() => resolve())
    gone.closeAllConnections()
  })
  const refused = await probeInspectDevMode(`http://127.0.0.1:${port}`)
  assert.equal(refused.kind === 'off' && refused.reason, 'error')
})

function fixture(t: TestHost): { dir: string; dataDir: string; runId: string; sessionId: string } {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-inspect-s5-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const dataDir = join(dir, 'data')
  const store = new Store(dataDir)
  let runId: string, sessionId: string
  try {
    const project = store.createProject({
      requestId: randomUUID(),
      name: 'inspect',
      seeds: ['https://app-a.inspect-s5.example'],
      environment: 'public',
    })
    const run = store.run(
      store.createRun(
        newRun.parse({
          requestId: randomUUID(),
          projectId: project.id,
          goal: 'inspect',
          capabilityTier: 2,
        }),
      ).id,
    )
    const worker = store.makeWorker(run, 'investigation', run.candidates[0], 'inspect', 'test')
    store.event(run.id, 'inspect.fixture', 'fixture event', { n: 1 })
    runId = run.id
    sessionId = worker.sessionId
  } finally {
    store.close()
  }
  mkdirSync(join(dataDir, 'agent-sessions'), { recursive: true })
  const sdb = new DatabaseSync(join(dataDir, 'agent-sessions', `${sessionId}.sqlite`))
  sdb.exec(
    'CREATE TABLE entries (id TEXT PRIMARY KEY, commit_seq INTEGER NOT NULL, record TEXT NOT NULL)',
  )
  const longText = 'x'.repeat(20_000)
  const assistant = {
    role: 'assistant',
    timestamp: 1000,
    model: 'm',
    content: [{ type: 'text', text: longText }],
  }
  sdb
    .prepare('INSERT INTO entries (id, commit_seq, record) VALUES (?, ?, ?)')
    .run('e1', 1, JSON.stringify({ model: [assistant] }))
  sdb.close()
  return { dir, dataDir, runId, sessionId }
}

test('kovo inspect serve turns dev mode on: unclipped turn, timeline, why and overlay actions answer', async t => {
  const f = fixture(t)
  const overlayPath = join(f.dir, 'overlay.json')
  writeFileSync(
    overlayPath,
    JSON.stringify({ schemaVersion: 1, label: 'triage', expectedTargets: [] }),
  )
  const server = await startInspectServer({
    dataDir: f.dataDir,
    host: '127.0.0.1',
    port: 0,
    overlay: loadInspectOverlay(overlayPath),
    scratch: resolveInspectScratch(f.dataDir, undefined),
  })
  t.after(() => server.close())

  const mode = await probeInspectDevMode(server.url)
  assert.equal(mode.kind, 'on')
  assert.equal(mode.kind === 'on' && mode.capabilities.host, '127.0.0.1')

  const turn = await inspectSessionTurn(mode, f.sessionId, 1)
  assert.equal(turn.kind, 'ok', JSON.stringify(turn))
  assert.ok(
    JSON.stringify(turn.kind === 'ok' && turn.body).includes('x'.repeat(20_000)),
    'turn text is unclipped',
  )
  assert.equal((await inspectSessionTurn(mode, f.sessionId, 99)).kind, 'missing')

  const timeline = await inspectRunTimeline(mode, f.runId)
  assert.equal(timeline.kind, 'ok', JSON.stringify(timeline))
  assert.ok(JSON.stringify(timeline.kind === 'ok' && timeline.body).includes('inspect.fixture'))

  const why = await inspectRunWhy(mode, f.runId)
  assert.equal(why.kind, 'ok', JSON.stringify(why))
  assert.equal(why.path, `/api/inspect/runs/${encodeURIComponent(f.runId)}/why`)

  assert.deepEqual(inspectOverlay(mode), {
    kind: 'ok',
    overlay: {
      kind: 'overlay',
      path: overlayPath,
      keys: ['schemaVersion', 'label', 'expectedTargets'],
    },
  })
  assert.deepEqual(timeline.kind === 'ok' && (timeline.body as { overlay: unknown }).overlay, {
    kind: 'annotation',
    path: overlayPath,
    annotation: { schemaVersion: 1, label: 'triage', expectedTargets: [] },
  })
})

interface PageRun {
  readonly mode: string | undefined
  readonly banner: string
  readonly fetched: readonly string[]
  readonly out: string
}

/**
 * Run a served page's inline script over a linkedom DOM whose `fetch` resolves against `origin` (the page's own
 * origin), recording every path it requests; `extraHeaders` stands in for the browser's cookie jar.
 */
async function runPage(
  html: string,
  origin: string,
  extraHeaders: Record<string, string> = {},
): Promise<PageRun> {
  const { document } = parseHTML(html)
  const scripts = [...document.querySelectorAll('script')]
  assert.equal(scripts.length, 1, 'one inline script')
  const fetched: string[] = []
  const pageFetch = (path: string, init: { headers?: Record<string, string> } = {}) => {
    fetched.push(path)
    assert.ok(path.startsWith('/') && !path.startsWith('//'), `same-origin path only: ${path}`)
    return fetch(new URL(path, origin), { headers: { ...init.headers, ...extraHeaders } })
  }
  const AsyncFunction = Object.getPrototypeOf(async () => {}).constructor as new (
    ...args: string[]
  ) => (...values: unknown[]) => Promise<void>
  await new AsyncFunction('document', 'fetch', `${scripts[0]!.textContent}\nawait boot`)(
    document,
    pageFetch,
  )
  return {
    mode: document.documentElement.dataset.inspectDevMode,
    banner: document.getElementById('mode')?.textContent ?? '',
    fetched,
    out: document.getElementById('out')?.textContent ?? '',
  }
}

test('the page kovo inspect serve serves turns dev mode on via same-origin capabilities; kovo serve stays off', async t => {
  const f = fixture(t)
  const inspect = await startInspectServer({
    dataDir: f.dataDir,
    host: '127.0.0.1',
    port: 0,
    overlay: { kind: 'none' },
    scratch: resolveInspectScratch(f.dataDir, undefined),
  })
  t.after(() => inspect.close())
  const pageRes = await fetch(`${inspect.url}/`)
  assert.equal(pageRes.status, 200)
  assert.match(pageRes.headers.get('content-type') ?? '', /^text\/html/)
  const csp = pageRes.headers.get('content-security-policy') ?? ''
  assert.match(csp, /default-src 'none'/)
  assert.match(csp, /script-src 'sha256-[A-Za-z0-9+/=]+'/)
  assert.match(csp, /connect-src 'self'/)
  const html = await pageRes.text()
  assert.equal(parseHTML(html).document.documentElement.dataset.inspectDevMode, 'pending')

  const onPage = await runPage(html, inspect.url)
  assert.equal(onPage.mode, 'on', onPage.banner)
  assert.equal(onPage.fetched[0], '/api/inspect/capabilities', 'the first request is the probe')
  assert.match(onPage.banner, /read-only · 127\.0\.0\.1/)
  assert.match(onPage.out, /GET \/api\/inspect\/workspace -> 200/)
  assert.equal((await probeInspectDevMode(inspect.url)).kind, 'on')

  // Real `kovo serve`: an owner session reaches the app, which has no inspect route.
  const dir = mkdtempSync(join(tmpdir(), 'kovo-inspect-s5-serve-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const appHits: string[] = []
  const { local, origin } = await listenOnFreePort(port =>
    createKovoLocalServer({
      app: {
        fetch: request => {
          appHits.push(new URL(request.url).pathname)
          return new Response('{"error":"not_found"}', { status: 404 })
        },
      },
      directory: join(dir, 'srv'),
      port,
      killSwitch: new GlobalKillSwitch(),
    }),
  )
  t.after(
    () =>
      new Promise<void>(resolve => {
        local.server.close(() => resolve())
        local.server.closeAllConnections()
      }),
  )
  const owner = { cookie: `kovo_local=${local.token}` }
  const offPage = await runPage(html, origin, owner)
  assert.equal(offPage.mode, 'off')
  assert.match(offPage.banner, /\/api\/inspect\/capabilities returned 404/)
  assert.deepEqual(
    offPage.fetched,
    ['/api/inspect/capabilities'],
    'nothing else is requested while off',
  )
  assert.deepEqual(appHits, ['/api/inspect/capabilities'])
  const probed = await probeInspectDevMode(origin)
  assert.equal(probed.kind, 'off', 'the React probe without a session stays off too')
})
