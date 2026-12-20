/**
 * INSPECT-W12 S5/S6: inspect dev mode lives only on the read-only page `kovo inspect serve` serves at `/`, and turns on
 * solely through that page's same-origin `/api/inspect/capabilities` probe; the same page script against a real
 * `kovo serve` (`createKovoLocalServer`, owner session, no inspect route -> 404) stays off. (The former React
 * `dev-mode.tsx` / `src/actions-inspect.ts` surface was unreachable from any served page and was removed; see
 * `tests/dev-mode-inspect-ui-reachability.test.ts`.)
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import { newRun } from '../src/domain.ts'
import { Store } from '../src/server/store.ts'
import { parseHTML } from 'linkedom'
import { resolveInspectScratch, startInspectServer } from '../scripts/lib/inspect-serve.ts'
import { createKovoLocalServer } from '../scripts/serve.ts'
import { GlobalKillSwitch } from '../src/server/kill-switch.ts'
import { listenOnFreePort } from './helpers/kovo-server.ts'

type TestHost = { after(fn: () => void | Promise<void>): void }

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
})
