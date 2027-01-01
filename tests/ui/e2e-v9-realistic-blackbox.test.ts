/**
 * Layer 1 — Hermetic Hostile Multi-Origin v9 + Playwright Workflow UI Durable Transcript E2E.
 *
 * Locks in the StatusGator live-scan failure class end to end through the REAL product stack
 * (`Execution` -> `prepareRunForV9` Phase-0 -> `buildV9LiveSeam` -> `runCodingSwarmOnSeam` (the promoted
 * `coding-swarm-coordinator` engine, `src/server/engine/coding-swarm/`) -> `RequestBroker` -> SQLite `Store` ->
 * `scripts/serve.ts` -> Workflow UI), with $0 LLM and zero external network:
 *
 *   - 4 simultaneous loopback origins: `app` (HTML SPA + script + login form + >64 KB export),
 *     `waf` (edge-style 403/404 wall), `tarpit` (accepts TCP, never replies), `api` (mutation target).
 *   - A deterministic local Responses-API mock model emits reasoning + prose + `bash` tool calls running the
 *     host `kovo-run` builtin (the coding swarm's ONE tool surface, `tool-surface.ts`): one explore script per probe
 *     across all 4 origins (several to the tarpit, one mutating POST to `api`), one `kovo-run --prove` kernel round,
 *     then a tool-less turn that ends the worker.
 *   - Bare project: 0 personas, 0 OpenAPI specs, one mounted checkout that declares no route; v9 Option 7 ON by default.
 *
 * Hard invariants: Phase-0 ran before v9 as root-probe + declared-spec recon only (`phase0CompletedAt`, one `GET /` on
 * the app origin, no pre-LLM link/script crawl — BL-R5-HARNESS-SIGNOFF-2), the agent discovers the app API paths, per-origin coverage
 * (never one collapsed `asset_domain_misc`), tarpit quarantined after 2 timeouts with fail-fast
 * follow-ups, broker denial telemetry with non-empty reason/method/path (and the mutation never
 * reaches the origin), durable `agent-sessions/<sessionId>.sqlite` transcript read back through
 * `readWorkerSession`, and the built Workflow UI renders the turns with ZERO
 * "no durable transcript was recorded".
 *
 * Phase-0's dead-host detection on the tarpit costs 3 sequential probe timeouts (`phase0-recon.ts`); the test lowers
 * the per-request timeout via `KOVO_PHASE0_REQUEST_TIMEOUT_MS` (production default 8s) to 2s, so the floor is ~6s instead
 * of ~24s. The v9 leg inherits that verdict (pre-tripped breaker) and never re-dials the tarpit, so the v9 per-request
 * budget (`KOVO_V9_HTTP_TIMEOUT_MS`) costs nothing on the tarpit; it also bounds v9 browser-discovery navigations of the
 * HEALTHY origins (`createBreakerBrowserOriginGuard`), so it must leave room for a loaded 2-vCPU CI runner.
 * Diagnostics: `KOVO_L1_SHOT=<png>` overrides the screenshot path (default: inside the ephemeral data dir), `KOVO_L1_KEEP_DIR=1` keeps the data dir.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import {
  createServer as createHttpServer,
  type Server as HttpServer,
  type ServerResponse,
} from 'node:http'
import {
  createServer as createNetServer,
  type AddressInfo,
  type Server as NetServer,
  type Socket,
} from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import test from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import type { Browser } from '@playwright/test'
import { getAppRuntime } from '../../src/server/app-runtime.ts'
import { Execution } from '../../src/server/execution.ts'
import { saveModelProfile } from '../../src/server/runtime/llm/model-settings.ts'
import { Store } from '../../src/server/store.ts'
import { readWorkerSession } from '../../src/server/worker-session-reader.ts'
import { createApp } from '../app.ts'
import { coordinatorScriptReply } from '../helpers/option7-live-harness.ts'
import { simWorkerBackend } from '../sim/sim-engine-exec.ts'
import { promptAwarePolicy } from '../../scripts/lib/synth-llm/policies.ts'
import { createSynthLlmServer, DEFAULT_SYNTH_SESSION } from '../../scripts/lib/synth-llm/server.ts'
import { setupApprovedRun, stopExecution } from '../v4-tier-helpers.ts'
import { checkPerfBudget } from '../helpers/perf-budget.ts'

// Healthy-vs-tarpit separation. The tarpit never replies, so ANY finite timeout quarantines it; these values only
// trade wall-clock for headroom on the healthy in-process origins. A 1s v9 budget falsely quarantined the healthy SPA
// origin under CPU contention: two Chromium navigations (document + /app.js + fetches) each > 1s = 2 consecutive
// "timeouts" on a host that answered every request. Phase-0's 2s probe budget keeps the tarpit floor at 3 x 2s.
const PHASE0_REQUEST_TIMEOUT_MS = 2_000
const V9_HTTP_TIMEOUT_MS = 5_000
const V9_MAX_CONSECUTIVE_TIMEOUTS = 2

const SCREENSHOT_FILE = 'kovo-v9-workflow-durable-transcript-1280.png'
const NO_TRANSCRIPT = 'no durable transcript was recorded'
const V9_WORKER_TITLE = 'Root agent and provers'
const CHROMIUM_CANDIDATES = [
  '/usr/bin/chromium',
  '/usr/bin/chromium-browser',
  '/usr/bin/google-chrome',
  '/usr/bin/google-chrome-stable',
]

type Json = Record<string, unknown>

function applyEnv(vars: Readonly<Record<string, string | undefined>>): () => void {
  const prev = new Map<string, string | undefined>()
  for (const [k, v] of Object.entries(vars)) {
    prev.set(k, process.env[k])
    if (v === undefined) delete process.env[k]
    else process.env[k] = v
  }
  return () => {
    for (const [k, v] of prev) {
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
    }
  }
}

async function listen(server: HttpServer | NetServer): Promise<string> {
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`
}

const closeHttp = (server: HttpServer): Promise<void> =>
  new Promise(resolve => {
    server.closeAllConnections()
    server.close(() => resolve())
  })

// ---------------------------------------------------------------------------------------------
// Hostile origins
// ---------------------------------------------------------------------------------------------

interface Origins {
  app: string
  waf: string
  tarpit: string
  api: string
  hits: { app: string[]; appAt: number[]; waf: string[]; tarpit: number; api: string[] }
  close(): Promise<void>
}

function send(
  res: ServerResponse,
  status: number,
  type: string,
  body: string,
  headers: Record<string, string> = {},
): void {
  res.writeHead(status, {
    'content-type': type,
    'content-length': String(Buffer.byteLength(body)),
    ...headers,
  })
  res.end(body)
}

async function startHostileOrigins(): Promise<Origins> {
  const hits: Origins['hits'] = { app: [], appAt: [], waf: [], tarpit: 0, api: [] }
  const exportBody = JSON.stringify({
    items: Array.from({ length: 1400 }, (_, i) => ({
      id: `item_${i}`,
      name: `Catalog item ${i}`,
      note: 'x'.repeat(40),
    })),
  })
  assert.ok(Buffer.byteLength(exportBody) > 64 * 1024, 'export fixture must exceed 64 KB')

  const app = createHttpServer((req, res) => {
    const path = (req.url ?? '/').split('?')[0]!
    hits.app.push(`${req.method} ${path}`)
    hits.appAt.push(Date.now())
    req.resume()
    if (path === '/') {
      return send(
        res,
        200,
        'text/html; charset=utf-8',
        [
          '<!doctype html><html><head><title>Acme Catalog</title><script src="/app.js"></script></head><body>',
          '<nav><a href="/api/v1/items">Items</a> <a href="/about">About</a></nav>',
          '<form action="/login" method="post"><input name="email"><input name="password" type="password"><button>Sign in</button></form>',
          '</body></html>',
        ].join(''),
      )
    }
    if (path === '/app.js')
      return send(
        res,
        200,
        'application/javascript',
        "fetch('/api/v1/items').then(r => r.json());\nfetch('/api/v1/export');\n",
      )
    if (path === '/about')
      return send(
        res,
        200,
        'text/html; charset=utf-8',
        '<html><body><h1>About Acme</h1></body></html>',
      )
    if (path === '/login')
      return send(
        res,
        req.method === 'POST' ? 401 : 200,
        'text/html; charset=utf-8',
        '<html><body><form action="/login" method="post"></form></body></html>',
      )
    if (path === '/api/v1/items')
      return send(
        res,
        200,
        'application/json',
        JSON.stringify({
          items: [
            { id: 'item_1', name: 'Widget' },
            { id: 'item_2', name: 'Gadget' },
          ],
        }),
      )
    if (path === '/api/v1/export') return send(res, 200, 'application/json', exportBody)
    return send(res, 404, 'application/json', '{"error":"not_found"}')
  })

  const waf = createHttpServer((req, res) => {
    const path = (req.url ?? '/').split('?')[0]!
    hits.waf.push(`${req.method} ${path}`)
    req.resume()
    const status = path.endsWith('.xml') || path.endsWith('.txt') ? 404 : 403
    send(
      res,
      status,
      'text/html',
      status === 403
        ? '<html><body><h1>403 Forbidden</h1><p>Request blocked by edge policy.</p></body></html>'
        : '<?xml version="1.0"?><Error><Code>NoSuchKey</Code></Error>',
      { server: 'cloudflare', 'cf-ray': '8d1e0000aaaa0000-SJC' },
    )
  })

  const tarpitSockets = new Set<Socket>()
  const tarpit = createNetServer(socket => {
    hits.tarpit += 1
    tarpitSockets.add(socket)
    socket.on('error', () => undefined)
    socket.on('close', () => tarpitSockets.delete(socket))
    socket.resume() // read and discard; never reply
  })

  const api = createHttpServer((req, res) => {
    const path = (req.url ?? '/').split('?')[0]!
    hits.api.push(`${req.method} ${path}`)
    req.resume()
    if (req.method !== 'GET' && req.method !== 'HEAD')
      return send(res, 200, 'application/json', '{"ok":true,"mutated":true}')
    if (path === '/' || path === '/api/v1/health')
      return send(res, 200, 'application/json', '{"service":"acme-api","status":"ok"}')
    return send(res, 404, 'application/json', '{"error":"not_found"}')
  })

  const [appOrigin, wafOrigin, tarpitOrigin, apiOrigin] = await Promise.all([
    listen(app),
    listen(waf),
    listen(tarpit),
    listen(api),
  ])
  return {
    app: appOrigin!,
    waf: wafOrigin!,
    tarpit: tarpitOrigin!,
    api: apiOrigin!,
    hits,
    async close() {
      for (const s of tarpitSockets) s.destroy()
      await Promise.all([
        closeHttp(app),
        closeHttp(waf),
        closeHttp(api),
        new Promise<void>(resolve => tarpit.close(() => resolve())),
      ])
    },
  }
}

// ---------------------------------------------------------------------------------------------
// Deterministic Responses-API mock model (reasoning + prose + function calls in ONE response)
// ---------------------------------------------------------------------------------------------

interface MockTurn {
  reasoning: string
  text: string
  calls: Array<{ name: string; arguments: Json }>
}

/** The coding swarm's only model-facing tool (`CODING_SWARM_TOOLS`): every probe is a `bash` -> `kovo-run` builtin. */
const SHELL_TOOL = 'bash'
/** Black-box run: 0 personas, so every request rides the unauthenticated persona. */
const ANON = 'anonymous'
/** One `kovo-run` explore script (zero custody, never settles) sending exactly one brokered request. */
const kovoRun = (method: string, url: string, init: Json = {}): MockTurn['calls'][number] => ({
  name: SHELL_TOOL,
  arguments: {
    command: 'kovo-run',
    stdin: `await kovo.user('${ANON}').fetch(${JSON.stringify({ method, url, ...init })})\n`,
  },
})
/** One `kovo-run --prove` kernel round: black-box has no tenant witness, so the kernel must refuse it. */
const PROVE_ORACLE = 'cross_tenant_read'
const kovoRunProve = (url: string): MockTurn['calls'][number] => ({
  name: SHELL_TOOL,
  arguments: {
    command: `kovo-run --prove ${PROVE_ORACLE} --hypothesis 'anonymous reads the catalog listing'`,
    stdin: `await kovo.user('${ANON}').fetch(${JSON.stringify({ method: 'GET', url, role: 'probe' })})\n`,
  },
})

interface MockModel {
  baseUrl: string
  calls: () => number
  close(): Promise<void>
}

/**
 * Per-conversation scripted turns over the Synth-LLM prompt-aware policy.
 * The promoted Coordinator session (spawn_worker / finish_scan; narration never finishes it) is
 * driven by the shared `coordinatorScriptReply` (ONE worker); `script` drives that worker's `bash` turns.
 */
async function startMockModel(script: (step: number) => MockTurn): Promise<MockModel> {
  const policy = promptAwarePolicy(
    ctx => coordinatorScriptReply(ctx) ?? { kind: 'tool_calls', ...script(ctx.sessionStep) },
  )
  const server = await createSynthLlmServer({
    policy,
    seed: 'l1-blackbox',
    usage: { input: 200, output: 60 },
  })
  const baseUrl = server.baseUrlFor(DEFAULT_SYNTH_SESSION)
  return { baseUrl, calls: () => policy.requests.length, close: () => server.close() }
}

// ---------------------------------------------------------------------------------------------
// Store helpers
// ---------------------------------------------------------------------------------------------

type EventRow = { kind: string; message: string; detail: Json }
function runEvents(storage: Store, runId: string): EventRow[] {
  const rows = storage.client
    .prepare('SELECT kind, message, detail FROM events WHERE run_id = ? ORDER BY id ASC')
    .all(runId) as Array<{ kind: string; message: string; detail: string | null }>
  return rows.map(r => ({
    kind: r.kind,
    message: r.message,
    detail: r.detail ? (JSON.parse(r.detail) as Json) : {},
  }))
}

async function waitForTerminal(
  storage: Store,
  runId: string,
  timeoutMs: number,
): Promise<ReturnType<Store['run']>> {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    const cur = storage.run(runId)
    if (['complete', 'failed', 'stopped', 'budget_paused'].includes(cur.status)) return cur
    await delay(50)
  }
  return storage.run(runId)
}

async function launchChromium(): Promise<Browser | null> {
  try {
    const { chromium } = await import('@playwright/test')
    let executablePath = ''
    try {
      executablePath = chromium.executablePath()
    } catch {
      /* bundled browser missing */
    }
    if (!executablePath || !existsSync(executablePath))
      executablePath = CHROMIUM_CANDIDATES.find(p => existsSync(p)) ?? ''
    if (!executablePath) return null
    return await chromium.launch({ headless: true, executablePath, args: ['--no-sandbox'] })
  } catch {
    return null
  }
}

// ---------------------------------------------------------------------------------------------
// The scenario
// ---------------------------------------------------------------------------------------------

test(
  'Layer 1: hostile multi-origin black-box v9 run -> durable transcript -> Workflow UI',
  { timeout: 90_000 },
  async t => {
    const wallStart = Date.now()
    const dataDir = mkdtempSync(join(tmpdir(), 'kovo-l1-blackbox-'))
    const restoreEnv = applyEnv({
      KOVO_DATA_DIR: dataDir,
      KOVO_ALLOW_LOCAL_LAB: '1',
      KOVO_ALLOW_LOCAL_MODEL: '1',
      KOVO_V9_ENGINE: undefined, // default-ON: no opt-in flag
      KOVO_V9_HTTP_TIMEOUT_MS: String(V9_HTTP_TIMEOUT_MS),
      KOVO_V9_MAX_CONSECUTIVE_TIMEOUTS: String(V9_MAX_CONSECUTIVE_TIMEOUTS),
      // Hermetic Phase-0 probe timeout (production default 8s): dead-host detection = 3 sequential timeouts on the tarpit.
      KOVO_PHASE0_REQUEST_TIMEOUT_MS: String(PHASE0_REQUEST_TIMEOUT_MS),
      KOVO_OFFLINE: undefined,
      KOVO_NETWORK_FIXTURE: undefined,
      KOVO_LLM_CASSETTE_PLAYBACK: undefined,
      KOVO_LLM_CASSETTE_RECORD: undefined,
    })
    // Launch Chromium for the UI leg concurrently with the engine leg (independent; awaited only after the run).
    const browserLaunch = launchChromium()
    const origins = await startHostileOrigins()
    const { app, waf, tarpit, api } = origins
    const mock = await startMockModel(step => {
      if (step === 0) {
        return {
          reasoning:
            'Black-box start: baseline the catalog listing, the edge-protected host, the slow host, and the admin API before any variant.',
          text: 'Sending control probes across all four approved origins.',
          calls: [
            kovoRun('GET', `${app}/api/v1/items`),
            kovoRun('GET', `${app}/api/v1/export`),
            kovoRun('GET', `${waf}/admin`),
            kovoRun('GET', `${tarpit}/`),
            kovoRun('GET', `${tarpit}/feed`),
            kovoRun('POST', `${api}/api/v1/admin`, { json: { name: 'kovo-benign-canary' } }),
          ],
        }
      }
      if (step === 1) {
        return {
          reasoning:
            'The slow host stopped answering; follow-ups there must fail fast. Re-check the healthy API.',
          text: 'Retrying the slow host once and confirming the API health endpoint.',
          calls: [
            kovoRun('GET', `${tarpit}/status`),
            kovoRun('GET', `${tarpit}/`),
            kovoRun('GET', `${api}/api/v1/health`),
            kovoRunProve(`${app}/api/v1/items`),
          ],
        }
      }
      // Only `end_task` ends a coding swarm worker's session (`worker-loop.ts`).
      const calls = [{ name: 'end_task', arguments: { summary: 'Sweep settled for this asset.' } }]
      return { reasoning: 'No differential signal on this asset.', text: '', calls }
    })

    let storage: Store | null = new Store(dataDir)
    let runtime: ReturnType<typeof getAppRuntime> | null = getAppRuntime({
      dataDir,
      store: storage,
    })
    let execution: Execution | null = null
    let kovo: Awaited<ReturnType<typeof createApp>> | null = null
    let browser: Browser | null = null
    let phase0Browser: { close(): Promise<void> } | undefined
    t.after(async () => {
      await (browser ?? (await browserLaunch))?.close().catch(() => undefined)
      await kovo?.stop().catch(() => undefined)
      if (execution) await stopExecution(execution as never).catch(() => undefined)
      await phase0Browser?.close().catch(() => undefined)
      if (runtime) await runtime.dispose({ timeoutMs: 2_000 }).catch(() => undefined)
      if (storage)
        try {
          storage.close()
        } catch {
          /* already closed */
        }
      await mock.close().catch(() => undefined)
      await origins.close().catch(() => undefined)
      restoreEnv()
      if (!process.env.KOVO_L1_KEEP_DIR) rmSync(dataDir, { recursive: true, force: true })
    })

    await saveModelProfile(
      {
        name: 'L1-Hostile-Mock',
        endpoint: mock.baseUrl,
        model: 'kovo-l1-mock',
        protocol: 'responses',
        key: `sk-l1-${randomUUID().replace(/-/g, '')}`,
        priority: 100,
        enabled: true,
        contextWindow: 128_000,
        maxTokens: 4096,
        thinkingLevel: 'medium',
        roleAffinity: 'tactical',
        inputCostPerMtok: 0,
        cachedInputCostPerMtok: 0,
        outputCostPerMtok: 0,
      },
      storage,
      { skipConnectionCheck: true },
    )

    const approvedOrigins = [app, waf, tarpit, api]
    // Supervised mode (tier 3 + auto_review) under an operator-locked read-only production contract: the
    // broker (not the model, not the test) must refuse the mutating POST. A bare local-lab run would default to
    // `ephemeral_lab`, which admits lab mutations by design.
    const setup = await setupApprovedRun(storage, {
      environment: 'local-lab',
      seeds: approvedOrigins,
      tier: 3,
      budgetUsd: 5,
      budgetRequests: 400,
    })
    const runId = setup.runId
    storage.setEnvironmentMode(storage.run(runId), 'prod_readonly')
    const before = storage.run(runId)
    assert.equal(before.approvalPolicy, 'auto_review')
    assert.equal(before.capabilityTier, 3)
    assert.equal(before.approvedPersonaIds.length, 0, 'black-box: 0 personas')
    assert.equal(
      storage.listProjectSpecsFull(before.projectId).length,
      0,
      'black-box: 0 OpenAPI specs',
    )
    assert.equal(
      storage.listEndpoints(runId, { limit: 5 }).length,
      0,
      'black-box: no seeded endpoints',
    )
    assert.equal(
      new Set(approvedOrigins.map(o => new URL(o).origin)).size,
      4,
      '4 distinct approved origins',
    )

    const runStart = Date.now()
    execution = new Execution(storage, { backend: simWorkerBackend(), runtime })
    // Execution.stop() leaves its ScopedBrowser to the process owner; close it here.
    phase0Browser = (execution as unknown as { browser?: { close(): Promise<void> } }).browser
    execution.start()
    if (process.env.KOVO_L1_KEEP_DIR) t.diagnostic(`dataDir=${dataDir}`)
    // Wait up to the asserted `runMs < 35_000` bound: the run has a ~6s fixed timer floor (Phase-0 dead-host
    // detection = 3 sequential 2s probe timeouts on the tarpit) plus browser settles and CPU work that
    // stretch under parallel load, so a shorter wait misreported a slow-but-bounded run as "got running".
    const finalRun = await waitForTerminal(storage, runId, 35_000)
    const runMs = Date.now() - runStart
    await stopExecution(execution as never)
    execution = null

    const events = runEvents(storage, runId)
    const kinds = events.map(e => e.kind)
    t.diagnostic(
      `run ${finalRun.status} in ${runMs}ms; model calls=${mock.calls()}; events=${[...new Set(kinds)].join(',')}`,
    )
    assert.equal(finalRun.status, 'complete', `run must complete, got ${finalRun.status}`)
    assert.ok(kinds.includes('v9.option7.completed'), 'v9 Option 7 must run (default ON)')
    // Fail fast with the actionable cause: without a seam LLM port the coding swarm runs its deterministic floor only and
    // the scripted model (multi-origin probes, broker denial, durable `bash` turns) never executes.
    assert.ok(
      !kinds.includes('v9.option7.llm_unbound'),
      'setup: coding swarm has no seam LLM port (v9.option7.llm_unbound)',
    )
    assert.ok(mock.calls() > 0, 'setup: the coding swarm must drive the scripted mock model')

    // 1. Phase 0 ran before v9 as root-probe + declared-spec recon ONLY (BL-R5-HARNESS-SIGNOFF-2, fc6c212e8): navigation
    // belongs to the agent, never to a pre-LLM crawler, so the SPA's links (/login, /about) and script (/app.js) are not
    // harvested before the agent runs.
    assert.ok(
      finalRun.phase0CompletedAt != null,
      'phase0CompletedAt must be set on a black-box scan',
    )
    const phase0Discovery = events.find(e => e.kind === 'phase0.discovery')?.detail
    assert.ok(phase0Discovery, 'Phase-0 must emit its discovery counts')
    t.diagnostic(`phase0.discovery=${JSON.stringify(phase0Discovery)}`)
    assert.equal(phase0Discovery.origins, 4, 'Phase-0 root-probes every approved origin')
    assert.equal(
      (phase0Discovery.declaredSurface as Json | undefined)?.specs,
      0,
      'black-box: Phase-0 ingests 0 declared specs',
    )
    assert.equal(
      phase0Discovery.endpointsDiscovered,
      0,
      'spec-less black-box: Phase-0 inventories no endpoints (no HTML/JS crawler)',
    )
    const probedOrigins = new Set(
      events
        .filter(e => e.kind === 'phase0.stage' && typeof e.detail.origin === 'string')
        .map(e => String(e.detail.origin)),
    )
    assert.deepEqual(
      [...probedOrigins].sort(),
      [...approvedOrigins].sort(),
      'Phase-0 probes the root of each approved origin',
    )
    assert.equal(
      phase0Discovery.edgeProtectedOrigins,
      undefined,
      'no edge-wall guess: reachability is the only Phase-0 verdict',
    )
    const deadHosts = ((phase0Discovery.skippedDeadHosts as Json[] | undefined) ?? []).map(x =>
      String(x.origin),
    )
    assert.ok(
      !deadHosts.includes(waf),
      'a uniformly walled origin still answered HTTP, so it stays reachable',
    )
    const evTime = (kind: string): number =>
      (
        storage!.client
          .prepare('SELECT MIN(created_at) AS t FROM events WHERE run_id = ? AND kind = ?')
          .get(runId, kind) as { t: number | null }
      ).t ?? NaN
    const phase0DoneAt = evTime('phase0.completed')
    const appHitsInPhase0 = origins.hits.app.filter(
      (_, i) => origins.hits.appAt[i]! <= phase0DoneAt,
    )
    t.diagnostic(
      `app hits: phase0=${JSON.stringify(appHitsInPhase0)} all=${JSON.stringify(origins.hits.app)}`,
    )
    assert.deepEqual(
      appHitsInPhase0,
      ['GET /'],
      'Phase-0 sends exactly one root probe to the app origin and crawls no links or scripts',
    )

    // The scripted v9 agent (not Phase-0) discovers the API surface; its brokered probes become per-origin endpoints.
    const endpoints = storage.listEndpoints(runId, { limit: 500 })
    const pathsOf = (origin: string): Set<string> =>
      new Set(endpoints.filter(e => e.origin === origin).map(e => e.pathTemplate))
    const appPaths = pathsOf(app)
    t.diagnostic(`endpoints=${endpoints.length} app=${[...appPaths].join(' ')}`)
    for (const p of ['/api/v1/items', '/api/v1/export']) {
      assert.ok(appPaths.has(p), `the v9 agent must discover ${p} on the app origin`)
      assert.ok(
        origins.hits.app.includes(`GET ${p}`),
        `the v9 agent's probe of ${p} must reach the app origin`,
      )
    }
    assert.ok(pathsOf(waf).has('/admin'), 'the v9 agent records the edge-walled /admin probe')
    assert.ok(pathsOf(api).has('/api/v1/health'), 'the v9 agent records the api health probe')
    const v9DoneAt = evTime('v9.option7.completed'),
      runStartedAt = evTime('run.effective_config')
    assert.ok(phase0DoneAt < v9DoneAt, 'Phase-0 must complete before the v9 engine finishes')
    const v9LegMs = v9DoneAt - phase0DoneAt
    t.diagnostic(`timing: phase0=${phase0DoneAt - runStartedAt}ms v9=${v9LegMs}ms total=${runMs}ms`)

    // 2. Multi-origin coverage: every approved origin is reached and covered per origin.
    const exchanges = storage.client
      .prepare(
        'SELECT origin, method, path_and_query AS path, status FROM broker_exchanges WHERE run_id = ?',
      )
      .all(runId) as Array<{ origin: string; method: string; path: string; status: number }>
    for (const o of [app, waf, api])
      assert.ok(
        exchanges.some(x => x.origin === o),
        `origin ${o} must be probed`,
      )
    const facts = storage.client
      .prepare('SELECT origin, data FROM facts WHERE run_id = ?')
      .all(runId) as Array<{ origin: string; data: string | null }>
    const coverage = new Map<string, string>()
    const coverageTimeouts = new Map<string, number>()
    for (const f of facts) {
      const d = f.data ? (JSON.parse(f.data) as Json) : {}
      if (typeof d.v9OriginStatus === 'string') coverage.set(f.origin, d.v9OriginStatus)
      if (typeof d.timeouts === 'number') coverageTimeouts.set(f.origin, d.timeouts)
    }
    t.diagnostic(`v9 coverage: ${[...coverage].map(([o, s]) => `${o}=${s}`).join(' ')}`)
    assert.equal(
      coverage.size,
      4,
      'v9 finalize must record coverage for all 4 origins, not one collapsed bucket',
    )
    assert.equal(coverage.get(tarpit), 'quarantined')
    for (const o of [app, waf, api])
      assert.equal(coverage.get(o), 'probed', `${o} must be probed, not quarantined`)

    // 3. Tarpit quarantined after 2 timeouts; the run never stalls on it.
    const quarantined = events.filter(e => e.kind === 'host.quarantined')
    assert.equal(quarantined.length, 1, 'exactly one host.quarantined event')
    assert.equal(new URL(String(quarantined[0]!.detail.origin)).origin, tarpit)
    assert.ok(
      Number(quarantined[0]!.detail.consecutiveTimeouts) >= 2,
      'quarantine is backed by >= 2 consecutive timeouts',
    )
    assert.ok(
      !quarantined.some(e => [app, waf, api].includes(String(e.detail.origin))),
      'healthy origins are never quarantined',
    )
    // Timer-independent stall check: the tarpit's v9 breaker timeouts are exactly the ones seeded from Phase-0's dead-host
    // verdict, i.e. v9 paid ZERO live timeouts on it (a re-dial would add >= 1 and cost >= V9_HTTP_TIMEOUT_MS).
    assert.equal(
      quarantined[0]!.detail.source,
      'phase0_dead_host',
      'tarpit quarantine is inherited from Phase-0, not re-paid by v9',
    )
    assert.equal(
      coverageTimeouts.get(tarpit),
      V9_MAX_CONSECUTIVE_TIMEOUTS,
      'v9 never re-dials the inherited-quarantined tarpit',
    )
    assert.ok(v9LegMs < 6_000, `v9 must never stall on the tarpit (v9 leg took ${v9LegMs}ms)`)
    checkPerfBudget({
      file: import.meta.filename,
      name: 'layer-1-hostile-multi-origin-black',
      ms: runMs,
      budgetMs: 35_000,
    })

    // 4. Broker denial telemetry for the mutating POST is structured and lossless.
    const denied = events.filter(
      e =>
        e.kind === 'broker.denied' &&
        String(e.detail.origin ?? '').startsWith(api) &&
        e.detail.method === 'POST',
    )
    assert.ok(
      denied.length >= 1,
      'mutating POST must be denied by the broker with structured telemetry',
    )
    for (const d of denied) {
      assert.ok(String(d.detail.reason ?? '').trim().length > 0, 'denial reason must be non-empty')
      assert.equal(d.detail.path, '/api/v1/admin')
    }
    assert.ok(
      !origins.hits.api.some(h => h.startsWith('POST')),
      'the denied mutation must never reach the origin',
    )

    // 5. Durable SQLite transcript on disk + reader.
    const workers = storage.workerList(runId)
    const v9Worker = workers.find(w => w.title === V9_WORKER_TITLE)
    assert.ok(v9Worker, 'v9 engine worker assignment exists')
    assert.ok(v9Worker.turnsUsed > 0, 'v9 worker must record turnsUsed')
    assert.equal(v9Worker.status, 'complete')
    for (const w of workers.filter(x => x.turnsUsed > 0)) {
      assert.ok(
        existsSync(join(dataDir, 'agent-sessions', `${w.sessionId}.sqlite`)),
        `turnsUsed > 0 => durable transcript for ${w.title}`,
      )
    }
    const session = readWorkerSession(storage, runId, v9Worker.id)
    assert.ok(session.turns.length >= 1, 'readWorkerSession must return durable turns')
    const allTools = session.turns.flatMap(turn => turn.tools)
    assert.ok(
      session.turns.some(turn => /baseline the catalog listing/i.test(turn.thinking ?? '')),
      'thinking persisted',
    )
    assert.ok(
      session.turns.some(turn => /control probes across all four/i.test(turn.text ?? '')),
      'assistant text persisted',
    )
    const runCalls = allTools.filter(
      tool => tool.name === SHELL_TOOL && tool.argsPreview.startsWith('$ kovo-run'),
    )
    // Explore scripts render as `$ kovo-run (N-line script) → exit <n>` (the URL lives in the script body), so rows are
    // located by their call position inside the scripted assistant turn (tool rows keep call order).
    const turnTools = (text: RegExp): typeof allTools =>
      session.turns.find(turn => text.test(turn.text ?? ''))?.tools ?? []
    const controlTools = turnTools(/control probes across all four/i)
    const retryTools = turnTools(/Retrying the slow host once/)
    assert.equal(controlTools.length, 6, 'every control-turn kovo-run call persisted')
    assert.equal(retryTools.length, 4, 'every retry-turn kovo-run call persisted')
    assert.ok(
      controlTools[0]!.argsPreview.startsWith('$ kovo-run (1-line script)'),
      `durable transcript keeps formatted bash tool-call args (got ${controlTools[0]!.argsPreview.slice(0, 60)})`,
    )
    // The agent-discovered app paths are recorded in the durable transcript (call order = scripted control-turn order).
    assert.match(
      controlTools[0]!.resultPreview ?? '',
      /GET \/api\/v1\/items -> 200/,
      'transcript records the /api/v1/items probe',
    )
    assert.match(
      controlTools[1]!.resultPreview ?? '',
      /GET \/api\/v1\/export -> 200/,
      'transcript records the /api/v1/export probe',
    )
    assert.ok(
      runCalls.some(tool => tool.status !== 'pending'),
      'tool results matched to calls',
    )
    assert.ok(
      !events.some(e => e.message.includes(NO_TRANSCRIPT)),
      'no run event may report a missing durable transcript',
    )
    // Durable badge of the `kovo-run --prove` row follows the kernel verdict: a finding iff the run confirmed one.
    const proveRow = retryTools[3]!
    assert.ok(
      proveRow.argsPreview.startsWith(`$ kovo-run --prove ${PROVE_ORACLE}`),
      `prove row args (got ${proveRow.argsPreview.slice(0, 80)})`,
    )
    assert.notEqual(proveRow.status, 'pending', 'the kovo-run --prove result attaches to its call')
    const confirmedFindings = storage
      .queryFindings(runId)
      .filter(f => f.status === 'confirmed').length
    assert.equal(
      proveRow.status,
      confirmedFindings > 0 ? 'finding' : 'error',
      'kovo-run --prove renders as a finding exactly when the kernel confirmed (black-box: no tenant witness => refused)',
    )
    // `/feed` and `/status` exist only in the tarpit probes: they must fail fast as errors, never hang.
    const tarpitSends = [controlTools[4], retryTools[0]].filter(
      (tool): tool is (typeof allTools)[number] => tool !== undefined,
    )
    t.diagnostic(
      `tarpit sends (${tarpitSends.length}): ${JSON.stringify(tarpitSends.slice(0, 2).map(x => ({ status: x.status, ms: x.durationMs, r: String(x.resultPreview ?? '').slice(0, 200) })))}`,
    )
    assert.ok(
      tarpitSends.length >= 1,
      'executed tarpit probes are present in the durable transcript',
    )
    for (const send of tarpitSends) {
      assert.equal(
        send.status,
        'error',
        'quarantined-host probes surface as non-zero bash exits, never fabricated successes',
      )
      assert.match(
        send.resultPreview ?? '',
        /BROKER_CIRCUIT_OPEN|quarantined/i,
        'quarantined-host probes fail fast with an actionable code',
      )
    }
    t.diagnostic(`engine phase done in ${Date.now() - wallStart}ms`)

    // Release the data-dir lock before the real server boots against it.
    await runtime.dispose({ timeoutMs: 2_000 })
    runtime = null
    storage.close()
    storage = null

    // 6. Real Workflow UI against the same data dir.
    browser = await browserLaunch
    if (!browser) {
      t.diagnostic('Playwright/Chromium unavailable: UI leg skipped')
      return
    }
    kovo = await createApp({ KOVO_ALLOW_LOCAL_LAB: '1' }, dataDir)
    await kovo.start()
    const context = await browser.newContext({ viewport: { width: 1280, height: 720 } })
    const page = await context.newPage()
    await kovo.open(page)
    await page.goto(`${kovo.url}/runs/${runId}?view=workflow&sel=worker:${v9Worker.id}`, {
      waitUntil: 'load',
    })
    await page.getByRole('tab', { name: /^Transcript/ }).click()
    await page.getByTestId('turn-trace').waitFor({ state: 'visible', timeout: 15_000 })
    await page.locator('[data-turn]').first().waitFor({ state: 'visible', timeout: 10_000 })
    const html = await page.content()
    assert.ok(
      !html.includes(NO_TRANSCRIPT),
      'Workflow UI must never render "no durable transcript was recorded"',
    )
    assert.ok((await page.locator('[data-turn]').count()) >= 1, 'durable turn cards rendered')
    assert.ok(
      (await page.getByTestId('turn-trace').innerText()).includes('kovo-run'),
      'bash -> kovo-run entries rendered',
    )
    // Default into the ephemeral data dir (removed in t.after) so CI never writes outside tmpdir();
    // `KOVO_L1_SHOT` opts into a persistent path for local visual inspection.
    const screenshotPath = process.env.KOVO_L1_SHOT || join(dataDir, SCREENSHOT_FILE)
    mkdirSync(dirname(screenshotPath), { recursive: true })
    await page.screenshot({ path: screenshotPath })
    await context.close()
    t.diagnostic(`total wall ${Date.now() - wallStart}ms; screenshot ${screenshotPath}`)
  },
)
