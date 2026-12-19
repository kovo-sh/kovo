/**
 * Rung-1 loopback gates ($0, real 127.0.0.1 wire) for the swarm stop / liveness steering and the Phase-0 401-root
 * contract:
 *
 *   1. 401-root: an API origin answering an identical 401 on `/` and every nonce path stays a LIVE Phase-0 origin (a
 *      real `RequestBroker`): its runtime `/openapi.json` is fetched, and the untouched kernel CONFIRMS its
 *      unauthenticated create (`missing_authentication`) while the clean twin (401 to every anonymous request) stays
 *      live yet confirms nothing (0 FP);
 *   2. multi-origin liveness (the real `bindOriginLiveness` over real loopback recovery probes): one approved origin
 *      dying never stops the run, and the live origin's real kernel verdicts (confirmed AND rejected) are untouched;
 *      only when every approved origin is dead does the run stop with `origin_liveness_lost`;
 *   3. real process: `scripts/cli.ts` end to end over the same producers (`bindOriginLiveness` -> `RunStopGate` ->
 *      `runStopReason` -> `coding_swarm.stop.<reason>` -> `stopReasonOf`): all origins dead exits 1, one dead exits 0;
 *      every closed `SwarmStopReason` is classified (a concluded budget stop exits 0, an upstream abort exits 1) and an
 *      unrecognized stop reason fails closed (exit 1).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import type { BrokerLoadEvent } from '../src/server/boundary/transport/broker-types.ts'
import { brokerLoadEventFeed } from '../src/server/boundary/transport/run-keyed-feed.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { runPhase0Recon } from '../src/server/discovery/providers/phase0-recon.ts'
import { runRuntimeDeclaredSpecDiscovery } from '../src/server/discovery/providers/runtime-spec-discovery.ts'
import {
  bindOriginLiveness,
  OriginLivenessLostError,
} from '../src/server/engine/coding-swarm/origin-liveness.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import { spawnDisposable } from './helpers/disposable.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { withEnv } from './helpers/with-env.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'

const REPO_ROOT = fileURLToPath(new URL('..', import.meta.url))
const scratch = mkdtempSync(join(tmpdir(), 'kovo-swarm-steering-loopback-'))
after(() => rmSync(scratch, { recursive: true, force: true }))

const MEMBER_TOKEN = 'Bearer member-auth-token-abcdef123456'
const DENIED = JSON.stringify({ error: 'unauthorized' })

const OPENAPI_DOC = JSON.stringify({
  openapi: '3.0.3',
  info: { title: 'records', version: '1' },
  paths: {
    '/api/admin/records': {
      post: {
        requestBody: {
          content: {
            'application/json': {
              schema: { type: 'object', properties: { title: { type: 'string' } } },
            },
          },
        },
      },
    },
    '/api/admin/audit': { post: {} },
  },
})

type Twin = 'vulnerable' | 'clean'

/**
 * One twin of the 401-root API: every anonymous request is answered the SAME 401 body (`/`, nonce paths, unknown
 * routes) except, on the vulnerable twin only, `GET /openapi.json` and the unguarded `POST /api/admin/records`.
 */
function twinHandler(twin: Twin) {
  let seq = 100
  return (req: IncomingMessage, res: ServerResponse): void => {
    const authed = req.headers.authorization === MEMBER_TOKEN
    const path = new URL(req.url ?? '/', 'http://loopback').pathname
    const json = (status: number, body: string): void =>
      void res.writeHead(status, { 'content-type': 'application/json' }).end(body)
    if (twin === 'vulnerable' && req.method === 'GET' && path === '/openapi.json')
      return json(200, OPENAPI_DOC)
    if (req.method === 'POST' && path === '/api/admin/records' && (authed || twin === 'vulnerable'))
      return json(201, JSON.stringify({ id: `rec-${++seq}`, created: true }))
    if (req.method === 'POST' && path === '/api/admin/audit' && authed)
      return json(200, JSON.stringify({ ok: true }))
    return json(401, DENIED)
  }
}

interface Loopback {
  readonly origin: string
  readonly hits: string[]
  close(): Promise<void>
}

async function serve(
  t: TestContext,
  handler: (req: IncomingMessage, res: ServerResponse) => void,
): Promise<Loopback> {
  const hits: string[] = []
  const server = createServer((req, res) => {
    hits.push(`${req.method} ${req.url ?? ''}`)
    req.resume()
    req.on('end', () => handler(req, res))
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  let closed = false
  const close = () =>
    closed
      ? Promise.resolve()
      : new Promise<void>(resolve => {
          closed = true
          server.closeAllConnections()
          server.close(() => resolve())
        })
  t.after(close)
  return { origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, hits, close }
}

/** A loopback origin nothing listens on (connection refused). */
async function refusedOrigin(): Promise<string> {
  const server = createServer()
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address() as AddressInfo
  await new Promise<void>(resolve => server.close(() => resolve()))
  return `http://127.0.0.1:${port}`
}

function grantFor(origin: string): Grant {
  return {
    runId: 'swarm-steering-loopback',
    scopeRevision: 1,
    tier: 1,
    allowLocalLab: true,
    origin,
    maxRpsPerOrigin: 1000,
    canRead: (o: string) => o === origin,
    canWrite: () => false,
    canUseAuth: () => false,
    audit: () => undefined,
  } as unknown as Grant
}

/** Phase-0 then the runtime declared-spec discovery over one real broker; returns the projected endpoint rows. */
async function phase0ThenSpecDiscovery(t: TestContext, origin: string) {
  using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const { storage } = makeStore(t, 'swarm-steering-phase0-db-')
  const setup = await setupApprovedRun(storage, { seeds: [origin], tier: 1 })
  t.after(() => runAllRunDisposers(setup.runId))
  const common = {
    storage,
    runId: setup.runId,
    scopeRevision: setup.run.scopeRevision,
    tier: 1 as const,
    budgetRequests: 400,
    broker: new RequestBroker({ rejectUnauthorized: false }),
    assignmentId: 'asg-swarm-steering-phase0',
    grant: grantFor(origin),
    signal: AbortSignal.timeout(4_000),
    requestTimeoutMs: 1_000,
    onExchange: (ex: { status: number }) => `ex-${ex.status}`,
  }
  const recon = await runPhase0Recon({
    ...common,
    origins: [origin],
    reposDir: undefined,
    browser: null,
    personas: [],
  })
  await runRuntimeDeclaredSpecDiscovery({ ...common, handoff: recon.activeDiscovery })
  const rows = storage
    .listEndpoints(setup.runId)
    .map(e => `${e.method} ${e.pathTemplate}`)
    .sort()
  return { recon, rows }
}

const PERSONAS = {
  member: { tenant: 't1', role: 'member', headers: { authorization: MEMBER_TOKEN } },
} as const

/** CWE-306 differential: the member's create is the control, the identical anonymous create the probe. */
function missingAuthScript(origin: string, path: string): string {
  const sameOrigin = `{ Origin: '${origin}', Referer: '${origin}/' }`
  return `
    await kovo.http('anonymous', '/api/admin/audit', { method: 'POST', json: { ping: true }, headers: ${sameOrigin} })
    await kovo.http('member', '/api/admin/audit', { method: 'POST', json: { ping: true } })
    await kovo.http('member', '${path}', { method: 'POST', json: { title: 'owner-item' }, role: 'control' })
    await kovo.http('anonymous', '${path}', { method: 'POST', json: { title: 'anon-item' }, role: 'probe' })
  `
}

async function proveMissingAuth(
  t: TestContext,
  origin: string,
  path = '/api/admin/records',
): Promise<ProofScriptOutcome> {
  const rt = await createSeamScanRuntime({ target: origin, personas: PERSONAS })
  t.after(() => rt.dispose())
  return rt.kernel.runProofScript({
    oracle: 'missing_authentication',
    script: missingAuthScript(origin, path),
  })
}

describe('1. 401-root origin: live through Phase-0, vulnerable twin confirms, clean twin 0 FP', () => {
  test('an identical 401 on / and every nonce path never drops the origin from active discovery', async t => {
    const vulnerable = await serve(t, twinHandler('vulnerable'))
    const clean = await serve(t, twinHandler('clean'))

    for (const twin of [vulnerable, clean]) {
      const { recon } = await phase0ThenSpecDiscovery(t, twin.origin)
      assert.deepEqual(
        recon.skippedDeadHosts,
        [],
        `${twin.origin}: a 401 root is not transport_dead`,
      )
      assert.deepEqual(recon.activeDiscovery.liveOrigins, [twin.origin])
      assert.ok(twin.hits.includes('GET /openapi.json'), 'the runtime spec is probed on a 401 root')
    }
    const { rows } = await phase0ThenSpecDiscovery(t, vulnerable.origin)
    assert.deepEqual(rows, ['POST /api/admin/audit', 'POST /api/admin/records'])

    const vuln = await proveMissingAuth(t, vulnerable.origin)
    assert.equal(vuln.confirmed, true, JSON.stringify(vuln))
    assert.equal(vuln.round, 2)
    assert.ok(vuln.receiptId, 'a confirmation carries its receipt')

    const twinVerdict = await proveMissingAuth(t, clean.origin)
    assert.equal(
      twinVerdict.confirmed,
      false,
      `clean twin must never confirm: ${JSON.stringify(twinVerdict)}`,
    )
    assert.equal(twinVerdict.reasonCode, 'probe_denied')
    assert.equal(twinVerdict.receiptId, undefined)
  })
})

const reopen = (runId: string, origin: string): BrokerLoadEvent => ({
  kind: 'broker.origin_breaker_open',
  runId,
  origin,
  targetClass: 'local_lab',
  statusClass: 'origin_down',
  consecutiveOpens: 2,
  reason: 'Observed 5 connection resets/timeouts within 30s.',
  timestamp: Date.now(),
})

async function waitUntil(cond: () => boolean, ms = 3_000): Promise<void> {
  const deadline = Date.now() + ms
  while (!cond()) {
    if (Date.now() > deadline) assert.fail('condition not reached in time')
    await new Promise(r => setTimeout(r, 10))
  }
}

describe('2. multi-origin liveness over real loopback recovery probes', () => {
  test('one dead origin: the run continues, live-origin verdicts untouched; all dead: origin_liveness_lost', async t => {
    const live = await serve(t, twinHandler('vulnerable'))
    const dead = await refusedOrigin()
    const runId = `run-swarm-steering-multi-origin-${process.pid}`
    t.after(() => runAllRunDisposers(runId))
    const stops: string[] = []
    const failures: OriginLivenessLostError[] = []
    const counters = new Map<string, number>()
    const binding = withEnv({ KOVO_ORIGIN_RESTART_GRACE_MS: '150' }, () =>
      bindOriginLiveness({
        runId,
        target: [dead, live.origin],
        board: new SwarmBoard(() => {}),
        hostId: 'host',
        stop: reason => void stops.push(reason),
        fail: err => void failures.push(err),
        counter: name => void counters.set(name, (counters.get(name) ?? 0) + 1),
      }),
    )
    t.after(() => binding.unbind())

    brokerLoadEventFeed.publish(runId, reopen(runId, dead))
    await waitUntil(() => counters.has('origin.liveness_origin_lost'))
    assert.deepEqual(stops, [], 'a live approved origin remains: the run keeps going')
    // A breaker blip on the live origin is answered by its real recovery probe: it stays live.
    brokerLoadEventFeed.publish(runId, reopen(runId, live.origin))
    await waitUntil(() => counters.has('origin.liveness_recovered'))
    assert.deepEqual(stops, [])

    const confirmed = await proveMissingAuth(t, live.origin)
    assert.equal(confirmed.confirmed, true, JSON.stringify(confirmed))
    assert.deepEqual(binding.monitor.classifyProve(confirmed), confirmed)
    const refuted = await proveMissingAuth(t, live.origin, '/api/admin/audit')
    assert.equal(refuted.confirmed, false)
    assert.equal(refuted.reasonCode, 'probe_denied')
    assert.deepEqual(
      binding.monitor.classifyProve(refuted),
      refuted,
      'the live origin keeps its own reasonCode while the other origin is lost',
    )

    await live.close()
    brokerLoadEventFeed.publish(runId, reopen(runId, live.origin))
    await waitUntil(() => stops.length > 0)
    assert.deepEqual(stops, ['origin_liveness_lost'])
    assert.equal(failures.length, 1)
    assert.ok(failures[0] instanceof OriginLivenessLostError)
    assert.equal(failures[0]!.loss.origin, live.origin)
    assert.equal(counters.get('origin.liveness_lost'), 1)
    assert.equal(binding.monitor.classifyProve(refuted).reasonCode, 'infra_unavailable')
  })
})

/** `scripts/cli.ts`'s shebang flags (`hardenCliProcess` refuses to start without them). */
const CLI_NODE_FLAGS = [
  '--disable-proto=delete',
  '--enable-experimental-regexp-engine-on-excessive-backtracks',
  '--regexp-backtracks-before-fallback=10000',
]

const src = (path: string): string => JSON.stringify(pathToFileURL(join(REPO_ROOT, path)).href)

/**
 * Settles the scan's run as the live seam does, per `KOVO_TEST_ENGINE_END`: `all_dead` / `one_dead` run the real
 * liveness monitor over loopback origins into the real stop gate and stop-reason counter; `reason:<r>` reports `<r>`.
 */
const preload = join(scratch, 'engine-end-preload.mjs')
writeFileSync(
  preload,
  `
import { createServer } from 'node:http'
import { brokerLoadEventFeed } from ${src('src/server/boundary/transport/run-keyed-feed.ts')}
import { Execution } from ${src('src/server/execution.ts')}
import { bindOriginLiveness } from ${src('src/server/engine/coding-swarm/origin-liveness.ts')}
import { RunStopGate, runStopReason } from ${src('src/server/engine/coding-swarm/run-stop-gate.ts')}
import {
  SwarmRunFailedError, classifySwarmRunFailure, swarmRunFailureSettlement,
} from ${src('src/server/engine/coding-swarm/run-failure-settlement.ts')}
import { SwarmBoard } from ${src('src/server/engine/coding-swarm/swarm-board.ts')}
import { STOP_REASON_COUNTER_PREFIX, stopReasonOf } from ${src('src/server/engine/coding-swarm/types.ts')}

const end = process.env.KOVO_TEST_ENGINE_END ?? ''
const listen = server => new Promise(r => server.listen(0, '127.0.0.1', () => r(server.address().port)))
async function refused() {
  const server = createServer()
  const port = await listen(server)
  await new Promise(r => server.close(r))
  return 'http://127.0.0.1:' + port
}
async function until(cond) {
  const deadline = Date.now() + 3000
  while (!cond()) {
    if (Date.now() > deadline) throw new Error('liveness never settled')
    await new Promise(r => setTimeout(r, 10))
  }
}

async function livenessEnd(runId) {
  const live = end === 'one_dead' ? createServer((_req, res) => res.end('ok')) : null
  const origins = [await refused(), live ? 'http://127.0.0.1:' + (await listen(live)) : await refused()]
  const counters = {}
  const telemetry = { recordCounter: (n, d = 1) => void (counters[n] = (counters[n] ?? 0) + d), spendUsd: () => 0 }
  const gate = new RunStopGate({ telemetry }, { budgetUsd: 10 }, Date.now)
  const failures = []
  const binding = bindOriginLiveness({
    runId, target: origins, board: new SwarmBoard(() => {}), hostId: 'host',
    stop: () => gate.stop('origin_liveness_lost'), fail: err => failures.push(err),
    counter: (n, d = 1) => telemetry.recordCounter('coding_swarm.' + n, d),
  })
  for (const origin of live ? origins.slice(0, 1) : origins)
    brokerLoadEventFeed.publish(runId, {
      kind: 'broker.origin_breaker_open', runId, origin, targetClass: 'local_lab', statusClass: 'origin_down',
      consecutiveOpens: 2, reason: 'connection refused', timestamp: Date.now(),
    })
  // Wait for each mode's own terminal fact. A suspect origin still counts as live, so with all_dead the first lost
  // probe only ticks liveness_origin_lost; the run stops once the second probe settles too.
  await until(live
    ? () => counters['coding_swarm.origin.liveness_origin_lost'] === 1
    : () => gate.first !== null)
  binding.unbind()
  live?.close()
  const stopReason = runStopReason(gate.first, failures.length > 0, { rootExit: null })
  telemetry.recordCounter(STOP_REASON_COUNTER_PREFIX + stopReason)
  gate.dispose()
  return { failures, stopReason: stopReasonOf(counters) }
}

Execution.prototype.start = async function () {
  const [run] = this.storage.runnable()
  if (end.startsWith('reason:')) {
    this.storage.event(run.id, 'v9.option7.completed', 'completed', { stopReason: end.slice('reason:'.length) })
  } else {
    const { failures, stopReason } = await livenessEnd(run.id)
    if (failures.length > 0) {
      const settlement = classifySwarmRunFailure(failures, { provesRun: 1, confirmed: 0 })
      const err = new SwarmRunFailedError(failures, settlement, 'coordinator')
      this.storage.event(run.id, 'v9.option7.failed', err.message, {
        settlement: swarmRunFailureSettlement(err), stopReason,
      })
    } else this.storage.event(run.id, 'v9.option7.completed', 'completed', { stopReason })
  }
  // A failed engine with partial progress still settles the run row complete (live-adapters finalizeRun).
  this.storage.updateRun(run.id, { phase: 'complete', status: 'complete' })
}
`,
)

interface CliResult {
  readonly code: number | null
  readonly stderr: string
  readonly summary: Record<string, unknown>
}

function runScan(t: TestContext, end: string): Promise<CliResult> {
  const out = join(scratch, end.replace(/[^a-z_]/g, '-'))
  const args = [
    ...CLI_NODE_FLAGS,
    '--import',
    preload,
    'scripts/cli.ts',
    '--local-lab',
    '--origin',
    'http://127.0.0.1:9',
    '--no-llm',
    '--timeout-sec',
    '5',
    '--output-dir',
    out,
  ]
  const env = {
    ...process.env,
    KOVO_ALLOW_LOCAL_LAB: '1',
    KOVO_ORIGIN_RESTART_GRACE_MS: '150',
    KOVO_TEST_ENGINE_END: end,
    NODE_TEST_CONTEXT: '',
  }
  return new Promise((resolve, reject) => {
    const { child } = spawnDisposable(t, process.execPath, args, {
      cwd: REPO_ROOT,
      env,
      stdio: ['ignore', 'ignore', 'pipe'],
    })
    let stderr = ''
    child.stderr?.on('data', (chunk: Buffer) => (stderr += chunk.toString()))
    child.on('error', reject)
    child.on('close', code => {
      try {
        const summary = JSON.parse(readFileSync(join(out, 'summary.json'), 'utf8')) as Record<
          string,
          unknown
        >
        resolve({ code, stderr, summary })
      } catch (err) {
        reject(new Error(`no summary.json (exit ${code}): ${stderr}`, { cause: err }))
      }
    })
  })
}

describe('3. real process: scripts/cli.ts exits on the closed SwarmStopReason union', () => {
  test(
    'all origins dead exits 1, one dead exits 0; budget stops conclude; abort / unrecognized exit 1',
    { timeout: 20_000 },
    async t => {
      const [allDead, oneDead, deadline, aborted, unrecognized] = await Promise.all([
        runScan(t, 'all_dead'),
        runScan(t, 'one_dead'),
        runScan(t, 'reason:deadline'),
        runScan(t, 'reason:upstream_aborted'),
        runScan(t, 'reason:stop_reason_from_a_newer_engine'),
      ])

      assert.equal(allDead.code, 1, allDead.stderr)
      assert.equal(allDead.summary.exitCode, 1)
      assert.equal(allDead.summary.outcome, 'failed')
      assert.equal(allDead.summary.stopReason, 'origin_liveness_lost')
      assert.deepEqual(allDead.summary.settlement, { kind: 'engine_failure' })
      assert.match(
        allDead.stderr,
        /Scan stopped abnormally: outcome=failed stopReason=origin_liveness_lost/,
      )

      assert.equal(oneDead.code, 0, oneDead.stderr)
      assert.equal(oneDead.summary.outcome, 'completed')
      assert.equal(oneDead.summary.stopReason, 'finished')

      assert.equal(deadline.code, 0, deadline.stderr)
      assert.equal(deadline.summary.stopReason, 'deadline')

      assert.equal(aborted.code, 1, aborted.stderr)
      assert.equal(aborted.summary.outcome, 'completed')
      assert.match(
        aborted.stderr,
        /Scan stopped abnormally: outcome=completed stopReason=upstream_aborted/,
      )

      assert.equal(unrecognized.code, 1, unrecognized.stderr)
      assert.equal(unrecognized.summary.stopReason, 'stop_reason_from_a_newer_engine')
    },
  )
})
