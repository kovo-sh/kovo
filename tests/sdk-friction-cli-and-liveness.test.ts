/**
 * SDK-Friction #5 (<5s, $0, loopback only):
 *   - `kovo-run --prove` with an empty / whitespace stdin and no `--from` exits NON-zero (2) with one actionable text
 *     line, or under `--json` ONE document `{ ok: false, error: "empty_proof_script", hint }`; never a round;
 *   - `--json` on a `--prove` line prints the verdict as its JSON document, never an exit-2 refusal;
 *   - persistent `origin_down`: the REAL broker re-opens its origin breaker after the half-open probe against a
 *     127.0.0.1 origin that only answers 503 (`consecutiveOpens > 1` on the run-keyed load-event feed) while a single
 *     open followed by a healthy response stays a blip; a re-open makes the origin suspect and only a recovery probe
 *     that gets no answer for the whole restart grace is loss (`origin-restart-grace.test.ts` covers the recovery); the
 *     engine then publishes `origin.liveness_lost`, stops the run (`origin_liveness_lost`), settles it failed, and
 *     relabels unconfirmed proves `infra_unavailable`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { brokerLoadEventFeed } from '../src/server/boundary/transport/run-keyed-feed.ts'
import type { BrokerLoadEvent, Grant } from '../src/server/boundary/transport/broker.ts'
import { BrokerCircuitOpen } from '../src/server/boundary/transport/broker.ts'
import { RequestAdmissionEngine } from '../src/server/boundary/transport/request-admission.ts'
import type { ProofScriptInput } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { parseKovoRunCommand } from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import {
  OriginLivenessLostError,
  OriginLivenessMonitor,
  type OriginLivenessLoss,
  type OriginRecoveryWatch,
} from '../src/server/engine/coding-swarm/origin-liveness.ts'
import { SwarmRunFailedError } from '../src/server/engine/coding-swarm/run-failure-settlement.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type {
  SwarmLlmPort,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import {
  createSwarmRunLedger,
  runMinimalCodingWorker,
  type MinimalSwarmRuntime,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'
import { withEnv } from './helpers/with-env.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { hostOnlySession } from './helpers/worker-session-options.ts'
import { kovoRunCommandOf } from './helpers/kovo-run-command.ts'
import { moneyLeft } from './helpers/main-part-money.ts'
import { endsByTask } from './helpers/ends-by-task.ts'
import { sourceRepoPort } from './helpers/source-repo.ts'

const TARGET = 'http://app.test'
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})
const freshDir = (): string => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-sdk-friction-'))
  dirs.push(d)
  return d
}

// ---- Scripted LLM + fake runtime ----

let seq = 0
const bash = (command: string, stdin?: string) => ({
  id: `c-${++seq}`,
  type: 'function' as const,
  function: {
    name: 'bash',
    arguments: JSON.stringify(stdin === undefined ? { command } : { command, stdin }),
  },
})
const reply = (toolCalls: SwarmLlmResponse['toolCalls']): SwarmLlmResponse => ({
  text: toolCalls.length === 0 ? 'done' : '',
  toolCalls,
  finishReason: toolCalls.length === 0 ? 'stop' : 'tool_calls',
  usage: { inputTokens: 10, cachedInputTokens: 0, outputTokens: 5, costUsd: 0 },
  model: 'mock',
})
const finishScan = (): SwarmLlmResponse =>
  reply([
    {
      id: `c-${++seq}`,
      type: 'function' as const,
      function: { name: 'finish_scan', arguments: '{"disposition":"inconclusive","summary":"x"}' },
    },
  ])

function scriptedLlm(step: (idx: number) => SwarmLlmResponse) {
  const snapshots: string[][] = []
  const port = endsByTask({
    model: 'mock',
    contextWindow: 200_000,
    calls: () => snapshots.length,
    spendUsd: () => 0,
    async complete(req) {
      snapshots.push(req.messages.map(m => JSON.stringify(m)))
      await new Promise(r => setImmediate(r))
      return step(snapshots.length - 1)
    },
  })
  return { port, snapshots }
}

function fakeRuntime(
  llm: SwarmLlmPort,
  onProve: (input: ProofScriptInput) => void | Promise<void> = () => {},
  runId?: string,
) {
  const counters = new Map<string, number>()
  const proofScripts: ProofScriptInput[] = []
  const rt: MinimalSwarmRuntime = {
    ...inertScanRuntimePorts(),
    ...(runId !== undefined ? { runId } : {}),
    allowedOrigins: [TARGET],
    llm,
    personas: [{ id: 'alice', authenticated: true, tenant: null, role: null }],
    broker: { send: async () => ({ status: 200, headers: {}, body: '{}' }), factLogCount: () => 0 },
    kernel: testKernelPort({
      listOracles: () => ['bola'],
      runProofScript: async input => {
        proofScripts.push(input)
        await onProve(input)
        return {
          confirmed: false,
          oracle: input.oracle,
          round: 1,
          failedStage: 'http_error',
          reasonCode: 'transport_error',
          errorClass: 'http_error',
          hint: 'transport_error: connect ECONNREFUSED',
        }
      },
    }),
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    repo: sourceRepoPort(),
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: (n, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
      spendUsd: () => 0,
      mainPartMoney: () => moneyLeft(1, 0),
      elapsedSec: () => 1,
    },
    surface: { read: () => null },
  }
  return { rt, counters, proofScripts }
}

/** Tool results the worker appended after its first turn (the second LLM request's tail). */
const firstTurnResults = (snapshots: readonly string[][], n: number): string[] =>
  snapshots[1]!.slice(-n).map(m => (JSON.parse(m) as { content: string }).content)

// ---- 1. CLI: empty stdin + --json alias ----

describe('kovo-run --prove: empty stdin is a non-zero usage error (JSON only under --json)', () => {
  it('empty and whitespace-only stdin exit 2 with { ok:false, error:"empty_proof_script" } and run no round', async () => {
    const llm = scriptedLlm(i =>
      i === 0
        ? reply([
            bash('kovo-run --prove bola --json'),
            bash('kovo-run --prove bola --json', ' \n\t\n'),
            bash("kovo-run --prove bola --json <<'EOF'\nEOF"),
            bash('kovo-run --prove bola'),
          ])
        : reply([]),
    )
    const f = fakeRuntime(llm.port)
    await runMinimalCodingWorker({
      rt: f.rt,
      llm: llm.port,
      board: new SwarmBoard(),
      ledger: createSwarmRunLedger(),
      workerId: 'w1',
      area: 'repo:svc',
      target: TARGET,
      sessionId: 's-w1',
      ...hostOnlySession(join(freshDir(), 'w1')),
      signal: new AbortController().signal,
      admitTurn: () => true,
      contextWindow: 32_000,
      toolOutputMaxBytes: 16_384,
      role: { kind: 'subworker', duty: 'prover', brief: '' },
    })
    const outs = firstTurnResults(llm.snapshots, 4)
    assert.equal(outs.length, 4)
    assert.equal(
      outs[3],
      "exit=2\nkovo-run: provide the proof script (<<'EOF' or stdin) or --from r<N>: stdin was empty. " +
        'Run: kovo-run --help',
    )
    for (const out of outs.slice(0, 3)) {
      assert.ok(out.startsWith('exit=2\n{'), out)
      assert.ok(!out.includes('usage: kovo-run'), 'never the help text')
      const doc = JSON.parse(out.slice('exit=2\n'.length)) as Record<string, unknown>
      assert.equal(doc.ok, false)
      assert.equal(doc.error, 'empty_proof_script')
      assert.equal(doc.confirmed, false)
      assert.equal(doc.oracle, 'bola')
      assert.match(doc.hint as string, /<<'EOF'.*--from r<N>/)
    }
    assert.equal(f.proofScripts.length, 0, 'no round ran')
    assert.equal(f.counters.get('coding_swarm_minimal.tool.invalid_args'), 4)
  })

  it('a script-less --dry-run (and its --oracle alias) reaches the host checklist, audit mode included', async () => {
    const llm = scriptedLlm(i =>
      i === 0
        ? reply([bash('kovo-run --prove bola --dry-run'), bash('kovo-run --oracle bola --dry-run')])
        : reply([]),
    )
    const f = fakeRuntime(llm.port)
    await runMinimalCodingWorker({
      rt: f.rt,
      llm: llm.port,
      board: new SwarmBoard(),
      ledger: createSwarmRunLedger(),
      workerId: 'w1',
      area: 'repo:svc',
      target: TARGET,
      sessionId: 's-w1',
      ...hostOnlySession(join(freshDir(), 'w1')),
      signal: new AbortController().signal,
      admitTurn: () => true,
      contextWindow: 32_000,
      toolOutputMaxBytes: 16_384,
      role: { kind: 'subworker', duty: 'prover', brief: '' },
    })
    assert.deepEqual(
      f.proofScripts.map(p => [p.oracle, p.script, p.dryRun]),
      [
        ['bola', '', true],
        ['bola', '', true],
      ],
    )
    assert.equal(f.counters.get('coding_swarm_minimal.tool.invalid_args'), undefined)
  })

  it('other --prove usage errors carry the same { ok:false, error:"usage_error" } shape', () => {
    const doc = JSON.parse(
      parseKovoRunCommand(['--prove', 'bola', '--bogus', '--json']) as string,
    ) as Record<string, unknown>
    assert.equal(doc.ok, false)
    assert.equal(doc.error, 'usage_error')
  })
})

describe('kovo-run --prove --json prints the JSON verdict', () => {
  it('parses on --prove / --prove= lines (with --dry-run too) instead of exiting 2', () => {
    const a = kovoRunCommandOf('prove', ['--prove', 'bola', '--json'])
    assert.deepEqual([a.oracle, a.json, a.dryRun], ['bola', true, false])
    assert.equal(typeof parseKovoRunCommand(['--prove=bola', '--dry-run', '--json']), 'object')
  })

  it('a real worker session prints the --json v2 document of the same verdict it prints as plain text', async () => {
    const llm = scriptedLlm(i =>
      i === 0
        ? reply([
            bash('kovo-run --prove bola --json', 'await kovo.user("alice").fetch("/v/1")'),
            bash('kovo-run --prove bola', 'await kovo.user("alice").fetch("/v/1")'),
          ])
        : reply([]),
    )
    const f = fakeRuntime(llm.port)
    await runMinimalCodingWorker({
      rt: f.rt,
      llm: llm.port,
      board: new SwarmBoard(),
      ledger: createSwarmRunLedger(),
      workerId: 'w1',
      area: 'repo:svc',
      target: TARGET,
      sessionId: 's-w1',
      ...hostOnlySession(join(freshDir(), 'w1')),
      signal: new AbortController().signal,
      admitTurn: () => true,
      contextWindow: 32_000,
      toolOutputMaxBytes: 16_384,
      role: { kind: 'subworker', duty: 'prover', brief: '' },
    })
    assert.equal(f.proofScripts.length, 2, 'both lines ran a proof')
    const [withJson, without] = firstTurnResults(llm.snapshots, 2)
    assert.ok(withJson!.startsWith('exit=1\n{'), withJson)
    const doc = JSON.parse(withJson!.slice('exit=1\n'.length))
    assert.equal(doc.version, 2)
    assert.equal(doc.repeatCount.crossRoute, 1)
    assert.ok(without!.startsWith('exit=1\nREJECTED ['), without)
    // The same verdict: one header grammar line, staged p1 (--json) then p2 (plain text).
    const plain = without!.slice('exit=1\n'.length).split('\n')
    assert.equal(plain[0], doc.header)
    assert.equal(doc.saved, '/kovo-scratch/exchanges/p1.{js,out,json}')
    assert.equal(plain.at(-1), 'saved: /kovo-scratch/exchanges/p2.{js,out,json}')
  })
})

// ---- 2. Persistent origin_down: the real broker producer ----

function makeGrant(origin: string): Grant {
  return {
    origin,
    tier: 2,
    allowLocalLab: true,
    maxRpsPerOrigin: 50,
    canRead: candidate => candidate === origin,
    audit: () => {},
  }
}

/** A loopback origin whose status the test flips (503 = a dead container behind its proxy, 200 = up). */
async function flippableOrigin() {
  let status = 503
  const server = createServer((_req, res) => {
    res.writeHead(status, { 'content-type': 'text/plain' })
    res.end(String(status))
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  return {
    origin,
    set: (s: number) => void (status = s),
    close: () =>
      new Promise<void>(r => {
        server.close(() => r())
        server.closeAllConnections()
      }),
  }
}

const BACKOFF_MS = 40

async function brokerFor(origin: string, runId: string) {
  const broker = new SealedRunBroker({
    admissionEngine: new RequestAdmissionEngine({ env: { KOVO_ALLOW_LOCAL_LAB: '1' } }),
    circuit5xxThreshold: 2,
    circuitBackoffBaseMs: BACKOFF_MS,
  })
  const grant = makeGrant(origin)
  const send = async () => {
    const req = {
      origin,
      method: 'GET' as const,
      pathAndQuery: '/health',
      runId,
      hopCustody: 'host_choreography' as const,
      egress: { plane: 'script_http', roundId: null } as const,
    }
    try {
      return (await broker.executeHttp(req, grant, AbortSignal.timeout(4_000))).status
    } catch (err) {
      if (err instanceof BrokerCircuitOpen) return 'open'
      throw err
    }
  }
  return { broker, send }
}

const sleep = (ms: number) => new Promise(r => setTimeout(r, ms))

/** A recovery probe that never gets an answer within the grace window (a permanently dead container). */
const neverRecovers: OriginRecoveryWatch = async () => ({
  kind: 'unrecovered',
  lastError: 'fetch failed (ECONNREFUSED)',
  attempts: 3,
})
const monitorFor = (target: string, onLost: (l: OriginLivenessLoss) => void, counted?: string[]) =>
  new OriginLivenessMonitor({
    target,
    onLost,
    awaitRecovery: neverRecovers,
    counter: name => void counted?.push(name),
  })

describe('persistent origin_down: broker breaker re-open is the liveness authority', () => {
  it('a breaker re-open after its half-open probe + an unanswered restart grace trips liveness (run-keyed feed)', async t => {
    const o = await flippableOrigin()
    t.after(() => o.close())
    const runId = 'run-liveness-dead'
    const { broker, send } = await brokerFor(o.origin, runId)
    t.after(() => broker.closeTransport())
    const events: BrokerLoadEvent[] = []
    const losses: OriginLivenessLoss[] = []
    const monitor = monitorFor(o.origin, l => losses.push(l))
    const unbind = brokerLoadEventFeed.subscribe(runId, e => {
      events.push(e)
      monitor.observe(e)
    })
    t.after(unbind)
    assert.equal(await send(), 503)
    assert.equal(await send(), 'open') // threshold 2: the first open
    assert.equal(losses.length, 0, 'one open may be a blip')
    await sleep(BACKOFF_MS * 3)
    assert.equal(await send(), 'open') // half-open probe answered 503 again: re-open
    await sleep(0) // the (never-answered) recovery probe settles the suspect origin as lost
    const opens = events.filter(e => e.kind === 'broker.origin_breaker_open')
    assert.deepEqual(
      opens.map(e => [e.statusClass, e.consecutiveOpens]),
      [
        ['origin_down', 1],
        ['origin_down', 2],
      ],
    )
    assert.equal(losses.length, 1)
    assert.equal(losses[0]!.origin, o.origin)
    assert.equal(losses[0]!.status, 503)
    assert.equal(losses[0]!.consecutiveOpens, 2)
  })

  it('a blip (one open, then a healthy response, then a new open) never trips liveness', async t => {
    const o = await flippableOrigin()
    t.after(() => o.close())
    const runId = 'run-liveness-blip'
    const { broker, send } = await brokerFor(o.origin, runId)
    t.after(() => broker.closeTransport())
    const losses: OriginLivenessLoss[] = []
    const monitor = monitorFor(o.origin, l => losses.push(l))
    t.after(brokerLoadEventFeed.subscribe(runId, e => monitor.observe(e)))
    assert.equal(await send(), 503)
    assert.equal(await send(), 'open')
    await sleep(BACKOFF_MS * 3)
    o.set(200)
    assert.equal(await send(), 200) // the container came back: consecutiveOpens resets
    o.set(503)
    assert.equal(await send(), 503)
    assert.equal(await send(), 'open')
    assert.equal(losses.length, 0)
  })

  it('ignores throttled opens, other origins, and other runs', async () => {
    const losses: OriginLivenessLoss[] = []
    const m = monitorFor(TARGET, l => losses.push(l))
    const base = {
      kind: 'broker.origin_breaker_open' as const,
      runId: 'r',
      targetClass: 'local_lab' as const,
    }
    const ev = (over: Partial<BrokerLoadEvent>): BrokerLoadEvent =>
      ({
        ...base,
        origin: TARGET,
        from: 'live_target',
        reason: 'x',
        timestamp: 0,
        statusClass: 'origin_down',
        consecutiveOpens: 3,
        ...over,
      }) as BrokerLoadEvent
    m.observe(ev({ statusClass: 'throttled', status: 429 }))
    m.observe(ev({ origin: 'http://other.test' }))
    m.observe(ev({ kind: 'broker.route_breaker_open' }))
    assert.equal(losses.length, 0)
    m.observe(ev({}))
    m.observe(ev({}))
    await sleep(0)
    m.observe(ev({}))
    await sleep(0)
    assert.equal(losses.length, 1, 'one probe per suspect episode; latches at the first loss')
    assert.equal(losses[0]!.status, null, 'transport-failure open (no status)')
    // The feed is run-keyed: another run's breaker never reaches this run's listener.
    const seen: string[] = []
    const unbind = brokerLoadEventFeed.subscribe('run-a', e => seen.push(e.runId ?? ''))
    brokerLoadEventFeed.publish('run-b', ev({ runId: 'run-b' }))
    brokerLoadEventFeed.publish('run-a', ev({ runId: 'run-a' }))
    unbind()
    brokerLoadEventFeed.publish('run-a', ev({ runId: 'run-a' }))
    assert.deepEqual(seen, ['run-a'])
  })

  it('relabels only unconfirmed, non-preflight verdicts while suspect / after the loss as infra_unavailable', async () => {
    const m = monitorFor(TARGET, () => {})
    const rejected = {
      confirmed: false,
      oracle: 'bola',
      round: 1 as const,
      reasonCode: 'transport_error',
    }
    assert.deepEqual(m.classifyProve(rejected), rejected, 'untouched while live')
    m.observe({
      kind: 'broker.origin_breaker_open',
      runId: 'r',
      origin: TARGET,
      from: 'live_target',
      statusClass: 'origin_down',
      status: 502,
      consecutiveOpens: 2,
      reason: 'Observed 5 HTTP 502 responses',
      timestamp: 0,
    })
    const during = m.classifyProve(rejected)
    assert.equal(during.reasonCode, 'infra_unavailable')
    assert.match(during.hint!, /^origin_restart_suspected .*HTTP 502.*was transport_error/)
    await sleep(0)
    const out = m.classifyProve(rejected)
    assert.equal(out.reasonCode, 'infra_unavailable')
    assert.equal(out.confirmed, false)
    assert.match(
      out.hint!,
      /^origin_liveness_lost: .*HTTP 502.*restart grace.*ECONNREFUSED.*was transport_error/,
    )
    const confirmed = { ...rejected, confirmed: true, round: 2 as const, reasonCode: undefined }
    assert.equal(m.classifyProve(confirmed), confirmed)
    const preflight = { ...rejected, preflightRefused: true as const }
    assert.equal(m.classifyProve(preflight), preflight)
  })
})

// ---- 3. Engine: fail fast on liveness loss ----

describe('coding-swarm engine fails fast when the target origin dies', () => {
  it('publishes origin.liveness_lost, stops (origin_liveness_lost) and settles the run failed after ONE turn', async () => {
    const runId = 'run-engine-dead-origin'
    const llm = scriptedLlm(i =>
      i === 0
        ? reply([bash('kovo-run --prove bola', 'await kovo.user("alice").fetch("/v/1")')])
        : finishScan(),
    )
    const dead = (n: number): BrokerLoadEvent => ({
      kind: 'broker.origin_breaker_open',
      runId,
      origin: TARGET,
      from: 'live_target',
      statusClass: 'origin_down',
      consecutiveOpens: n,
      reason: 'Observed 5 connection resets/timeouts within 30s.',
      timestamp: 0,
    })
    // The prove's sends meet a dead origin: the broker opens, half-opens, and re-opens its breaker; the prove spans
    // the (short) restart grace, during which the host's recovery probe gets no answer from the unresolvable target.
    let counters: Map<string, number> = new Map()
    const f = fakeRuntime(
      llm.port,
      async () => {
        ;[1, 2].forEach(n => brokerLoadEventFeed.publish(runId, dead(n)))
        assert.equal(counters.get('coding_swarm.origin.restart_suspected'), 1)
        for (let i = 0; i < 200 && !counters.has('coding_swarm.origin.liveness_lost'); i++)
          await sleep(10)
      },
      runId,
    )
    counters = f.counters
    const env = { KOVO_WORKER_CONCURRENCY: '1', KOVO_ORIGIN_RESTART_GRACE_MS: '200' }
    const err = await withEnv(env, () =>
      codingSwarmEngine.run(f.rt, {
        target: TARGET,
        budgetUsd: 1,
        deadlineMs: undefined,
        signal: undefined,
      }),
    ).then(
      () => assert.fail('the run must fail closed'),
      (e: unknown) => e,
    )
    assert.ok(err instanceof SwarmRunFailedError, String(err))
    const lost = err.errors.find(
      e => e instanceof OriginLivenessLostError,
    ) as OriginLivenessLostError
    assert.ok(lost, 'the infra failure rides the settlement')
    assert.equal(lost.loss.consecutiveOpens, 2)
    assert.equal(f.counters.get('coding_swarm.origin.liveness_lost'), 1)
    assert.equal(f.counters.get('coding_swarm.origin.liveness_recovered'), undefined)
    assert.equal(f.counters.get('coding_swarm.stop.origin_liveness_lost'), 1)
    assert.equal(llm.snapshots.length, 1, 'no LLM turn after the loss')
    assert.equal(f.proofScripts.length, 1)
    // A late event after the run ended reaches no listener (the feed subscription was released).
    brokerLoadEventFeed.publish(runId, dead(3))
    assert.equal(f.counters.get('coding_swarm.origin.liveness_lost'), 1)
  })
})
