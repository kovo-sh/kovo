/**
 * Run timeline, continuous loop: a universal proof that confirms two independent flaws in one round says so of both, with
 * each claim's receipt and the leads it settled. The app, kernel port, receipt plane, worker loop, board, recorder and
 * reader are real; the model's replies are scripted, and an in-memory sink stands in for the finding store.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test, { type TestContext } from 'node:test'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { bindHostReceiptPersistence } from '../src/server/engine/coding-swarm/seam-host-receipt.ts'
import { createSeamKernelPort } from '../src/server/engine/coding-swarm/seam-kernel-port.ts'
import { SharedReceiptCapsules } from '../src/server/engine/coding-swarm/shared-plane-receipts.ts'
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
import { callResultSchema } from '../src/server/observability/loop-call-facts.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { LoopReader } from '../src/server/observability/loop-timeline-reader.ts'
import { openLoopTimeline } from '../src/server/observability/loop-timeline.ts'
import type { RunTimelineEvent } from '../src/server/observability/step-record.ts'
import type { ProveExchangeStamper } from '../src/server/verify/coding-prove/prove-exchange-custody.ts'
import type { FindingSink } from '../src/server/verify/finding-sink.ts'
import { endsByTask } from './helpers/ends-by-task.ts'
import { operationKey } from './helpers/branded-seams.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { moneyLeft } from './helpers/main-part-money.ts'
import {
  NO_FRONTIER_STORE,
  NO_SEAM_RUN_CONTROLS,
  ZERO_SEAM_METRICS,
} from './helpers/seam-test-factory.ts'
import {
  type FixtureReply,
  type FixtureRequest,
  loopbackBrokerSend,
  loopbackPersonaInfos,
  type LoopbackPersona,
  startJsonFixture,
} from './helpers/universal-prove-loopback.ts'
import { hostOnlySession } from './helpers/worker-session-options.ts'
import { sourceRepoPort } from './helpers/source-repo.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const MEMBERS: readonly LoopbackPersona[] = [
  { handle: 'owner', tenant: 'tenant-a', role: 'member', token: 'owner-session-5e2a81c7d4' },
]
const ROWS = [
  { id: 1, name: 'first row of the catalogue' },
  { id: 2, name: 'second row of the catalogue' },
]

interface Flaws {
  /** The search splices its term into a condition. */
  readonly splices: boolean
  /** The preview evaluates the arithmetic it is sent. */
  readonly evaluates: boolean
}

const catalogueApp =
  (flaws: Flaws) =>
  ({ actor, url, json }: FixtureRequest): FixtureReply => {
    if (actor === null) return [401, { error: 'unauthorized' }]
    if (url.pathname === '/api/preview') {
      const text = String(json['text'])
      const product = (_: string, a: string, b: string) => String(BigInt(a) * BigInt(b))
      const evaluated = text.replace(/\{\{(\d+)\*(\d+)\}\}/g, product)
      return [200, { html: flaws.evaluates ? evaluated : text }]
    }
    if (url.pathname !== '/api/search') return [404, { error: 'not_found' }]
    const pairs = [...(url.searchParams.get('q') ?? '').matchAll(/(\d+)=(\d+)/g)]
    return [200, { rows: !flaws.splices || pairs.every(([, a, b]) => a === b) ? ROWS : [] }]
  }

const SCRIPT = `
  const u = kovo.user('owner')
  const math = kovo.mint('mathChallenge')
  const pair = kovo.mint('booleanPair', { baseValue: '42' })
  const search = (q: string) => u.fetch('/api/search', { query: { q } })
  const preview = (text: string) => u.fetch('/api/preview', { method: 'POST', json: { text } })
  await kovo.control('baseline', () => search(pair.base))
  await kovo.control('trueArm', () => search(pair.trueArm))
  await kovo.control('falseArm', () => search(pair.falseArm))
  await kovo.control(() => preview(math.benign))
  await kovo.probe(() => preview(math.expr))
`

/** The fact log of one app's hops, each stamped with its minted value's custody as the live egress stamps it. */
class StampedFactLog extends HostFactLog {
  stamper: ProveExchangeStamper | undefined
  override recordExchange(hop: Parameters<HostFactLog['recordExchange']>[0]) {
    const stamp = this.stamper?.({
      ...{ exchangeId: hop.exchangeId, origin: hop.origin, method: hop.method },
      ...{ pathAndQuery: hop.pathAndQuery, requestHeaders: hop.requestHeaders ?? {} },
      requestBody: hop.rawRequestBody ?? null,
    })
    return super.recordExchange({ ...hop, ...stamp })
  }
}

/** The run's kernel port, whose sink keeps one finding per flaw class, as the finding store does for one route each. */
function seamKernel(t: TestContext, runId: string, origin: string) {
  const factLog = new StampedFactLog()
  const brokered = loopbackBrokerSend(t, origin, MEMBERS, factLog)
  const sink: FindingSink = {
    confirm: ({ vulnClass }) => ({ findingId: `finding-${vulnClass}`, created: true }),
    confirmedPersisted: 0,
  }
  const unavailable = <const R extends string>(reason: R) =>
    ({ kind: 'unavailable', reason }) as const
  return createSeamKernelPort(
    {
      runId,
      seam: {
        ...NO_SEAM_RUN_CONTROLS,
        frontierStore: NO_FRONTIER_STORE,
        getMetrics: ZERO_SEAM_METRICS,
        hostRuntime: liveHostRuntime,
        browser: null,
        v9CrossOriginRead: null,
        v9CrossSiteOrigin: null,
        hostPassiveIntrospect: { kind: 'unavailable' },
        v9TargetLogs: unavailable('no_lab_target'),
        v9DbSnapshot: unavailable('no_lab_db'),
        v9PlaneCaptures: unavailable('no_lab_ext'),
        v9StatementJournal: unavailable('test_no_lab_db'),
        v9LabCopy: { state: () => ({ kind: 'idle' }) },
        v9ForkUniverse: unavailable('no_lab_fork'),
        v9FsSentinel: { kind: 'host_local_tmp', reason: 'loopback_fixture' },
        onEvent: () => {},
        storage: {
          event: () => {},
          recordProofAttempt: () => {},
          run: id => ({ id, approvedPersonaIds: [] }),
        },
        swarmRuntime: {
          persistSwarmLead: () => {},
          factLog,
          persistProveArtifact: () => {},
          persistHostConfirmedReceipt: bindHostReceiptPersistence({ sink, factLog, secrets: [] }),
        },
      },
      counters: new Map(),
      bump: () => {},
    },
    (persona, req, signal, custody) => {
      factLog.stamper = custody // the script awaits every hop, so one is in flight at a time
      return brokered(persona, req, signal)
    },
    [origin],
    loopbackPersonaInfos(MEMBERS),
  )
}

function scriptedLlm(commands: readonly string[]): SwarmLlmPort {
  let calls = 0
  return {
    model: 'mock',
    contextWindow: 200_000,
    calls: () => calls,
    spendUsd: () => 0,
    complete: async (): Promise<SwarmLlmResponse> => {
      const command = commands[calls++]
      const args = JSON.stringify({ command, stdin: SCRIPT })
      const call = {
        id: `c${calls}`,
        type: 'function',
        function: { name: 'bash', arguments: args },
      }
      return {
        text: command === undefined ? 'done' : '',
        toolCalls: command === undefined ? [] : [call as SwarmLlmResponse['toolCalls'][number]],
        finishReason: command === undefined ? 'stop' : 'tool_calls',
        usage: { inputTokens: 10, cachedInputTokens: 0, outputTokens: 5, costUsd: 0 },
        model: 'mock',
      }
    },
  }
}

/** A worker proves the script `proofs` times, with one lead open on each flaw's input. */
async function timelineOf(t: TestContext, flaws: Flaws, proofs: number) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-timeline-claims-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const origin = await startJsonFixture(t, MEMBERS, catalogueApp(flaws))
  const events: RunTimelineEvent[] = []
  const sink = {
    event: (_run: string, kind: string, _message: string, detail: Record<string, unknown>) =>
      void events.push({ kind, detail: structuredClone(detail) }),
  }
  const clock = { wallNow: () => Date.now(), monotonicNow: () => performance.now() }
  const recorded = openLoopTimeline(sink, 'run-1', 'file-1', clock)
  const llm = scriptedLlm(Array.from({ length: proofs }, () => 'kovo-run --prove'))
  const ports = inertScanRuntimePorts()
  const rt: MinimalSwarmRuntime = {
    ...ports,
    // The session is a sub-worker nobody announced: record it as the one agent of the run.
    loopTimeline: {
      ...recorded,
      openAgent: agent => recorded.openAgent({ ...agent, kind: 'root' }),
    },
    allowedOrigins: [origin],
    llm,
    personas: [{ id: 'owner', authenticated: true, tenant: 'tenant-a', role: 'member' }],
    broker: { send: async () => ({ status: 200, headers: {}, body: '{}' }), factLogCount: () => 0 },
    kernel: seamKernel(t, ports.runId, origin),
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    repo: sourceRepoPort(),
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: () => {},
      spendUsd: () => 0,
      mainPartMoney: () => moneyLeft(1, 0),
      elapsedSec: () => 1,
    },
    surface: { read: () => null },
  }
  const board = new SwarmBoard()
  const capsules = new SharedReceiptCapsules({
    ...{ runId: ports.runId, secrets: () => [], count: () => {} },
  })
  t.after(() => capsules.dispose())
  board.bindReceiptPlane(capsules)
  const lead = (route: string, oracle: string, name: string) =>
    board.postLead(
      ...(['root', 'src', `${name} reaches a sink`, { kind: 'model_authored' }] as const),
      { origin: null, route: operationKey(route), oracle },
      ...([null, null, { kind: 'param', name }] as const),
    ).event.seq
  const leads = {
    search: lead('GET /api/search', 'query_differential', 'q'),
    preview: lead('POST /api/preview', 'compute_expr', 'text'),
  }
  const { confirmed } = await runMinimalCodingWorker({
    ...{
      rt,
      llm: endsByTask(llm),
      board,
      ledger: createSwarmRunLedger(),
      workerId: 'w1',
      area: 'src',
    },
    ...{ target: origin, sessionId: 's-w1', ...hostOnlySession(join(dir, 'w1')) },
    ...{ signal: new AbortController().signal, admitTurn: () => true },
    ...{ contextWindow: 32_000, toolOutputMaxBytes: 16_384 },
    role: { kind: 'subworker', duty: 'prover', brief: '' },
  })
  const loop = new LoopReader(events, false)
  assert.equal(loop.unreadableRecords, 0)
  const unread = () => ({ kind: 'unavailable', reason: 'none' }) as const
  const stepIds = loop.chat('root')!.turns.flatMap(turn => turn.stepIds)
  const calls = stepIds.flatMap(id => {
    const { row, detail } = loop.stepPage(id, unread)!
    if (detail.kind !== 'tool_called') return []
    return [{ result: row.result, moved: detail.leads.map(({ kind, seq }) => [kind, seq]) }]
  })
  assert.deepEqual(calls.pop(), { result: { kind: 'finished' }, moved: [] }, 'its `end_task`')
  return { calls, leads, confirmed, counted: loop.phase().agents[0]!.confirmed }
}

test('a proof of two flaws records both claims and both settled leads, and a repeat scores neither', async t => {
  const { calls, leads, confirmed, counted } = await timelineOf(
    t,
    { splices: true, evaluates: true },
    2,
  )
  const claims = (scored: boolean) => ({
    ...{ kind: 'confirmed', receiptId: 'finding-sqli_boolean', scored },
    alsoConfirmed: [{ oracle: 'compute_expr', receiptId: 'finding-ssti', scored }],
  })
  const moved = [
    ['confirmed', leads.search],
    ['confirmed', leads.preview],
  ]
  assert.deepEqual(calls, [
    { result: claims(true), moved },
    { result: claims(false), moved: [] },
  ])
  assert.equal(confirmed.length, 2)
  assert.equal(counted, 2, 'the agent is counted as many confirmations as the board took from it')
})

test('a fixed flaw adds no claim and moves no lead', async t => {
  const one = await timelineOf(t, { splices: false, evaluates: true }, 1)
  const result = { kind: 'confirmed', receiptId: 'finding-ssti', scored: true }
  assert.deepEqual(one.calls, [
    { result: { ...result, alsoConfirmed: [] }, moved: [['confirmed', one.leads.preview]] },
  ])
  assert.equal(one.counted, 1)

  const none = await timelineOf(t, { splices: false, evaluates: false }, 1)
  assert.equal(none.calls[0]?.result?.kind, 'rejected')
  assert.deepEqual([none.calls[0]?.moved, none.counted], [[], 0])
})

test('a record written before further claims were kept still reads', () => {
  const old = { kind: 'confirmed', receiptId: 'r1', scored: true }
  assert.deepEqual(callResultSchema.parse(old), { ...old, alsoConfirmed: [] })
})
