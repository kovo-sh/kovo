/**
 * Explorer-to-prover signal fidelity (Rung 1, hermetic, `$0`, < 5s, real board / sink / ledger / worker loop):
 *   F-14  a lead longer than the board display ceiling persists uncut (redacted); only the board line is clipped;
 *   F-15  confirmations, leads and settlements of operations multiplexed on one URL stay distinct;
 *   F-22  a source-registered `?action=` or `#protocol-op` handler is its own route row, with its own handler file;
 *   F-16  an unauthenticated-vs-authenticated split never consumes the split between principals;
 *   F-24  a reply cut at the output ceiling is joined with its continuation, or kept when none arrives.
 */
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { SWARM_BOARD_ENTRY_TEXT_MAX_BYTES } from '../src/server/core/budgets/run-safety-budgets-swarm.ts'
import type {
  ExploreScriptExchange,
  ProofScriptOutcome,
  RuntimeSourceLead,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { renderRouteLedgerDiff } from '../src/server/engine/coding-swarm/kovo-run-diff.ts'
import { SOURCE_ROUTES_FILE } from '../src/server/engine/coding-swarm/shared-plane-readme.ts'
import { SourceLeadEmitter } from '../src/server/engine/coding-swarm/source-leads.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import {
  operationMatchesLeadRoute,
  SwarmBoard,
} from '../src/server/engine/coding-swarm/swarm-board.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { type WireAnomaly } from '../src/server/engine/coding-swarm/seam-surface-anomaly.ts'
import type {
  SwarmLlmPort,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import {
  createSwarmRunLedger,
  runMinimalCodingWorker,
  type MinimalSwarmRuntime,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { WorkerTurnShape } from '../src/server/engine/coding-swarm/worker-turn-shape.ts'
import { bindSwarmLeadPersistence } from '../src/server/engine/live-adapters.ts'
import { Store } from '../src/server/store.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { selectUnifiedReviewCandidates } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import { discoveredOps } from './helpers/route-coverage.ts'
import { hostOnlySession } from './helpers/worker-session-options.ts'
import { hostOnlyPlaneOf } from '../src/server/engine/coding-swarm/run-artifacts.ts'
import { tapExchanges } from './helpers/route-hops.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { leadWitnessesOf } from './helpers/lead-witness.ts'

const TARGET = 'http://app-a.test'
const OP_A = 'POST /graphql#gql:mutation:OpA'
const OP_B = 'POST /graphql#gql:mutation:OpB'
const ACTION_A = 'POST /index.php?action=a'
const ACTION_B = 'POST /index.php?action=b'

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'sa-w6-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function routeLedger() {
  const posted: WireAnomaly[] = []
  const counters: Record<string, number> = {}
  const member = (id: string, role: string) => ({ id, authenticated: true, tenant: 't1', role })
  const ledger = new RunSurfaceAdapter({
    ledger: new RunSurfaceLedger(),
    target: TARGET,
    counter: (n, d = 1) => void (counters[n] = (counters[n] ?? 0) + d),
    personas: [
      { id: 'anon', authenticated: false },
      member('alice', 'member'),
      member('bob', 'member'),
      member('root', 'admin'),
    ],
    onAnomaly: a => void posted.push(a),
  })
  return { ledger, posted, counters, kinds: () => posted.map(a => a.kind) }
}

function boardHarness(t: TestContext, postSourceLead: (l: RuntimeSourceLead) => void = () => {}) {
  const dir = tempDir(t)
  const repoRoot = join(dir, 'repo')
  mkdirSync(repoRoot)
  for (const file of ['a.ts', 'b.ts']) writeFileSync(join(repoRoot, file), 'handler()\n')
  const hostDir = join(dir, 'shared')
  const { ledger } = routeLedger()
  const sourceRoutes = new SourceRouteSink()
  const plane = { hostDir, mountedAt: '/kovo-shared' }
  sourceRoutes.bind({ repoRoot, plane, routeLedger: ledger, spillRouteCoverage: () => {} })
  const cuts: number[] = []
  const board = new SwarmBoard(n => void cuts.push(n))
  const emitter = new SourceLeadEmitter({
    rt: { kernel: { postSourceLead } } as unknown as MinimalSwarmRuntime,
    board,
    workerId: 'w1',
    area: 'src',
    role: { kind: 'subworker', brief: 'read handlers' },
    plane: hostOnlyPlaneOf(tmpdir()),
    ledger: { sourceRoutes },
  })
  const run = (argv: readonly string[], stdin?: string) => {
    const out = emitter.runBoardCommand(argv, stdin)
    assert.equal(out.exitCode, 0, out.text)
    return out.text
  }
  const rows = () =>
    readFileSync(join(hostDir, SOURCE_ROUTES_FILE), 'utf8')
      .trimEnd()
      .split('\n')
      .map(l => JSON.parse(l) as { method: string; pathTemplate: string })
      .map(r => `${r.method} ${r.pathTemplate}`)
  return { board, cuts, run, rows, ledger, sourceRoutes }
}

describe('F-14: a durable lead is uncut', () => {
  it('the board line is clipped while board_leads holds the whole redacted text', t => {
    const store = new Store(tempDir(t))
    t.after(() => store.close())
    const { id: projectId } = store.createProject({
      requestId: randomUUID(),
      name: 'Uncut leads',
      seeds: ['https://app-a.example'],
      environment: 'public',
    })
    const { id: runId } = store.createRun({
      requestId: randomUUID(),
      projectId,
      goal: 'Persist uncut leads.',
      sourceMode: 'public',
      capabilityTier: 2,
      budgetUsd: 5,
      budgetRequests: 200,
      maxRpsPerOrigin: 30,
      workerConcurrency: 2,
      workerMaxTurns: 20,
    })
    const secret = 'synthetic-canary-value-7f3a'
    const persist = bindSwarmLeadPersistence(store, store.run(runId), [
      { value: secret, placeholder: '[persona:a:token]' },
    ])
    const h = boardHarness(t, persist)
    const body = 'handler detail '.repeat(300)
    assert.ok(body.length > SWARM_BOARD_ENTRY_TEXT_MAX_BYTES)
    const lead = (tail: string) =>
      h.run(['lead', 'src', '--route', 'GET /docs/:id', `${body}${tail} ${secret} end`])
    lead('tail-1')
    // The same first 2 KiB and length, another conclusion: a different lead.
    lead('tail-2')
    assert.match(lead('tail-2'), /already on the board/)

    const events = h.board.readDeltaSince(0).events
    assert.equal(events.length, 2)
    for (const e of events) {
      assert.ok(e.kind === 'note')
      assert.match(e.text, /bytes omitted at the board entry ceiling\]$/)
      assert.doesNotMatch(e.text, /tail-/)
    }
    assert.ok(h.cuts.length > 0, 'the display cut stays reported')
    assert.deepEqual(
      store.listBoardLeads(runId).map(l => l.text),
      ['tail-1', 'tail-2'].map(tail => `${body}${tail} [persona:a:token] end`),
    )
  })
})

function runtime(o: Partial<MinimalSwarmRuntime>): MinimalSwarmRuntime {
  return {
    ...inertScanRuntimePorts(),
    allowedOrigins: [TARGET],
    personas: [{ id: 'alice', authenticated: true, tenant: null, role: null }],
    broker: { send: async () => ({ status: 200, headers: {}, body: '{}' }), factLogCount: () => 0 },
    kernel: testKernelPort(),
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    surface: { read: () => null },
    repo: null,
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: () => {},
      spendUsd: () => 0,
      elapsedSec: () => 0,
    },
    ...o,
  }
}

type Turn = Partial<Pick<SwarmLlmResponse, 'text' | 'toolCalls' | 'finishReason'>>

/** One real child session over scripted provider turns; the run stops admitting turns once they are spent. */
async function childSession(
  t: TestContext,
  turns: readonly Turn[],
  kernel: Partial<MinimalSwarmRuntime['kernel']> = {},
) {
  const durable: string[] = []
  let served = 0
  const llm: SwarmLlmPort = {
    model: 'mock',
    contextWindow: 128_000,
    calls: () => served,
    spendUsd: () => 0,
    complete: async () => ({
      text: '',
      toolCalls: [],
      finishReason: 'stop',
      usage: { inputTokens: 1, cachedInputTokens: 0, outputTokens: 1, costUsd: 0 },
      model: 'mock',
      ...turns[served++],
    }),
  }
  const board = new SwarmBoard(() => {})
  const dir = tempDir(t)
  const result = await runMinimalCodingWorker({
    role: { kind: 'subworker', brief: '' },
    rt: runtime({
      kernel: testKernelPort({ postSourceLead: l => void durable.push(l.text), ...kernel }),
    }),
    llm,
    board,
    ledger: createSwarmRunLedger(),
    workerId: 'w1',
    area: 'src',
    target: TARGET,
    sessionId: 's-w1',
    ...hostOnlySession(join(dir, 'w1')),
    signal: new AbortController().signal,
    admitTurn: () => served < turns.length,
    contextWindow: 128_000,
    toolOutputMaxBytes: 16_384,
  })
  return { result, durable, board }
}

describe('F-15: one operation key from the prover to the board', () => {
  it('confirmations of operations multiplexed on one URL each board; a repeat of one does not', async t => {
    const proofs = [
      { probeDispatch: '', pathTemplate: '/graphql', probeProtocolOp: 'gql:mutation:OpA' },
      { probeDispatch: '', pathTemplate: '/graphql', probeProtocolOp: 'gql:mutation:OpB' },
      { probeDispatch: '?action=a', pathTemplate: '/index.php', probeProtocolOp: null },
      { probeDispatch: '?action=b', pathTemplate: '/index.php', probeProtocolOp: null },
      { probeDispatch: '?action=b', pathTemplate: '/index.php', probeProtocolOp: null },
    ]
    let settled = 0
    const prove = {
      id: 'c',
      type: 'function' as const,
      function: {
        name: 'bash',
        arguments: JSON.stringify({ command: 'kovo-run --prove bola', stdin: 'return 1' }),
      },
    }
    const { result, board } = await childSession(
      t,
      proofs.map((_, i) => ({
        toolCalls: [{ ...prove, id: `c${i}` }],
        finishReason: 'tool_calls',
      })),
      {
        listOracles: () => ['bola'],
        runProofScript: async () => {
          const proof = proofs[settled++]!
          const receiptId = `receipt-${settled}`
          return {
            ...{ oracle: 'bola', round: 2, confirmed: true, consoleLines: [] },
            ...proof,
            probeMethod: 'POST',
            receiptId,
          } as unknown as ProofScriptOutcome
        },
      },
    )
    assert.equal(settled, proofs.length)
    const boarded = board
      .readDeltaSince(0)
      .events.flatMap(e => (e.kind === 'confirmed' ? [e.operationKey] : []))
    assert.deepEqual(boarded, [OP_A, OP_B, ACTION_A, ACTION_B])
    assert.deepEqual(
      result.confirmed.map(c => c.subject),
      boarded,
    )
  })

  it('a lead keeps its operation, and only that operation settles it', t => {
    const h = boardHarness(t)
    for (const route of [OP_A, OP_B, ACTION_A, ACTION_B])
      h.run(['lead', 'src', '--route', route, 'no owner check'])
    const routes = h.board
      .readDeltaSince(0)
      .events.flatMap(e => (e.kind === 'note' && e.audience === 'lead' ? [e.route] : []))
    assert.deepEqual(routes, [OP_A, OP_B, ACTION_A, ACTION_B])
    const names = (route: string, operationKey: string): boolean =>
      operationMatchesLeadRoute({ origin: null, route }, { origin: null, operationKey })
    assert.equal(names(OP_A, OP_A), true)
    assert.equal(names(OP_A, OP_B), false)
    assert.equal(names(ACTION_A, ACTION_B), false)
    assert.equal(names('POST /graphql', OP_B), true, 'a bare URL lead')
    assert.equal(names(OP_A, 'POST /graphql'), false)
  })

  it('the source review places an operation lead on the origin serving its URL', () => {
    const [primary, second] = ['https://app-a.example', 'https://app-b.example']
    const [review] = selectUnifiedReviewCandidates(
      {
        leads: [],
        witnessesOf: () => leadWitnessesOf([]),
        observedDenialsOf: () => [],
        authority: NO_RUN_AUTHORITY,
        effects: WIRE_ONLY,
        secrets: [],
        source: {
          ...NO_SOURCE_FACTS,
          approvedOrigins: [primary, second],
          routes: [{ origin: second, method: 'POST', pathTemplate: '/graphql' }],
          boardLeads: [
            {
              ...{ id: 'p1', area: 'src', route: OP_A, origin: null, routePath: null },
              ...{ oracle: 'bola', text: 'No check.' },
            },
          ],
        },
      },
      hostDrawOf({ kind: 'seeded', seed: 1 }),
    )
    assert.ok(review?.kind === 'source_review')
    assert.equal(review.case.subject.origin, second)
    assert.equal(review.case.subject.operationKey, OP_A)
  })
})

describe('F-22: source routes keep their dispatched operation', () => {
  it('each handler is its own row, owed route and handler file; a REST query is still dropped', t => {
    const h = boardHarness(t)
    const batch = [
      `${OP_A} a.ts:1`,
      `${OP_B} b.ts:1`,
      `${ACTION_A} a.ts:1`,
      `${ACTION_B} b.ts:1`,
      'POST /orgs/{orgId}#next-action:save a.ts:1',
      'GET /items/{id}?sort=asc a.ts:1',
    ]
    assert.match(h.run(['route', '-'], batch.join('\n')), /^registered 6 .*route_ledger=6d\/0s/)
    const ops = [
      ...[OP_A, OP_B, ACTION_A, ACTION_B],
      'POST /orgs/:orgId#next-action:save',
      'GET /items/:id',
    ]
    assert.deepEqual(h.rows(), ops)
    assert.deepEqual(
      discoveredOps(h.ledger),
      ops.map(op => op.replace(':orgId', ':id')),
    )
    assert.equal(h.sourceRoutes.areaOfRoute(OP_A), 'a.ts')
    assert.equal(h.sourceRoutes.areaOfRoute(OP_B), 'b.ts')
    assert.equal(h.sourceRoutes.areaOfRoute(ACTION_B), 'b.ts')
    h.run(['route', '-'], 'POST /rpc b.ts:1')
    assert.equal(h.sourceRoutes.areaOfRoute('POST /rpc#jsonrpc:wipe'), 'b.ts')
  })
})

describe('F-16: authentication and principal splits', () => {
  let seq = 0
  const ex = (persona: string, status: number): ExploreScriptExchange => ({
    exchangeId: `e${(seq += 1)}`,
    persona,
    method: 'GET',
    path: '/api/docs/1',
    status,
    bytes: 2,
    preview: '{}',
    bodyDigest: `sha256:${seq}`,
    foreignCanaryHits: [],
  })
  const folded = (t: TestContext, ...rounds: ExploreScriptExchange[][]) => {
    const h = routeLedger()
    const plane = tempDir(t)
    const diffs = rounds.map((exchanges, i) =>
      renderRouteLedgerDiff(
        h.ledger.foldExplore({
          ...{ workerId: 'w1', roundId: `r${i + 1}` },
          exchanges: tapExchanges(h.ledger, TARGET, exchanges),
          ...{ personaCount: 4, plane },
        }),
      ),
    )
    return { ...h, diffs }
  }

  it('an anonymous 401 never swallows a later same-role split', t => {
    const h = folded(t, [ex('anon', 401), ex('alice', 200)], [ex('bob', 403)])
    assert.deepEqual(h.kinds(), ['authentication_split', 'principal_split'])
    assert.match(h.posted[1]!.detail, /alice:auth 200 .*bob:auth 403/)
    assert.doesNotMatch(h.posted[1]!.detail, /anon/)
    assert.deepEqual(h.diffs, [
      'GET /api/docs/:id: authentication status split (anon 401 w1:r1, alice 200 w1:r1)',
      'GET /api/docs/:id: principal status split (alice 200 w1:r1, bob 403 w1:r2)',
    ])
  })

  it('role gating posts its raw principal split, beside the anonymous denial split', t => {
    const gated = [ex('root', 200), ex('alice', 403), ex('bob', 403)]
    assert.deepEqual(folded(t, gated).kinds(), ['principal_split'])
    assert.deepEqual(folded(t, [ex('anon', 401), ...gated]).kinds(), [
      'authentication_split',
      'principal_split',
    ])
  })

  it('an anonymous answer in a bucket a principal drew first still splits from the rest', t => {
    const h = folded(t, [ex('alice', 200), ex('bob', 403), ex('anon', 401)])
    assert.deepEqual(h.kinds(), ['authentication_split', 'principal_split'])
    assert.match(h.posted[0]!.detail, /alice:auth 200 .*anon:unauth 401/)
  })
})

describe('F-24: a reply cut at the output ceiling', () => {
  const cut = (text: string): Turn => ({ text, finishReason: 'length' })

  it('persists and reports one joined reply', async t => {
    const joined = 'orders skip the owner check; refunds skip the tenant check'
    const { result, durable } = await childSession(t, [
      cut('orders skip the owner '),
      cut('check; refunds skip '),
      { text: 'the tenant check' },
      { text: 'done' },
    ])
    assert.equal(result.stopReason, 'finished')
    assert.deepEqual(durable, [joined, 'done'])
    assert.equal(result.summary, `${joined}\n\ndone`)
  })

  it('a session stopped before the continuation keeps the cut part', async t => {
    const { result, durable } = await childSession(t, [cut('orders skip the owner ')])
    assert.equal(result.stopReason, 'budget')
    assert.deepEqual(durable, ['orders skip the owner'])
    assert.equal(result.summary, 'orders skip the owner')
  })

  it('an empty glitch between the parts is re-asked, and a tool call ends the cut reply', () => {
    const shape = new WorkerTurnShape()
    shape.noteTurn({ text: 'first ', toolCalls: [] })
    shape.holdCutReply()
    shape.noteTurn({ text: '', toolCalls: [] })
    assert.equal(shape.textOnlyTurn().kind, 'retry')
    shape.noteTurn({ text: 'second', toolCalls: [{}] })
    shape.noteTurn({ text: 'verdict', toolCalls: [] })
    assert.equal(shape.reply, 'verdict')
    assert.equal(shape.exitSummary(), 'first second\n\nverdict')
  })
})
