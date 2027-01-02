/**
 * DJ-SSA Wave 3, the life of a board lead (Rung 1, `$0`): the transition table itself, then the production board, source
 * sink, `kovo-board` verbs, turn boundary and engine. Every proof outcome comes from the real kernel over 127.0.0.1 apps;
 * only the LLM and, in the engine run, the kernel port are scripted.
 *   (a) a proof the policy review will decide settles its prover's lead, and the prover's stop never opens it again;
 *   (b) a proof whose control the target enforced rules its lead out by its own `p<N>`;
 *   (c) `release` gives back only the caller's own claim;
 *   (d) a lead on several lines and requests keeps them all, and one confirmation on any of its requests settles it;
 *   (e) a claim holder is shown what other workers drew on its lead's routes;
 *   (f) `claim --next-lead` and `note` are retired.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime-proof.ts'
import type { ExploreScriptExchange } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { BoardLeadLifecycle } from '../src/server/engine/coding-swarm/board-lead-lifecycle.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { recordBoardConfirmation } from '../src/server/engine/coding-swarm/host-confirmation-boarding.ts'
import { runKovoBoardCommand } from '../src/server/engine/coding-swarm/kovo-board-command.ts'
import { OriginLivenessMonitor } from '../src/server/engine/coding-swarm/origin-liveness.ts'
import type { ReportedDrop } from '../src/server/engine/coding-swarm/dropped-cases.ts'
import {
  transitionLead,
  type BoardLeadState,
  type LeadLifecycleEvent,
} from '../src/server/engine/coding-swarm/lead-state-machine.ts'
import {
  attestedOriginOf,
  confirmedSubjectOf,
} from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import { settledOracleRefsOf } from '../src/server/engine/coding-swarm/seam-receipt-identity.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { agenticConfirmationOf } from '../src/server/engine/coding-swarm/shared-plane-receipts.ts'
import { readLedgerRows } from '../src/server/engine/coding-swarm/source-leads.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import {
  deliverBoardDelta,
  freshTurnBoundary,
} from '../src/server/engine/coding-swarm/turn-boundary.ts'
import type { SwarmLlmResponse } from '../src/server/engine/coding-swarm/worker-loop.ts'
import {
  crossScript,
  proveOnForks,
  TWO_WORKSPACES,
  useAuthzLoopbackHost,
} from './helpers/authz-core-loopback.ts'
import { chaosRuntime } from './helpers/engine-chaos-harness.ts'
import { tapExchanges } from './helpers/route-hops.ts'
import { boardLeadHost, FINISHED, factBoundBoard } from './helpers/swarm-board-test-factory.ts'

useAuthzLoopbackHost()

const TARGET = 'http://app-a.test'
const ORACLE = 'cross_tenant_read'
const REPORT = 'GET /api/reports/:id'
const FILE = 'src/reports.ts'

/** The spelling of it that walks past a guard of the raw path. */
const RAW_REPORT = 'GET /api/%72eports/:id'

const REASONS = {
  raw_path: 'same_operation_refusal',
  decoded_path: 'probe_not_ok_or_empty_data',
  none: 'effect_policy_open',
} as const

/**
 * One proof of a foreign report over the real kernel: confirmed (`raw_path`, the vulnerable app), enforced by the target
 * (`decoded_path`, its clean twin), or left to the policy review (`none`: every member reads every report). It runs on lab
 * copies unless `universe` says `live`.
 */
const prove = async (guard: keyof typeof REASONS, universe: 'forks' | 'live' = 'forks') => {
  const raw = crossScript(guard !== 'none')
  const script = guard === 'raw_path' ? raw : raw.replaceAll('%72eports', 'reports')
  const { out, why } = await proveOnForks({
    ...{ oracle: ORACLE, tenants: TWO_WORKSPACES },
    ...{ script, guard, universe },
  })
  assert.equal(out.confirmed, guard === 'raw_path', why)
  assert.equal(out.reasonCode, REASONS[guard], why)
  return out
}

function harness(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-dj-ssa-w3-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  mkdirSync(join(dir, 'src'))
  writeFileSync(
    join(dir, FILE),
    Array.from({ length: 90 }, (_, i) => `const line${i + 1} = ${i + 1}`).join('\n'),
  )
  const { board, counters } = factBoundBoard()
  const sources = new SourceRouteSink()
  const routeLedger = new RunSurfaceAdapter({
    ledger: new RunSurfaceLedger(),
    target: TARGET,
    counter: () => {},
    personas: ['olga', 'mia'].map(id => ({ id, authenticated: true })),
    onAnomaly: a => board.leads.observeAnomaly(a),
  })
  const plane = { hostDir: join(dir, 'shared'), mountedAt: '/kovo-shared' }
  sources.bind({ repoRoot: dir, plane, routeLedger, spillRouteCoverage: () => {} })
  const readWire = (cursor: number) =>
    readLedgerRows(plane.hostDir, cursor, () => assert.fail('an unparsable ledger row'))
  const host = boardLeadHost({ readWire })
  const run = (workerId: string, ...argv: string[]) =>
    runKovoBoardCommand(board, workerId, argv, undefined, sources, host)
  let sent = 0
  return {
    ...{ board, counters, routeLedger, readWire },
    ok: (workerId: string, ...argv: string[]) => {
      const out = run(workerId, ...argv)
      assert.equal(out.exitCode, 0, out.text)
      return out.text
    },
    refused: (workerId: string, reason: RegExp, ...argv: string[]) => {
      const head = board.head
      const out = run(workerId, ...argv)
      assert.equal(out.exitCode, 2, out.text)
      assert.match(out.text, reason)
      assert.equal(board.head, head, 'a refused verb posts nothing')
    },
    states: () => board.leads.rows().map(r => r.state.kind),
    stop: (workerId: string) =>
      void board.recordWorkerLifecycle(workerId, { phase: 'stopped', cause: FINISHED }),
    explore: (workerId: string, roundId: string, persona: string, op: string, status: number) => {
      const [method = '', path = ''] = op.split(' ')
      const exchange: ExploreScriptExchange = {
        ...{ exchangeId: `e${++sent}`, persona, method, path, status },
        universe: { kind: 'canonical' as const },
        ...{ bytes: 2, preview: '{}', bodyDigest: `sha256:${sent}`, foreignCanaryHits: [] },
      }
      routeLedger.foldExplore({
        ...{ workerId, roundId, personaCount: 2, plane: plane.hostDir },
        exchanges: tapExchanges(routeLedger, TARGET, [exchange]),
      })
    },
    /** Board a kernel outcome the way `kovo-run --prove` does: only a confirmed one with a receipt. */
    boardOutcome: (workerId: string, out: ProofScriptOutcome) => {
      if (!out.confirmed || !out.receiptId) return 'not_confirmed'
      const settles = settledOracleRefsOf(ORACLE, null, out)
      const subject = confirmedSubjectOf(out)
      const { receiptId } = out
      const input = agenticConfirmationOf(
        board,
        workerId,
        { oracle: ORACLE, settles, subject, origin: attestedOriginOf(out), receiptId },
        'return 1',
      )
      return recordBoardConfirmation(board, { confirmedByOracle: {} }, input, () => {}).kind
    },
  }
}

const lead = (text: string, ...flags: string[]) => ['lead', 'src', ...flags, text]
const onReport = (text: string, oracle = ORACLE) =>
  lead(text, '--route', REPORT, '--oracle', oracle)
const acquit = (seq: string, round: string) => [
  ...['acquit', seq, '--basis', 'wire', '--round', round],
  'the other workspace is refused',
]

describe('transitionLead', () => {
  const STATES = {
    open: { kind: 'open', openRevision: 1 },
    claimed: { kind: 'claimed', workerId: 'w1', wireCursor: 5 },
    acquitted: { kind: 'acquitted', workerId: 'w1', basis: 'wire', reason: 'refused' },
    reproduced_unadmitted: { kind: 'reproduced_unadmitted', roundId: 'w1:r0' },
    routed: { kind: 'routed', routedSeq: 9 },
    settled_confirmed: { kind: 'settled_confirmed', receiptId: 'rcpt-0', oracle: 'bola' },
    settled_policy_sealed: { kind: 'settled_policy_sealed', roundId: 'w1:p0', oracle: null },
  } as const satisfies { [K in BoardLeadState['kind']]: Extract<BoardLeadState, { kind: K }> }
  /** Each event as the holder (`w1`) causes it. */
  const EVENTS = {
    claimed: { kind: 'claimed', workerId: 'w1', wireCursor: 7 },
    released: { kind: 'released', workerId: 'w1', revision: 8 },
    proof_confirmed: { kind: 'proof_confirmed', receiptId: 'rcpt-1', oracle: 'idor' },
    proof_policy_sealed: { kind: 'proof_policy_sealed', roundId: 'w1:p1', oracle: 'idor' },
    review_dropped: { kind: 'review_dropped', roundId: 'w1:p0', revision: 8 },
    acquitted: { kind: 'acquitted', workerId: 'w1', basis: 'wire', reason: 'refused' },
    reproduced: { kind: 'reproduced', workerId: 'w1', roundId: 'w1:r1' },
    routed: { kind: 'routed', routedSeq: 3 },
    worker_stopped: { kind: 'worker_stopped', workerId: 'w1', revision: 8 },
  } as const satisfies {
    [K in LeadLifecycleEvent['kind']]: Extract<LeadLifecycleEvent, { kind: K }>
  }
  const confirmed = { kind: 'settled_confirmed', receiptId: 'rcpt-1', oracle: 'idor' } as const
  const sealed = { kind: 'settled_policy_sealed', roundId: 'w1:p1', oracle: 'idor' } as const
  const routed = { kind: 'routed', routedSeq: 3 } as const
  const reopened = { kind: 'open', openRevision: 8 } as const
  /** Every step the table takes; any pair not named here leaves the state as it was. */
  const MOVES: {
    readonly [S in BoardLeadState['kind']]: Partial<
      Record<LeadLifecycleEvent['kind'], BoardLeadState>
    >
  } = {
    open: {
      claimed: { kind: 'claimed', workerId: 'w1', wireCursor: 7 },
      proof_confirmed: confirmed,
      proof_policy_sealed: sealed,
      routed,
    },
    claimed: {
      released: reopened,
      worker_stopped: reopened,
      proof_confirmed: confirmed,
      proof_policy_sealed: sealed,
      acquitted: { kind: 'acquitted', workerId: 'w1', basis: 'wire', reason: 'refused' },
      reproduced: { kind: 'reproduced_unadmitted', roundId: 'w1:r1' },
      routed,
    },
    acquitted: {
      claimed: { kind: 'claimed', workerId: 'w1', wireCursor: 7 },
      proof_confirmed: confirmed,
    },
    reproduced_unadmitted: { proof_confirmed: confirmed },
    settled_policy_sealed: { proof_confirmed: confirmed, review_dropped: reopened },
    routed: {},
    settled_confirmed: {},
  }

  for (const state of Object.values(STATES))
    it(`${state.kind}: every event`, () => {
      for (const event of Object.values(EVENTS)) {
        const next = transitionLead(state, event)
        const move = MOVES[state.kind][event.kind]
        if (move === undefined) assert.equal(next, state, `${event.kind} moves nothing`)
        else assert.deepEqual(next, move, event.kind)
      }
    })

  it('a dropped review reopens only the lead its own proof settled', () => {
    const other = { ...EVENTS.review_dropped, roundId: 'w1:p9' }
    assert.equal(transitionLead(STATES.settled_policy_sealed, other), STATES.settled_policy_sealed)
  })

  it('nobody but its holder gives up, rules out or takes over a claim', () => {
    const { claimed, released, acquitted, reproduced, worker_stopped } = EVENTS
    for (const event of [claimed, released, acquitted, reproduced, worker_stopped])
      assert.equal(transitionLead(STATES.claimed, { ...event, workerId: 'w2' }), STATES.claimed)
  })
})

describe('(a) a proof sealed for the policy review', () => {
  it("settles its prover's lead for good: no stop opens it, nobody proves it again, a confirmation still wins", async t => {
    const h = harness(t)
    const out = await prove('none')
    const spellings = ['--route', REPORT, '--route', RAW_REPORT]
    h.ok('w1', ...lead('a foreign report opens', ...spellings, '--oracle', ORACLE))
    h.ok('w1', ...onReport('no token on it', 'csrf_bypass'))
    h.ok(
      'w1',
      ...lead('another report route', '--route', 'GET /api/invoices/:id', '--oracle', ORACLE),
    )
    for (const seq of ['1', '2', '3']) h.ok('w2', 'claim', seq)
    h.board.leads.observeProof('w2', ['p1'], out)
    assert.deepEqual(h.states(), ['settled_policy_sealed', 'claimed', 'claimed'])
    h.stop('w2')
    assert.deepEqual(h.states(), ['settled_policy_sealed', 'open', 'open'])
    assert.equal(h.counters.get('board.lead_settled_policy_sealed'), 1)
    assert.doesNotMatch(h.ok('w3', 'leads', '--open'), /#1 /)
    assert.match(
      h.ok('w3', 'leads'),
      /^\[sealed for policy review by proof w2:p1 \(cross_tenant_read\)\] #1 lead /,
    )
    h.refused('w3', /#1 is already settled: sealed for policy review/, 'claim', '1')
    assert.equal(h.board.confirmedCount, 0, 'a sealed effect is no confirmation')
    assert.equal(h.boardOutcome('w3', await prove('raw_path')), 'boarded')
    assert.equal(h.states()[0], 'settled_confirmed')
  })

  it("settles the prover's own unclaimed lead, never another worker's; of two unnamed ones it holds, neither", async t => {
    const h = harness(t)
    const out = await prove('none')
    h.ok('w2', ...onReport('mine, never claimed'))
    h.ok('w1', ...onReport('held by its reader'))
    h.ok('w1', ...onReport('held by nobody'))
    h.ok('w1', 'claim', '2')
    for (const text of ['one', 'two']) h.ok('w1', ...lead(text, '--route', REPORT))
    for (const seq of ['4', '5']) h.ok('w2', 'claim', seq)
    h.board.leads.observeProof('w2', ['p1'], out)
    assert.deepEqual(h.states(), ['settled_policy_sealed', 'claimed', 'open', 'claimed', 'claimed'])
    h.ok('w2', 'release', '5')
    h.board.leads.observeProof('w2', ['p2'], out)
    assert.deepEqual(h.states().slice(3), ['settled_policy_sealed', 'open'])
  })
})

describe('(a2) a case the policy review dropped', () => {
  const FORK = { kind: 'fork', forkId: 'fork-b' } as const
  /** The review's word on the proof `out`, whose probe is the last request of its round. */
  const drop = (
    h: ReturnType<typeof harness>,
    out: ProofScriptOutcome,
    ranOn: ReportedDrop['ranOn'],
  ) =>
    h.board.leads.observeDroppedCase({
      ...{ probeExchangeId: out.timeline!.at(-1)!.exchangeId, ranOn },
      changedBy: ['PATCH /api/members/9 -> 200'],
      announce: line => h.board.postNote('host', line),
    })

  for (const order of ['after the seal', 'before the seal'] as const)
    it(`reopens its lead once, and says which requests changed the copy (${order})`, async t => {
      const h = harness(t)
      const [first, second] = [await prove('none'), await prove('none')]
      h.ok('w1', ...onReport('a foreign report opens'))
      h.ok('w2', 'claim', '1')
      if (order === 'before the seal') drop(h, first, FORK)
      const seen = h.board.head
      h.board.leads.observeProof('w2', ['p1'], first)
      if (order === 'after the seal') drop(h, first, FORK)
      assert.deepEqual(h.states(), ['open'])
      const { opened } = h.board.leads.openSnapshot({ delivered: seen, read: h.board.head })
      assert.deepEqual(
        opened.map(r => r.lead.seq),
        [1],
      )
      const notes = h.board.readDeltaSince(seen).events.flatMap(e => ('text' in e ? [e.text] : []))
      assert.deepEqual(notes, [
        'lead #1 is open again: the policy review dropped proof w2:p1, because other writes had changed the copy it ' +
          'ran on: PATCH /api/members/9 -> 200',
      ])
      // Every later pass of the review reports the same case again.
      h.ok('w3', 'claim', '1')
      drop(h, first, FORK)
      h.board.leads.observeProof('w3', ['p1'], second)
      drop(h, first, FORK)
      assert.deepEqual(h.states(), ['settled_policy_sealed'], 'the new proof is another case')
      assert.equal(h.counters.get('board.lead_reopened_review_dropped'), 1)
      assert.equal(h.board.confirmedCount, 0)
    })

  for (const ranOn of [{ kind: 'canonical' }, { kind: 'unattested' }] as const)
    it(`stays settled when its probe ran on no copy (${ranOn.kind})`, async t => {
      const h = harness(t)
      const out = await prove('none')
      h.ok('w1', ...onReport('a foreign report opens'))
      h.ok('w2', 'claim', '1')
      h.board.leads.observeProof('w2', ['p1'], out)
      const { head } = h.board
      drop(h, out, ranOn)
      assert.deepEqual(h.states(), ['settled_policy_sealed'])
      assert.equal(h.board.head, head)
    })
})

describe('(b) a proof whose control the target enforced', () => {
  it('rules its lead out by its own round; one of another worker, class or time does not', async t => {
    const h = harness(t)
    const out = await prove('decoded_path')
    h.ok('w1', ...onReport('a foreign report opens'))
    h.ok('w1', ...onReport('a member reads it', 'intra_tenant_rbac'))
    h.ok('w1', ...onReport('claimed too late'))
    h.board.leads.observeProof('w2', ['p1'], out)
    for (const seq of ['1', '2']) h.ok('w2', 'claim', seq)
    h.refused('w2', /proof p1 settled before you claimed the lead/, ...acquit('1', 'p1'))
    h.board.leads.observeProof('w3', ['p2'], out)
    h.refused('w2', /recorded no exchange of your explore round p2/, ...acquit('1', 'p2'))
    h.board.leads.observeProof('w2', ['p2'], out)
    h.refused('w2', /judged cross_tenant_read, not the lead's/, ...acquit('2', 'p2'))
    h.ok('w2', 'claim', '3')
    h.refused('w2', /proof p2 settled before you claimed/, ...acquit('3', 'p2'))
    assert.match(h.ok('w2', ...acquit('1', 'p2')), /^acquitted #1 for .* on wire evidence/)
    assert.deepEqual(h.states(), ['acquitted', 'claimed', 'claimed'])
  })

  it('a vulnerable or a policy-open proof rules nothing out', async t => {
    const h = harness(t)
    // Its prover proves one route while it holds a lead on it that the proof does not settle.
    h.ok('w1', ...onReport('no token on it', 'csrf_bypass'))
    h.ok('w2', 'claim', '1')
    h.board.leads.observeProof('w2', ['p1'], await prove('none'))
    h.refused('w2', /judged the proof on round p1 and left its claim open/, ...acquit('1', 'p1'))
    h.board.leads.observeProof('w2', ['p2'], await prove('raw_path'))
    h.refused('w2', /recorded no exchange of your explore round p2/, ...acquit('1', 'p2'))
    assert.deepEqual(h.states(), ['claimed'])
  })

  it('stays with an unrouted lead whose request is attached after the proof', async t => {
    const h = harness(t)
    h.ok('w1', 'lead', '--at', `${FILE}:7`, '--oracle', ORACLE, 'no owner check')
    h.ok('w2', 'claim', '1')
    h.board.leads.observeProof('w2', ['p1'], await prove('decoded_path'))
    h.ok('w2', 'attach', '1', '--route', REPORT)
    h.ok('w2', ...acquit('2', 'p1'))
    assert.deepEqual(h.states(), ['routed', 'acquitted'])
  })
})

describe('(b2) a proof round the host calls an outage', () => {
  it('rules nothing out, and may still be proved again', async t => {
    const h = harness(t)
    const monitor = new OriginLivenessMonitor({
      ...{ target: TARGET, onLost: () => {}, counter: () => {} },
      awaitRecovery: () => new Promise(() => {}),
    })
    t.after(() => monitor.dispose())
    // Only a round that used the live target can be explained by its outage.
    const judged = await prove('decoded_path', 'live')
    monitor.observe({
      ...{ kind: 'broker.origin_breaker_open', runId: 'r', origin: TARGET, timestamp: 0 },
      ...{ statusClass: 'origin_down', consecutiveOpens: 2, reason: 'resets' },
      from: 'live_target',
    })
    const out = monitor.classifyProve(judged)
    assert.equal(out.reasonCode, 'infra_unavailable')
    h.ok('w1', ...onReport('a foreign report opens'))
    h.ok('w2', 'claim', '1')
    h.board.leads.observeProof('w2', ['p1'], out)
    h.refused('w2', /recorded no exchange of your explore round p1/, ...acquit('1', 'p1'))
    assert.deepEqual(h.states(), ['claimed'])
    h.board.leads.observeProof('w2', ['p2'], judged)
    h.ok('w2', ...acquit('1', 'p2'))
  })
})

describe('(c) release', () => {
  it("gives back only the caller's own claim, and tells the Root", t => {
    const h = harness(t)
    for (const text of ['one', 'two']) h.ok('w1', ...onReport(text))
    h.refused('w2', /#1 is open: only the worker holding its claim/, 'release', '1')
    h.ok('w2', 'claim', '1')
    h.ok('w3', 'claim', '2')
    h.refused('w2', /#2 is claimed by w3: only the worker/, 'release', '2')
    h.refused('w2', /#9 is not a lead/, 'release', '9')
    h.refused('w2', /name the one lead number/, 'release', '1', 'blocked')
    const seen = h.board.head
    assert.equal(h.ok('w2', 'release', '#1'), 'released #1: it is open again')
    assert.deepEqual(h.states(), ['open', 'claimed'])
    const { opened } = h.board.leads.openSnapshot({ delivered: seen, read: h.board.head })
    assert.deepEqual(
      opened.map(r => r.lead.seq),
      [1],
      'a reader who saw it claimed is shown it open',
    )
    assert.equal(h.board.readScopedDeltaFor('w3', seen).events.length, 0)
    h.ok('w3', 'claim', '1')
    h.stop('w2')
    assert.deepEqual(h.states(), ['claimed', 'claimed'], 'a claim given back is not its to reopen')
  })
})

describe('(d) a lead on several lines and requests', () => {
  const CHAIN = [
    ...['--at', `${FILE}:7`, '--at', `/repos/${FILE}:70`],
    ...['--route', 'POST /api/exports', '--route', REPORT, '--oracle', ORACLE],
  ]
  const HEAD = `[POST /api/exports + ${REPORT} ${ORACLE}]: at ${FILE}:7, ${FILE}:70: `

  it('keeps every anchor and route through the board, a claim and a fresh fold', t => {
    const h = harness(t)
    const said = h.ok('w1', ...lead('the export opens it', ...CHAIN))
    assert.equal(said, `posted lead #1 for area src (${FILE}:7, ${FILE}:70 verified)`)
    assert.ok(h.ok('w3', 'leads', '--open').endsWith(`${HEAD}the export opens it`))
    const claimed = h.ok('w2', 'claim', '1')
    for (const line of ['const line7 = 7\n', 'const line70 = 70\n'])
      assert.ok(claimed.includes(line))
    assert.equal(h.routeLedger.tally().discovered, 2, 'each route is source-attested')
    const replayed = new BoardLeadLifecycle(
      () => {},
      () => {},
    )
    for (const e of h.board.readDeltaSince(0).events) replayed.observe(e)
    const [row] = replayed.rows()
    assert.deepEqual(row!.lead, h.board.leads.rows()[0]!.lead)
    assert.deepEqual(row!.lead.routes, ['POST /api/exports', REPORT])
    assert.equal(row!.lead.route, 'POST /api/exports')
  })

  it('is one lead in whatever order its routes are given; one route has one spelling', t => {
    const h = harness(t)
    const routed = (...routes: string[]) =>
      lead('same', ...routes.flatMap(r => ['--route', r]), '--oracle', ORACLE)
    h.ok('w1', ...routed('POST /api/exports', REPORT))
    assert.match(h.ok('w1', ...routed(REPORT, 'POST /api/exports')), /already on the board as #1/)
    h.ok('w1', ...routed(REPORT, REPORT))
    assert.match(h.ok('w1', ...routed(REPORT)), /already on the board as #2/)
    assert.equal(h.board.leads.rows()[1]!.lead.routes, undefined)
  })

  it('is refused whole for one bad line or route, and only a lead takes several', t => {
    const h = harness(t)
    h.refused('w1', /out of range/, ...lead('x', '--at', `${FILE}:7`, '--at', `${FILE}:900`))
    h.refused(
      'w1',
      /'GET \/a\/\*' is not one/,
      ...lead('x', '--route', REPORT, '--route', 'GET /a/*'),
    )
    h.refused(
      'w1',
      /name different origins/,
      ...lead('x', '--route', REPORT, '--route', `GET ${TARGET}/b`),
    )
    h.refused('w1', /takes one --route/, 'fact', '--route', REPORT, '--route', 'GET /b', 'x')
    h.ok('w1', 'lead', '--at', `${FILE}:7`, 'unrouted')
    h.refused('w1', /takes one --route/, 'attach', '1', '--route', REPORT, '--route', 'GET /b')
  })

  it('vulnerable: a confirmation on its second route settles it, and no lead on another route', async t => {
    const h = harness(t)
    const EXPORT = ['--route', 'POST /api/exports']
    h.ok('w1', ...lead('the export opens it', ...EXPORT, '--route', RAW_REPORT, '--oracle', ORACLE))
    h.ok('w1', ...lead('only the export', ...EXPORT, '--oracle', ORACLE))
    h.ok('w2', 'claim', '1')
    assert.equal(h.boardOutcome('w2', await prove('raw_path')), 'boarded')
    assert.deepEqual(h.states(), ['settled_confirmed', 'open'])
  })

  it('clean twin: the refusal confirms nothing, and rules the lead out', async t => {
    const h = harness(t)
    h.ok('w1', ...lead('the export opens it', ...CHAIN))
    h.ok('w2', 'claim', '1')
    const out = await prove('decoded_path')
    assert.equal(h.boardOutcome('w2', out), 'not_confirmed')
    h.board.leads.observeProof('w2', ['p1'], out)
    assert.deepEqual(h.states(), ['claimed'])
    h.ok('w2', ...acquit('1', 'p1'))
    assert.deepEqual(h.states(), ['acquitted'])
    assert.equal(h.board.confirmedCount, 0)
  })
})

describe('(e) wire answers of other workers', () => {
  /** One session of `workerId`: each call is its next turn boundary, and returns the answer lines that turn was shown. */
  const sessionOf = (h: ReturnType<typeof harness>, workerId: string) => {
    let shown: string[] = []
    const deps = {
      o: { board: h.board, workerId, role: { kind: 'subworker', duty: 'prover', brief: 'x' } },
      session: {
        seenSeq: h.board.head,
        append: async (m: { content: string }) => void shown.push(m.content),
      },
      swarmCounter: () => {},
      readWire: h.readWire,
    } as unknown as Parameters<typeof deliverBoardDelta>[0]
    const state = freshTurnBoundary()
    return async () => {
      shown = []
      await deliverBoardDelta(deps, state)
      return shown.map(m => m.split('\n').slice(1))
    }
  }

  it('reach the claim holder and the poster of a lead, on any route it names, and nobody else', async t => {
    const h = harness(t)
    h.ok('w1', ...lead('chain', '--route', 'POST /api/exports', '--route', REPORT))
    h.ok('w2', 'claim', '1')
    h.explore('w4', 'r1', 'mia', 'GET /api/reports/7', 403)
    const shownTo = async (workerId: string) => {
      const nextTurn = sessionOf(h, workerId)
      return [...(await nextTurn()), ...(await nextTurn())]
    }
    const answer = [[`${REPORT}: mia 403 (w4:r1)`]]
    assert.deepEqual(await shownTo('w2'), answer, 'its holder, once')
    assert.deepEqual(await shownTo('w1'), answer, 'its poster')
    assert.deepEqual(await shownTo('w3'), [])
    assert.deepEqual(await shownTo('w4'), [], 'it drew that answer itself')
  })

  it('recorded before a claim reach its holder on the turn after it, once', async t => {
    const h = harness(t)
    h.ok('w1', ...onReport('a foreign report opens'))
    h.explore('w4', 'r1', 'mia', 'GET /api/reports/7', 403)
    const [holder, bystander] = [sessionOf(h, 'w2'), sessionOf(h, 'w3')]
    assert.deepEqual(await holder(), [], 'it follows no lead yet')
    assert.deepEqual(await bystander(), [])
    const { head } = h.board
    h.ok('w2', 'claim', '1')
    assert.equal(h.board.head, head, 'a claim posts no board event')
    assert.deepEqual(await holder(), [[`${REPORT}: mia 403 (w4:r1)`]])
    assert.deepEqual(await bystander(), [], "another worker's claim shows it nothing")
    h.ok('w2', 'claim', '1')
    h.ok('w2', 'release', '1')
    h.ok('w2', 'claim', '1')
    assert.deepEqual(await holder(), [], 'already in its conversation')
  })
})

describe('(f) retired verbs', () => {
  it('say what replaces them and change nothing', t => {
    const h = harness(t)
    h.ok('w1', ...onReport('open'))
    h.refused('w2', /--next-lead is retired; .*kovo-board leads --open/, 'claim', '--next-lead')
    h.refused('w2', /note: retired; .*kovo-board fact <text>/, 'note', 'half read')
    assert.deepEqual(h.states(), ['open'])
  })
})

describe('the verbs of a session in the production engine', () => {
  it('a sealed proof settles the claimed lead, and an enforced one is cited as p<N>', async () => {
    const outcomes = [await prove('none'), await prove('decoded_path')]
    const bash = (command: string): SwarmLlmResponse => ({
      text: '',
      toolCalls: [
        {
          ...{ id: `c${command.length}`, type: 'function' },
          function: { name: 'bash', arguments: JSON.stringify({ command }) },
        },
      ],
      ...{ finishReason: 'tool_calls', model: 'fixture' },
      usage: { inputTokens: 20, cachedInputTokens: 0, outputTokens: 5, costUsd: 0 },
    })
    const post = (text: string) =>
      bash(`kovo-board lead src --route '${REPORT}' --oracle ${ORACLE} ${text}`)
    const proof = bash(`kovo-run --prove ${ORACLE} -e 'await kovo.probe(async () => {})'`)
    const turns = [
      ...[post('first'), bash('kovo-board claim 1'), proof, bash('kovo-board leads')],
      // The first proof's seal is the board's #2.
      ...[post('second'), bash('kovo-board claim 3'), proof],
      bash('kovo-board acquit 3 --basis wire --round p2 the other workspace is refused'),
    ]
    let transcript = ''
    const { rt, c } = chaosRuntime({
      ...{ runId: 'dj-ssa-w3-loop', target: TARGET },
      llm: {
        ...{ model: 'fixture', contextWindow: 200_000, calls: () => 0, spendUsd: () => 0 },
        complete: async req => {
          transcript = req.messages.map(m => String(m.content ?? '')).join('\n')
          const finish = { disposition: 'inconclusive', summary: 'done' }
          const end = bash('')
          const [call] = end.toolCalls
          const done = { name: 'finish_scan', arguments: JSON.stringify(finish) }
          return (
            turns[req.conversation!.turn] ?? { ...end, toolCalls: [{ ...call!, function: done }] }
          )
        },
      },
      kernel: { runProofScript: async () => outcomes.shift() ?? assert.fail('one proof too many') },
    })
    await codingSwarmEngine.run(rt, {
      ...{ target: TARGET, budgetUsd: 50, deadlineMs: undefined },
      concurrencyTopology: { explicitOverride: 1 },
      signal: AbortSignal.timeout(4_000),
    })
    assert.match(
      transcript,
      /\[sealed for policy review by proof \S+:p1 \(cross_tenant_read\)\] #1 lead/,
    )
    assert.match(transcript, /acquitted #3 for \[GET \/api\/reports\/:id cross_tenant_read\]/)
    assert.equal(c('board.lead_settled_policy_sealed'), 1)
    assert.equal(c('board.lead_acquitted_wire'), 1)
  })
})
