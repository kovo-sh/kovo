/**
 * The board lead lifecycle behind `kovo-board leads` / `claim` / `acquit` (Rung 1): the real emitter, board, source
 * sink, route ledger and SQLite store; only the target's answers are synthetic.
 */
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import type { ExploreScriptExchange } from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { MutationIdentity } from '../src/server/core/dedup/finding-fingerprint.ts'
import { agenticConfirmationOf } from '../src/server/engine/coding-swarm/shared-plane-receipts.ts'
import { confirmedOracleRefs } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { SourceLeadEmitter } from '../src/server/engine/coding-swarm/source-leads.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import {
  type CodingSwarmSessionHandlers,
  dispatchCodingSwarmToolCall,
} from '../src/server/engine/coding-swarm/tool-surface.ts'
import type { MinimalSwarmRuntime } from '../src/server/engine/coding-swarm/worker-loop.ts'
import { bindSwarmLeadPersistence } from '../src/server/engine/live-adapters.ts'
import { Store } from '../src/server/store.ts'
import { operationKey } from './helpers/branded-seams.ts'
import { hostProofOf } from './helpers/host-proof.ts'
import { tapExchanges } from './helpers/route-hops.ts'
import { FINISHED, factBoundBoard } from './helpers/swarm-board-test-factory.ts'

const ROUTE = 'DELETE /api/projects/:id'
const FILE = 'src/projects.ts'
const SOURCE = [
  '// the org check lives here',
  "const row = db.get('WHERE id = ? AND org_id = ?', id, session.orgId)",
  '',
  '/*',
  ' if (row.orgId !== session.orgId) throw forbidden()',
  ' */',
  'remove(row)',
  '',
].join('\n')
const GUARD = ['--basis', 'source', 'the query binds the session org']
/** One persona refused, and the wire basis citing the round that drew it. */
const DENIED = ['p2', 'DELETE /api/projects/7', 403] as const
const onWire = (round: string, text = 'the other org is refused') => [
  ...['--basis', 'wire', '--round', round],
  text,
]

const BOARD_LOCAL =
  'scope=board_local: board posts are team coordination notes only; only sealed prove rounds enter Tier 1 ' +
  'confirmation or Tier 2 policy review'

function harness(t: TestContext, mode: 'whitebox' | 'blackbox' = 'whitebox') {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-lead-lifecycle-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const store = new Store(dir)
  t.after(() => store.close())
  const { id: projectId } = store.createProject({
    requestId: randomUUID(),
    name: 'Lead lifecycle',
    seeds: ['https://app-a.example'],
    environment: 'public',
  })
  const { id: runId } = store.createRun({
    requestId: randomUUID(),
    projectId,
    goal: 'Screen board leads.',
    sourceMode: 'public',
    capabilityTier: 2,
    budgetUsd: 5,
    budgetRequests: 200,
    maxRpsPerOrigin: 30,
    workerConcurrency: 2,
    workerMaxTurns: 20,
  })
  const repoRoot = join(dir, 'repo')
  mkdirSync(join(repoRoot, 'src'), { recursive: true })
  writeFileSync(join(repoRoot, FILE), SOURCE)
  writeFileSync(join(repoRoot, 'README.md'), 'Every route checks the org.\n')
  const root = mode === 'whitebox' ? repoRoot : null
  const { board, counters } = factBoundBoard()
  const hostPlane = { hostDir: join(dir, 'shared'), mountedAt: '/kovo-shared' }
  const rt = {
    kernel: { postSourceLead: bindSwarmLeadPersistence(store, store.run(runId), []) },
    repo: root === null ? null : { rootDir: root },
    telemetry: {
      recordCounter: () => {},
      recordEvent: (kind: string, message: string, detail: Record<string, unknown>) =>
        void store.event(runId, kind, message, { ...detail }),
    },
  } as unknown as MinimalSwarmRuntime
  const sourceRoutes = new SourceRouteSink()
  const routeLedger = new RunSurfaceAdapter({
    ledger: new RunSurfaceLedger(),
    target: 'http://app-a.test',
    counter: () => {},
    personas: [
      { id: 'p1', authenticated: true },
      { id: 'p2', authenticated: true },
    ],
    onAnomaly: a => board.leads.observeAnomaly(a),
  })
  sourceRoutes.bind({ repoRoot: root, plane: hostPlane, routeLedger, spillRouteCoverage: () => {} })
  const emitters = new Map<string, SourceLeadEmitter>()
  const run = (workerId: string, ...argv: string[]) => {
    const emitter =
      emitters.get(workerId) ??
      new SourceLeadEmitter({
        rt,
        board,
        workerId,
        area: 'src',
        role: { kind: 'subworker', duty: 'prover', brief: 'verify leads' },
        ledger: { sourceRoutes },
        plane: hostPlane,
      })
    emitters.set(workerId, emitter)
    return emitter.runBoardCommand(argv, undefined)
  }
  /** One model `bash` call of `workerId` through the real dispatcher; `relayed` holds the lines handed to the shell. */
  const relayed: string[] = []
  const bash = (workerId: string, command: string) => {
    const handlers: CodingSwarmSessionHandlers = {
      kovoRun: () => assert.fail('no kovo-run expected'),
      kovoGraph: () => assert.fail('no kovo-graph expected'),
      kovoBoard: argv => run(workerId, ...argv),
      shell: async line => {
        relayed.push(line)
        return { exitCode: 0, text: 'relayed' }
      },
      endTask: summary => ({ exitCode: 0, text: summary }),
      counter: () => {},
    }
    const args = JSON.stringify({ command })
    return dispatchCodingSwarmToolCall(
      { id: 'c', type: 'function', function: { name: 'bash', arguments: args } },
      handlers,
    )
  }
  let exchange = 0
  return {
    board,
    counters,
    run,
    bash,
    relayed,
    ok: (workerId: string, ...argv: string[]) => {
      const out = run(workerId, ...argv)
      assert.equal(out.exitCode, 0, out.text)
      return out.text
    },
    refused: (workerId: string, reason: RegExp, ...argv: string[]) => {
      const out = run(workerId, ...argv)
      assert.equal(out.exitCode, 2, out.text)
      assert.match(out.text, reason)
    },
    /** One explore round of `workerId`, folded as the engine folds it. */
    explore: (
      workerId: string,
      roundId: string,
      ...answers: (readonly [persona: string, op: string, status: number])[]
    ) =>
      routeLedger.foldExplore({
        workerId,
        roundId,
        personaCount: 2,
        plane: hostPlane.hostDir,
        exchanges: tapExchanges(
          routeLedger,
          'http://app-a.test',
          answers.map(([persona, op, status]): ExploreScriptExchange => {
            const [method = '', path = ''] = op.split(' ')
            exchange += 1
            return {
              exchangeId: `e${exchange}`,
              persona,
              method,
              path,
              status,
              bytes: 2,
              preview: '{}',
              bodyDigest: `sha256:${exchange}`,
              foreignCanaryHits: [],
            }
          }),
        ),
      }),
    acquittals: () =>
      store
        .eventsAfter(runId, 0)
        .filter(e => e.kind === 'coding_swarm.board.lead_acquitted')
        .map(e => e.detail as unknown as Record<string, unknown>),
  }
}

const lead = (oracle: string, text: string, route = ROUTE) => [
  'lead',
  'src',
  '--route',
  route,
  '--oracle',
  oracle,
  text,
]

describe('claim is one compare-and-swap', () => {
  it('one worker wins, its re-claim is a no-op, and any area sees the open leads', t => {
    const h = harness(t)
    h.ok('w1', 'lead', '--at', `${FILE}:7`, '--route', ROUTE, 'removes any row')
    h.ok('w1', ...lead('bola', 'second'))
    assert.match(h.ok('w9', 'leads', '--open'), /^\[open\] #1 lead .*\n\[open\] #2 lead /)
    const claimed = h.ok('w2', 'claim', '#1')
    assert.match(claimed, /^claimed #1 target_mode=whitebox observed_wire=unprobed\n/)
    assert.ok(claimed.includes('remove(row)'), 'the anchored source rides the claim')
    h.refused('w3', /#1 is claimed by w2/, 'claim', '1')
    h.ok('w2', 'claim', '1')
    assert.equal(h.counters.get('board.lead_claimed'), 1)
    assert.equal(h.counters.get('board.lead_claim_contended'), 1)
    assert.ok(!h.ok('w9', 'leads', '--open').includes('#1 '))
    assert.match(h.ok('w9', 'leads'), /^\[claimed by w2\] #1 /)
    h.refused('w3', /#7 is not a lead \(open leads: #2\)/, 'claim', '7')
    h.refused('w3', /name one lead number/, 'claim', 'first')
  })

  it('leads --open keeps the leads its caller holds, with what the wire answered so far', t => {
    const h = harness(t)
    h.ok('w1', ...lead('bola', 'no owner check'))
    h.ok('w2', 'claim', '1')
    const openFor = (workerId: string) => h.ok(workerId, 'leads', '--open')
    const held = /^held by you: \[claimed by w2\] observed_wire=unprobed #1 lead [^\n]*$/
    assert.match(openFor('w2'), held)
    assert.equal(openFor('w3'), 'no open leads', "another worker's claim stays omitted")

    h.refused('w2', /acquit_source_disabled/, 'acquit', '1', ...GUARD)
    assert.match(openFor('w2'), held, 'a refused acquittal leaves the lead in sight')

    h.ok('w1', ...lead('csrf_bypass', 'no token'))
    h.ok('w1', ...lead('xss', 'raw name'))
    h.ok('w3', 'claim', '3')
    h.explore('w2', 'r1', ['p1', 'GET /api/projects/7', 200], ['p2', 'DELETE /api/projects/7', 403])
    assert.match(
      openFor('w2'),
      /^held by you: \[claimed by w2\] observed_wire=p2 403 w2:r1 #1 lead [^\n]*\n\[open\] #2 lead [^\n]*$/,
    )
    assert.match(
      h.ok('w2', 'leads'),
      /^\[claimed by w2\] #1 lead [^\n]*\n\[open\] #2 lead [^\n]*\n\[claimed by w3\] #3 lead [^\n]*$/,
    )

    h.ok('w2', 'acquit', '1', ...onWire('r1'))
    assert.match(openFor('w2'), /^\[open\] #2 lead [^\n]*$/, 'a settled lead leaves the list')
    assert.match(h.ok('w2', 'leads'), /^\[acquitted by w2 \(wire\)\] #1 lead /)
  })

  it("a stopped worker's claims reopen; its settled leads do not", t => {
    const h = harness(t)
    for (const oracle of ['bola', 'csrf_bypass', 'xss']) h.ok('w1', ...lead(oracle, oracle))
    for (const seq of ['1', '2']) h.ok('w2', 'claim', seq)
    h.ok('w3', 'claim', '3')
    h.explore('w2', 'r1', DENIED)
    h.ok('w2', 'acquit', '1', ...onWire('r1'))
    h.board.recordWorkerLifecycle('w2', { phase: 'stopped', cause: FINISHED })
    assert.deepEqual(
      h.board.leads.rows().map(r => r.state.kind),
      ['acquitted', 'open', 'claimed'],
    )
    assert.equal(h.counters.get('board.lead_claim_released'), 1)
    h.ok('w4', 'claim', '2')
  })

  it('only a confirmation of the exact route and oracle settles a lead, an acquitted one included', t => {
    const h = harness(t)
    for (const oracle of ['bola', 'csrf_bypass']) h.ok('w1', ...lead(oracle, oracle))
    h.ok('w2', 'claim', '1')
    h.explore('w2', 'r1', DENIED)
    h.ok('w2', 'acquit', '1', ...onWire('r1'))
    h.board.markConfirmed({
      kind: 'floor',
      workerId: 'w3',
      oracle: 'bola',
      operationKey: ROUTE,
      origin: null,
      receiptId: 'rcpt-1',
    })
    h.refused('w4', /already settled: confirmed bola \(receipt rcpt-1\)/, 'claim', '1')
    h.ok('w4', 'claim', '2')
  })
})

describe('acquit', () => {
  it('retires the claimed lead only, never a sibling of its pair, and its event survives the board', t => {
    const h = harness(t)
    h.ok('w1', ...lead('bola', 'no owner check'))
    h.ok('w1', ...lead('bola', 'the same pair, worded otherwise'))
    h.ok('w1', ...lead('csrf_bypass', 'no token'))
    h.ok('w1', ...lead('bola', 'another route', 'GET /api/projects/:id'))
    const offer = onWire('r1')
    h.refused('w2', /#1 is open: only the worker holding its claim/, 'acquit', '1', ...offer)
    h.ok('w2', 'claim', '1')
    h.refused('w3', /#1 is claimed by w2: only the worker/, 'acquit', '1', ...offer)
    h.explore('w2', 'r1', DENIED)
    const said = h.ok('w2', 'acquit', '1', ...offer)
    assert.ok(said.startsWith(`acquitted #1 for [${ROUTE} bola] on wire evidence`), said)
    assert.ok(said.includes(BOARD_LOCAL), said)
    assert.doesNotMatch(said, /blind review/)
    assert.deepEqual(
      h.board.leads.rows().map(r => r.state.kind),
      ['acquitted', 'open', 'open', 'open'],
    )
    h.refused('w2', /#1 is acquitted by w2/, 'acquit', '1', ...offer)
    assert.equal(h.counters.get('board.lead_acquitted_wire'), 1)
    h.board.dispose()
    const [acquittal, ...others] = h.acquittals()
    assert.deepEqual(others, [])
    const { basis, ...facts } = acquittal!
    const expected = { seq: 1, workerId: 'w2', route: ROUTE, oracle: 'bola', scope: 'board_local' }
    assert.deepEqual(facts, expected)
    const { kind, roundId, summary } = basis as Record<string, unknown>
    assert.deepEqual([kind, roundId, summary], ['wire', 'r1', 'the other org is refused'])
  })

  it('refuses every source basis with its reason, an unnamed or incomplete one, and keeps the claim', t => {
    const h = harness(t)
    h.ok('w1', ...lead('bola', 'no owner check'))
    h.ok('w2', 'claim', '1')
    for (const offer of [
      GUARD,
      ['--basis', 'source', '--at', `${FILE}:2`, 'guarded'],
      ['--basis', 'source'],
    ])
      h.refused(
        'w2',
        /^kovo-board acquit: acquit_source_disabled: .*--basis wire --round r<N>$/,
        ...['acquit', '1', ...offer],
      )
    h.refused('w2', /exactly --round/, 'acquit', '1', '--basis', 'wire', 'guarded')
    h.refused('w2', /say what rules/, 'acquit', '1', ...onWire('r1').slice(0, 4))
    h.refused('w2', /name --basis wire/, 'acquit', '1', 'guarded')
    assert.equal(h.board.leads.rows()[0]?.state.kind, 'claimed')
    assert.deepEqual(h.acquittals(), [])
  })

  it('a black-box run needs a wire falsification', t => {
    const h = harness(t, 'blackbox')
    h.ok('w1', ...lead('bola', 'no owner check'))
    assert.match(h.ok('w2', 'claim', '1'), /target_mode=blackbox/)
    h.refused('w2', /acquit_source_disabled/, 'acquit', '1', ...GUARD)
    h.explore('w2', 'r1', ['p2', 'DELETE /api/projects/7', 403])
    h.ok('w2', 'acquit', '1', '--basis', 'wire', '--round', 'r1', 'the other org is refused')
    assert.deepEqual(h.acquittals()[0]?.['basis'], {
      kind: 'wire',
      roundId: 'r1',
      exchanges: [
        {
          workerId: 'w2',
          roundId: 'r1',
          origin: 'http://app-a.test',
          op: 'DELETE /api/projects/:id',
          path: '/api/projects/7',
          persona: 'p2',
          universe: { kind: 'canonical' },
          answer: { kind: 'access_denied', status: 403 },
        },
      ],
      summary: 'the other org is refused',
    })
  })
})

describe('a route the wire answered anomalously', () => {
  it('is ruled out only by a later round of the holder on that route', t => {
    const h = harness(t)
    h.ok('w1', ...lead('bola', 'no owner check'))
    h.explore(
      'w1',
      'r1',
      ['p1', 'DELETE /api/projects/7', 204],
      ['p2', 'DELETE /api/projects/7', 204],
    )
    h.ok('w1', ...lead('csrf_bypass', 'no token'))
    assert.equal(h.board.leads.rows().length, 2, 'the anomaly posts no lead of its own')
    assert.match(h.ok('w2', 'claim', '1'), /observed_wire=p1 204 w1:r1, p2 204 w1:r1/)
    h.ok('w2', 'claim', '2')
    for (const seq of ['1', '2']) h.refused('w2', /acquit_source_disabled/, 'acquit', seq, ...GUARD)

    const wire = (round: string) => ['--basis', 'wire', '--round', round, 'both rows are shared']
    h.explore('w3', 'r1', ['p2', 'DELETE /api/projects/7', 204])
    h.explore('w2', 'r4', ['p2', 'GET /api/projects/7', 403])
    for (const round of ['r1', 'r4', 'r9'])
      h.refused('w2', /recorded no exchange of your explore round/, 'acquit', '1', ...wire(round))
    assert.equal(h.counters.get('board.wire_acquit_refused'), 3)

    h.explore('w2', 'r5', ['p2', 'DELETE /api/projects/8', 204])
    h.refused('w2', /drew p2 204 served on .* rules nothing out/, 'acquit', '1', ...wire('r5'))
    h.explore('w2', 'r6', ['p2', 'DELETE /api/projects/7', 403])
    h.refused('w2', /never served/, 'acquit', '1', ...wire('r6'))
    h.explore('w2', 'r7', ['p2', 'DELETE /api/projects/9', 403])
    h.ok('w2', 'acquit', '1', ...wire('r7'))
    // One hypothesis the wire refuted says nothing about its sibling: that one needs its own wire basis.
    assert.equal(h.board.leads.rows()[1]?.state.kind, 'claimed')
    h.ok('w2', 'acquit', '2', ...wire('r5'))
    assert.equal(h.acquittals().length, 2)
  })

  it('a round the target never decided rules nothing out; one decided answer in it does', t => {
    const h = harness(t)
    h.ok('w1', ...lead('bola', 'no owner check'))
    h.ok('w2', 'claim', '1')
    const wire = (round: string) => ['acquit', '1', '--basis', 'wire', '--round', round, 'refused']
    const undecided = [
      [500, 'server_error'],
      [502, 'server_error'],
      [503, 'server_error'],
      [504, 'timeout'],
      [408, 'timeout'],
      [0, 'timeout'],
      [429, 'rate_limited'],
    ] as const
    for (const [i, [status, why]] of undecided.entries()) {
      h.explore('w2', `r${i}`, ['p2', 'DELETE /api/projects/7', status])
      h.refused(
        'w2',
        new RegExp(`decided nothing on .*\\(p2 ${status} ${why}\\)`),
        ...wire(`r${i}`),
      )
    }
    assert.equal(h.board.leads.rows()[0]?.state.kind, 'claimed')
    assert.deepEqual(h.acquittals(), [])
    h.explore(
      'w2',
      'r9',
      ['p2', 'DELETE /api/projects/7', 503],
      ['p2', 'DELETE /api/projects/7', 403],
    )
    h.ok('w2', ...wire('r9'))
    assert.equal(h.board.leads.rows()[0]?.state.kind, 'acquitted')
  })

  it('a round sent before the claim falsifies nothing', t => {
    const h = harness(t)
    h.ok('w1', ...lead('bola', 'no owner check'))
    h.explore('w2', 'r1', ['p2', 'DELETE /api/projects/7', 403])
    h.ok('w2', 'claim', '1')
    const offer = ['--basis', 'wire', '--round', 'r1', 'refused']
    h.refused('w2', /since you claimed the lead/, 'acquit', '1', ...offer)
  })
})

describe('what a wire answer rules out', () => {
  const wire = (round: string, seq = '1') =>
    ['acquit', seq, '--basis', 'wire', '--round', round, 'refused'] as const
  const ITEM = 'DELETE /api/projects/7'
  const NOTHING = /rules nothing out/

  it('an access-control lead stays open on a refused shape, a redirect and an owner it serves', t => {
    const h = harness(t)
    h.ok('w1', ...lead('bola', 'no owner check'))
    h.ok('w2', 'claim', '1')
    for (const [i, status] of [400, 415, 422, 409, 200, 302].entries()) {
      h.explore('w2', `r${i}`, ['p1', ITEM, status])
      h.refused('w2', NOTHING, ...wire(`r${i}`))
    }
    h.explore('w2', 'r8', ['p1', ITEM, 403])
    h.refused('w2', NOTHING, ...wire('r8')) // p1 was served this very object in r4
    assert.deepEqual(h.acquittals(), [])
    h.explore('w2', 'r9', ['p1', ITEM, 200], ['p2', ITEM, 403])
    h.ok('w2', ...wire('r9'))
  })

  it("a 404 needs another persona's served read of the same object in the same round", t => {
    const h = harness(t)
    h.ok('w1', ...lead('bola', 'no owner check'))
    h.ok('w2', 'claim', '1')
    const read = (id: number, persona = 'p1') => [persona, `GET /api/projects/${id}`, 200] as const
    const gone = ['p2', ITEM, 404] as const
    h.explore('w2', 'r1', gone)
    h.explore('w2', 'r2', read(8), gone)
    h.explore('w2', 'r3', read(7, 'p2'), gone)
    h.explore('w2', 'r4', read(7))
    for (const round of ['r1', 'r2', 'r3']) h.refused('w2', NOTHING, ...wire(round))
    h.explore('w2', 'r5', read(7), gone)
    h.ok('w2', ...wire('r5'))
    const basis = h.acquittals()[0]?.['basis'] as { exchanges: { op: string; persona: string }[] }
    assert.deepEqual(
      basis.exchanges.map(e => [e.persona, e.op]),
      [
        ['p2', ROUTE],
        ['p1', 'GET /api/projects/:id'],
      ],
    )
  })

  it('a lead on an executing input needs the input served, and an unknown oracle no status', t => {
    const h = harness(t)
    h.ok('w1', ...lead('sqli', 'raw id'))
    h.refused(
      'w1',
      /--oracle "not_an_oracle" is not a routable oracle/,
      ...lead('not_an_oracle', 'odd'),
    )
    // A lead already on the board under such a name still takes no status.
    h.board.postLead(
      'w1',
      'src',
      'odd',
      { kind: 'model_authored' },
      { origin: null, route: operationKey(ROUTE), oracle: 'not_an_oracle' },
    )
    for (const seq of ['1', '2']) h.ok('w2', 'claim', seq)
    for (const [i, status] of [403, 404, 422].entries()) {
      h.explore('w2', `r${i}`, ['p1', ITEM, status])
      h.refused('w2', NOTHING, ...wire(`r${i}`))
    }
    h.explore('w2', 'r9', ['p1', ITEM, 200])
    h.refused(
      'w2',
      /names oracle 'not_an_oracle', which the host does not know/,
      ...wire('r9', '2'),
    )
    h.ok('w2', ...wire('r9'))
  })
})

describe('a lead names its input', () => {
  const SEARCH = 'GET /api/search'
  const named = (param: string | null, text: string, oracle = 'sqli') => [
    ...['lead', 'src', '--route', SEARCH, '--oracle', oracle],
    ...(param === null ? [] : ['--param', param]),
    text,
  ]
  /** One host-published confirmation of `oracle` whose rounds mutated `mutation`. */
  const confirm = (h: ReturnType<typeof harness>, receiptId: string, mutation: MutationIdentity) =>
    h.board.markConfirmed(
      agenticConfirmationOf(
        hostProofOf(receiptId, mutation),
        'w3',
        {
          ...{ oracle: 'query_differential', subject: SEARCH, origin: null, receiptId },
          settles: confirmedOracleRefs('query_differential', ['sqli_boolean']),
        },
        'return 1',
      ),
    )
  const on = (name: string, location = 'query'): MutationIdentity => ({
    kind: 'input',
    input: { kind: 'param', name, location },
  })

  it('a proof of one parameter never closes a sibling or an unstated lead, and shows on the latter', t => {
    const h = harness(t)
    const posted = (...argv: string[]) => void h.ok('w1', ...argv)
    posted(...named('sort', 'order by'))
    posted(...named('query:q', 'like'))
    posted(...named('body:q', 'like'))
    posted(...named(null, 'raw sql'))
    const states = () => h.board.leads.rows().map(r => r.state.kind)

    assert.ok(confirm(h, 'rcpt-1', on('q')))
    assert.deepEqual(states(), ['open', 'settled_confirmed', 'open', 'open'])
    assert.ok(confirm(h, 'rcpt-2', { kind: 'unrecorded' }))
    assert.deepEqual(states(), ['open', 'settled_confirmed', 'open', 'open'])
    assert.match(
      h.ok('w2', 'leads', '--open'),
      /#4 lead [^\n]*raw sql \(already confirmed here: receipt rcpt-1 input query:q, receipt rcpt-2 input not recorded\)$/,
    )
    assert.ok(confirm(h, 'rcpt-3', on('sort')), 'a second input of one operation is boarded')
    assert.equal(confirm(h, 'rcpt-4', on('sort')), null)
    assert.deepEqual(states(), ['settled_confirmed', 'settled_confirmed', 'open', 'open'])
    // A lead posted later reads the earlier proofs the same way.
    posted(...named('Q', 'late'))
    posted(...named(null, 'late, unstated'))
    assert.deepEqual(states().slice(4), ['settled_confirmed', 'open'])
    assert.equal(h.board.leads.rows()[5]?.beside.length, 3)
  })

  it('one text on two inputs is two leads; an access-control lead is about the whole operation', t => {
    const h = harness(t)
    h.ok('w1', ...named('a', 'same'))
    h.ok('w1', ...named('b', 'same'))
    assert.match(h.ok('w1', ...named('b', 'same')), /already on the board as #2/)
    assert.match(h.ok('w1', ...named('id', 'any row', 'bola')), /--param not kept/)
    assert.deepEqual(
      h.board.leads.rows().map(r => r.lead.input.kind),
      ['named', 'named', 'whole_operation'],
    )
    h.refused('w1', /duplicate --param/, 'lead', 'src', '--param', 'a', '--param', 'b', 'x')
    h.refused('w1', /--param is a lead flag/, 'fact', '--param', 'a', 'x')
  })
})

describe('the verbs as a model types them (real dispatcher)', () => {
  it('claim #14 is a lead number, and an acquittal text is prose', async t => {
    const h = harness(t)
    h.ok('w1', ...lead('bola', 'no owner check'))
    h.ok('w1', ...lead('csrf_bypass', 'no token'))
    const claimed = await h.bash('w2', 'kovo-board claim #1 # the first one')
    assert.match(claimed.text, /^claimed #1 target_mode=whitebox /)
    await h.bash('w2', 'kovo-board claim 2')
    h.explore('w2', 'r1', DENIED)
    for (const [seq, text] of [
      ['#1', "the guard isn't bypassable (org_id <> null) -> 403"],
      ['2', "it's bound to `session.orgId` > $(nothing)"],
    ])
      assert.deepEqual(
        await h.bash('w2', `kovo-board acquit ${seq} --basis wire --round r1 ${text}`),
        {
          exitCode: 0,
          text: `acquitted #${seq!.replace('#', '')} for [${ROUTE} ${seq === '2' ? 'csrf_bypass' : 'bola'}] on wire evidence (${BOARD_LOCAL})`,
        },
      )
    assert.deepEqual(
      h.acquittals().map(a => (a['basis'] as { summary: string }).summary),
      [
        "the guard isn't bypassable (org_id <> null) -> 403",
        "it's bound to `session.orgId` > $(nothing)",
      ],
    )
    assert.deepEqual(h.relayed, [])
  })

  it('claim takes no prose: redirections, substitutions and lists stay real bash', async t => {
    const h = harness(t)
    h.ok('w1', ...lead('bola', 'no owner check'))
    const lines = [
      'kovo-board claim 1 > /tmp/out',
      'kovo-board claim $(cat /tmp/id)',
      'kovo-board claim #1 && kovo-board leads',
    ]
    for (const line of lines) await h.bash('w2', line)
    assert.deepEqual(h.relayed, lines)
    // What the relay shim then receives of the last line: bash dropped the comment.
    h.refused('w2', /write 14, not #14/, 'claim')
    h.refused('w2', /write 14, not #14/, 'acquit')
    assert.equal(h.board.leads.openRows().length, 1)
  })
})

describe('openSnapshot', () => {
  it('counts live open leads and delivers a given-back lead again, a read post never', t => {
    const h = harness(t)
    // Every lead is its own board line for the Root; only a given-back one needs a snapshot after that.
    const at = (area: string, oracle: string) => {
      const [verb, , ...rest] = lead(oracle, oracle)
      h.ok('w1', verb!, area, ...rest)
    }
    at('web', 'bola')
    at('src', 'csrf_bypass')
    const shown = (delivered: number, read: number) => {
      const s = h.board.leads.openSnapshot({ delivered, read })
      return [s.openLeadCount, s.opened.map(r => r.lead.seq)]
    }
    assert.deepEqual(shown(0, 0), [2, [1, 2]])
    assert.deepEqual(shown(0, 1), [2, [2]], 'the reader had #1 in context as a board line')
    assert.deepEqual(shown(0, 2), [2, []], 'both were read as board lines')
    assert.deepEqual(shown(2, 0), [2, []])
    h.ok('w2', 'claim', '1')
    assert.deepEqual(shown(0, 0), [1, [2]], 'a claimed lead is not open')
    h.board.recordWorkerLifecycle('w2', { phase: 'stopped', cause: FINISHED })
    assert.deepEqual(shown(2, h.board.head), [2, [1]])
    assert.deepEqual(shown(h.board.head, 0), [2, []])
  })
})
