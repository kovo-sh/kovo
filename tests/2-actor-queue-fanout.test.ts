/**
 * Actor-scoped open work (Rung 1, hermetic, `$0`, < 5s) over the real surface ledger, source-route sink, adapter and Root
 * dispatch:
 *   - an access verdict answers for the persona its probe was sent as, never for another one served there;
 *   - a read served to an account another route refused names that account;
 *   - unsent writes take turns between resource families, the source-spelled ones in turns with the rest;
 *   - the prompts say what is never scored, when to fan out and to try unauthenticated, and gate nothing.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { ProofSettlementState } from '../src/server/core/coverage/surface-ledger-types.ts'
import { renderRootBrief } from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
import { ParamFrontier } from '../src/server/engine/coding-swarm/param-frontier.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { renderOpenWorkCounts } from '../src/server/engine/coding-swarm/surface-rows.ts'
import { unprovedOperationsOf } from '../src/server/engine/coding-swarm/unproved-operations.ts'
import {
  buildWorkerSystemPrompt,
  type SwarmSessionKind,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { declareClosedSchema } from './helpers/closed-schema.ts'

const A = 'http://app-a.test'
const REJECTED: ProofSettlementState = { kind: 'kernel_judged', outcome: 'enforced_control' }
const CONFIRMED: ProofSettlementState = { kind: 'confirmed', receiptId: 'receipt-1' }
const UNARMED: ProofSettlementState = { kind: 'host_unarmed', outcome: 'open' }

const splitOp = (op: string) => {
  const [method, path] = op.split(' ') as [string, string]
  return { method, path }
}

function surface() {
  const ledger = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    target: A,
    ledger,
    counter: () => {},
    personas: ['mia', 'max', 'ada'].map(id => ({ id, authenticated: true })),
    onAnomaly: () => {},
  })
  let n = 0
  return {
    adapter,
    ledger,
    answer: (op: string, persona: string, status: number) => {
      const id = `x${++n}`
      const by = {
        persona,
        authenticated: persona !== 'anonymous',
        status,
        locationTemplate: null,
        wireObservedServedIdParams: [],
        attestedOwners: [],
      }
      const round = { exchangeId: id, workerId: 'w1', roundId: id, liveExemplar: null }
      const universe = { kind: 'canonical' } as const
      const out = ledger.recordExchange({ origin: A, ...splitOp(op), ...by, ...round, universe })
      assert.equal(out.kind, 'recorded')
    },
    judge: (
      op: string,
      persona: string,
      verdict = REJECTED,
      oracle = 'intra_tenant_rbac',
      reasonCode: string | null = 'public_operation_veto',
    ) => {
      const by = { oracle, persona, verdict, reasonCode }
      assert.equal(
        ledger.recordProve({
          attestedOwners: [],
          wireObservedServedIdParams: [],
          origin: A,
          ...splitOp(op),
          ...by,
        }).kind,
        'recorded',
      )
    },
    declare: (...ops: string[]) =>
      adapter.seedDeclaredRoutes(
        ops.map(op => ({ method: splitOp(op).method, pathTemplate: splitOp(op).path })),
      ),
    source: (...ops: string[]) =>
      adapter.declareSource(
        ops.map(op => ({ method: splitOp(op).method, pathTemplate: splitOp(op).path })),
      ),
    openServed: () => {
      const c = adapter.coverage()
      return [...c.unproved_cross_persona_2xx, ...c.unproved_single_persona_2xx].map(r => r.op)
    },
    openSource: () => adapter.coverage().unproved_source_routes.map(r => r.op),
    unsent: () => adapter.coverage().unsent_mutating_ops.map(r => r.op),
    refusedElsewhere: () => {
      const { crossPersona2xx, singlePersona2xx } = adapter.tally().unproved.rows
      return [...crossPersona2xx, ...singlePersona2xx].map(r => [r.op, r.refusedElsewhere])
    },
  }
}

describe('an access verdict answers for its own persona', () => {
  const OP = 'GET /reports/:id'

  it("persona B's 403 round never hides persona A's 200, until A is judged too", () => {
    const s = surface()
    s.source(OP)
    s.answer('GET /reports/7', 'ada', 200)
    s.answer('GET /reports/7', 'mia', 403)
    s.judge('GET /reports/7', 'mia')
    assert.deepEqual([s.openServed(), s.openSource()], [[OP], [OP]])
    assert.deepEqual(s.adapter.coverage().partly_judged, [
      {
        op: OP,
        origin: A,
        wireObservedServedIdParams: [],
        judged: ['authz'],
        unproved: ['input_execution', 'header_contract'],
        unjudgedPersonas: ['ada'],
      },
    ])
    s.judge('GET /reports/7', 'ada')
    assert.deepEqual([s.openServed(), s.openSource()], [[], []])
  })

  it('every persona served 2xx is judged or confirmed before the row retires', () => {
    const s = surface()
    for (const persona of ['mia', 'max']) s.answer('PATCH /orders/7', persona, 204)
    declareClosedSchema(s.ledger, A, 'PATCH /orders/7')
    s.judge('PATCH /orders/7', 'mia', CONFIRMED)
    assert.deepEqual(s.openServed(), ['PATCH /orders/:id'])
    s.judge('PATCH /orders/7', 'max', UNARMED)
    s.judge('PATCH /orders/7', 'max', REJECTED, 'xss_stored')
    s.judge('PATCH /orders/7', 'max', REJECTED, 'open_redirect')
    assert.deepEqual(s.openServed(), ['PATCH /orders/:id'], 'no kernel judged access as max')
    assert.deepEqual(
      s.adapter.coverage().partly_judged.map(r => [r.unproved, r.unjudgedPersonas]),
      [[[], ['max']]],
      'every asked family has a verdict and the operation is still listed',
    )
    s.judge('PATCH /orders/7', 'max')
    assert.deepEqual(s.openServed(), [])
    assert.deepEqual(s.adapter.coverage().partly_judged, [])
  })

  it('a route that served nobody retires on its first access verdict', () => {
    const s = surface()
    s.source(OP)
    s.answer('GET /reports/7', 'mia', 403)
    s.judge('GET /reports/7', 'mia')
    assert.deepEqual(s.openSource(), [])
  })

  it('an unauthenticated alias is one persona, and a resumed answer still counts', () => {
    const s = surface()
    s.source(OP)
    s.answer('GET /reports/7', 'anonymous', 200)
    s.judge('GET /reports/7', 'anon')
    assert.deepEqual([s.openServed(), s.openSource()], [[], []])
    s.answer('GET /reports/7', 'ada', 200)
    const resumed = surface()
    resumed.ledger.restore(s.ledger.snapshot())
    assert.deepEqual(resumed.openSource(), [OP])
    resumed.judge('GET /reports/7', 'ada')
    assert.deepEqual(resumed.openSource(), [])
  })
})

describe('only a confirmation, a refutation or a sealed effect settles', () => {
  const OP = 'GET /reports/:id'
  const JUDGED_OPEN: ProofSettlementState = { kind: 'kernel_judged', outcome: 'open' }
  const SEALED: ProofSettlementState = { kind: 'policy_sealed', outcome: 'open' }
  const ALL = ['authz', 'input_execution', 'header_contract']
  const outstanding = (s: ReturnType<typeof surface>) =>
    s.adapter.tally().unproved.rows.open.map(r => r.outstandingProofFamilies)

  for (const [reasonCode, verdict] of [
    ['baseline_already_authorized', JUDGED_OPEN], // a refuted-table code that faults the attempt
    ['probe_empty_data', REJECTED],
    ['probe_not_2xx', REJECTED],
    ['wrong_oracle', JUDGED_OPEN],
    ['sandbox_api_misuse', JUDGED_OPEN], // the script's own defect
    ['effect_policy_open', UNARMED],
    ['effect_policy_open', JUDGED_OPEN], // the review refused the round, or found no effect in it
    ['missing_host_victim_canary', UNARMED],
    ['public_operation_veto', UNARMED],
    ['never_registered_code', REJECTED],
    [null, REJECTED],
  ] as const)
    it(`${verdict.kind} ${reasonCode} leaves every family open`, () => {
      const s = surface()
      s.source(OP)
      s.answer('GET /reports/7', 'ada', 200)
      for (const oracle of ['intra_tenant_rbac', 'xss_stored', 'header_contract'])
        s.judge('GET /reports/7', 'ada', verdict, oracle, reasonCode)
      assert.deepEqual([s.openServed(), s.openSource(), outstanding(s)], [[OP], [OP], [ALL]])
      assert.deepEqual(s.adapter.coverage().partly_judged, [])
      assert.equal(s.adapter.tally().unproved.rows.open[0]?.proveAttempts, 3)
    })

  it('a sealed effect retires access control for its own persona, and no other family', () => {
    const s = surface()
    s.source(OP)
    for (const persona of ['ada', 'mia']) s.answer('GET /reports/7', persona, 200)
    const seal = (persona: string) => {
      for (const oracle of ['intra_tenant_rbac', 'xss_stored', 'header_contract'])
        s.judge('GET /reports/7', persona, SEALED, oracle, 'effect_policy_open')
    }
    seal('ada')
    assert.deepEqual([s.openServed(), s.openSource(), outstanding(s)], [[OP], [OP], [ALL]])
    assert.deepEqual(
      s.adapter.coverage().partly_judged.map(r => [r.judged, r.unjudgedPersonas]),
      [[['authz'], ['mia']]],
    )
    seal('mia')
    assert.deepEqual([s.openServed(), s.openSource()], [[], []])
    assert.deepEqual(outstanding(s), [['input_execution', 'header_contract']])
    const proofs = s.adapter.coverage().operations.flatMap(o => o.proofs)
    assert.equal(proofs.length, 6, 'route-coverage.json keeps every raw round')
  })

  for (const [reasonCode, verdict] of [
    ['public_operation_veto', JUDGED_OPEN], // the ledger records most refutations `open`
    ['actor_role_not_below_required', { kind: 'kernel_judged', outcome: 'not_applicable' }],
    [null, CONFIRMED],
  ] as const)
    it(`${verdict.kind} ${reasonCode} retires its own family and persona only`, () => {
      const s = surface()
      s.source(OP)
      for (const persona of ['ada', 'mia']) s.answer('GET /reports/7', persona, 200)
      s.judge('GET /reports/7', 'ada', verdict, 'intra_tenant_rbac', reasonCode)
      assert.deepEqual([s.openServed(), s.openSource(), outstanding(s)], [[OP], [OP], [ALL]])
      assert.deepEqual(
        s.adapter.coverage().partly_judged.map(r => [r.judged, r.unjudgedPersonas]),
        [[['authz'], ['mia']]],
      )
      s.judge('GET /reports/7', 'mia', verdict, 'intra_tenant_rbac', reasonCode)
      assert.deepEqual([s.openServed(), s.openSource()], [[], []])
      assert.deepEqual(outstanding(s), [['input_execution', 'header_contract']])
    })

  it("another run's refutation settles nothing here", () => {
    const prior = surface()
    prior.source(OP)
    prior.judge('GET /reports/7', 'ada')
    assert.deepEqual(prior.openSource(), [])
    const operations = prior.ledger.snapshot().operations.map(o => ({
      ...o,
      proofs: o.proofs.map(p => ({ ...p, phase: 'prior_run' as const })),
    }))
    assert.deepEqual(
      unprovedOperationsOf(operations, [], new ParamFrontier(prior.ledger), []).sourceRoutes.map(
        r => r.op,
      ),
      [OP],
    )
  })
})

describe('a read served to a persona another route refused', () => {
  it('names the refused persona on its row, and every row keeps first-seen order', () => {
    const s = surface()
    s.answer('GET /items/7', 'ada', 200)
    s.answer('GET /summary', 'mia', 200)
    s.answer('POST /items', 'ada', 201)
    s.answer('GET /settings', 'mia', 403)
    assert.deepEqual(
      s.adapter.coverage().unproved_single_persona_2xx.map(r => [r.op, r.refusedElsewhere]),
      [
        ['GET /items/:id', []],
        ['GET /summary', ['mia']],
        ['POST /items', []],
      ],
    )
  })

  it('an anonymous refusal, a refusal of a state and a judged persona name nobody', () => {
    const s = surface()
    s.answer('GET /items/7', 'ada', 200)
    s.answer('GET /summary', 'mia', 200)
    s.answer('GET /summary', 'anonymous', 200)
    s.answer('GET /settings', 'anonymous', 403)
    s.answer('GET /draft', 'mia', 200)
    s.answer('GET /draft', 'mia', 403)
    const named = () => s.refusedElsewhere().filter(([, refused]) => refused?.length !== 0)
    assert.deepEqual(named(), [])
    s.answer('GET /settings', 'mia', 403)
    assert.deepEqual(named(), [
      ['GET /summary', ['mia']],
      ['GET /draft', ['mia']],
    ])
    s.judge('GET /summary', 'mia')
    s.judge('GET /draft', 'mia')
    assert.deepEqual(s.refusedElsewhere(), [
      ['GET /summary', []],
      ['GET /items/:id', []],
    ])
  })
})

/** Letters only: a digit-bearing segment could template to `:id`. */
const word = (i: number): string =>
  `w${'abcdefghij'[Math.floor(i / 10) % 10]}${'abcdefghij'[i % 10]}`

describe('unsent_mutating_ops takes turns between resource families', () => {
  const BULK = Array.from({ length: 60 }, (_, i) => `POST /api/v1/bulk/${word(i)}`)
  const DEEP = ['POST /api/v1/keys', 'POST /api/v1/teams/{id}/seats', 'POST /api/v1/hooks']

  it('a large spec prefix never pushes a deep family off the head of the list, and no row is dropped', () => {
    const s = surface()
    s.declare(...BULK, ...DEEP)
    const unsent = s.unsent()
    const top = unsent.slice(0, 10)
    for (const op of DEEP) assert.ok(top.includes(op.replace('{id}', ':id')), top.join())
    assert.equal(new Set(unsent).size, BULK.length + DEEP.length)
  })

  it('families that share a parameterized parent are told apart below it', () => {
    const s = surface()
    const under = (family: string) => `POST /orgs/{org}/${family}`
    s.declare(...['a', 'b', 'c'].map(w => under(`bulk/${w}`)), under('billing'), under('members'))
    assert.deepEqual(
      s.unsent().map(op => op.replace('POST /orgs/:id/', '')),
      ['bulk/a', 'billing', 'members', 'bulk/b', 'bulk/c'],
    )
  })

  it('source-spelled and spec-only writes take turns, the spelled one first', (t: TestContext) => {
    const dir = mkdtempSync(join(tmpdir(), 'p68-2-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const repoRoot = join(dir, 'repo')
    mkdirSync(repoRoot)
    const lines = ['/keys/:id', '/keys/:id/rotate', '/seats'].map(p => `router.post('${p}', run)`)
    writeFileSync(join(repoRoot, 'routes.ts'), `${lines.join('\n')}\n`)
    const s = surface()
    s.declare(...BULK, 'DELETE /api/v1/hooks/{id}')
    const sink = new SourceRouteSink()
    const plane = { hostDir: join(dir, 'shared'), mountedAt: '/kovo-shared' }
    sink.bind({ repoRoot, plane, routeLedger: s.adapter, spillRouteCoverage: () => {} })
    const rows = ['POST /keys/:id', 'POST /keys/:id/rotate', 'POST /seats']
    const out = sink.registerRoutes('w1', rows.map((r, i) => `${r} routes.ts:${i + 1}`).join('\n'))
    assert.equal(out.kind, 'registered')
    assert.deepEqual(s.unsent().slice(0, 5), [
      'POST /keys/:id',
      'DELETE /api/v1/hooks/:id',
      'POST /seats',
      BULK[0],
      'POST /keys/:id/rotate',
    ])
  })
})

describe('prompt facts, never gates', () => {
  const brief = renderRootBrief({
    target: A,
    targetMode: { kind: 'blackbox', liveBaseUrl: A },
    maxChildren: 4,
    wireIndex: { path: '/kovo-shared/wire-index.jsonl' },
  })
  const head = (kind: SwarmSessionKind): string =>
    buildWorkerSystemPrompt(
      {
        allowedOrigins: [A],
        personas: [],
        repo: null,
        kernel: { listOracles: () => [] },
        telemetry: { recordCounter: () => {} },
      },
      `${A}/`,
      kind,
    )

  it('both heads say an unwitnessed lead is never scored and to try an unguarded mount as anon', () => {
    for (const kind of ['root', 'child_verify'] as const) {
      assert.match(
        head(kind),
        /A board lead no prove round witnessed is never scored: never park one/,
      )
      assert.match(
        head(kind),
        /outside the auth middleware, test it unauthenticated \(kovo\.users\.anon\)/,
      )
    }
  })

  it('the Root brief leaves rows to warm workers that pull them, and finish_scan stays ungated', () => {
    const lines = brief.split('\n')
    const [open, ...others] = lines.filter(l => l.startsWith('Open work: '))
    assert.ok(open !== undefined && others.length === 0)
    assert.match(open, /kovo-board open lists every row nobody else holds/)
    assert.match(
      open,
      /kovo-board claim 'METHOD \/path' or kovo-board claim <dir>\/ takes a row for one session/,
    )
    const pull = lines.find(l => l.startsWith('Warm workers pull their own next row')) ?? ''
    assert.match(pull, /Spawn into an idle slot for an independent area/)
    assert.doesNotMatch(brief, /unownedOperations|do not brief it twice|spawn replacements/)
    assert.doesNotMatch(brief, /finish_scan/)
  })

  it('unread directories stay a count beside the untried writes, and a zero count is left out', () => {
    const s = surface()
    s.answer('GET /summary', 'mia', 200)
    const work = () => ({ ...s.adapter.tally().openWork, openLeadsCount: 0 })
    assert.equal(
      renderOpenWorkCounts(work()),
      'unproved_2xx_reads=1 unproved_input_execution=1 unproved_header_contract=1',
    )
    s.answer('POST /summary', 'mia', 201)
    const counts =
      'untried_2xx_writes=1 unsettled_2xx_writes=1 unproved_2xx_reads=1 unproved_input_execution=2 ' +
      'unproved_header_contract=2 untried_input_execution_writes=1 untried_header_contract_writes=1'
    assert.equal(renderOpenWorkCounts(work()), counts)
    assert.equal(
      renderOpenWorkCounts({ ...work(), unreadDirsCount: 2, openLeadsCount: 3 }),
      `${counts} unread_dirs=2 open_leads=3`,
    )
  })
})
