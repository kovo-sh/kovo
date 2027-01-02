/**
 * Actor-scoped open work (Rung 1, hermetic, `$0`, < 5s) over the real surface ledger and adapter:
 *   - one access verdict closes access control on its operation, and whoever it did not judge stays a raw fact there;
 *   - the prompts say what is never scored, when to fan out and to try unauthenticated, and gate nothing.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type { ProofSettlementState } from '../src/server/core/coverage/surface-ledger-types.ts'
import { renderRootBrief } from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
import { ParamFrontier } from '../src/server/engine/coding-swarm/param-frontier.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { renderOpenWorkCounts } from '../src/server/engine/coding-swarm/surface-rows.ts'
import { openOperationsOf } from '../src/server/engine/coding-swarm/unproved-operations.ts'
import {
  buildWorkerSystemPrompt,
  type SwarmSessionKind,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { declareClosedSchema } from './helpers/closed-schema.ts'
import {
  accessFactsOn,
  accessOpenOps,
  servedOpenOps,
  unjudgedPersonasOn,
} from './helpers/open-rows.ts'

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
        credentialBearing: { kind: 'none' } as const,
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
    source: (...ops: string[]) =>
      adapter.declareSource(
        ops.map(op => ({ method: splitOp(op).method, pathTemplate: splitOp(op).path })),
      ),
    openServed: () => servedOpenOps(adapter.coverage().open_operations),
    /** Every operation here is one the source declares. */
    openSource: () => accessOpenOps(adapter.coverage().open_operations),
    unjudged: (op: string) => unjudgedPersonasOn(adapter.coverage().open_operations, op),
    facts: (op: string) => accessFactsOn(adapter.coverage().open_operations, op),
    outstanding: () => adapter.tally().open.map(r => r.outstandingProofFamilies),
  }
}

describe('one access verdict closes its operation', () => {
  const OP = 'GET /reports/:id'

  it("persona B's 403 round closes the row, and persona A's unjudged 200 stays a fact", () => {
    const s = surface()
    s.source(OP)
    s.answer('GET /reports/7', 'ada', 200)
    s.answer('GET /reports/7', 'mia', 403)
    s.judge('GET /reports/7', 'mia')
    assert.deepEqual([s.openServed(), s.openSource(), s.unjudged(OP)], [[], [], []])
    assert.deepEqual(s.facts(OP), ['ada:unjudged'])
    s.judge('GET /reports/7', 'ada')
    assert.deepEqual([s.openServed(), s.openSource(), s.facts(OP)], [[], [], []])
  })

  it('no verdict on another family retires the row; the first one on access does', () => {
    const s = surface()
    for (const persona of ['mia', 'max']) s.answer('PATCH /orders/7', persona, 204)
    declareClosedSchema(s.ledger, A, 'PATCH /orders/7')
    s.judge('PATCH /orders/7', 'max', UNARMED)
    s.judge('PATCH /orders/7', 'max', CONFIRMED, 'xss_stored')
    s.judge('PATCH /orders/7', 'max', REJECTED, 'open_redirect')
    assert.deepEqual(s.openServed(), ['PATCH /orders/:id'], 'no kernel judged access')
    assert.deepEqual(s.unjudged('PATCH /orders/:id'), ['mia', 'max'])
    assert.deepEqual(
      s.outstanding(),
      [['authz']],
      'every asked family has a verdict and the operation is still listed',
    )
    s.judge('PATCH /orders/7', 'mia', CONFIRMED)
    assert.deepEqual(s.openServed(), [])
    assert.deepEqual(s.adapter.coverage().open_operations, [])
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
    assert.deepEqual([resumed.openSource(), resumed.facts(OP)], [[], ['ada:unjudged']])
    resumed.judge('GET /reports/7', 'ada')
    assert.deepEqual([resumed.openSource(), resumed.facts(OP)], [[], []])
  })
})

describe('only a confirmation, a refutation or a sealed effect settles', () => {
  const OP = 'GET /reports/:id'
  const JUDGED_OPEN: ProofSettlementState = { kind: 'kernel_judged', outcome: 'open' }
  const SEALED: ProofSettlementState = {
    ...{ kind: 'policy_sealed', outcome: 'open' },
    ...{ sealed: { kind: 'unnamed' }, rounds: [] },
  }
  const ALL = ['authz', 'input_execution', 'header_contract', 'disclosure']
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
      for (const oracle of [
        'intra_tenant_rbac',
        'xss_stored',
        'header_contract',
        'sensitive_disclosure',
      ])
        s.judge('GET /reports/7', 'ada', verdict, oracle, reasonCode)
      assert.deepEqual([s.openServed(), s.openSource(), s.outstanding()], [[OP], [OP], [ALL]])
      assert.deepEqual(s.unjudged(OP), ['ada'])
      assert.equal(s.adapter.tally().open[0]?.proveAttempts, 4)
    })

  it('a sealed effect retires access control, and no other family', () => {
    const s = surface()
    s.source(OP)
    for (const persona of ['ada', 'mia']) s.answer('GET /reports/7', persona, 200)
    const seal = (persona: string) => {
      for (const oracle of ['intra_tenant_rbac', 'xss_stored', 'header_contract'])
        s.judge('GET /reports/7', persona, SEALED, oracle, 'effect_policy_open')
    }
    for (const [persona, facts] of [
      ['ada', ['mia:unjudged']],
      ['mia', []],
    ] as const) {
      seal(persona)
      assert.deepEqual([s.openServed(), s.openSource(), s.unjudged(OP)], [[], [], []])
      assert.deepEqual(s.outstanding(), [['input_execution', 'header_contract', 'disclosure']])
      assert.deepEqual(s.facts(OP), facts)
    }
    const proofs = s.adapter.coverage().operations.flatMap(o => o.proofs)
    assert.equal(proofs.length, 6, 'route-coverage.json keeps every raw round')
  })

  for (const [reasonCode, verdict] of [
    ['public_operation_veto', JUDGED_OPEN], // the ledger records most refutations `open`
    ['actor_role_not_below_required', { kind: 'kernel_judged', outcome: 'not_applicable' }],
    [null, CONFIRMED],
  ] as const)
    it(`${verdict.kind} ${reasonCode} retires its own family only`, () => {
      const s = surface()
      s.source(OP)
      for (const persona of ['ada', 'mia']) s.answer('GET /reports/7', persona, 200)
      for (const [persona, facts] of [
        ['ada', ['mia:unjudged']],
        ['mia', []],
      ] as const) {
        s.judge('GET /reports/7', persona, verdict, 'intra_tenant_rbac', reasonCode)
        assert.deepEqual([s.openServed(), s.openSource(), s.unjudged(OP)], [[], [], []])
        assert.deepEqual(s.outstanding(), [['input_execution', 'header_contract', 'disclosure']])
        assert.deepEqual(s.facts(OP), facts)
      }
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
      accessOpenOps(openOperationsOf(operations, [], new ParamFrontier(prior.ledger), [])),
      [OP],
    )
  })
})

describe('prompt facts, never gates', () => {
  const brief = renderRootBrief({
    target: A,
    maxChildren: 4,
    wireIndex: { path: '/kovo-shared/wire-index.jsonl' },
  })
  const head = (kind: SwarmSessionKind): string =>
    buildWorkerSystemPrompt(
      {
        allowedOrigins: [A],
        personas: [],
        kernel: { listOracles: () => [] },
        telemetry: { recordCounter: () => {} },
      },
      `${A}/`,
      kind,
    )

  it('both heads say an unwitnessed lead is never scored and to try an unguarded mount as anon', () => {
    for (const kind of ['root', 'root_solo', 'child_prover'] as const) {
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
    assert.match(
      open,
      /kovo-board open lists every row with work left and who holds it \(open, held_by_you, held_by:<worker>\)/,
    )
    assert.match(
      open,
      /kovo-board claim 'METHOD \/path' takes a row for one session, one at a time: claiming the next gives the last back/,
    )
    const pull = lines.find(l => l.startsWith('Warm workers pull their own next row')) ?? ''
    assert.match(pull, /Spawn into an idle slot for an independent area/)
    assert.doesNotMatch(brief, /unownedOperations|do not brief it twice|spawn replacements/)
    assert.doesNotMatch(brief, /finish_scan/)
  })

  it('the counts name every open family, and a zero count is left out', () => {
    const s = surface()
    s.answer('GET /summary', 'mia', 200)
    const work = () => ({ ...s.adapter.tally().openWork, openLeadsCount: 0 })
    assert.equal(
      renderOpenWorkCounts(work()),
      'unproved_2xx_reads=1 unproved_input_execution=1 unproved_header_contract=1 unproved_disclosure=1',
    )
    s.answer('POST /summary', 'mia', 201)
    const counts =
      'untried_2xx_writes=1 unsettled_2xx_writes=1 unproved_2xx_reads=1 unproved_input_execution=2 ' +
      'unproved_header_contract=2 unproved_disclosure=1 untried_input_execution_writes=1 ' +
      'untried_header_contract_writes=1'
    assert.equal(renderOpenWorkCounts(work()), counts)
    assert.equal(renderOpenWorkCounts({ ...work(), openLeadsCount: 3 }), `${counts} open_leads=3`)
  })
})
