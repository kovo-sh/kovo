/**
 * Reflex #19 / Wave-5 Gate-2 (< 5s, $0): a `finish_scan` hold never reads a kernel prove that did not run.
 *
 *   (a) a verdict no kernel round produced (a `--dry-run` contract checklist `dry_run_ready` / `dry_run_contract_gaps`,
 *       or a preflight refusal) tapped onto the REAL host coverage ledger never increments an obligation's `attempts`
 *       (`coverage.prove_outcomes_no_round` instead); a real rejection on the same probe exchange does;
 *   (b) `ProveRejectTally` surfaces only repeated machine reject codes, most frequent first;
 *   (c) every `finish_scan` reply (reflection, delta, tier-0 hold) carries the raw unexploited-runway facts:
 *       `board_leads_unclaimed`, `tier0_open_rejected_agent_side`, `repeated_reject_classes` (lists truncation-counted);
 *   (d) Reflex #19: `hostFacts` carries the raw `status_403=<n>/<sends>` share of the run ledger's brokered sends.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  PROVE_DRY_RUN_STAGE,
  type ProofScriptOutcome,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  ProveRejectTally,
  renderFinishLedgerFacts,
  renderForbiddenShare,
  type ForbiddenShare,
  type RejectClassCount,
} from '../src/server/engine/coding-swarm/root-finish-runway.ts'
import {
  RootOrchestrator,
  type RootFrontierLead,
  type RootOrchestrationHost,
  type RootToolOutcome,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { tallyLedgerSend } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import { createSwarmRunLedger } from '../src/server/engine/coding-swarm/worker-loop.ts'
import { tier0CoverageBinding } from './helpers/coverage-tier0-binding.ts'

const ORIGIN = 'http://127.0.0.1:9'
const ORACLE = 'cross_tenant_read'

const verdict = (o: Partial<ProofScriptOutcome>): ProofScriptOutcome => ({
  confirmed: false,
  oracle: ORACLE,
  round: 1,
  ...o,
})
const dryRun = (reasonCode: string) => verdict({ failedStage: PROVE_DRY_RUN_STAGE, reasonCode })

describe('(a) a verdict no kernel round produced is never an obligation attempt', () => {
  it('dry-run checklists and preflight refusals leave attempts at 0; a real rejection counts one', () => {
    const { binding, counters, attempts } = tier0CoverageBinding({
      origin: ORIGIN,
      oracle: ORACLE,
      actor: 'alice',
      n: 2,
    })
    binding.observeProofScript(dryRun('dry_run_contract_gaps'), 'ex-0')
    binding.observeProofScript(dryRun('dry_run_ready'), 'ex-1')
    binding.observeProofScript(
      verdict({ preflightRefused: true, reasonCode: 'sandbox_api_misuse' }),
      'ex-0',
    )
    assert.deepEqual(attempts(), [0, 0], 'no attempt counted for a prove the kernel never ran')
    assert.equal(counters['coverage.prove_outcomes_no_round'], 3)
    assert.equal(counters['coverage.prove_outcomes_classified'], undefined)
    const tier0 = binding.port.getSummary().frontier.pending.filter(o => o.tier === 0)
    assert.equal(tier0.filter(o => o.attempts === 0).length, 2, 'tier0_unattempted stays 2')

    binding.observeProofScript(verdict({ reasonCode: 'script_error' }), 'ex-0')
    assert.deepEqual(attempts(), [1, 0], 'the real (kernel-run) rejection is the one attempt')
    assert.equal(counters['coverage.prove_outcomes_classified'], 1)
  })

  it('Reflex #19: a round cut short by an origin outage or socket loss is never an attempt', () => {
    const { binding, counters, attempts } = tier0CoverageBinding({
      origin: ORIGIN,
      oracle: ORACLE,
      actor: 'alice',
      n: 2,
    })
    const outage = (reasonCode: string) =>
      verdict({ failedStage: 'http_error', errorClass: 'http_error', reasonCode })
    binding.observeProofScript(outage('BROKER_CIRCUIT_OPEN'), 'ex-0')
    binding.observeProofScript(outage('HOST_QUARANTINED'), 'ex-1')
    binding.observeProofScript(outage('ws_BROKER_CIRCUIT_OPEN'), 'ex-1')
    // A mid-flight socket loss during the restart is transport-indeterminate too (Wave-7).
    binding.observeProofScript(outage('ECONNRESET'), 'ex-0')
    binding.observeProofScript(outage('ws_EPIPE'), 'ex-1')
    assert.deepEqual(
      attempts(),
      [0, 0],
      'a transient origin restart never drains tier0_unattempted',
    )
    assert.equal(counters['coverage.prove_outcomes_no_round'], 5)
    // Clean twin: any other transport failure is a settled (transient) attempt, as before.
    binding.observeProofScript(outage('transport_error'), 'ex-0')
    assert.deepEqual(attempts(), [1, 0])
    assert.equal(counters['coverage.prove_outcome.transient_error'], 1)
  })
})

describe('(b) ProveRejectTally', () => {
  it('lists only codes more than one prove ended on, most frequent first; confirmations tally nothing', () => {
    const tally = new ProveRejectTally()
    for (const code of ['a_code', 'b_code', 'b_code', 'c_code', 'c_code', 'c_code'])
      tally.settle(verdict({ reasonCode: code }))
    tally.settle(verdict({ errorClass: 'script_error' }))
    tally.settle(verdict({ errorClass: 'script_error' }))
    tally.settle({ ...verdict({ reasonCode: 'c_code' }), confirmed: true, receiptId: 'r' })
    assert.deepEqual(tally.repeated(), [
      { code: 'c_code', count: 3 },
      { code: 'b_code', count: 2 },
      { code: 'script_error', count: 2 },
    ])
  })

  it('renders compact lists and counts truncation', () => {
    const counters: string[] = []
    const repeated: RejectClassCount[] = Array.from({ length: 7 }, (_, i) => ({
      code: `c${i}`,
      count: 9 - i,
    }))
    const text = renderFinishLedgerFacts(
      {
        unclaimed: [3, 5],
        tier0Open: [
          { outcome: 'open', attempts: 2 },
          { outcome: 'open', attempts: 0 },
          { outcome: 'transient_error', attempts: 1 },
        ],
        repeated,
      },
      name => void counters.push(name),
    )
    assert.equal(
      text,
      '[host facts] runway_unexploited: board_leads_unclaimed=2 [#3,#5] tier0_open_rejected_agent_side=1 ' +
        'repeated_reject_classes=c0:9,c1:8,c2:7,c3:6,c4:5 (+2 more)',
    )
    assert.deepEqual(counters, ['root.finish_facts.repeated_reject_classes_truncated'])
    const none = renderFinishLedgerFacts({ unclaimed: [], tier0Open: [], repeated: [] }, () => {})
    assert.equal(
      none,
      '[host facts] runway_unexploited: board_leads_unclaimed=0 tier0_open_rejected_agent_side=0 repeated_reject_classes=none',
    )
  })
})

const NOW = 1_000_000
const lead = (i: number, attempts: number): RootFrontierLead => ({
  key: `k-o${i}`,
  parentKey: null,
  method: 'GET',
  pathTemplate: `/api/o${i}`,
  oracleFamily: 'idor',
  handlerRef: null,
  attempts,
  outcome: 'open',
})

function harness(
  tier0: readonly number[],
  repeated: readonly RejectClassCount[],
  share: ForbiddenShare = { forbidden: 0, sends: 0 },
) {
  const board = new SwarmBoard(() => {})
  const host: RootOrchestrationHost = {
    launch: () => {},
    isRunning: () => false,
    activeChildren: () => 0,
    uncollectedReports: () => 0,
    waitForWorkers: async () => '{}',
    provesRun: () => ({ authz: 0, nonAuthz: 0 }),
    confirmed: () => ({ authz: 0, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => repeated,
    forbiddenShare: () => share,
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    openFrontier: () => ({ tier0Open: tier0.map((attempts, i) => lead(i, attempts)) }),
    sourceModulesProgress: () => ({ inspected: 0, total: 0 }),
    spendUsd: () => 4,
    elapsedSec: () => 60,
    counter: () => {},
  }
  const root = new RootOrchestrator({
    cfg: {
      budgetUsd: 10,
      deadlineMs: NOW + 1_260_000,
      concurrencyTopology: { explicitOverride: 2 },
    },
    board,
    host,
    rootId: 'root',
    now: () => NOW,
  })
  const finish = () =>
    root.dispatch({
      id: 'f',
      type: 'function',
      function: {
        name: 'finish_scan',
        arguments: JSON.stringify({ disposition: 'inconclusive', summary: 'done' }),
      },
    })
  return { board, finish, root }
}

const textOf = (r: RootToolOutcome): string => (r.kind === 'output' ? r.text : '')

describe('(c) finish_scan replies carry the unexploited-runway host facts', () => {
  it('reflection and tier-0 hold: unclaimed board leads, agent-side-only tier-0, repeated reject codes', async () => {
    const h = harness([0, 3, 1], [{ code: 'cors_wildcard_acao', count: 4 }])
    h.board.postLead('w1', 'src/billing', 'tenant id flows unchecked')
    const facts =
      '[host facts] runway_unexploited: board_leads_unclaimed=1 [#1] tier0_open_rejected_agent_side=2 ' +
      'repeated_reject_classes=cors_wildcard_acao:4'
    const reflection = textOf(await h.finish())
    assert.match(reflection, /one reflection per run/)
    assert.ok(reflection.split('\n').includes(facts), reflection)
    const held = textOf(await h.finish())
    assert.match(held, /^\[host facts\] finish_scan not applied: tier0_unattempted=1 /)
    assert.ok(held.split('\n').includes(facts), held)
  })
})

describe('(d) Reflex #19: hostFacts carries the raw HTTP 403 share of the run ledger sends', () => {
  it('status_403=<n>/<sends> (<pct>%) once any send was denied; absent before', () => {
    assert.equal(renderForbiddenShare({ forbidden: 0, sends: 12 }), '')
    assert.equal(renderForbiddenShare({ forbidden: 0, sends: 0 }), '')
    assert.equal(renderForbiddenShare({ forbidden: 9, sends: 12 }), ' status_403=9/12 (75%)')
    const share = { forbidden: 0, sends: 4 }
    const h = harness([0], [], share)
    assert.doesNotMatch(h.root.hostFacts(), /status_403=/)
    share.forbidden = 3
    share.sends = 4
    assert.match(h.root.hostFacts(), / non_authz=0\) status_403=3\/4 \(75%\) tier0_open=1 /)
  })

  it('the run ledger tallies 403 answers on the shared send fold (floor and worker explore alike)', () => {
    const ledger = createSwarmRunLedger()
    for (const status of [200, 403, 403, 404, 201]) tallyLedgerSend(ledger, 'alice', status)
    assert.deepEqual(
      { sends: ledger.sends, sends2xx: ledger.sends2xx, sends403: ledger.sends403 },
      { sends: 5, sends2xx: 2, sends403: 2 },
    )
  })
})
