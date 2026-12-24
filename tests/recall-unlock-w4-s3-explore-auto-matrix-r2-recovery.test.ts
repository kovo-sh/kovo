/**
 * W4-3: an explore auto-matrix row whose ONE two-round proof ended on a transient execution timeout the kernel never
 * judged (`sandbox_timeout` / a non-cancelled `settlement_phase_ended`) is left unsettled and `deferred` once
 * (`coding_prove.explore_auto_matrix.transient_unsettled`), so a later explore round re-offers it instead of the run
 * permanently dropping a Round-1-confirmed lead. A second transient end, any kernel / clean-twin rejection or a
 * settlement phase the run's cancellation ended settles at once. Re-offering never persists a finding: a row only ever
 * confirms through a fresh two-round proof (synthetic app; the settlement facts come from the real settlement mapping).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { NO_AUTO_SETTLE } from '../src/server/core/ports/explore-auto-settle.ts'
import type { ExploreAutoMatrixRow } from '../src/server/core/ports/explore-auto-matrix.ts'
import type {
  ExploreScriptOutcome,
  ProofScriptInput,
  ProofScriptOutcome,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import type { CodingProvePersonaInfo } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { settleExploreAutoMatrix } from '../src/server/verify/coding-prove/prove-explore-auto-matrix.ts'
import { transientUnsettledOf } from '../src/server/verify/coding-prove/prove-round2-timeout-retry.ts'
import {
  ProveSettlementPhaseEndedError,
  type SettlementPhaseEnd,
} from '../src/server/verify/coding-prove/prove-settlement-clock.ts'
import { settlementTransportRejection } from '../src/server/verify/coding-prove/prove-transport-error.ts'
import { ExploreReplayLedger } from '../src/server/verify/coding-prove/wire-replay-matrix.ts'

const TARGET = 'http://app-a.test'
const TYPED_REQUEST = 'coding_prove.explore_auto_matrix.typed_request'
const COUNTER = 'coding_prove.explore_auto_matrix.transient_unsettled'

const pendingRow = (path: string): ExploreAutoMatrixRow => ({
  owner: 'alice',
  replay: { trigger: 'canary_bytes', headers: {} },
  url: `${TARGET}${path.replace(':id', '7')}`,
  endpoint: `GET ${TARGET}${path}`,
  verdict: { kind: 'pending' },
})

const exploreOf = (...rows: ExploreAutoMatrixRow[]): ExploreScriptOutcome => ({
  ok: true,
  exitCode: 0,
  consoleLines: [],
  notes: [],
  browserExchanges: 0,
  autoSettle: NO_AUTO_SETTLE,
  exchanges: [],
  autoMatrix: rows,
})

/** A rejected Round 2 whose settlement phase the clock ended (`end`), as the real settlement mapping types it. */
function phaseEnded(i: ProofScriptInput, end: SettlementPhaseEnd): ProofScriptOutcome {
  const budget = { kind: 'operator_timeout', budgetMs: 1_000 } as const
  const r = settlementTransportRejection(
    new ProveSettlementPhaseEndedError(end, budget),
    '/api/docs/:id',
    undefined,
  )
  assert.ok('facts' in r)
  // The rejection witness `rejectionFactsOf` projects a typed settlement fact onto (`typed_fact`, no citation).
  const witness = { kind: 'typed_fact', fact: r.facts, citation: null }
  return {
    confirmed: false,
    oracle: i.oracle,
    round: 2,
    reasonCode: r.reasonCode,
    errorClass: r.errorClass,
    rejectionFacts: { witness, contractGaps: [], truncation: { truncated: false } },
  }
}

const sandboxTimeout = (i: ProofScriptInput): ProofScriptOutcome => ({
  confirmed: false,
  oracle: i.oracle,
  round: 2,
  reasonCode: 'sandbox_timeout',
  errorClass: 'sandbox_timeout',
})
const cleanTwinVeto = (i: ProofScriptInput): ProofScriptOutcome => ({
  confirmed: false,
  oracle: i.oracle,
  round: 2,
  reasonCode: 'tenancy_canary_rejected:clean_twin_veto',
})
const confirmed = (i: ProofScriptInput): ProofScriptOutcome => ({
  confirmed: true,
  oracle: i.oracle,
  round: 2,
  receiptId: 'run:ex-1:ex-2',
})

type Outcome = (i: ProofScriptInput) => ProofScriptOutcome

/** One run: a ledger shared by its explore rounds, each round re-listing the row unless the ledger settled it. */
function run() {
  const alice: CodingProvePersonaInfo = {
    id: 'alice',
    tenant: 'tenant-a',
    role: null,
    authenticated: true,
    routingHeaders: {},
  }
  const ledger = new ExploreReplayLedger(() => new Map([['alice', alice]]))
  const counters: string[] = []
  let [proofs, typedRequests] = [0, 0]
  const round = async (row: ExploreAutoMatrixRow, outcome: Outcome) => {
    const out = await settleExploreAutoMatrix(
      exploreOf(row),
      { kind: 'ungated', reason: 'no_engine_stop_gate' },
      async i => (proofs++, outcome(i)),
      () => assert.fail('an ungated row is never refused'),
      ledger,
      name => void (name === TYPED_REQUEST ? typedRequests++ : counters.push(name)),
    )
    assert.equal(typedRequests, proofs, 'every row proof is one typed request')
    const [settled] = out.autoMatrix ?? []
    assert.ok(settled)
    return settled.verdict
  }
  return { ledger, counters, round, proofs: () => proofs }
}

const ROW = pendingRow('/api/docs/:id')
const settledKey = (r: ReturnType<typeof run>): number => r.ledger.settledKeys.size

describe('W4-3: explore auto-matrix Round-2 transient recovery', () => {
  it('first transient settlement_phase_ended re-offers once; the re-offered proof confirms', async () => {
    const r = run()
    assert.deepEqual(await r.round(ROW, i => phaseEnded(i, 'deadline')), {
      kind: 'deferred',
      reason: 'transient_unsettled',
    })
    assert.equal(settledKey(r), 0, 'left unsettled: a later explore round re-lists it')
    assert.deepEqual(r.counters, [COUNTER])
    const again = await r.round(ROW, confirmed)
    assert.equal(
      again.kind,
      'confirmed',
      'a re-offered row confirms only through its own fresh proof',
    )
    assert.equal(settledKey(r), 1)
    assert.equal(r.proofs(), 2)
  })

  it('first transient sandbox_timeout re-offers once; a second transient end settles rejected', async () => {
    const r = run()
    assert.equal((await r.round(ROW, sandboxTimeout)).kind, 'deferred')
    const second = await r.round(ROW, i => phaseEnded(i, 'hold_lost'))
    assert.equal(second.kind, 'rejected', 'at most one re-offer')
    assert.equal(second.kind === 'rejected' && second.reasonCode, 'settlement_phase_ended')
    assert.equal(settledKey(r), 1)
    assert.deepEqual(r.counters, [COUNTER], 'the counter bumps on the one re-offer only')
  })

  it('a kernel / clean-twin rejection settles at once, never re-offered', async () => {
    const r = run()
    const v = await r.round(ROW, cleanTwinVeto)
    assert.equal(v.kind, 'rejected')
    assert.equal(settledKey(r), 1)
    assert.deepEqual(r.counters, [])
  })

  it('a settlement phase the run cancellation ended settles at once, never re-offered', async () => {
    const r = run()
    const v = await r.round(ROW, i => phaseEnded(i, 'cancelled'))
    assert.equal(v.kind, 'rejected')
    assert.equal(settledKey(r), 1)
    assert.deepEqual(r.counters, [])
  })

  it('reads the typed phase end only: an unreadable settlement_phase_ended witness fails closed', () => {
    const i: ProofScriptInput = { oracle: 'tenancy_canary', script: '/* synthetic */' }
    assert.equal(transientUnsettledOf(phaseEnded(i, 'deadline')), 'settlement_phase_ended')
    assert.equal(transientUnsettledOf(phaseEnded(i, 'cancelled')), null)
    const { rejectionFacts: _, ...bare } = phaseEnded(i, 'deadline')
    assert.equal(transientUnsettledOf(bare), null)
    assert.equal(transientUnsettledOf(sandboxTimeout(i)), 'sandbox_timeout')
    assert.equal(transientUnsettledOf(cleanTwinVeto(i)), null)
    assert.equal(transientUnsettledOf(confirmed(i)), null)
  })
})
