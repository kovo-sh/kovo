/**
 * Reflex #19 / Wave-5 Gate-2 + C87 M2 (< 5s, $0): finish facts are raw, unclipped and never a hold.
 *
 *   (a) a verdict no kernel round produced (a `--dry-run` contract checklist `dry_run_ready` / `dry_run_contract_gaps`,
 *       or a preflight refusal) tapped onto the REAL host coverage ledger never increments an obligation's `attempts`
 *       (`coverage.prove_outcomes_no_round` instead); a real rejection on the same probe exchange does;
 *   (b) `ProveRejectTally` surfaces only repeated machine reject codes, most frequent first;
 *   (c) every valid `finish_scan` spills `/kovo-shared/finish-facts.json` (`root.finish.facts_spilled`): the model's
 *       advisory disposition beside the receipt-derived `hostVerified` and EVERY unclaimed board lead, tier-0 row and
 *       repeated reject code (zero `(+N more)`), while call #1 is still accepted; an unbound plane is counted;
 *   (d) Reflex #19: `hostFacts` carries the raw `status_403=<n>/<sends>` share of the run ledger's brokered sends.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import {
  PROVE_DRY_RUN_STAGE,
  type ProofScriptOutcome,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  FINISH_FACTS_FILE,
  ProveRejectTally,
  type ForbiddenShare,
  type RejectClassCount,
} from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import {
  RootOrchestrator,
  type RootFrontierLead,
  type RootOrchestrationHost,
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
const ATTEMPT = { oracle: ORACLE }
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
      tally.settle(ATTEMPT, verdict({ reasonCode: code }))
    tally.settle(ATTEMPT, verdict({ errorClass: 'script_error' }))
    tally.settle(ATTEMPT, verdict({ errorClass: 'script_error' }))
    tally.settle(ATTEMPT, { ...verdict({ reasonCode: 'c_code' }), confirmed: true, receiptId: 'r' })
    assert.deepEqual(tally.repeated(), [
      { code: 'c_code', count: 3 },
      { code: 'b_code', count: 2 },
      { code: 'script_error', count: 2 },
    ])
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
  const counters: string[] = []
  const host: RootOrchestrationHost = {
    launch: () => {},
    isRunning: () => false,
    stopWorker: () => 'not_running',
    activeChildren: () => 0,
    activeModes: () => ({ finder: 0, prover: 0 }),
    uncollectedReports: () => 0,
    waitForWorkers: async () => ({ text: '{}', reports: 0, openLeads: 0 }),
    provesRun: () => ({ authz: 0, nonAuthz: 0 }),
    confirmed: () => ({ authz: 0, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => repeated,
    proveRejects: () => ({
      split: { notApplicable: 0, noRound: 0, hostUnarmed: 0, kernelOpen: 0, transient: 0 },
    }),
    forbiddenShare: () => share,
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    openFrontier: () => ({ tier0Open: tier0.map((attempts, i) => lead(i, attempts)) }),
    sourceModulesProgress: () => ({ inspected: 0, total: 0, dirsTouched: 0, dirsTotal: 0 }),
    unprobedRouteFamilies: () => [],
    routeCoverage: () => ({
      redirected_writes: [],
      unprovedLive2xxOps: [],
      routeStrataGaps: [],
      untouchedDirs: [],
      unprobedRoutes: [],
      notFoundOnlyRoutes: [],
      observedLivePrefixes: [],
      unprefixedNotFoundOnly: [],
      thrashRoutes: [],
    }),
    spendUsd: () => 4,
    elapsedSec: () => 60,
    counter: name => void counters.push(name),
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
    hostMemory: { memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 },
    leadPacket: () => null,
    now: () => NOW,
  })
  const finish = (disposition = 'inconclusive') =>
    root.dispatch({
      id: 'f',
      type: 'function',
      function: {
        name: 'finish_scan',
        arguments: JSON.stringify({ disposition, summary: 'done' }),
      },
    })
  return { board, counters, finish, root }
}

describe('(c) finish_scan spills every raw finish fact, unclipped, and is never held for them', () => {
  it('writes finish-facts.json with full lists and the advisory disposition on an accepted call #1', async () => {
    const tier0 = Array.from({ length: 12 }, (_, i) => i % 3)
    const repeated: RejectClassCount[] = Array.from({ length: 7 }, (_, i) => ({
      code: `c${i}`,
      count: 9 - i,
    }))
    const h = harness(tier0, repeated)
    for (let i = 0; i < 12; i += 1) h.board.postLead('w1', `src/area${i}`, `lead ${i}`)
    const dir = mkdtempSync(join(tmpdir(), 'kovo-finish-facts-'))
    try {
      h.root.bindSharedPlane({ hostDir: dir, mountedAt: '/kovo-shared' })
      const accepted = await h.finish('verified')
      assert.deepEqual(accepted, { kind: 'finished', disposition: 'verified', summary: 'done' })
      assert.ok(h.counters.includes('root.finish.facts_spilled'), h.counters.join(','))
      assert.ok(!h.counters.some(c => c.endsWith('_truncated')), h.counters.join(','))
      const file = join(dir, FINISH_FACTS_FILE)
      assert.equal(statSync(file).mode & 0o777, 0o644)
      const raw = readFileSync(file, 'utf8')
      assert.doesNotMatch(raw, /more\)/)
      const facts = JSON.parse(raw)
      assert.equal(facts.disposition, 'verified')
      assert.equal(facts.status, 'accepted')
      assert.equal(
        facts.hostVerified,
        false,
        'verified is derived from receipts alone (confirmed=0)',
      )
      assert.equal(facts.tier0Open.length, 12)
      assert.deepEqual(
        facts.tier0Open.map((l: RootFrontierLead) => l.attempts),
        tier0,
      )
      assert.deepEqual(facts.repeatedRejectClasses, repeated)
      assert.deepEqual(
        facts.boardLeads.map((l: { seq: number }) => l.seq),
        Array.from({ length: 12 }, (_, i) => i + 1),
      )
      assert.equal(facts.footer.boardLeads, 12)
      assert.equal(facts.footer.tier0Open, 12)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('counts an unbound run plane and still accepts call #1', async () => {
    const h = harness([0, 0], [])
    assert.equal((await h.finish()).kind, 'finished')
    assert.ok(h.counters.includes('root.finish.facts_plane_unbound'))
    assert.ok(!h.counters.includes('root.finish.facts_spilled'))
  })
})

describe('(d) Reflex #19: hostFacts carries the raw HTTP 403 share of the run ledger sends', () => {
  it('status_403=<n>/<sends> (<pct>%) once any send was denied; absent before', () => {
    const share = { forbidden: 0, sends: 4 }
    const h = harness([0], [], share)
    assert.doesNotMatch(h.root.hostFacts(), /status_403=/)
    share.forbidden = 3
    share.sends = 4
    assert.match(h.root.hostFacts(), / non_authz=0\) status_403=3\/4 \(75%\) tier0_open=1 /)
  })

  it('the run ledger tallies 403 answers on the shared send fold (floor and worker explore alike)', () => {
    const ledger = createSwarmRunLedger()
    for (const status of [200, 403, 403, 404, 201]) tallyLedgerSend(ledger, 'alice', status, null)
    assert.deepEqual(
      { sends: ledger.sends, sends2xx: ledger.sends2xx, sends403: ledger.sends403 },
      { sends: 5, sends2xx: 2, sends403: 2 },
    )
  })
})
