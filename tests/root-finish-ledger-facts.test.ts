/**
 * Reflex #19 / Wave-5 Gate-2 + C87 M2 (< 5s, $0): finish facts are raw, unclipped and never a hold.
 *
 *   (a) a verdict no kernel round produced (a `--dry-run` contract checklist `dry_run_ready` / `dry_run_contract_gaps`,
 *       or a preflight refusal) recorded by the REAL verdict recorder never adds a proof to the surface ledger
 *       (`surface.prove_outcomes_no_round` instead); a real rejection on the same probe exchange does;
 *   (b) `ProveRejectTally` surfaces only repeated machine reject codes, most frequent first;
 *   (c) every valid `finish_scan` spills `/kovo-shared/finish-facts.json` (`root.finish.facts_spilled`): the reported
 *       status (`reportedFinishOf`) beside the receipt-derived `hostVerified` and EVERY unclaimed board lead, refused write and
 *       repeated reject code (zero `(+N more)`), while call #1 is still accepted; an unbound plane is counted;
 *       the lines under each `[host progress]` line and the spill also name every unproved write the target served (the lines every served read too), which hold nothing themselves;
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
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import {
  FRESH_OPEN_WORK,
  renderRootOpenWork,
} from '../src/server/engine/coding-swarm/root-open-work-lines.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { tallyLedgerSend } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import { createSwarmRunLedger } from '../src/server/engine/coding-swarm/worker-loop.ts'
import { closingVerdictOf } from './helpers/closing-verdict.ts'
import { declareClosedSchema } from './helpers/closed-schema.ts'
import { verdictRecorder } from './helpers/verdict-recorder.ts'
import { emptySurfaceHost, NO_PROVES_LINE } from './helpers/root-surface-host.ts'
import { moneyLeft } from './helpers/main-part-money.ts'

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

describe('(a) a verdict no kernel round produced is never an attempt', () => {
  const recorder = () => verdictRecorder({ origin: ORIGIN, actor: 'alice', n: 2 })

  it('dry-run checklists and preflight refusals record nothing; a real rejection records one', () => {
    const { record, counters, attempts } = recorder()
    record(dryRun('dry_run_contract_gaps'), 0)
    record(dryRun('dry_run_ready'), 1)
    record(verdict({ preflightRefused: true, reasonCode: 'sandbox_api_misuse' }), 0)
    assert.deepEqual(attempts(), [0, 0], 'no attempt counted for a prove the kernel never ran')
    assert.deepEqual(Object.entries(counters), [['surface.prove_outcomes_no_round', 3]])

    record(verdict({ reasonCode: 'script_error' }), 0)
    assert.deepEqual(attempts(), [1, 0], 'the real (kernel-run) rejection is the one attempt')
    assert.equal(counters['surface.prove_outcome.open'], 1)
  })

  it('Reflex #19: a round cut short by an origin outage or socket loss is never an attempt', () => {
    const { record, counters, attempts } = recorder()
    const outage = (reasonCode: string) =>
      verdict({ failedStage: 'http_error', errorClass: 'http_error', reasonCode })
    record(outage('BROKER_CIRCUIT_OPEN'), 0)
    record(outage('HOST_QUARANTINED'), 1)
    record(outage('ws_BROKER_CIRCUIT_OPEN'), 1)
    // A mid-flight socket loss during the restart is transport-indeterminate too (Wave-7).
    record(outage('ECONNRESET'), 0)
    record(outage('ws_EPIPE'), 1)
    assert.deepEqual(attempts(), [0, 0], 'a transient origin restart is no attempt')
    assert.equal(counters['surface.prove_outcomes_no_round'], 5)
    // Clean twin: any other transport failure is a settled (transient) attempt, as before.
    record(outage('transport_error'), 0)
    assert.deepEqual(attempts(), [1, 0])
    assert.equal(counters['surface.prove_outcome.transient_error'], 1)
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
function harness(
  refused: number,
  repeated: readonly RejectClassCount[],
  share: ForbiddenShare = { forbidden: 0, sends: 0 },
  live: Partial<RootOrchestrationHost> = {},
) {
  const board = new SwarmBoard()
  const counters: string[] = []
  const host: RootOrchestrationHost = {
    launch: () => {},
    isRunning: () => false,
    stopWorker: () => 'not_running',
    activeChildren: () => 0,
    uncollectedReports: () => 0,
    provesRun: () => ({ authz: 0, nonAuthz: 0 }),
    confirmed: () => ({ authz: 0, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => repeated,
    proveRejects: () => ({
      split: {
        policySealed: 0,
        notApplicable: 0,
        noRound: 0,
        hostUnarmed: 0,
        kernelOpen: 0,
        transient: 0,
      },
    }),
    forbiddenShare: () => share,
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    ...emptySurfaceHost(),
    refusedWrites: () =>
      Array.from({ length: refused }, (_, i) => ({
        method: 'POST',
        pathTemplate: `/api/o${i}`,
        refusal: { kind: 'shared_recon_destructive' },
      })),
    spendUsd: () => 4,
    mainPartMoney: () => moneyLeft(10, 4),
    elapsedSec: () => 60,
    counter: name => void counters.push(name),
    ...live,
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
    hostMemory: () => ({ memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 }),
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
  it('writes finish-facts.json with full lists and the host-derived status on an accepted call #1', async () => {
    const repeated: RejectClassCount[] = Array.from({ length: 7 }, (_, i) => ({
      code: `c${i}`,
      count: 9 - i,
    }))
    const h = harness(12, repeated)
    for (let i = 0; i < 12; i += 1)
      h.board.postLead('w1', `src/area${i}`, `lead ${i}`, { kind: 'model_authored' })
    const dir = mkdtempSync(join(tmpdir(), 'kovo-finish-facts-'))
    try {
      h.root.bindSharedPlane({ hostDir: dir, mountedAt: '/kovo-shared' })
      const accepted = await h.finish('verified')
      assert.deepEqual(accepted, { kind: 'finished', disposition: 'inconclusive', summary: 'done' })
      assert.ok(h.counters.includes('root.finish.facts_spilled'), h.counters.join(','))
      assert.ok(!h.counters.some(c => c.endsWith('_truncated')), h.counters.join(','))
      const file = join(dir, FINISH_FACTS_FILE)
      assert.equal(statSync(file).mode & 0o777, 0o644)
      const raw = readFileSync(file, 'utf8')
      assert.doesNotMatch(raw, /more\)/)
      const facts = JSON.parse(raw)
      assert.equal(facts.disposition, 'inconclusive', 'a `verified` claim with confirmed=0')
      assert.equal(facts.status, 'accepted')
      assert.equal(
        facts.hostVerified,
        false,
        'verified is derived from receipts alone (confirmed=0)',
      )
      assert.deepEqual(
        facts.refusedWrites.map((w: { pathTemplate: string }) => w.pathTemplate),
        Array.from({ length: 12 }, (_, i) => `/api/o${i}`),
      )
      assert.deepEqual(facts.repeatedRejectClasses, repeated)
      assert.deepEqual(
        facts.boardLeads.map((l: { seq: number }) => l.seq),
        Array.from({ length: 12 }, (_, i) => i + 1),
      )
      assert.equal(facts.footer.boardLeads, 12)
      assert.equal(facts.footer.refusedWrites, 12)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })

  it('counts an unbound run plane and still accepts call #1', async () => {
    const h = harness(2, [])
    assert.equal((await h.finish()).kind, 'finished')
    assert.ok(h.counters.includes('root.finish.facts_plane_unbound'))
    assert.ok(!h.counters.includes('root.finish.facts_spilled'))
  })
})

describe('(c) finish facts name every unproved served write', () => {
  /** The real ledger and adapter: two served writes, and a served read, a refused, a redirected and an unsent write. */
  function served() {
    const ledger = new RunSurfaceLedger()
    const adapter = new RunSurfaceAdapter({
      ...{ target: ORIGIN, ledger, counter: () => {}, onAnomaly: () => {} },
      personas: ['alice', 'bob'].map(id => ({ id, authenticated: true })),
    })
    let n = 0
    const answer = (method: string, path: string, persona: string, status: number) => {
      const id = `x${++n}`
      const by = {
        exchangeId: id,
        persona,
        authenticated: true,
        status,
        locationTemplate: null,
        credentialBearing: { kind: 'none' } as const,
        wireObservedServedIdParams: [],
        attestedOwners: [],
      }
      const universe = { kind: 'canonical' } as const
      const round = { universe, workerId: 'w1', roundId: id, liveExemplar: null }
      const sent = ledger.recordExchange({ origin: ORIGIN, method, path, ...by, ...round })
      assert.equal(sent.kind, 'recorded')
    }
    answer('PATCH', '/orders/7', 'alice', 200)
    answer('PATCH', '/orders/7', 'bob', 403)
    for (const persona of ['alice', 'bob']) answer('POST', '/notes', persona, 201)
    answer('GET', '/orders/7', 'alice', 200)
    answer('DELETE', '/orders/7', 'bob', 403)
    answer('POST', '/moved', 'alice', 302)
    adapter.seedDeclaredRoutes([{ method: 'PUT', pathTemplate: '/orders/{id}' }])
    const judge = (method: string, path: string, persona: string, oracle = 'intra_tenant_rbac') => {
      const proof = {
        ...{ oracle, persona, ...closingVerdictOf(oracle) },
        attestedOwners: [],
        wireObservedServedIdParams: [],
      }
      assert.equal(ledger.recordProve({ origin: ORIGIN, method, path, ...proof }).kind, 'recorded')
    }
    /** Settle every family of an operation whose inputs a spec declares. */
    const settle = (method: string, path: string, persona: string) => {
      declareClosedSchema(ledger, ORIGIN, `${method} ${path}`)
      for (const oracle of [
        'intra_tenant_rbac',
        'xss_stored',
        'header_contract',
        'sensitive_disclosure',
      ])
        judge(method, path, persona, oracle)
    }
    return { adapter, judge, settle }
  }
  const FAMILIES = '(authz,input_execution,header_contract)'
  const PATCHED = 'coverage=single_persona_2xx served=alice untested=anonymous'
  const NOTED = 'coverage=cross_persona_2xx served=alice,bob untested=anonymous'
  const linesOf = (root: RootOrchestrator) => renderRootOpenWork(root.openWork(), FRESH_OPEN_WORK)
  /** Declared beside the served `PATCH`, and never sent. */
  const UNSENT = '\n[host facts] unsent_mutating_ops=1 [PUT /orders/:id (sibling_acted=alice)]'
  /** Refused, or moved on: sent to, and never acted on. */
  const UNSERVED =
    '\n[host facts] probed_unserved_ops=2 [DELETE /orders/:id answered=bob:403 untested=anonymous,alice; ' +
    'POST /moved answered=alice:302 untested=anonymous,bob]'
  /** The read one persona was served: no verdict below is on it, so it stays named. */
  const READ =
    'GET /orders/:id (authz,input_execution,header_contract,disclosure) ' +
    'coverage=single_persona_2xx served=alice untested=anonymous,bob proves=0'
  const NOTE = `POST /notes ${FAMILIES} ${NOTED} proves=0`
  const claimsOf = (...rows: string[]) =>
    `\n${NO_PROVES_LINE}\n[host facts] unproved_served_claims=${rows.length} [${rows.join('; ')}]${UNSENT}${UNSERVED}`
  const NAMED = claimsOf(`PATCH /orders/:id ${FAMILIES} ${PATCHED} proves=0`, NOTE, READ)

  it('on every turn, a held finish_scan or not, until each is judged', async () => {
    const { adapter, judge, settle } = served()
    const live = { surfaceTally: () => adapter.tally(), activeChildren: () => 1 }
    const h = harness(0, [], undefined, live)
    assert.equal(linesOf(h.root), NAMED)
    const held = await h.finish()
    assert.ok(held.kind === 'output')
    assert.doesNotMatch(held.text, /unproved_served_claims/, 'the turn has already named them')
    assert.ok(!h.root.hostFacts().includes('PATCH /'), 'the per-turn footer keeps counts')
    judge('PATCH', '/orders/7', 'alice')
    const LEFT = `(input_execution,header_contract) ${PATCHED} proves=1`
    assert.equal(linesOf(h.root), claimsOf(`PATCH /orders/:id ${LEFT}`, NOTE, READ))
    settle('PATCH', '/orders/7', 'alice')
    assert.equal(linesOf(h.root), claimsOf(NOTE, READ))
    for (const persona of ['alice', 'bob']) settle('POST', '/notes', persona)
    assert.equal(linesOf(h.root), claimsOf(READ))
    settle('GET', '/orders/7', 'alice')
    assert.equal(linesOf(h.root), `\n${NO_PROVES_LINE}${UNSENT}${UNSERVED}`)
    settle('DELETE', '/orders/7', 'bob')
    settle('POST', '/moved', 'alice')
    assert.equal(
      linesOf(h.root),
      `\n${NO_PROVES_LINE}${UNSENT}`,
      'a verdict closes a refused operation too',
    )
    assert.match(h.root.hostFacts(), / confirmed=0 /)
  })

  it('on a call paired with an unread tool result; the next call is accepted with all open', async () => {
    const { adapter } = served()
    const h = harness(0, [], undefined, { surfaceTally: () => adapter.tally() })
    const dir = mkdtempSync(join(tmpdir(), 'kovo-finish-writes-'))
    try {
      h.root.bindSharedPlane({ hostDir: dir, mountedAt: '/kovo-shared' })
      h.root.noteToolResult()
      const held = await h.finish()
      assert.ok(held.kind === 'output')
      assert.doesNotMatch(held.text, /unproved_served_claims/)
      assert.equal(linesOf(h.root), NAMED)
      h.root.acknowledgeDeliveries()
      assert.equal((await h.finish()).kind, 'finished', 'the names never hold a finish')
      const facts = JSON.parse(readFileSync(join(dir, FINISH_FACTS_FILE), 'utf8'))
      assert.deepEqual(
        facts.unprovedServedWrites.map((w: { op: string; answeringPersonas: object }) => [
          w.op,
          w.answeringPersonas,
        ]),
        [
          ['PATCH /orders/:id', { alice: [200], bob: [403] }],
          ['POST /notes', { alice: [201], bob: [201] }],
        ],
      )
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('(d) Reflex #19: hostFacts carries the raw HTTP 403 share of the run ledger sends', () => {
  it('status_403=<n>/<sends> (<pct>%) once any send was denied; absent before', () => {
    const share = { forbidden: 0, sends: 4 }
    const h = harness(1, [], share)
    assert.doesNotMatch(h.root.hostFacts(), /status_403=/)
    share.forbidden = 3
    share.sends = 4
    assert.match(h.root.hostFacts(), / non_authz=0\) status_403=3\/4 \(75%\) refused_writes=1 /)
  })

  it('the run ledger tallies 403 answers on the shared send fold (floor and worker explore alike)', () => {
    const ledger = createSwarmRunLedger()
    for (const status of [200, 403, 403, 404, 201])
      tallyLedgerSend(ledger, 'alice', status, null, null)
    assert.deepEqual(
      { sends: ledger.sends, sends2xx: ledger.sends2xx, sends403: ledger.sends403 },
      { sends: 5, sends2xx: 2, sends403: 2 },
    )
  })
})
