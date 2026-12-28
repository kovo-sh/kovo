// @kernel
/**
 * The BMC families `state_race` and `db_bracket` (`scripts/lib/clean-twin-bmc-family-state-db.mts`) end to end on the
 * real kernel, every DB read HMAC-signed: both are clean and non-vacuous on this tree with zero pinned live false
 * positives, and re-opening one seal of each stage is caught, shrunk to a minimal clean twin and formatted as a pin.
 *
 * A seeded regression never edits the kernel. When the real kernel rejects a round through the seal under test, the round
 * is re-judged by the real kernel without the exchanges only that seal looks at: the verdict a kernel blind to them owes.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import {
  BMC_FAMILIES,
  dbBracketBmcFamily,
  stateRaceBmcFamily,
} from '../scripts/lib/clean-twin-bmc-family-state-db.mts'
import { bmcOuterSignatureOf, formatBmcCorpusPin } from '../scripts/lib/clean-twin-bmc-pin.mts'
import { loadBmcFamilies } from '../scripts/lib/clean-twin-bmc-registry.mts'
import { shrinkBmcWitness } from '../scripts/lib/clean-twin-bmc-shrink.mts'
import type {
  DbBracketCell,
  StateRaceCell,
} from '../scripts/lib/clean-twin-bmc-state-db-rounds.mts'
import {
  type AnyBmcFamily,
  type BmcFamilyFact,
  type BmcFamilySpec,
  type BmcVerdict,
  type BoundedTrace,
  runBmcFamily,
  runBmcSuite,
} from '../scripts/lib/clean-twin-bmc.mts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

type Exchange = BoundedTrace['exchanges'][number]
const STATE: StateRaceCell = {
  path: 'cross_tenant',
  target: 'field',
  value: 'flip',
  stability: 're_read',
  events: [],
}
const DB: DbBracketCell = {
  key: 'high_entropy',
  payload: 'typed',
  owner: 'victim',
  peer: 'present',
  custody: 'host_planted_row',
  fault: null,
  ownership: 'plain',
  events: [],
}
const codeOf = (v: BmcVerdict): string => (v.confirmed ? 'confirmed' : v.rejectCode)
const stateCode = (patch: Partial<StateRaceCell>): string =>
  codeOf(stateRaceBmcFamily.evaluate(stateRaceBmcFamily.buildTrace({ ...STATE, ...patch })))
const dbCode = (patch: Partial<DbBracketCell>): string =>
  codeOf(dbBracketBmcFamily.evaluate(dbBracketBmcFamily.buildTrace({ ...DB, ...patch })))

describe('state_race and db_bracket (real kernel, real HMAC)', () => {
  test('fast tier: every cell realized, every clean twin rejects by its own guard, every positive confirms', () => {
    const started = performance.now()
    const report = runBmcSuite(BMC_FAMILIES, { tier: 'fast' })
    checkPerfBudget({
      file: import.meta.filename,
      name: 'bmc-state-db-fast',
      ms: performance.now() - started,
      budgetMs: 2000,
    })
    assert.deepEqual(report.counterexamples, [])
    assert.equal(report.unrealizedCells.length, 0, report.unrealizedCells.join('\n'))
    assert.equal(report.missingRejectGuards.length, 0, report.missingRejectGuards.join('\n'))
    assert.deepEqual(report.guardMismatches, [])
    assert.deepEqual(report.enumeratedTpRejected, [])
    assert.deepEqual(report.staleKnownLivePins, [])
    assert.equal(report.vacuousRejects, 0)
    assert.equal(report.positiveWitnessesConfirmed, report.positiveWitnessesExpected)
    for (const f of report.families)
      assert.ok(f.checked > 0 && f.enumeratedTpConfirmed > 0, `${f.family} is one-sided`)
    // Shrink-only: both former live false positives are sealed (recorded corpus pins), and none hides behind a pin.
    assert.deepEqual(report.knownLive, [])
    for (const f of BMC_FAMILIES) assert.deepEqual(f.knownLivePins ?? [], [], f.id)
  })

  test('the registry discovers both families', async () => {
    const ids = (await loadBmcFamilies()).map(f => f.id)
    for (const { id } of BMC_FAMILIES) assert.ok(ids.includes(id), id)
  })

  test('noise stability: an ordinary safe read confirms in every window of both paths', () => {
    for (const path of ['cross_tenant', 'intra_tenant_role'] as const)
      for (const at of [
        'g0',
        'g1',
        'g2',
        'g3',
        'g4',
        'g5',
        'g6',
        'g7',
        'o_probe',
        'o_other',
      ] as const)
        assert.equal(stateCode({ path, events: [{ kind: 'R_safe', at }] }), 'confirmed', at)
  })

  test('clean 4xx parity: 400, 409 and 422 poison every window exactly as a served write does', () => {
    for (const path of ['cross_tenant', 'intra_tenant_role'] as const)
      for (const at of ['g1', 'g2', 'g3', 'g4', 'g5', 'g6', 'o_probe', 'o_other'] as const) {
        const served = stateCode({ path, events: [{ kind: 'W_t', at }] })
        assert.notEqual(served, 'confirmed', at)
        for (const kind of ['W_400', 'W_409', 'W_422'] as const)
          assert.equal(stateCode({ path, events: [{ kind, at }] }), served, `${kind}@${at}`)
      }
  })

  test('a prior replay is exempt only byte-exact: a rotated draw rejects, in a prior run too', () => {
    const replay = (
      kind: 'replay_exact' | 'replay_rotated' | 'replay_mutated',
      at: 'g_pre' | 'prior_run',
    ) => dbCode({ payload: 'canary', events: [{ kind, at }] })
    for (const at of ['g_pre', 'prior_run'] as const) {
      assert.equal(replay('replay_exact', at), 'confirmed')
      assert.equal(replay('replay_mutated', at), 'db_row_diff_actor_prior_write')
    }
    assert.equal(replay('replay_rotated', 'prior_run'), 'db_row_diff_actor_prior_write')
    assert.equal(replay('replay_rotated', 'g_pre'), 'db_row_diff_actor_prior_write')
  })

  test('a row linked to the actor, or a key another row holds, rejects by its own cause; a met number does not', () => {
    const CAUSE = {
      coincidence: 'confirmed',
      enum_varchar: 'db_row_diff_actor_linked',
      share_no_fk: 'db_row_diff_actor_linked',
      share_polymorphic: 'db_row_diff_actor_linked',
      role_grant_in_bracket: 'db_row_diff_grant_frontier_moved',
      same_key_row: 'db_row_diff_target_ambiguous',
      composite_key_row: 'db_row_diff_target_ambiguous',
    } as const
    for (const key of ['high_entropy', 'small_int'] as const)
      for (const [ownership, code] of Object.entries(CAUSE))
        assert.equal(
          dbCode({ key, payload: 'canary', ownership: ownership as keyof typeof CAUSE }),
          code,
          `${ownership} ${key}`,
        )
  })

  test('a peer window credits a canary-less change until a membership lands in it', () => {
    const small = { key: 'small_int', payload: 'typed' } as const
    assert.equal(dbCode({ ...small, ownership: 'window_stable' }), 'confirmed')
    const moved = dbCode({ ...small, ownership: 'window_frontier_moved' })
    assert.equal(moved, 'db_row_diff_unattributed_change')
    // The bracket's own credit never rests on that window.
    const tied = { ...small, payload: 'canary', ownership: 'window_frontier_moved' } as const
    assert.equal(dbCode(tied), 'confirmed')
  })

  test('only the host seals custody: a foreign key and a structural fresh-tenant record both reject', () => {
    assert.equal(dbCode({ fault: 'forged_signature' }), 'db_row_diff_snapshot_unsigned')
    assert.equal(dbCode({ fault: 'unsigned' }), 'db_row_diff_snapshot_unsigned')
    for (const custody of ['fresh_tenant_claim', 'unattested'] as const)
      assert.equal(
        dbCode({ custody }),
        'causal_prior_grant_unproven:fresh_tenant_unattested',
        custody,
      )
  })
})

/** `spec` over `cells`, on a kernel blind, behind `guards`, to every uncited exchange `unseen` names. */
function blindTo<TCell, TFact extends BmcFamilyFact>(
  spec: BmcFamilySpec<TCell, TFact>,
  cells: readonly TCell[],
  guards: readonly string[],
  unseen: (ex: Exchange) => boolean,
): BmcFamilySpec<TCell, TFact> {
  return {
    ...spec,
    enumerate: () => cells,
    knownLivePins: [],
    evaluate: t => {
      const v = spec.evaluate(t)
      if (v.confirmed || !guards.includes(v.rejectCode)) return v
      const cited = new Set(Object.values(t.arms))
      const exchanges = t.exchanges.filter(ex => cited.has(ex.exchangeId) || !unseen(ex))
      return exchanges.length === t.exchanges.length ? v : spec.evaluate({ ...t, exchanges })
    },
  }
}
const WINDOWS = ['effect_entity_regranted', 'effect_window_intruded', 'control_state_stale']
const clean4xx = (ex: Exchange): boolean => [400, 409, 422].includes(ex.status ?? 0)
const sweep = (ex: Exchange): boolean => ex.pathAndQuery === '/api/sweeps'
const DB_VETOES = ['db_row_diff_victim_wire_write', 'db_row_diff_window_intruded']
/** Each regressed family runs the cells of one unseen cause, at one place per guard. */
const SEEDED: readonly {
  readonly name: string
  readonly real: AnyBmcFamily
  readonly regressed: AnyBmcFamily
  readonly guards: readonly string[]
  readonly unseen: (ex: Exchange) => boolean
}[] = [
  {
    name: 'state_race: the write floor forgives a clean 4xx',
    real: stateRaceBmcFamily,
    regressed: blindTo(
      stateRaceBmcFamily,
      (['g1', 'g5', 'g6'] as const).map(at => ({
        ...STATE,
        events: [{ kind: 'W_409' as const, at }],
      })),
      WINDOWS,
      clean4xx,
    ),
    guards: WINDOWS,
    unseen: clean4xx,
  },
  {
    name: 'db_bracket: the run veto reads only writes naming the row',
    real: dbBracketBmcFamily,
    regressed: blindTo(
      dbBracketBmcFamily,
      (['g_pre', 'g_probe_s2'] as const).map(at => ({
        ...DB,
        events: [{ kind: 'wire_nt' as const, at }],
      })),
      DB_VETOES,
      sweep,
    ),
    guards: DB_VETOES,
    unseen: sweep,
  },
]

describe('a seeded regression of either stage is caught, shrunk and pinned', () => {
  for (const { name, real, regressed, guards, unseen } of SEEDED)
    test(name, () => {
      const { counterexamples } = runBmcFamily(regressed, { tier: 'fast' })
      assert.ok(counterexamples.length > 0)
      assert.deepEqual(
        counterexamples.map(c => c.shrunk.expectedCleanTwin.guard).sort(),
        [...guards].sort(),
      )
      const [first] = counterexamples
      assert.ok(first)
      const { shrunk, initial, positiveTwin } = first
      // 1-minimal: exactly one intervening exchange is left, and it is the one the regressed kernel cannot see.
      assert.equal(shrunk.trace.exchanges.filter(unseen).length, 1)
      assert.ok(shrunk.trace.exchanges.length <= initial.exchanges.length)
      assert.equal(shrunk.replayVerified, true)
      const again = shrinkBmcWitness(regressed, initial)
      assert.equal(JSON.stringify(again), JSON.stringify(shrunk))

      const fixedVerdict = real.evaluate(shrunk.trace)
      if (fixedVerdict.confirmed) assert.fail('the real kernel still rejects the witness')
      assert.equal(fixedVerdict.rejectCode, shrunk.expectedCleanTwin.guard)
      const files = formatBmcCorpusPin({
        witness: shrunk,
        fixedVerdict,
        positiveTwin,
        outerSignature: bmcOuterSignatureOf(real.id),
      })
      assert.equal(files.length, 2)
      const pin = JSON.parse(files[0]!.bytes) as { id: string; expected: unknown }
      assert.match(pin.id, new RegExp(`^clean-twin-bmc-${real.id}-[0-9a-f]{12}-fp$`))
      assert.deepEqual(pin.expected, { confirmed: false, rejectedBy: fixedVerdict.rejectCode })
    })
})
