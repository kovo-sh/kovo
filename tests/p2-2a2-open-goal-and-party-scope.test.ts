/**
 * P2-2A2 (`P0-05`, `RT-P2-04`): the derived `CausalDisposition` map and `OpenGoal` ADT, and `PartyMatchScope` on the
 * DB row-diff party identity (`holds` / `senderOf`).
 *  - The disposition map is a compile-time total record over every causal stage code and DB row-diff reject; only a
 *    positive host fact (`db_row_diff_row_owned_by_actor`) refutes, every absence / ambiguity stays an open goal.
 *  - `ObligationLeaf` keeps its exact constructor set (the goal ADT never widens the obligation IR).
 *  - Under `principal_only` (`intra_tenant_role`) a same-tenant actor and owner stay distinct parties; the default
 *    `principal_or_tenant` scope keeps the landed cross-tenant collapse (fail closed).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { DbRowObservation } from '../src/server/host-db-snapshot-log.ts'
import {
  holds,
  senderOf,
  type Owner,
  type Party,
  type PartyMatchScope,
} from '../src/server/kernel/causal/db-row-diff-parties.ts'
import type {
  DbRowReadLeadCode,
  DbRowStageRejectCode,
} from '../src/server/kernel/causal/db-row-diff-evaluation.ts'
import type {
  CausalDispositionByCode,
  CausalRejectCode,
  DispositionCode,
} from '../src/server/kernel/causal/evaluator-helpers.ts'
import type {
  CausalDisposition,
  ObligationLeaf,
  OpenGoal,
  RefutationKind,
} from '../src/server/kernel/primitives/obligation-types.ts'
import type { CustodyArm } from '../src/server/kernel/support/typed-outcome.ts'
import { CAUSAL_PROOF_REJECT_CODES } from '../src/server/verify/leads/reject-codes/causal-proof.ts'
import { DB_ROW_DIFF_REJECT_CODES } from '../src/server/verify/leads/reject-codes/db-row-diff.ts'

type Exact<A, B> = [A] extends [B] ? ([B] extends [A] ? true : false) : false
const pin = <T extends true>(): T => true as T

// `satisfies` makes this table a tsc error on a missing, extra or mis-derived code (the map is exact, not widened).
const DISPOSITION = {
  causal_spec_malformed: 'open_goal',
  causal_boundary_uncontrolled: 'open_goal',
  causal_effect_unwitnessed: 'open_goal',
  causal_premise_unmet: 'open_goal',
  db_row_diff_snapshot_truncated: 'open_goal',
  db_row_diff_snapshot_unsigned: 'open_goal',
  db_row_diff_snapshot_digest_mismatch: 'open_goal',
  db_row_diff_snapshot_ambiguous: 'open_goal',
  db_row_diff_scope_mismatch: 'open_goal',
  db_row_diff_arm_reused: 'open_goal',
  db_row_diff_order_violation: 'open_goal',
  db_row_diff_probe_is_read: 'open_goal',
  db_row_diff_target_unobserved: 'open_goal',
  db_row_diff_target_ambiguous: 'open_goal',
  db_row_diff_origin_not_quiesced: 'open_goal',
  db_row_diff_window_intruded: 'open_goal',
  db_row_diff_probe_not_served: 'open_goal',
  db_row_diff_probe_actor_unattested: 'open_goal',
  db_row_diff_target_not_preexisting: 'open_goal',
  db_row_diff_row_owner_unattested: 'open_goal',
  db_row_diff_row_owned_by_actor: 'refuted',
  db_row_diff_control_not_denied: 'open_goal',
  db_row_diff_victim_wire_write: 'open_goal',
  db_row_diff_actor_prior_write: 'open_goal',
  db_row_diff_foreign_prior_write: 'open_goal',
  db_row_diff_control_mutated_victim: 'open_goal',
  db_row_diff_ambient_drift: 'open_goal',
  db_row_diff_readback_unstable: 'open_goal',
  db_row_diff_no_creditable_change: 'open_goal',
  db_row_diff_unattributed_change: 'open_goal',
  db_row_diff_calibration_unsound: 'open_goal',
  db_row_diff_actor_principal_value: 'open_goal',
  db_row_diff_snapshot_phase_mismatch: 'open_goal',
  db_row_diff_canary_unlocated: 'open_goal',
  db_row_diff_ownership_digest_mismatch: 'open_goal',
  db_row_diff_party_identity_unresolved: 'open_goal',
  db_row_diff_grant_frontier_moved: 'open_goal',
  db_row_diff_read_not_revealed: 'open_goal',
  db_row_diff_probe_echoes_canary: 'open_goal',
  db_row_diff_anon_not_denied: 'open_goal',
  db_row_diff_public_or_shared: 'open_goal',
  db_row_diff_small_int_slot_unbound: 'open_goal',
  db_row_diff_counter_not_idempotent: 'open_goal',
  db_row_diff_target_not_fresh: 'open_goal',
  db_row_diff_concurrent_row: 'open_goal',
} as const satisfies CausalDispositionByCode
pin<Exact<typeof DISPOSITION, { readonly [C in DispositionCode]: CausalDispositionByCode[C] }>>()

test('the disposition map is total over every causal stage code and DB row-diff reject', () => {
  pin<Exact<keyof CausalDispositionByCode, CausalRejectCode | DispositionCode>>()
  pin<Exact<CausalDispositionByCode[DispositionCode], CausalDisposition>>()
  const causalStage: readonly CausalRejectCode[] = [
    'causal_spec_malformed',
    'causal_boundary_uncontrolled',
    'causal_effect_unwitnessed',
    'causal_premise_unmet',
  ]
  // The registered reject tables are the runtime census of each code union (one registration per code).
  for (const c of causalStage) assert.ok(c in CAUSAL_PROOF_REJECT_CODES.kernel, c)
  // DBOP-READ-CORE M1: the read stage's advisory leads are registered rejects outside the disposition map (exactly
  // the registered remainder, pinned below); every other registered code carries a disposition.
  pin<Exact<Exclude<DbRowStageRejectCode, DispositionCode>, DbRowReadLeadCode>>()
  const leads: readonly string[] = ['db_row_diff_read_universal'] satisfies DbRowReadLeadCode[]
  for (const c of leads) assert.ok(c in DB_ROW_DIFF_REJECT_CODES.kernel, c)
  const dbRow = Object.keys(DB_ROW_DIFF_REJECT_CODES.kernel).filter(c => !leads.includes(c))
  const registered = [...causalStage, ...dbRow].sort()
  assert.deepEqual(Object.keys(DISPOSITION).sort(), registered)
  for (const d of Object.values(DISPOSITION)) assert.ok(d === 'open_goal' || d === 'refuted')
})

test('only a positive host fact refutes: every absence, ambiguity or truncation is an open goal', () => {
  const refuted = Object.entries(DISPOSITION).filter(([, d]) => d === 'refuted')
  assert.deepEqual(refuted, [['db_row_diff_row_owned_by_actor', 'refuted']])
  pin<Exact<CausalDispositionByCode['db_row_diff_snapshot_truncated'], 'open_goal'>>()
  pin<Exact<CausalDispositionByCode['db_row_diff_control_not_denied'], 'open_goal'>>()
  pin<Exact<CausalDispositionByCode['causal_effect_unwitnessed'], 'open_goal'>>()
})

test('OpenGoal is closed: a refutation carries its kind, an open goal carries none', () => {
  pin<Exact<CausalDisposition, 'open_goal' | 'refuted'>>()
  pin<Exact<RefutationKind, Extract<OpenGoal, { disposition: 'refuted' }>['refutation']>>()
  const refuted: OpenGoal<DispositionCode> = {
    disposition: 'refuted',
    code: 'db_row_diff_row_owned_by_actor',
    refutation: 'actor_holds_target',
  }
  const open: OpenGoal<DispositionCode> = {
    disposition: 'open_goal',
    code: 'db_row_diff_snapshot_truncated',
  }
  // @ts-expect-error a refuted goal without its RefutationKind is unrepresentable
  const bare: OpenGoal = { disposition: 'refuted', code: 'x' }
  // @ts-expect-error an open goal never names a refutation
  const mixed: OpenGoal = { disposition: 'open_goal', code: 'x', refutation: 'actor_holds_target' }
  // @ts-expect-error the code is drawn from the closed union
  const foreign: OpenGoal<DispositionCode> = { disposition: 'open_goal', code: 'not_a_code' }
  assert.deepEqual([refuted.disposition, open.disposition], ['refuted', 'open_goal'])
  assert.ok(bare && mixed && foreign)
})

test('ObligationLeaf is unchanged: the goal ADT never widens the obligation IR', () => {
  pin<
    Exact<
      ObligationLeaf['kind'],
      'before' | 'same' | 'whole' | 'delta' | 'neg_control' | 'count' | 'premise'
    >
  >()
  pin<Exact<Extract<ObligationLeaf, { disposition: unknown }>, never>>()
})

// ---- PartyMatchScope (`holds` / `senderOf`) ----

const TENANT = 'tenant-a'
const actor: Party = { role: 'actor', principal: 'alice', tenant: TENANT }
const owner: Party = { role: 'owner', principal: 'bob', tenant: TENANT }
const parties: readonly Party[] = [actor, owner]
const row = (principal: string, tenant: string): DbRowObservation => ({
  table: 'records',
  pk: 'r-1',
  presence: 'present',
  owner: { kind: 'owned', principal, tenant },
  cells: [],
})
/** `senderOf` reads only the fact's credential custody (`isAnonymous`, `tenant`, `canonicalActor`). */
const arm = (f: { isAnonymous: boolean; tenant: string | null; canonicalActor: string | null }) =>
  ({ fact: f }) as unknown as CustodyArm
const sentBy = (principal: string | null, tenant: string | null = TENANT) =>
  arm({ isAnonymous: false, tenant, canonicalActor: principal })

test('principal_or_tenant (default) keeps the landed cross-tenant collapse of a shared tenant', () => {
  const ownerRow = row('Bob', TENANT)
  assert.equal(holds(ownerRow, owner), true)
  assert.equal(holds(ownerRow, actor), true, 'a shared tenant widens the veto (fail closed)')
  assert.equal(holds(ownerRow, actor, 'principal_or_tenant'), true)
  assert.deepEqual(senderOf(sentBy('alice'), parties), { kind: 'tenantless' })
  assert.deepEqual(senderOf(sentBy('alice'), parties, 'principal_or_tenant'), {
    kind: 'tenantless',
  })
  // A lone cross-tenant party still matches by tenant alone.
  assert.deepEqual(senderOf(sentBy(null), [actor]), { kind: 'party', party: actor })
})

test('principal_only keeps a same-tenant actor and owner distinct in holds() and senderOf()', () => {
  const scope: PartyMatchScope = 'principal_only'
  const ownerRow = row(' Bob ', TENANT)
  assert.equal(holds(ownerRow, owner, scope), true)
  assert.equal(holds(ownerRow, actor, scope), false)
  assert.deepEqual(senderOf(sentBy('Alice'), parties, scope), { kind: 'party', party: actor })
  assert.deepEqual(senderOf(sentBy('bob'), parties, scope), { kind: 'party', party: owner })
  // A fourth same-tenant principal is no party; an unowned row is held by none.
  assert.deepEqual(senderOf(sentBy('carol'), parties, scope), { kind: 'stranger' })
  assert.equal(holds({ ...ownerRow, owner: { kind: 'owner_fk_foreign' } }, owner, scope), false)
})

test('principal_only rejects the clean twins: the actor own row, and unattested or anonymous senders', () => {
  const scope: PartyMatchScope = 'principal_only'
  // Clean twin: the row is the actor's own; it stays the actor's (the stage's owned-by-actor reject), never the owner's.
  const actorRow = row('alice', TENANT)
  assert.equal(holds(actorRow, actor, scope), true)
  assert.equal(holds(actorRow, owner, scope), false)
  // A co-tenant sender with no attested principal may be either party: tenantless (fail closed), never a stranger.
  assert.deepEqual(senderOf(sentBy(null), parties, scope), { kind: 'tenantless' })
  assert.deepEqual(senderOf(sentBy(null), [actor], scope), { kind: 'tenantless' })
  assert.deepEqual(senderOf(sentBy(null, 'tenant-z'), parties, scope), { kind: 'stranger' })
  assert.deepEqual(senderOf(sentBy('alice', null), parties, scope), { kind: 'tenantless' })
  const anon = arm({ isAnonymous: true, tenant: null, canonicalActor: null })
  assert.deepEqual(senderOf(anon, parties, scope), { kind: 'credential_free' })
  // Two parties sharing one principal never resolve to either.
  const twin: Party = { role: 'peer', principal: 'alice', tenant: TENANT, ownPk: 'r-2' }
  assert.deepEqual(senderOf(sentBy('alice'), [actor, twin], scope), { kind: 'tenantless' })
})
