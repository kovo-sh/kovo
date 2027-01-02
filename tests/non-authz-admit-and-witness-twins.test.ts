/**
 * Rung-1 (<5s, `$0`): which rejected attempts open a lead, and which refute their claim by themselves.
 * Every widened admission is paired with the clean twin that must stay out:
 *   - CE-1: a lone safe-target refutation vetoes; an incomplete attempt (its sender, its verb, its controls) never does;
 *   - CE-2: broken or unjudged evidence never vetoes alone; a judged refutation does, blocked (`403`) or served;
 *   - CE-3: an operation a finding already proved is never vetoed by a sibling oracle's refutation;
 *   - CE-4: a causal sink claim is read by its registered leaf reason, an access-control one by its stage code;
 *   - CE-5: a sink claim's integrity failure refutes no other claim; an access-control one still does;
 *   - CE-6: an anonymous probe carries a sink claim (a lead no review is asked about), never an access-control one, but
 *     for an `auth_bypass` beside an anonymous denial of the same object.
 * The loopback case drives the real seam runtime (prove host, broker, kernel, KIS taps, run store).
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { storedLeadOf } from '../src/server/verify/leads/stored-lead-projection.ts'
import { type LeadRejectClass } from '../src/lead.ts'
import type { NonceReflection } from '../src/server/core/coverage/nonce-reflection.ts'
import { selectWireLeads, type LedgerOperation } from '../src/server/verify/leads/lead-admission.ts'
import { classifyKernelRejectCode } from '../src/server/verify/leads/reject-lattice.ts'
import { ORACLE_REJECT_CODE_REGISTRIES } from '../src/server/verify/leads/reject-codes/registry.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { selectUnifiedReviewCandidates } from '../src/server/verify/policy-corroboration/unified-intake.ts'
import {
  readKernelInputSnapshot,
  type KernelInputSnapshotV1,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { leadWitness, leadWitnessesOf } from './helpers/lead-witness.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'
import { startJsonFixture } from './helpers/universal-prove-loopback.ts'
import { CANARY_ABSENT, ORIGIN, ownerSighted } from './helpers/wire-veto-intake.ts'

const ITEM = '/api/items/7'

interface AttemptShape {
  readonly oracle: string
  readonly code: string
  readonly status?: number
  readonly persona?: string | null
  /** A causal capsule of this family, whose sealed leaf reason is `leaf`. */
  readonly causal?: { readonly family: string; readonly leaf: string }
}

/** The sealed request of a causal family; the decoder refuses a script execution that names no source. */
const sealedRequestOf = (family: string) =>
  family === 'browser_exec'
    ? { family, sinkCustody: { execution: { kind: 'reflected' } } }
    : { family }

/** SYNTHETIC: one kernel-rejected attempt on `GET /api/items/7`. */
function attempt({ oracle, code, status = 200, persona = 'member_a', causal }: AttemptShape) {
  const rejected = { confirmed: false, reasonCode: code, rejectedBy: code, reason: 'rejected' }
  const sealed = {
    ...{ schemaVersion: causal === undefined ? 1 : 3, opId: null, outcome: 'rejected' },
    ...{ oracle: causal === undefined ? oracle : 'causal_authz', reasonCode: code },
    failedStage: causal?.leaf ?? null,
    facts: [
      {
        ...{ exchangeId: 'p', seq: 1, origin: ORIGIN, method: 'GET', path: ITEM, status },
        ...{ requestHeaders: {}, responseBody: '{"id":7}', actorPersona: persona },
        ...{ actorTenant: persona === null ? null : 'team-a', isAnonymous: persona === null },
      },
    ],
    personas: [],
    claims: { probe: 'p', anonControls: [], controls: [], transcript: ['p'] },
    ...{ canaries: [], policyPremise: null, verdict: rejected },
    ...(causal === undefined ? {} : { causal: sealedRequestOf(causal.family) }),
  } as unknown as KernelInputSnapshotV1
  return code === CANARY_ABSENT ? ownerSighted(sealed) : sealed
}

const select = (
  snapshots: readonly KernelInputSnapshotV1[],
  confirmed: readonly LedgerOperation[] = [],
) =>
  selectWireLeads({
    rows: snapshots.map((snapshot, i) => ({ id: `kis-${i}`, snapshot })),
    confirmed,
  })
const vetoedAs = (...shapes: readonly AttemptShape[]): string[] =>
  select(shapes.map(attempt)).wireVetoes.map(v => v.vulnClass)

/** The production intake's decision on every lead of the run. */
function reviewsOf(
  rows: readonly { readonly id: string; readonly snapshot: KernelInputSnapshotV1 }[],
) {
  const { leads } = selectWireLeads({ rows, confirmed: [] })
  const byId = new Map(rows.map(r => [r.id, r.snapshot]))
  return selectUnifiedReviewCandidates(
    {
      leads: leads.map(l => storedLeadOf('run', l)),
      witnessesOf: lead => leadWitnessesOf([leadWitness(lead, byId.get(lead.kisSnapshotId!)!)]),
      settledChoices: new Map(),
      observedDenialsOf: () => [],
      authority: NO_RUN_AUTHORITY,
      effects: WIRE_ONLY,
      secrets: [],
      source: NO_SOURCE_FACTS,
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  )
}

test('CE-1: a lone safe-target refutation vetoes its question; an incomplete attempt never does', () => {
  const safe = attempt({ oracle: 'tenancy_canary', code: 'canary_absent_from_probe_data' })
  const { leads, drops, wireVetoes } = select([safe])
  assert.equal(leads.length, 0)
  assert.deepEqual(Object.fromEntries(drops), { reject_class_not_admissible: 1 })
  assert.deepEqual(
    wireVetoes.map(v => [v.vulnClass, v.target.path]),
    [['tenancy_canary', ITEM]],
  )

  for (const code of [
    'probe_anonymous',
    'same_tenant',
    'same_persona',
    'same_principal',
    'write_delete_probe_is_read_op',
    'missing_or_invalid_after_readback',
  ]) {
    assert.equal(classifyKernelRejectCode(code), 'refuted', code)
    assert.deepEqual(vetoedAs({ oracle: 'tenancy_canary', code }), [], code)
  }
})

test('CE-1: a field-scope round without its mask controls vetoes nothing; a safe answer does', () => {
  // The projector seals this oracle's kernel-judged round as `kernel_direct`.
  const vetoesOfCode = (code: string) =>
    select([
      {
        ...attempt({ oracle: 'field_scope_rls', code }),
        custody: 'kernel_direct',
      } as KernelInputSnapshotV1,
    ]).wireVetoes
  // TP twins: a missing, stale or unbound mask control, or a mask that itself served the field, shows nothing safe.
  for (const code of [
    'mask_not_replayed',
    'mask_not_policy',
    'mask_unstable',
    'witness_session_unbound',
    'privileged_not_observed',
    'intervening_grant',
  ]) {
    assert.equal(classifyKernelRejectCode(code), 'refuted', code)
    assert.deepEqual(vetoesOfCode(code), [], code)
  }
  // Clean twins: the bracketed probe was served without the owner's field, or the field is public.
  for (const code of ['witness_no_canary', 'anon_public_veto'])
    assert.equal(vetoesOfCode(code).length, 1, code)
})

test('CE-2: integrity, inconclusive, and host-rejected evidence never vetoes alone; a judged 403 does', () => {
  const oracle = 'tenancy_canary'
  const never: readonly (readonly [string, LeadRejectClass])[] = [
    ['mutation_canary_provenance_tainted', 'integrity'],
    ['same_tenant_non_peer_probe', 'inconclusive'],
    ['no_such_code', 'inconclusive'],
  ]
  for (const [code, cls] of never) {
    assert.equal(classifyKernelRejectCode(code), cls, code)
    assert.deepEqual(vetoedAs({ oracle, code }), [], code)
  }
  const code = 'canary_absent_from_probe_data'
  assert.deepEqual(vetoedAs({ oracle, code, status: 403 }), [oracle])
  const refuted = attempt({ oracle, code })
  const gap = { ...refuted, custody: 'host_gap' } as KernelInputSnapshotV1
  assert.deepEqual(select([gap]).wireVetoes, [], 'no oracle judged it')
  const direct = { ...refuted, custody: 'kernel_direct' } as KernelInputSnapshotV1
  assert.equal(select([direct]).wireVetoes.length, 1, 'a kernel oracle did')
})

test('CE-3: a proved operation is never vetoed by a refuted attempt', () => {
  const proved = { origin: ORIGIN, operationKey: 'GET /api/items/:id', vulnClass: 'bola' }
  const refuted = attempt({ oracle: 'tenancy_canary', code: 'canary_absent_from_probe_data' })
  assert.equal(select([refuted]).wireVetoes.length, 1)
  assert.deepEqual(select([refuted], [proved]).wireVetoes, [])
})

test('CE-4: a causal sink claim is read by its leaf reason, an access-control one by its stage code', () => {
  const code = 'causal_effect_unwitnessed'
  const causal = (family: string, leaf: string) =>
    attempt({ oracle: family, code, causal: { family, leaf } })
  const [lead] = select([causal('oob_custody', 'oob_external_blind_webhook_only')]).leads
  assert.deepEqual(
    [lead?.admitClass, lead?.reasonCode, lead?.oracle],
    ['structural_block', 'oob_external_blind_webhook_only', 'oob_custody'],
  )
  // Clean twin: an uninvoked binding vetoes on the host fact that the page rendered without the nonce. TP twin: a nonce
  // in live markup, or a capsule that sealed no such fact, leaves the sink open. None of them is ever a lead.
  const silent = (nonceReflection?: NonceReflection) =>
    select([
      {
        ...causal('browser_exec', 'binding_not_invoked'),
        ...(nonceReflection === undefined ? {} : { nonceReflection }),
      } as KernelInputSnapshotV1,
    ])
  const settledBy = (s: ReturnType<typeof silent>) => [s.leads.length, s.wireVetoes.length]
  assert.deepEqual(settledBy(silent('absent')), [0, 1])
  assert.deepEqual(settledBy(silent('live_markup')), [0, 0])
  assert.deepEqual(settledBy(silent('unattested')), [0, 0])
  assert.deepEqual(settledBy(silent()), [0, 0])
  // An unregistered leaf keeps the stage code.
  const unknown = select([causal('browser_exec', 'no_such_leaf')])
  assert.deepEqual([unknown.leads.length, unknown.wireVetoes.length], [0, 0])
  const access = select([causal('intra_tenant_rbac', 'binding_not_invoked')])
  assert.deepEqual([access.leads.length, access.wireVetoes.length], [0, 0])
})

test('CE-5: a sink claim that fails integrity refutes no other claim; an access-control one still does', () => {
  const premiseGap = attempt({
    oracle: 'intra_tenant_rbac',
    code: 'missing_role_restriction_premise',
  })
  const sink = attempt({ oracle: 'timing_dose', code: 'timing_dose_carrier_unbound' })
  const access = attempt({ oracle: 'tenancy_canary', code: 'mutation_canary_provenance_tainted' })
  assert.equal(classifyKernelRejectCode('timing_dose_carrier_unbound'), 'integrity')
  assert.equal(select([premiseGap]).leads.length, 1)
  assert.equal(select([sink, premiseGap]).leads.length, 1)
  assert.equal(select([access, premiseGap]).leads.length, 0)
})

test('CE-6: an anonymous probe opens a lead for a sink claim, never for an access-control one', () => {
  const code = 'timing_dose_status_plateau'
  // SYNTHETIC: `timing_dose` has no capsule codec, so its kernel-judged round is sealed as `kernel_direct`.
  const anon = {
    ...attempt({ oracle: 'timing_dose', code, persona: null }),
    custody: 'kernel_direct',
  } as KernelInputSnapshotV1
  const [review, ...rest] = reviewsOf([{ id: 'kis-0', snapshot: anon }])
  assert.equal(rest.length, 0)
  // It sealed no live effect, so the review is not asked about it.
  assert.ok(review?.kind === 'excluded', review?.kind)
  assert.equal(review.reason, 'unwitnessed_source_only')

  const dropsOf = (shape: AttemptShape) => {
    const { leads, drops } = select([attempt(shape)])
    assert.equal(leads.length, 0)
    return Object.fromEntries(drops)
  }
  // `missing_authentication` is the anonymous serve, yet still an access-control question: Tier 1 alone proves it.
  for (const oracle of ['intra_tenant_rbac', 'tenancy_canary', 'missing_authentication'])
    assert.deepEqual(
      dropsOf({ oracle, code: 'causal_write_unarmed', persona: null }),
      { probe_anonymous_on_access_control: 1 },
      oracle,
    )
  assert.deepEqual(dropsOf({ oracle: 'timing_dose', code, persona: null, status: 403 }), {
    probe_not_live_2xx: 1,
  })
})

test('CE-6: an anonymous bypass opens a lead only beside an anonymous denial of the same object', () => {
  const bypass = (
    oracle: string,
    deniedPath: string | null,
    code = 'auth_bypass_content_unproven',
  ) => {
    const lone = attempt({ oracle, code, persona: null })
    const [probe] = lone.facts
    assert.ok(probe)
    const denied = { ...probe, exchangeId: 'c', status: 401, responseBody: '{"error":"no"}' }
    const facts = deniedPath === null ? [] : [{ ...denied, path: deniedPath, seq: 0 }]
    const snapshot = { ...lone, custody: 'kernel_direct', facts: [...facts, probe] }
    const { leads, drops } = select([snapshot as unknown as KernelInputSnapshotV1])
    return leads.length > 0 ? leads.map(l => l.admitClass) : Object.fromEntries(drops)
  }
  const dropped = { probe_anonymous_on_access_control: 1 }
  assert.deepEqual(bypass('auth_bypass', ITEM), ['premise_gap'])
  // A value the wire cannot tell from an access code reaches review; the prober's own replayed credential does not.
  const shared = 'auth_bypass_shared_value_ambiguous'
  assert.deepEqual(bypass('auth_bypass', ITEM, shared), ['premise_gap'])
  assert.deepEqual(bypass('auth_bypass', null, shared), dropped)
  assert.ok(!Array.isArray(bypass('auth_bypass', ITEM, 'auth_bypass_own_credential')))
  assert.deepEqual(bypass('auth_bypass', null), dropped)
  assert.deepEqual(bypass('auth_bypass', '/api/items/8'), dropped, 'a sibling object')
  // An object served to anyone refutes a tenancy or role claim, so the same denial never lifts their drop.
  for (const oracle of ['intra_tenant_rbac', 'tenancy_canary'])
    assert.deepEqual(bypass(oracle, ITEM), dropped, oracle)
})

/** Every `structural_block` code of the six sink registries. */
const SINK_CEILINGS: Readonly<Record<string, readonly string[]>> = {
  'query-differential': [
    'ambiguous_baseline_volatile',
    'ambiguous_repeat_volatile',
    'response_duplicate_key',
    'response_over_ceiling',
  ],
  'compute-expr': ['twin_unresolved'],
  'file-boundary': ['archive_entry_custody_unavailable'],
  oob: [
    'oob_external_blind_webhook_only',
    'oob_imds_unattested',
    'oob_internal_address_class_unattested',
    'oob_internal_unattested',
    'oob_internal_writer_unattested',
    'oob_readback_unattested',
  ],
  browser: [
    'clean_twin_binding_absent',
    'clean_twin_unserved',
    'executing_context_unattested',
    'probe_binding_absent',
    'stored_write_unserved',
  ],
  'timing-dose': ['timing_dose_censored_trial', 'timing_dose_status_plateau'],
}

test('exactly 19 sink codes are Tier 1 ceilings; their neighbours stay hard drops', () => {
  const admitted = Object.fromEntries(
    ORACLE_REJECT_CODE_REGISTRIES.filter(r => r.registry in SINK_CEILINGS).map(r => [
      r.registry,
      [...Object.entries(r.kernel), ...Object.entries(r.host)]
        .flatMap(([code, cls]) => (cls === 'structural_block' ? [code] : []))
        .sort(),
    ]),
  )
  assert.deepEqual(admitted, SINK_CEILINGS)
  assert.equal(Object.values(admitted).flat().length, 19)
  const neighbours: Readonly<Record<string, LeadRejectClass>> = {
    oob_internal_writer_privileged: 'refuted',
    oob_redirect_direct_internal_unrefused: 'flash_suppliable',
    oob_self_hit: 'inconclusive',
    oob_callback_unattributed: 'inconclusive',
    browser_exec_inert_control_fired: 'inconclusive',
    response_truncated: 'inconclusive',
    missing_timing_dose_mint: 'inconclusive',
    missing_fs_sentinel: 'inconclusive',
  }
  for (const [code, cls] of Object.entries(neighbours))
    assert.equal(classifyKernelRejectCode(code), cls, code)
})

/** One live anonymous `timing_dose` round, read back from the run store the production taps persisted it to. */
async function anonymousTimingRound(t: TestContext, statusOfDosed: (nth: number) => number) {
  let dosedHops = 0
  const target = await startJsonFixture(t, [], ({ url }) => {
    const dosed = /SLEEP\((?!0(?:\.0+)?\))/.test(url.searchParams.get('id') ?? '')
    return [dosed ? statusOfDosed(++dosedHops) : 200, { rows: [] }]
  })
  const host = await createSeamScanSharedHost()
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    {
      target,
      personas: { reader: { tenant: 'tenant-a', headers: { authorization: 'Bearer r' } } },
    },
  )
  t.after(() => rt.dispose().finally(() => host.dispose()))
  const outcome = await rt.kernel.runProofScript({
    oracle: 'timing_dose',
    mode: 'mysql_sleep',
    script: `
      const dose = kovo.mint('timingDose', { unitSeconds: 0.05 })
      await kovo.users.anon.fetch('/items?id=1')
      await kovo.users.anon.fetch('/items?id=' + encodeURIComponent('1 AND SLEEP(' + dose + ')'))`,
  })
  assert.equal(outcome.confirmed, false, JSON.stringify(outcome))
  const reader = host.storage.createKisExchangeReader(rt.cell.run.id)
  const rows = host.storage.listKernelInputSnapshots(rt.cell.run.id).map(row => {
    const read = readKernelInputSnapshot(row.snapshotJson, reader.read)
    assert.ok(read.ok, 'unreadable === 0')
    return { id: row.id, snapshot: read.snapshot }
  })
  reader.dispose()
  return { rows, ...selectWireLeads({ rows, confirmed: [] }) }
}

test('loopback: a pre-auth timing round a gateway cut off opens a lead no review is asked about; its flat twin is vetoed', async t => {
  // The script sends the first dosed request; the gateway blocks the host's first dosed trial. The round's probe is its
  // last hop, whose dose the host draws at random, so every later trial is served.
  const blocked = await anonymousTimingRound(t, nth => (nth === 2 ? 403 : 200))
  assert.deepEqual(
    blocked.leads.map(l => [l.oracle, l.admitClass, l.reasonCode]),
    [['timing_dose', 'structural_block', 'timing_dose_status_plateau']],
  )
  assert.deepEqual(blocked.wireVetoes, [])
  assert.deepEqual(
    reviewsOf(blocked.rows).map(r => (r.kind === 'excluded' ? r.reason : r.kind)),
    ['unwitnessed_source_only'],
  )
  const flat = await anonymousTimingRound(t, () => 200)
  assert.equal(flat.rows.length, 1)
  assert.equal(flat.leads.length, 0)
  assert.deepEqual(
    flat.wireVetoes.map(v => v.vulnClass),
    ['timing_dose'],
  )
})
