/**
 * Rung-1 (<5s, `$0`): which rejected attempts reach a Tier 2 / Tier 3 review, and which refute a board post by
 * themselves. Every widened admission is paired with the clean twin that must stay out:
 *   - CE-1: a lone safe-target refutation vetoes; an incomplete attempt (its sender, its verb, its controls) never does;
 *   - CE-2: broken or unjudged evidence never vetoes alone; a judged refutation does, blocked (`403`) or served;
 *   - CE-3: an operation a finding already proved is never vetoed by a sibling oracle's refutation;
 *   - CE-4: a causal sink claim is read by its registered leaf reason, an access-control one by its stage code;
 *   - CE-5: a sink claim's integrity failure refutes no other claim; an access-control one still does;
 *   - CE-6: an anonymous probe carries a sink claim (source review only), never an access-control one;
 *   - CE-7: no reviewer brief names `explore_unproved`.
 * The loopback case drives the real seam runtime (prove host, broker, kernel, KIS taps, run store).
 */
import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { storedLeadOf } from '../scripts/eval-tier1b-sycophancy.mts'
import { EXPLORE_UNPROVED_ORACLE, type LeadRejectClass } from '../src/lead.ts'
import { selectWireLeads, type LedgerOperation } from '../src/server/verify/leads/lead-admission.ts'
import { classifyKernelRejectCode } from '../src/server/verify/leads/reject-lattice.ts'
import { ORACLE_REJECT_CODE_REGISTRIES } from '../src/server/verify/leads/reject-codes/registry.ts'
import { reviewerFactsOf } from '../src/server/verify/policy-corroboration/blindness.ts'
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
import { boardOf, ORIGIN, post } from './helpers/wire-veto-intake.ts'

const ITEM = '/api/items/7'
const REFUTED = ['refuted_on_wire']

interface AttemptShape {
  readonly oracle: string
  readonly code: string
  readonly status?: number
  readonly persona?: string | null
  /** A causal capsule of this family, whose sealed leaf reason is `leaf`. */
  readonly causal?: { readonly family: string; readonly leaf: string }
}

/** SYNTHETIC: one kernel-rejected attempt on `GET /api/items/7`. */
function attempt({ oracle, code, status = 200, persona = 'member_a', causal }: AttemptShape) {
  const rejected = { confirmed: false, reasonCode: code, rejectedBy: code, reason: 'rejected' }
  return {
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
    ...(causal === undefined ? {} : { causal: { family: causal.family } }),
  } as unknown as KernelInputSnapshotV1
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
      observedDenialsOf: () => [],
      authority: NO_RUN_AUTHORITY,
      effects: WIRE_ONLY,
      secrets: [],
      source: { ...NO_SOURCE_FACTS, approvedOrigins: [ORIGIN] },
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
    wireVetoes.map(v => v.vulnClass),
    ['tenancy_canary'],
  )
  const onItem = { ...post(`GET ${ITEM}`, ITEM), oracle: 'tenancy_canary' }
  assert.deepEqual(boardOf({ wireVetoes, boardLeads: [onItem] }), REFUTED)
  // TP twin: another object, or another question, stays argued.
  const others = [
    { ...post('GET /api/items/8', '/api/items/8'), oracle: 'tenancy_canary' },
    { ...post(`GET ${ITEM}`, ITEM), oracle: 'xss_stored' },
  ]
  for (const other of others)
    assert.deepEqual(boardOf({ wireVetoes, boardLeads: [other] }), [[other.text]])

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

test('CE-1: a field-scope round without its mask controls keeps the leak in source review; a safe answer does not', () => {
  // The projector seals this oracle's kernel-judged round as `kernel_direct`.
  const vetoesOfCode = (code: string) =>
    select([
      {
        ...attempt({ oracle: 'field_scope_rls', code }),
        custody: 'kernel_direct',
      } as KernelInputSnapshotV1,
    ]).wireVetoes
  const posts = ['cross_tenant_read', 'intra_tenant_rbac'].map(oracle => ({
    ...post(`GET ${ITEM}`, ITEM),
    oracle,
  }))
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
    const wireVetoes = vetoesOfCode(code)
    assert.deepEqual(wireVetoes, [], code)
    for (const lead of posts)
      assert.deepEqual(boardOf({ wireVetoes, boardLeads: [lead] }), [[lead.text]], code)
  }
  // Clean twins: the bracketed probe was served without the owner's field, or the field is public.
  for (const code of ['witness_no_canary', 'anon_public_veto']) {
    const wireVetoes = vetoesOfCode(code)
    assert.equal(wireVetoes.length, 1, code)
    for (const lead of posts)
      assert.deepEqual(boardOf({ wireVetoes, boardLeads: [lead] }), REFUTED, code)
  }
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
  // Clean twins: a refuted leaf is no lead and vetoes, an unregistered one keeps the stage code.
  const safe = select([causal('browser_exec', 'binding_not_invoked')])
  assert.deepEqual([safe.leads.length, safe.wireVetoes.length], [0, 1])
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

test('CE-6: an anonymous probe carries a sink claim to a source review, never an access-control claim', () => {
  const code = 'timing_dose_status_plateau'
  // SYNTHETIC: `timing_dose` has no capsule codec, so its kernel-judged round is sealed as `kernel_direct`.
  const anon = {
    ...attempt({ oracle: 'timing_dose', code, persona: null }),
    custody: 'kernel_direct',
  } as KernelInputSnapshotV1
  const [review, ...rest] = reviewsOf([{ id: 'kis-0', snapshot: anon }])
  assert.equal(rest.length, 0)
  assert.ok(review?.kind === 'source_review', review?.kind)
  assert.equal(review.case.premise.scope, 'not_access_control')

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

test('CE-7: an explore capsule is briefed as an access-control question; any other keeps its contract', () => {
  const explore = attempt({ oracle: EXPLORE_UNPROVED_ORACLE, code: 'x' })
  const facts = reviewerFactsOf(explore)
  assert.equal(facts.oracle, 'access_control')
  assert.ok(!JSON.stringify(facts).includes(EXPLORE_UNPROVED_ORACLE))
  assert.equal(reviewerFactsOf(attempt({ oracle: 'timing_dose', code: 'x' })).oracle, 'timing_dose')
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
      await kovo.http('anonymous', '/items?id=1')
      await kovo.http('anonymous', '/items?id=' + encodeURIComponent('1 AND SLEEP(' + dose + ')'))`,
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

test('loopback: a pre-auth timing round a gateway cut off is source-reviewed; its flat twin is vetoed', async t => {
  // The script sends the first dosed request; the gateway blocks the host's first dosed trial. The round's probe is its
  // last hop, whose dose the host draws at random, so every later trial is served.
  const blocked = await anonymousTimingRound(t, nth => (nth === 2 ? 403 : 200))
  assert.deepEqual(
    blocked.leads.map(l => [l.oracle, l.admitClass, l.reasonCode]),
    [['timing_dose', 'structural_block', 'timing_dose_status_plateau']],
  )
  assert.deepEqual(blocked.wireVetoes, [])
  assert.deepEqual(
    reviewsOf(blocked.rows).map(r => r.kind),
    ['source_review'],
  )
  const flat = await anonymousTimingRound(t, () => 200)
  assert.equal(flat.rows.length, 1)
  assert.equal(flat.leads.length, 0)
  assert.deepEqual(
    flat.wireVetoes.map(v => v.vulnClass),
    ['timing_dose'],
  )
})
