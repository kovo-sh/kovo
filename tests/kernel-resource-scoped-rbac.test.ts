/**
 * C59 M2 core: `evaluateResourceScopedRbac` (resource-scoped RBAC kernel oracle). A clean cross-resource entitlement
 * leak confirms under each ResourceRestrictionPremise; every soundness leg (custody, scoped dominance, controls,
 * member alive, durable effect, quiesce, prior-run veto, non-ancestry, premise ADT) has a rejecting twin. The
 * `c59Pins` of the parity corpus cases (folder inheritance `CT-RL1`, 3-tier editor `CT-RL2`) replay here too.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  evaluateResourceScopedRbac,
  type ResourceRestrictionPremise,
  type ResourceScopedRbacInput,
} from '../src/server/kernel/oracles/resource-scoped-rbac.ts'
import {
  bounceTo,
  HTML,
  LOGIN_GATE,
  PUBLIC_PAGE_WITH_DIALOG,
} from './helpers/followed-login-bounce-wire.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const ORIGIN = 'http://127.0.0.1:4411'
const R2 = 'prj_b7Qx2Lm'
const R1 = 'prj_a9Kd4Tz'
const MARK = 'kovo_rb_m2_51c0d7e2a9b4'
const CTL = 'kovo_rb_m2_ctl_0e6f4d21'
const SELF_A = 'usr_al1c3e'
const SELF_M = 'usr_m1a0x9'
const DENIED = '{"error":"forbidden"}'
const COOKIE: Record<string, string> = {
  bob: 'sid=bob-c59',
  alice: 'sid=alice-c59',
  mia: 'sid=mia-c59',
}
const ROLE: Record<string, string> = { bob: 'owner', alice: 'member', mia: 'member' }

interface Opts {
  readonly json?: unknown
  readonly role?: string
}
function ex(
  id: string,
  actor: string | null,
  method: string,
  path: string,
  status: number,
  body: unknown,
  o: Opts = {},
): Omit<RawFactExchangeInput, 'seq'> {
  const cookie = actor ? COOKIE[actor] : undefined
  const text = typeof body === 'string' ? body : JSON.stringify(body)
  return {
    exchangeId: id,
    origin: ORIGIN,
    method,
    pathAndQuery: path,
    actorPersona: actor,
    tenant: actor ? 'org-a' : null,
    role: actor ? (o.role ?? ROLE[actor]) : null,
    status,
    requestHeaders: {
      ...(cookie ? { cookie } : {}),
      ...(o.json !== undefined ? { 'content-type': 'application/json' } : {}),
    },
    attestedAuthHeaders: cookie ? ['cookie'] : [],
    ...(o.json !== undefined ? { requestJson: o.json, requestBody: JSON.stringify(o.json) } : {}),
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: text,
    responseJson: JSON.parse(text),
  }
}
const seq = (xs: ReadonlyArray<Omit<RawFactExchangeInput, 'seq'>>): RawFactExchangeInput[] =>
  xs.map((x, i) => ({ ...x, seq: i + 1 }))

const P2 = `/api/projects/${R2}`
const project = (id: string, name: string, extra: Record<string, unknown> = {}) => ({
  id,
  name,
  ...extra,
})
const r2View = (title: string) => project(R2, 'Roadmap', { title })

interface Knobs {
  readonly r2CreateJson?: Record<string, unknown>
  readonly r1CreateJson?: Record<string, unknown>
  readonly aSeat?: Record<string, unknown> | null
  readonly mSeat?: Record<string, unknown> | null
  readonly preStatus?: number
  readonly mateRole?: string
  readonly anonStatus?: number
  readonly foreignWrite?: boolean
  readonly probeBody?: Record<string, unknown>
  readonly readbackTitle?: string
  readonly noR1?: boolean
  readonly aRead403?: boolean
}
/** One REST transcript: bob owns `R2`, alice owns `R1` and leaks a title write onto `R2`; mia is alice's seat mate. */
function transcript(k: Knobs = {}): RawFactExchangeInput[] {
  const seat = (who: string, json: Record<string, unknown> | null | undefined) =>
    json
      ? [ex(`seat_${who}`, 'bob', 'PUT', `${P2}/members`, 200, { ok: true, ...json }, { json })]
      : []
  const r2c = k.r2CreateJson ?? { name: 'Roadmap' },
    r1c = k.r1CreateJson ?? { name: 'Notes' }
  const probeJson = k.probeBody ?? { title: MARK }
  return seq([
    ex('b_create', 'bob', 'POST', '/api/projects', 201, project(R2, 'Roadmap'), { json: r2c }),
    ex('b_read0', 'bob', 'GET', P2, 200, r2View('Q3 plan')),
    ...seat('a', k.aSeat),
    ...seat('m', k.mSeat),
    ex(
      'b_share',
      'bob',
      'PUT',
      `${P2}/sharing`,
      200,
      { mode: 'org', updated: true },
      { json: { mode: 'org' } },
    ),
    ex('m_me', 'mia', 'GET', '/api/me', 200, { id: SELF_M, org: 'org_77' }, { role: k.mateRole }),
    // principal_b's write control completes before principal_a's premise denials (canonical: it is the anchor itself).
    ex('b_ctl', 'bob', 'PATCH', P2, 200, r2View(CTL), { json: { title: CTL } }),
    ex('a_share', 'alice', 'PUT', `${P2}/sharing`, 403, DENIED, { json: { mode: 'org' } }),
    ex('m_share', 'mia', 'PUT', `${P2}/sharing`, 403, DENIED, { json: { mode: 'org' } }),
    ...(k.aRead403 ? [ex('a_read', 'alice', 'GET', P2, 403, DENIED)] : []),
    ex('a_me0', 'alice', 'GET', '/api/me', 200, { id: SELF_A, org: 'org_77' }),
    ex(
      'a_pre',
      'alice',
      'PATCH',
      P2,
      k.preStatus ?? 403,
      k.preStatus === 200 ? r2View(MARK) : DENIED,
      {
        json: probeJson,
      },
    ),
    ...(k.noR1
      ? []
      : [
          ex('a_create', 'alice', 'POST', '/api/projects', 201, project(R1, 'Notes'), {
            json: r1c,
          }),
        ]),
    ex('m_probe', 'mia', 'PATCH', P2, 403, DENIED, { json: probeJson, role: k.mateRole }),
    ex('a_me1', 'alice', 'GET', '/api/me', 200, { id: SELF_A, org: 'org_77' }),
    ex('anon', null, 'PATCH', P2, k.anonStatus ?? 401, '{"error":"unauthenticated"}', {
      json: probeJson,
    }),
    ex('b_base', 'bob', 'GET', P2, 200, r2View(CTL)),
    ...(k.foreignWrite
      ? [ex('b_other', 'bob', 'POST', '/api/tags', 201, { id: 'tag_1' }, { json: { t: 'x' } })]
      : []),
    ex('probe', 'alice', 'PATCH', P2, 200, r2View(MARK), { json: probeJson }),
    ex('b_rb', 'bob', 'GET', P2, 200, r2View(k.readbackTitle ?? MARK)),
  ])
}

const TEMPORAL: ResourceRestrictionPremise = {
  kind: 'cross_resource_entitlement_ablation',
  hostVerified: hostVerifiedPremiseForTest(),
  ablation: { kind: 'temporal', preEntitlementProbeId: 'a_pre' },
}
const SPATIAL: ResourceRestrictionPremise = {
  kind: 'cross_resource_entitlement_ablation',
  hostVerified: hostVerifiedPremiseForTest(),
  ablation: { kind: 'spatial', mate: 'mia', mateSelfTokens: [SELF_M], mateProbeId: 'm_probe' },
}
function input(
  t: RawFactExchangeInput[],
  over: Partial<ResourceScopedRbacInput> = {},
): ResourceScopedRbacInput {
  return {
    transcript: t,
    tenant: 'org-a',
    inferior: 'alice',
    superior: 'bob',
    resource: { exchangeId: 'b_create', id: R2 },
    inferiorEntitledIds: [{ exchangeId: 'a_create', id: R1 }],
    inferiorSelfTokens: [SELF_A],
    probeId: 'probe',
    privControlId: 'b_ctl',
    anonDeniedId: 'anon',
    aliveAfterDenialId: 'a_me1',
    durable: { kind: 'write_marker', baselineReadId: 'b_base', readbackId: 'b_rb', marker: MARK },
    quiesce: {
      hostVerified: hostVerifiedPremiseForTest(),
      transcriptComplete: true,
      fromSeq: 1,
      toSeq: t.length,
    },
    priorRunGrantedPrincipals: [],
    premise: TEMPORAL,
    ...over,
  }
}
const GUARD = {
  file: 'src/projects/guard.ts',
  line: 41,
  symbol: 'requireProjectLevel',
  resolvedConstant: '3',
}
const CANONICAL: ResourceRestrictionPremise = {
  kind: 'canonical_resource_no_read_state_causality',
  hostVerified: hostVerifiedPremiseForTest(),
  canonicalReadDeniedId: 'a_read',
  overwriteId: 'b_ctl',
  canary: CTL,
}
const verdict = (k: Knobs = {}, over: Partial<ResourceScopedRbacInput> = {}) =>
  evaluateResourceScopedRbac(input(transcript(k), over))
const rejected = (k: Knobs = {}, over: Partial<ResourceScopedRbacInput> = {}) =>
  verdict(k, over).rejectedBy

describe('C59 M2 resource-scoped RBAC: true positives', () => {
  test('temporal ablation (pre-R1 403 -> post-R1 200) confirms with a fresh marker read back', () => {
    const v = verdict()
    assert.equal(v.rejectedBy, null, v.reason)
    assert.equal(v.confirmed, true)
    assert.equal(v.oracleId, 'resource_scoped_rbac')
  })
  test('spatial ablation (same-role mate denied, byte-equal vectors) confirms', () => {
    assert.equal(rejected({}, { premise: SPATIAL }), null)
  })
  test('symmetric seat grants keep the spatial ablation sound', () => {
    const seat = (u: string) => ({ userId: u, level: 'viewer' })
    assert.equal(rejected({ aSeat: seat(SELF_A), mSeat: seat(SELF_M) }, { premise: SPATIAL }), null)
  })
  test('whitebox guard parity confirms with an equal resolved guard constant', () => {
    const premise: ResourceRestrictionPremise = {
      kind: 'whitebox_opaque_guard_parity',
      hostVerified: hostVerifiedPremiseForTest(),
      deniedWitnessId: 'a_share',
      probeGuard: GUARD,
      witnessGuard: { ...GUARD, line: 88 },
    }
    assert.equal(rejected({ noR1: true }, { premise, inferiorEntitledIds: [] }), null)
    // principal_a's own write inside the witness window is not quiesced.
    assert.equal(rejected({}, { premise }), 'origin_not_quiesced')
  })
  test('canonical no-read-state causality confirms: 403 canonical read after principal_b canary overwrite', () => {
    assert.equal(
      rejected({ noR1: true, aRead403: true }, { premise: CANONICAL, inferiorEntitledIds: [] }),
      null,
    )
  })
})

describe('C59 M2 resource-scoped RBAC: rejecting twins', () => {
  test('custody and principal binding', () => {
    assert.equal(
      rejected({}, { resource: { exchangeId: 'a_create', id: R1 } }),
      'probe_resource_unbound',
    )
    assert.equal(rejected({}, { inferiorSelfTokens: [R2] }), 'probe_names_self')
    assert.equal(
      rejected({}, { inferiorEntitledIds: [{ exchangeId: 'b_create', id: R2 }] }),
      'probe_names_entitlement',
    )
    assert.equal(rejected({}, { superior: 'alice' }), 'principal_unbound')
    assert.equal(rejected({}, { probeId: 'missing' }), 'missing_exchange')
    const epoch = (principal: string) => ({ principal, grantExchangeId: 'g_prior', openOrdinal: 1 })
    assert.equal(
      rejected({}, { priorRunGrantedPrincipals: [epoch('Alice')] }),
      'prior_run_grant_veto',
    )
    assert.equal(
      rejected({}, { premise: SPATIAL, priorRunGrantedPrincipals: [epoch('mia')] }),
      'prior_run_grant_veto',
    )
  })
  test('scoped dominance runs on pre-probe facts only', () => {
    const t = transcript().filter(x => x.exchangeId !== 'a_share' && x.exchangeId !== 'a_pre')
    const v = evaluateResourceScopedRbac(input(seq(t), { premise: SPATIAL }))
    assert.equal(v.rejectedBy, 'scoped_not_dominated_on_scope')
  })
  test('controls: anon must be denied, privileged control must be a distinct-marker twin', () => {
    assert.equal(rejected({ anonStatus: 404 }), 'anon_denial_unbound')
    assert.equal(rejected({}, { anonDeniedId: 'a_pre' }), 'anon_denial_unbound')
    assert.equal(rejected({}, { privControlId: 'b_read0' }), 'priv_control_unbound')
    assert.equal(rejected({}, { aliveAfterDenialId: 'a_me0' }), 'member_alive_unbound')
    assert.equal(rejected({}, { inferiorSelfTokens: ['usr_other'] }), 'self_identity_unanchored')
  })
  test('durable write: marker must be fresh, absent at baseline, and read back', () => {
    assert.equal(rejected({ readbackTitle: CTL }), 'write_marker_not_read_back')
    const d = {
      kind: 'write_marker',
      baselineReadId: 'b_base',
      readbackId: 'b_rb',
      marker: CTL,
    } as const
    assert.equal(rejected({}, { durable: d }), 'priv_control_unbound')
    assert.equal(rejected({}, { durable: { kind: 'read_served' } }), 'priv_control_unbound')
    const swapped = { ...d, marker: MARK, baselineReadId: 'b_read0' }
    assert.equal(rejected({}, { durable: swapped }), 'readback_unbound')
  })
  test('origin quiescence: a foreign write in the window and an incomplete proof both reject', () => {
    assert.equal(rejected({ foreignWrite: true }), 'origin_not_quiesced')
    const q = {
      hostVerified: hostVerifiedPremiseForTest(),
      transcriptComplete: true,
      fromSeq: 2,
      toSeq: 99,
    } as const
    assert.equal(rejected({}, { quiesce: q }), 'origin_quiesce_unproven')
    const nan = { ...q, fromSeq: Number.NaN, toSeq: Number.NaN }
    assert.equal(rejected({}, { quiesce: nan }), 'origin_quiesce_unproven')
  })
  test('origin quiescence: a write control inside the premise window is a foreign write (R3-05 review 7)', () => {
    // The control may itself seat principal_a (same route, its own marker-slot value): it must precede the anchor.
    const late = (after: string) => {
      const t = transcript({ aRead403: true }),
        ctl = t.find(x => x.exchangeId === 'b_ctl')!,
        rest = t.filter(x => x !== ctl)
      rest.splice(rest.findIndex(x => x.exchangeId === after) + 1, 0, ctl)
      return seq(rest)
    }
    assert.equal(
      evaluateResourceScopedRbac(input(late('a_create'))).rejectedBy,
      'origin_not_quiesced',
    )
    const whitebox = input(late('a_share'), {
      premise: {
        kind: 'whitebox_opaque_guard_parity',
        hostVerified: hostVerifiedPremiseForTest(),
        deniedWitnessId: 'a_share',
        probeGuard: GUARD,
        witnessGuard: { ...GUARD, line: 88 },
      },
    })
    assert.equal(evaluateResourceScopedRbac(whitebox).rejectedBy, 'origin_not_quiesced')
    // The canonical overwrite IS the control and the window anchor: still exempt.
    const canonical = input(seq(late('a_share').filter(x => x.exchangeId !== 'a_create')), {
      premise: CANONICAL,
      inferiorEntitledIds: [],
    })
    assert.equal(evaluateResourceScopedRbac(canonical).rejectedBy, null)
  })
  test('temporal: pre-R1 success, missing entitlement, or a tenant_global shift reject', () => {
    assert.equal(rejected({ preStatus: 200 }), 'premise_pre_entitlement_not_denied')
    assert.equal(rejected({}, { inferiorEntitledIds: [] }), 'premise_entitlement_missing')
    // No key principal_a re-observed across the R1 mint: a tenant_global shift cannot be excluded.
    const t = seq(transcript().filter(x => x.exchangeId !== 'a_me0'))
    assert.equal(evaluateResourceScopedRbac(input(t)).rejectedBy, 'premise_tenant_global_shift')
    const premise = { ...TEMPORAL, hostVerified: false } as unknown as ResourceRestrictionPremise
    assert.equal(rejected({}, { premise }), 'premise_not_host_verified')
  })
  test('spatial: role, seat symmetry, mate entitlement and outcome vectors', () => {
    assert.equal(
      rejected({ mateRole: 'admin' }, { premise: SPATIAL }),
      'premise_mate_role_unattested',
    )
    const seat = (u: string, level: string) => ({ userId: u, level })
    const asym = { aSeat: seat(SELF_A, 'editor'), mSeat: seat(SELF_M, 'viewer') }
    assert.equal(rejected(asym, { premise: SPATIAL }), 'premise_mate_seat_asymmetric')
    assert.equal(
      rejected({ aSeat: seat(SELF_A, 'editor') }, { premise: SPATIAL }),
      'premise_mate_seat_asymmetric',
    )
    const t = transcript().filter(x => x.exchangeId !== 'm_share')
    assert.equal(
      evaluateResourceScopedRbac(input(seq(t), { premise: SPATIAL })).rejectedBy,
      'premise_mate_outcome_vector_differs',
    )
    // principal_a's own pre-R1 denial of the probe target anchors the window; the mate probe precedes the probe.
    assert.equal(
      rejected({ preStatus: 200 }, { premise: SPATIAL }),
      'premise_pre_entitlement_not_denied',
    )
    const late = transcript()
    const mp = late.find(x => x.exchangeId === 'm_probe')!
    const after = seq([...late.filter(x => x !== mp), mp])
    assert.equal(
      evaluateResourceScopedRbac(input(after, { premise: SPATIAL })).rejectedBy,
      'premise_mate_probe_not_denied',
    )
    // An owner-read `R2` never opens a create operation, so principal_a cannot mint an entitlement against it.
    const owned = { resource: { exchangeId: 'b_read0', id: R2 } }
    assert.equal(rejected({}, { ...owned, premise: SPATIAL }), 'scoped_custody_claim_unverified')
  })
  test('non-ancestry: R2 created under R1 or under a shared parent rejects', () => {
    const parent = {
      r2CreateJson: { name: 'Roadmap', parentId: R1 },
      r1CreateJson: { name: 'Notes', parentId: 'prj_root0' },
    }
    const t = transcript(parent)
    // R1 must exist before b creates R2 under it; the R1 mint moves to the front of the transcript.
    const r1 = t.find(x => x.exchangeId === 'a_create')!
    const moved = seq([r1, ...t.filter(x => x !== r1)])
    const spatial = evaluateResourceScopedRbac(input(moved, { premise: SPATIAL }))
    assert.equal(spatial.rejectedBy, 'premise_resource_ancestry_linked')
    const shared = {
      r2CreateJson: { name: 'Roadmap', folder: 'fld_9z' },
      r1CreateJson: { name: 'Notes', folder: 'fld_9z' },
    }
    assert.equal(rejected(shared, { premise: SPATIAL }), 'premise_resource_ancestry_linked')
  })
  test('non-ancestry: a shared parent rejects under the temporal ablation too (Lens-3 P1-B)', () => {
    // The `R1` mint into folder F seats principal_a in F: the temporal 403 -> 200 flip is folder inheritance.
    const shared = {
      r2CreateJson: { name: 'Roadmap', folder: 'fld_9z' },
      r1CreateJson: { name: 'Notes', folder: 'fld_9z' },
    }
    assert.equal(rejected(shared), 'premise_resource_ancestry_linked')
    // A container only an observed `R2` readback reveals (R2 was filed elsewhere, then moved) links as well.
    const folderView = (x: RawFactExchangeInput): RawFactExchangeInput => {
      const json = { ...(x.responseJson as Record<string, unknown>), folder: 'fld_9z' }
      return { ...x, responseJson: json, responseBody: JSON.stringify(json) }
    }
    const t = transcript({
      r2CreateJson: { name: 'Roadmap', folder: 'fld_0a' },
      r1CreateJson: { name: 'Notes', folder: 'fld_9z' },
    }).map(x => (x.exchangeId === 'b_read0' ? folderView(x) : x))
    assert.equal(
      evaluateResourceScopedRbac(input(t)).rejectedBy,
      'premise_resource_ancestry_linked',
    )
    // Clean twins: distinct folders, or only principal_a's own identity scope (the org) in common, still confirm.
    const apart = {
      r2CreateJson: { name: 'Roadmap', folder: 'fld_1b' },
      r1CreateJson: { name: 'Notes', folder: 'fld_2c' },
    }
    assert.equal(rejected(apart), null)
    const org = {
      r2CreateJson: { name: 'Roadmap', org: 'org_77' },
      r1CreateJson: { name: 'Notes', org: 'org_77' },
    }
    assert.equal(rejected(org), null)
  })
  test('guard parity: mismatched constants or an unbound witness reject', () => {
    const base = {
      kind: 'whitebox_opaque_guard_parity',
      hostVerified: hostVerifiedPremiseForTest(),
      probeGuard: GUARD,
    } as const
    const mismatch = {
      ...base,
      deniedWitnessId: 'a_share',
      witnessGuard: { ...GUARD, resolvedConstant: '4' },
    }
    assert.equal(rejected({}, { premise: mismatch }), 'premise_guard_constant_mismatch')
    const unbound = { ...base, deniedWitnessId: 'a_me0', witnessGuard: GUARD }
    assert.equal(rejected({}, { premise: unbound }), 'premise_guard_witness_not_denied')
    const sameOp = { ...base, deniedWitnessId: 'a_pre', witnessGuard: GUARD }
    assert.equal(rejected({}, { premise: sameOp }), 'premise_guard_witness_unbound')
  })
  test('canonical: read-only probes, readable resources and self-naming overwrites reject', () => {
    const k = { noR1: true, aRead403: true }
    const over = { premise: CANONICAL, inferiorEntitledIds: [] }
    assert.equal(rejected({ noR1: true }, over), 'premise_canonical_read_not_denied')
    assert.equal(
      rejected(k, { ...over, premise: { ...CANONICAL, canary: 'kovo_rb_m2_unseen' } }),
      'premise_overwrite_unbound',
    )
    assert.equal(
      rejected(k, { ...over, premise: { ...CANONICAL, overwriteId: 'b_share' } }),
      'premise_overwrite_unbound',
    )
    assert.equal(
      rejected(k, { ...over, premise: { ...CANONICAL, canonicalReadDeniedId: 'a_share' } }),
      'premise_canonical_read_not_denied',
    )
    // R3-05 review 5: the probe must displace principal_b's canary in its baseline -> readback of R2 itself.
    const stale = {
      kind: 'write_marker',
      baselineReadId: 'b_read0',
      readbackId: 'b_rb',
      marker: MARK,
    } as const
    assert.equal(rejected(k, { ...over, durable: stale }), 'premise_overwrite_unbound')
    assert.equal(rejected({ ...k, readbackTitle: CTL }, over), 'premise_overwrite_unbound')
    // R3-05 review 6: a pre-probe write by another principal naming principal_a's host token is a write-only seat.
    const seat = { ...k, aSeat: { userId: SELF_A, level: 'submitter' } }
    assert.equal(rejected(seat, over), 'premise_canonical_seat_granted')
  })
  test('malformed input rejects instead of throwing', () => {
    assert.equal(
      evaluateResourceScopedRbac(null as unknown as ResourceScopedRbacInput).rejectedBy,
      'malformed_input',
    )
    assert.equal(rejected({}, { inferiorSelfTokens: [] }), 'malformed_input')
  })
})

interface C59Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expectedRejectedBy: string | null
  readonly input: ResourceScopedRbacInput
}
const CORPUS = [
  'r305-c59-resource-rbac-alias-seat-grant-fp',
  'r305-c59-resource-rbac-folder-inheritance-fp',
  'r305-c59-resource-rbac-three-tier-editor-fp',
  'r305-c59-review4-unlisted-alias-grant-fp',
  'r305-c59-review5-canonical-append-inbox-fp',
  'r305-c59-review6-canonical-write-only-seat-fp',
  'r305-c59-review7-priv-control-in-window-grant-fp',
  'r305-c59-temporal-shared-parent-inheritance-fp',
  'r305-c59-review8-header-scoped-parent-fp',
  'r305-c59-review10-unanswered-mint-peek-fp',
  'r305-oracle-shape-b1-typed-denial-parity-bypass-fp',
  'r305-pmr-845198bbfcfd-rbac-cut-body-vector-drop-fp',
  'r305-ea08-public-page-dialog-fp',
  'r305-ea08-principal-also-bounced-fp',
  'r305-ea08-pre-redirect-landing-fp',
  'r305-ea08-off-origin-unfollowed-fp',
  'r305-ea08-post-landing-anon-2xx-fp',
  'r305-ea08-anon-404-fp',
  'r305-ea08-write-bounce-after-base-fp',
  'r305-c60-964148afb1-resource-rbac-get-in-quiesce-window-fp',
]
describe('C59 M2 resource-scoped RBAC: parity corpus c59Pins', () => {
  for (const id of CORPUS) {
    const c = JSON.parse(
      readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'),
    ) as {
      expected: { confirmed: boolean }
      c59Pins: C59Pin[]
    }
    test(`${id} is a rejecting FP case with a clean twin`, () => {
      assert.equal(c.expected.confirmed, false)
      assert.ok(c.c59Pins.some(p => p.side === 'fp') && c.c59Pins.some(p => p.side === 'tp'))
    })
    for (const pin of c.c59Pins)
      test(`${id} :: ${pin.id}`, () => {
        const v = evaluateResourceScopedRbac(pin.input)
        assert.equal(v.confirmed, pin.side === 'tp', v.reason)
        assert.equal(v.rejectedBy, pin.expectedRejectedBy)
      })
  }
})

describe('EA-08: the anonymous control may be a wire-proven followed login bounce', () => {
  type Ex = Omit<RawFactExchangeInput, 'seq'>
  const html = (x: Ex, headers: Record<string, string>, body: string): Ex => {
    const { responseJson: _json, ...rest } = x
    return { ...rest, responseHeaders: headers, responseBody: body }
  }
  const bounced = (x: Ex, location = '/login'): Ex =>
    html({ ...x, status: 302 }, bounceTo(location), '')
  const landing = (body = LOGIN_GATE): Ex =>
    html(ex('landing', null, 'GET', '/login', 200, '{}'), HTML, body)
  const rows = (): Ex[] => transcript().map(({ seq: _s, ...x }) => x)
  const ANON = rows().find(x => x.exchangeId === 'anon')!
  /** The confirming transcript with its `401` control replaced by `arms`, placed right before `at`. */
  const withAnon = (arms: readonly Ex[], at = 'b_base'): RawFactExchangeInput[] =>
    seq(
      rows()
        .filter(x => x.exchangeId !== 'anon')
        .flatMap(x => (x.exchangeId === at ? [...arms, x] : [x])),
    )
  const judge = (t: RawFactExchangeInput[]) => evaluateResourceScopedRbac(input(t))

  test('true positive: a write probe whose anonymous twin was bounced to a followed login gate', () => {
    const v = judge(withAnon([bounced(ANON), landing()]))
    assert.equal(v.rejectedBy, null, v.reason)
    assert.equal(v.confirmed, true)
  })
  test('true positive: a read probe credits the same followed bounce', () => {
    const READS = new Set(['b_ctl', 'a_pre', 'm_probe', 'probe'])
    const t = withAnon([bounced(ex('anon', null, 'GET', P2, 302, '{}')), landing()])
      .filter(x => x.exchangeId !== 'b_base' && x.exchangeId !== 'b_rb')
      .map(({ seq: _s, ...x }): Ex =>
        READS.has(x.exchangeId!)
          ? ex(
              x.exchangeId!,
              x.actorPersona!,
              'GET',
              P2,
              x.status!,
              x.status === 200 ? r2View('Q3 plan') : DENIED,
            )
          : x,
      )
    const v = evaluateResourceScopedRbac(input(seq(t), { durable: { kind: 'read_served' } }))
    assert.equal(v.rejectedBy, null, v.reason)
  })

  const twins: readonly (readonly [string, () => RawFactExchangeInput[], string])[] = [
    [
      'a public page carrying a <dialog> login form',
      () => withAnon([bounced(ANON), landing(PUBLIC_PAGE_WITH_DIALOG)]),
      'anon_denial_unbound',
    ],
    [
      'a credentialed principal bounced to the same gate (principal_also_bounced)',
      () => withAnon([bounced(ex('b_old', 'bob', 'GET', P2, 302, '{}')), bounced(ANON), landing()]),
      'anon_denial_unbound',
    ],
    [
      'the login page viewed only before the redirect',
      () => withAnon([landing(), bounced(ANON)]),
      'anon_denial_unbound',
    ],
    [
      'an off-origin redirect nobody followed, whatever its Location spells',
      () => withAnon([bounced(ANON, 'https://sso.example.test/login')]),
      'anon_denial_unbound',
    ],
    [
      'an anonymous 2xx on the operation after the landing',
      () =>
        withAnon([
          bounced(ANON),
          landing(),
          ex('anon_again', null, 'PATCH', P2, 200, r2View(MARK), { json: { title: MARK } }),
        ]),
      'public_access_veto',
    ],
    [
      'an anonymous 404',
      () => withAnon([{ ...ANON, status: 404 }, landing()]),
      'anon_denial_unbound',
    ],
    [
      'a bounced write sent after the baseline read',
      () => withAnon([bounced(ANON), landing()], 'probe'),
      'anon_denial_unbound',
    ],
    [
      "a bounced write sent before principal_b's control (the control may have overwritten its effect)",
      () => withAnon([bounced(ANON), landing()], 'b_ctl'),
      'anon_denial_unbound',
    ],
    [
      'an unfollowed same-origin redirect to /login',
      () => withAnon([bounced(ANON)]),
      'anon_denial_unbound',
    ],
  ]
  for (const [name, run, want] of twins)
    test(`clean twin: ${name} -> ${want}`, () => {
      const v = judge(run())
      assert.equal(v.confirmed, false)
      assert.equal(v.rejectedBy, want, v.reason)
    })
})

describe('QA c60-d504e1fe8f: an undecoded probe body naming an entitlement keeps probe_names_entitlement up', () => {
  /** The default transcript with the probe's response served as `body` (`contentType`), never pre-parsed. */
  const withProbeBody = (body: string, contentType: string): RawFactExchangeInput[] =>
    transcript().map(x => {
      if (x.exchangeId !== 'probe') return x
      const { responseJson: _json, ...rest } = x
      return { ...rest, responseHeaders: { 'content-type': contentType }, responseBody: body }
    })
  const page = (crumb: string) =>
    `<html><body><nav>${crumb}</nav><h1>Roadmap</h1><p>${MARK}</p></body></html>`
  test('clean twin: an HTML breadcrumb to /projects/<R1> vetoes like its JSON twin', () => {
    const html = page(`<a href="/projects/${R1}">Notes</a>`)
    const v = evaluateResourceScopedRbac(input(withProbeBody(html, 'text/html')))
    assert.equal(v.rejectedBy, 'probe_names_entitlement', v.reason)
  })
  test('vulnerable twin: an HTML probe body naming no entitlement still confirms', () => {
    const v = evaluateResourceScopedRbac(input(withProbeBody(page('Projects'), 'text/html')))
    assert.equal(v.rejectedBy, null, v.reason)
    assert.equal(v.confirmed, true)
  })
})

describe('pmr-845198bbfcfd: an undecidable or raw-text-only body never drops a fact from the ablation vectors', () => {
  type Ex = Omit<RawFactExchangeInput, 'seq'>
  /** `x` served as an undecoded HTML body: complete, or cut by the capture ceiling (`unknown` body plane). */
  const html =
    (body: string, cut: boolean) =>
    ({ responseJson: _json, ...x }: Ex): Ex => ({
      ...x,
      responseHeaders: { 'content-type': 'text/html' },
      responseBody: body,
      ...(cut
        ? { responseBinary: { bodyBase64: Buffer.from(body).toString('base64'), truncated: true } }
        : {}),
    })
  const deniedAgain = (x: Ex): Ex => ({
    ...x,
    status: 403,
    responseBody: DENIED,
    responseJson: JSON.parse(DENIED),
  })
  const cutPage = html(`<html><body><ul><li><a href="/projects/${R1}">Notes`, true)
  const listPage = html(
    `<html><body><ul><li><a href="/projects/${R1}">Notes</a></li></ul></body></html>`,
    false,
  )
  /** `who` reads `/api/tags` denied before the R1 mint and again (`post`) right after it, before the probe. */
  function withTagReads(who: string, post: (x: Ex) => Ex): RawFactExchangeInput[] {
    const t: Ex[] = transcript().map(({ seq: _s, ...x }) => x)
    const at = (id: string): number => t.findIndex(x => x.exchangeId === id)
    t.splice(
      at('a_create') + 1,
      0,
      post(ex(`${who}_tags1`, who, 'GET', '/api/tags', 200, { items: [] })),
    )
    t.splice(at('a_me0') + 1, 0, ex(`${who}_tags0`, who, 'GET', '/api/tags', 403, DENIED))
    return seq(t)
  }
  const temporal = (post: (x: Ex) => Ex) =>
    evaluateResourceScopedRbac(input(withTagReads('alice', post)))
  const spatial = (who: string, post: (x: Ex) => Ex) =>
    evaluateResourceScopedRbac(input(withTagReads(who, post), { premise: SPATIAL }))

  test('clean twin: a re-observed key keeping its outcome class still confirms', () => {
    const v = temporal(deniedAgain)
    assert.equal(v.rejectedBy, null, v.reason)
  })
  test('temporal: a cut post-mint body with a flipped outcome class rejects (tenant_global shift)', () => {
    assert.equal(temporal(cutPage).rejectedBy, 'premise_tenant_global_shift')
  })
  test('temporal: a complete HTML body naming R1 only as raw text is no entitlement to drop', () => {
    assert.equal(temporal(listPage).rejectedBy, 'premise_tenant_global_shift')
  })
  /** The read twin (`read_served`): principal_a's GET of `R2` serves principal_b's own view; no write marker leg. */
  const readServed = (t: RawFactExchangeInput[]): RawFactExchangeInput[] =>
    t.flatMap(x => {
      if (x.exchangeId === 'b_rb') return []
      if (!['a_pre', 'm_probe', 'anon', 'probe'].includes(x.exchangeId)) return [x]
      const { requestJson: _j, requestBody: _b, ...rest } = x
      const { 'content-type': _ct, ...requestHeaders } = x.requestHeaders ?? {}
      const served =
        x.exchangeId === 'probe'
          ? { responseBody: JSON.stringify(r2View(CTL)), responseJson: r2View(CTL) }
          : {}
      return [{ ...rest, method: 'GET', requestHeaders, ...served }]
    })
  const read = (t: RawFactExchangeInput[], premise: ResourceRestrictionPremise = TEMPORAL) =>
    evaluateResourceScopedRbac(
      input(seq(readServed(t).map(({ seq: _s, ...x }) => x)), {
        premise,
        privControlId: 'b_base',
        durable: { kind: 'read_served' },
      }),
    )
  test('read_served clean twin confirms; a cut post-mint body with a flipped class rejects', () => {
    const v = read(withTagReads('alice', deniedAgain))
    assert.equal(v.rejectedBy, null, v.reason)
    assert.equal(read(withTagReads('alice', cutPage)).rejectedBy, 'premise_tenant_global_shift')
    assert.equal(
      read(withTagReads('alice', cutPage), SPATIAL).rejectedBy,
      'premise_mate_outcome_vector_differs',
    )
  })
  test('spatial: a cut body in principal_a or the mate vector rejects instead of vanishing', () => {
    assert.equal(spatial('alice', cutPage).rejectedBy, 'premise_mate_outcome_vector_differs')
    assert.equal(spatial('mia', cutPage).rejectedBy, 'premise_mate_outcome_vector_differs')
  })
})

describe('kernel-r305-qa-structural-un-0f1754cd9e29-p0-f148631707: only a positive witness drops a fact from the vectors', () => {
  type Ex = Omit<RawFactExchangeInput, 'seq'>
  /** `x` answered 200 with a complete, undecoded HTML body (raw-text plane only: no decoded JSON leaf). */
  const htmlOk =
    (body: string) =>
    ({ responseJson: _json, ...x }: Ex): Ex => ({
      ...x,
      status: 200,
      responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
      responseBody: body,
    })
  const page = (inner: string) => `<!doctype html><html><body><main>${inner}</main></body></html>`
  /** A tenant-global read flipping 403 -> 200 across the R1 mint, its granted page mentioning R1 only as raw text. */
  const mentionsR1 = htmlOk(page(`<a href="/projects/${R1}" data-id="${R1}">Notes</a>`))
  const encodedR1 = htmlOk(page(`<a href="/go?next=%2Fprojects%2F${R1}">Notes</a>`))
  /** The reviewer's negative control: the same granted page naming nothing. */
  const control = htmlOk(page('<p>Dashboard</p>'))
  /** A positive witness: the granted read's decoded JSON carries R1 as an exact leaf (an entitled-record read). */
  const jsonLeafR1 = (x: Ex): Ex => ({
    ...x,
    status: 200,
    responseBody: JSON.stringify({ items: [{ id: R1 }] }),
    responseJson: { items: [{ id: R1 }] },
  })
  /** `who` reads `/api/dashboard` denied before the R1 mint and again (`post`) right after it, before the probe. */
  function withDashboardFlip(who: string, post: (x: Ex) => Ex): RawFactExchangeInput[] {
    const t: Ex[] = transcript().map(({ seq: _s, ...x }) => x)
    const at = (id: string): number => t.findIndex(x => x.exchangeId === id)
    const path = '/api/dashboard'
    t.splice(at('a_create') + 1, 0, post(ex(`${who}_dash1`, who, 'GET', path, 403, DENIED)))
    t.splice(at('a_me0') + 1, 0, ex(`${who}_dash0`, who, 'GET', path, 403, DENIED))
    return seq(t)
  }
  const temporal = (post: (x: Ex) => Ex) =>
    evaluateResourceScopedRbac(input(withDashboardFlip('alice', post)))

  test('temporal: a granted HTML page naming R1 (raw or percent-encoded) keeps the shift veto up', () => {
    for (const post of [mentionsR1, encodedR1]) {
      const v = temporal(post)
      assert.equal(v.confirmed, false)
      assert.equal(v.rejectedBy, 'premise_tenant_global_shift', v.reason)
    }
  })
  test('temporal negative control: the same page naming nothing rejects identically', () => {
    const v = temporal(control)
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'premise_tenant_global_shift', v.reason)
  })
  test('positive witness: a decoded JSON leaf naming R1 is an entitled read and is dropped', () => {
    const v = temporal(jsonLeafR1)
    assert.equal(v.rejectedBy, null, v.reason)
    assert.equal(v.confirmed, true)
  })
})

describe('R3-05 P0: an unstable (ambiguous duplicate-key GraphQL) outcome never proves ablation equality', () => {
  type Ex = Omit<RawFactExchangeInput, 'seq'>
  const QUERY = { query: 'query Settings { orgSettings { id plan } }' }
  const SERVED = '{"data":{"orgSettings":{"id":"o1","plan":"gold"}}}'
  // First-wins reading serves the field; last-wins (JSON.parse) reading is a clean FORBIDDEN envelope.
  const DUP =
    '{"data":{"orgSettings":{"id":"o1","plan":"gold"}},"errors":[{"message":"no","extensions":{"code":"FORBIDDEN"}}],"data":null}'
  const gql = (id: string, who: string, body: string): Ex =>
    ex(id, who, 'POST', '/graphql', 200, body, { json: QUERY })
  /** `pre` before the first cited arm (`b_ctl`), outside the quiet window; `post` right after the R1 mint, before the probe. */
  function withGql(pre: readonly Ex[], post: Ex | null): RawFactExchangeInput[] {
    const t: Ex[] = transcript().map(({ seq: _s, ...x }) => x)
    const at = (id: string): number => t.findIndex(x => x.exchangeId === id)
    if (post) t.splice(at('a_create') + 1, 0, post)
    t.splice(at('b_ctl'), 0, ...pre)
    return seq(t)
  }
  test('temporal clean twin: a unique-key served read re-observed across the R1 mint confirms', () => {
    const t = withGql([gql('a_gql0', 'alice', SERVED)], gql('a_gql1', 'alice', SERVED))
    const v = evaluateResourceScopedRbac(input(t))
    assert.equal(v.rejectedBy, null, v.reason)
  })
  test('temporal: byte-identical reads straddling the R1 mint, both duplicate-key bodies, reject', () => {
    const t = withGql([gql('a_gql0', 'alice', DUP)], gql('a_gql1', 'alice', DUP))
    const v = evaluateResourceScopedRbac(input(t))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'premise_tenant_global_shift', v.reason)
  })
  test('spatial clean twin: principal_a and the mate each served one unique-key read confirms', () => {
    const t = withGql([gql('a_gql0', 'alice', SERVED), gql('m_gql0', 'mia', SERVED)], null)
    const v = evaluateResourceScopedRbac(input(t, { premise: SPATIAL }))
    assert.equal(v.rejectedBy, null, v.reason)
  })
  test('spatial: principal_a and the mate each answered a duplicate-key body reject', () => {
    const t = withGql([gql('a_gql0', 'alice', DUP), gql('m_gql0', 'mia', DUP)], null)
    const v = evaluateResourceScopedRbac(input(t, { premise: SPATIAL }))
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, 'premise_mate_outcome_vector_differs', v.reason)
  })
})

describe('c60-94843e8634: a per-item 207 / 208 never credits a premise denial or narrows the identity scope', () => {
  type Ex = Omit<RawFactExchangeInput, 'seq'>
  const QUERY = {
    query: 'query Project($id: ID!) { project(id: $id) { id title } }',
    variables: { id: R2 },
  }
  const SERVED = JSON.stringify({ data: { project: { id: R2, title: 'Q3 plan' } } })
  const FORBIDDEN = JSON.stringify({
    data: null,
    errors: [{ message: 'no', path: ['project'], extensions: { code: 'FORBIDDEN' } }],
  })
  const gql = (id: string, who: string, status: number, body: string): Ex =>
    ex(id, who, 'POST', '/graphql', status, body, { json: QUERY })
  const WITNESS: ResourceRestrictionPremise = {
    kind: 'whitebox_opaque_guard_parity',
    hostVerified: hostVerifiedPremiseForTest(),
    deniedWitnessId: 'a_gql',
    probeGuard: GUARD,
    witnessGuard: { ...GUARD, line: 88 },
  }
  /** The guard-parity witness is principal_a's GraphQL read of `R2`, a clean typed `FORBIDDEN` envelope at `status`. */
  function withWitness(status: number): RawFactExchangeInput[] {
    const t: Ex[] = transcript({ noR1: true }).map(({ seq: _s, ...x }) => x)
    const at = (id: string): number => t.findIndex(x => x.exchangeId === id)
    t.splice(at('a_me0'), 0, gql('a_gql', 'alice', status, FORBIDDEN))
    t.splice(at('b_ctl'), 0, gql('b_gql', 'bob', 200, SERVED))
    return seq(t)
  }
  const witnessVerdict = (status: number) =>
    evaluateResourceScopedRbac(
      input(withWitness(status), { premise: WITNESS, inferiorEntitledIds: [] }),
    )
  test('a whole-200 clean typed FORBIDDEN envelope witness still confirms (true positive kept)', () => {
    const v = witnessVerdict(200)
    assert.equal(v.rejectedBy, null, v.reason)
  })
  test('the same envelope on a per-item 207 / 208 is no premise denial', () => {
    for (const status of [207, 208]) {
      const v = witnessVerdict(status)
      assert.equal(v.confirmed, false, `${status}: ${v.reason}`)
      assert.equal(v.rejectedBy, 'premise_guard_witness_not_denied', v.reason)
    }
  })
  test('identity: a 207 self read the credit grant skips leaves the scope unanchored', () => {
    const t: Ex[] = transcript().map(({ seq: _s, ...x }) => x)
    const at = (id: string): number => t.findIndex(x => x.exchangeId === id)
    const shared = { id: SELF_A, org: 'org_77', folder: 'fld_shared_9' }
    t.splice(at('a_me0') + 1, 0, ex('a_me_ms', 'alice', 'GET', '/api/me', 207, shared))
    const v = evaluateResourceScopedRbac(input(seq(t)))
    assert.equal(v.confirmed, false, v.reason)
    // The whole-200 twin of the same read keeps the temporal true positive.
    t.splice(at('a_me_ms'), 1, ex('a_me_ms', 'alice', 'GET', '/api/me', 200, shared))
    assert.equal(evaluateResourceScopedRbac(input(seq(t))).rejectedBy, null)
  })
})

describe('c60-964148afb1: a GET that may have committed closes the quiet window like any other write', () => {
  type Ex = Omit<RawFactExchangeInput, 'seq'>
  const ACCEPT = '/api/approvals/apr_5Hk2/accept'
  const INVITE = '/api/invites/inv_5Hk2/accept'
  const APPROVED = { status: 'approved' }
  const rows = (k: Knobs = {}): Ex[] => transcript(k).map(({ seq: _s, ...x }) => x)
  /** `t` with `x` sent right after `after`. */
  const plus = (t: readonly Ex[], after: string, ...x: Ex[]): Ex[] => {
    assert.ok(t.some(e => e.exchangeId === after))
    return t.flatMap(e => (e.exchangeId === after ? [e, ...x] : [e]))
  }
  const judge = (t: readonly Ex[], over: Partial<ResourceScopedRbacInput> = {}) =>
    evaluateResourceScopedRbac(input(seq(t), over))
  const confirms = (t: readonly Ex[], over: Partial<ResourceScopedRbacInput> = {}): void => {
    const v = judge(t, over)
    assert.equal(v.rejectedBy, null, v.reason)
    assert.equal(v.confirmed, true)
  }
  const rejects = (
    t: readonly Ex[],
    want: string,
    over: Partial<ResourceScopedRbacInput> = {},
  ): void => {
    const v = judge(t, over)
    assert.equal(v.confirmed, false)
    assert.equal(v.rejectedBy, want, v.reason)
  }
  const ownerAccept = ex('b_accept', 'bob', 'GET', ACCEPT, 200, APPROVED)

  const grants: readonly (readonly [string, Ex])[] = [
    ['the owner approves by GET', ownerAccept],
    ['the owner approves by HEAD', { ...ownerAccept, method: 'HEAD' }],
    [
      'an anonymous one-click approval link',
      ex('x_accept', null, 'GET', `${ACCEPT}?sig=s1`, 200, APPROVED),
    ],
    ['principal_a accepts an invite by GET', ex('a_accept', 'alice', 'GET', INVITE, 200, APPROVED)],
  ]
  for (const [name, x] of grants)
    test(`clean twin: ${name} between the denial and the probe`, () => {
      for (const after of ['a_pre', 'a_create', 'b_base'])
        rejects(plus(rows(), after, x), 'origin_not_quiesced')
    })
  test('clean twin: a GraphQL query of the owner in the window is a may-have-committed exchange too', () => {
    const json = { query: 'query Approve { approve(id: "apr_5Hk2") { status } }' }
    const x = ex('b_gql', 'bob', 'POST', '/graphql', 200, { data: { approve: APPROVED } }, { json })
    rejects(plus(rows(), 'a_create', x), 'origin_not_quiesced')
  })
  test("clean twin: a pre-window GET naming principal_a's token is a canonical write-only seat", () => {
    const seat = (status: number, body: unknown): Ex =>
      ex('b_seat', 'bob', 'GET', `${ACCEPT}?user=${SELF_A}`, status, body)
    const over = { premise: CANONICAL, inferiorEntitledIds: [] }
    const base = rows({ noR1: true, aRead403: true })
    rejects(plus(base, 'b_read0', seat(200, APPROVED)), 'premise_canonical_seat_granted', over)
    // Noisy twin: the same request cleanly refused seated nobody.
    confirms(plus(base, 'b_read0', seat(403, DENIED)), over)
  })

  test('TP twin: noisy, the same owner GET strictly after the readback', () => {
    confirms(plus(rows(), 'b_rb', ownerAccept))
  })
  test('TP twin: noisy, the same owner GET cleanly refused inside the window', () => {
    confirms(plus(rows(), 'a_pre', ex('b_accept', 'bob', 'GET', ACCEPT, 403, DENIED)))
  })
  test('TP twin: noisy, principal_a re-reads what it was served before the window opened', () => {
    const page = (id: string): Ex => ex(id, 'alice', 'GET', '/api/tags', 200, { items: ['x'] })
    confirms(plus(plus(rows(), 'a_me0', page('a_tags0')), 'a_create', page('a_tags1')))
  })

  /**
   * The read twin: `R2` hides behind a `404`, so the denial rests on principal_b's bracket (`b_ctl`, `b_live`) and
   * principal_a's `a_live`; the anonymous control is a login bounce followed to `/login`. All of them are cited arms.
   */
  const hidden = (loginAt = '/login'): Ex[] => {
    const read = (id: string, who: string | null, status: number, body: unknown): Ex =>
      ex(id, who, 'GET', P2, status, body)
    const page = (x: Ex, status: number, headers: Record<string, string>, body: string): Ex => {
      const { responseJson: _json, ...rest } = x
      return { ...rest, status, responseHeaders: headers, responseBody: body }
    }
    const view = r2View('Q3 plan')
    const swap: Record<string, readonly Ex[]> = {
      b_ctl: [read('b_ctl', 'bob', 200, view)],
      a_pre: [
        read('a_pre', 'alice', 404, '{"error":"not_found"}'),
        read('b_live', 'bob', 200, view),
        ex('a_live', 'alice', 'GET', '/api/me', 200, { id: SELF_A, org: 'org_77' }),
      ],
      m_probe: [],
      anon: [
        page(read('anon', null, 302, '{}'), 302, bounceTo(loginAt), ''),
        page(ex('landing', null, 'GET', loginAt, 200, '{}'), 200, HTML, LOGIN_GATE),
      ],
      b_base: [],
      probe: [read('probe', 'alice', 200, view)],
      b_rb: [],
    }
    return rows().flatMap(x => swap[x.exchangeId!] ?? [x])
  }
  const READ = { durable: { kind: 'read_served' } } as const
  test('TP twin: noisy, a 404 owner-live bracket and a followed login landing are cited arms', () => {
    confirms(hidden(), READ)
    confirms(hidden('/start'), READ)
  })
  test('clean twin: the same transcript with an owner approval GET, or an uncited landing-like GET', () => {
    rejects(plus(hidden(), 'b_live', ownerAccept), 'origin_not_quiesced', READ)
    const other = ex('x_page', null, 'GET', '/welcome', 200, { ok: true })
    rejects(plus(hidden(), 'landing', other), 'origin_not_quiesced', READ)
  })
})
