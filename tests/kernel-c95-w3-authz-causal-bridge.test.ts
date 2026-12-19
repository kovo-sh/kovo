/**
 * @kernel
 * C95 K2-W3: `settleCausalAuthz` settles the cross-tenant (`tenancy_canary`, `field_scope_rls`,
 * `tenancy_numeric_delta`) and intra-tenant role (`intra_tenant_rbac`, `repeated_transition`) families on
 * `evaluateCausalProof` over ONE real sealed fact projection, and only ever adds vetoes: the anon denial, stale
 * controls, owner re-grants, a ledger-derived poisoning set, the owner readback and the planted-row binding.
 */
import assert from 'node:assert/strict'
import { withPeerSelfSuccess } from './helpers/peer-forgery-plane.ts'
import { describe, test } from 'node:test'
import {
  settleCausalAuthz,
  type AuthzCausalInput,
  type AuthzCausalSettlement,
  type CrossTenantDeltaRequest,
  type EntityTenantBinding,
  type VictimAnchor,
} from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import type { IntraTenantRoleCausalRequest } from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import type { HostDeltaMint } from '../src/server/kernel/causal/delta-witness.ts'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import {
  evaluateCausalProof,
  type CausalEffect,
  type CausalRejectCode,
} from '../src/server/kernel/causal/evaluator.ts'
import type { PersonaTenancy } from '../src/server/kernel/causal/neg-control.ts'
import {
  createKernel,
  type CausalAuthzResult,
  type CausalProofFacadeResult,
} from '../src/server/kernel/index.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { FactExchange, RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  createHostFreshTenantAttestation,
  type FreshTenantAttestation,
} from '../src/server/kernel/support/tenancy-grant-provenance.ts'
import {
  projectFactEvidence,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../src/server/kernel/support/typed-outcome.ts'

const ORIGIN = 'https://app.example.test'
const JSON_HDR = { 'content-type': 'application/json' }
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>

const plane = (who: string | null): Record<string, string> => ({
  accept: 'application/json',
  'x-csrf-token': 't-1',
  origin: ORIGIN,
  ...(who === null ? {} : { cookie: `sid=${who}` }),
})
const NOTE = '/api/notes/n-1'
/** QA-F25EF5CEB (CE-03): the host's explicit attestation that the run recorded nothing outside the round. */
const NO_PRIOR_RUN = { priorRunExchanges: [], freshTenant: { kind: 'unattested' } } as const
/** A 129-code-point binary host mint: floor(log2(2^129 - 1)) = 128 bits, exactly the entropy bar. */
const MINT = '1'.repeat(64) + '0'.repeat(64) + '1'
const MINTS: readonly HostDeltaMint[] = [
  { kind: 'string', mintId: 'm-1', alphabet: '01', length: MINT.length, value: MINT },
]
const ENTITY: CodecPath = [{ kind: 'key', key: 'id' }]
const FIELD: CodecPath = [{ kind: 'key', key: 'code' }]
const PLANTED = 'planted-7c1e'

const jsonRes = (status: number, body: unknown, extra: Record<string, string> = {}) => ({
  status,
  responseHeaders: { ...JSON_HDR, ...extra },
  responseBody: JSON.stringify(body),
})
const createNote = (who: string, code = '0'): Raw => ({
  method: 'POST',
  pathAndQuery: '/api/notes',
  requestHeaders: { ...plane(who), 'content-type': 'application/json' },
  requestBody: JSON.stringify({ code }),
  ...jsonRes(201, { id: 'n-1', code }),
})
const getNote = (who: string, code: string): Raw => ({
  method: 'GET',
  pathAndQuery: NOTE,
  requestHeaders: plane(who),
  ...jsonRes(200, { id: 'n-1', code }),
})
const patchNote = (who: string | null, status: number): Raw => ({
  method: 'PATCH',
  pathAndQuery: NOTE,
  requestHeaders: { ...plane(who), 'content-type': 'application/json' },
  requestBody: JSON.stringify({ code: MINT }),
  ...jsonRes(status, status === 200 ? { id: 'n-1', code: MINT } : { error: 'denied' }),
})
/** C108: `who`'s own wire-`403` read of `path` (the actor scope twin an outranked peer's denial requires). */
const deniedRead = (who: string, path: string = NOTE): Raw => ({
  method: 'GET',
  pathAndQuery: path,
  requestHeaders: plane(who),
  ...jsonRes(403, { error: 'denied' }),
})
/** An owner grant of the note to another principal (a sanctioned state change). */
const shareNote = (who: string): Raw => ({
  method: 'POST',
  pathAndQuery: `${NOTE}/shares`,
  requestHeaders: { ...plane(who), 'content-type': 'application/json' },
  requestBody: '{"with":"attacker"}',
  ...jsonRes(201, { ok: true }),
})
/** An unattributed safe-read redirect (optionally minting a cookie). */
const redirectRead = (setCookie: boolean): Raw => ({
  method: 'GET',
  pathAndQuery: '/welcome',
  requestHeaders: plane('stranger'),
  status: 302,
  responseHeaders: { location: '/home', ...(setCookie ? { 'set-cookie': 'sid=fresh' } : {}) },
  responseBody: '',
})
/** An unattributed safe read served in place (no redirect, no cookie). */
const servedRead = (): Raw => ({
  method: 'GET',
  pathAndQuery: '/welcome',
  requestHeaders: plane('stranger'),
  ...jsonRes(200, { ok: true }),
})
/** R3-05: a redemption of an email-bound invite link, answered by a cookie-less 302 (`who: null`: credential-free). */
const acceptInvite = (who: string | null): Raw => ({
  method: 'GET',
  pathAndQuery: '/api/invites/qv7nzkrwtpxhmbs/accept/',
  requestHeaders: plane(who),
  status: 302,
  responseHeaders: { location: '/app/' },
  responseBody: '',
})

/** A host-ordered script: each step is tagged so the spec cites arms by role, not by position. */
type Step = readonly [string, Raw]
interface Sealed {
  readonly p: FactEvidenceProjection
  readonly ledger: readonly CustodyArm[]
  readonly arm: (tag: string) => CustodyArm
  readonly id: (tag: string) => string
}
function seal(steps: readonly Step[]): Sealed {
  const exchanges = withPeerSelfSuccess(
    steps.map(([, r], i) => ({ origin: ORIGIN, ...r, exchangeId: `ex-${i + 1}`, seq: i + 1 })),
  )
  const facts: readonly FactExchange[] = buildEvidenceFactGraph({ exchanges }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const ledger = facts.map(f => {
    const a = p.arm(f)
    assert.ok(a)
    return a
  })
  const arm = (tag: string): CustodyArm => {
    const i = steps.findIndex(([t]) => t === tag)
    assert.ok(i >= 0, `no step ${tag}`)
    return ledger[i]!
  }
  return { p, ledger, arm, id: tag => arm(tag).fact.exchangeId }
}

const deltaEffect = (s: Sealed): Extract<CausalEffect, { kind: 'typed_state_delta' }> => ({
  kind: 'typed_state_delta',
  entityOrigin: { kind: 'served_create' },
  create: s.arm('create'),
  entityPath: ENTITY,
  fieldPath: FIELD,
  hostMints: MINTS,
  rounds: [
    {
      mintId: 'm-1',
      baseline: s.arm('baseline'),
      write: s.arm('probe'),
      readback: s.arm('readback'),
    },
  ],
  otherWrites: [],
})

interface CrossOpts {
  readonly steps?: readonly Step[]
  readonly tenancy?: PersonaTenancy
  readonly anchor?: VictimAnchor
  readonly ledger?: (s: Sealed) => readonly CustodyArm[]
}
/** Owner create, owner baseline, a foreign peer and an anonymous request denied, the attacker's write, owner readback. */
const CROSS_STEPS: readonly Step[] = [
  ['create', createNote('owner')],
  ['baseline', getNote('owner', '0')],
  ['outsider', patchNote('peer', 403)],
  ['anon', patchNote(null, 401)],
  ['probe', patchNote('attacker', 200)],
  ['readback', getNote('owner', MINT)],
]
function crossTenant(o: CrossOpts = {}) {
  const s = seal(o.steps ?? CROSS_STEPS)
  const input: AuthzCausalInput = {
    dimension: 'cross_tenant',
    family: 'tenancy_canary',
    probe: s.arm('probe'),
    outsider: { kind: 'peer_denied', ctrl: s.arm('outsider'), tenancy: 'cross_tenant' },
    anon: s.arm('anon'),
    victimTenancy: o.tenancy ?? 'cross_tenant',
    canaryCustody: { kind: 'owner_canary_veto' },
    anchor: o.anchor ?? { kind: 'owner_readback' },
    effect: deltaEffect(s),
    premises: [],
    ledger: o.ledger?.(s) ?? s.ledger,
  }
  return { s, input }
}

/** The owner's note in the actor's own tenant: a strictly outranking member denied the write a viewer was served. */
function intraTenant(extra: readonly Step[] = []) {
  const s = seal([
    ['create', createNote('owner')],
    ...extra,
    ['baseline', getNote('owner', '0')],
    ['member', patchNote('member', 403)],
    ['twin', deniedRead('viewer')],
    // Gap 2A H2: the owner re-reads the baseline after the pre-probe write control.
    ['re-read', getNote('owner', '0')],
    ['probe', patchNote('viewer', 200)],
    ['readback', getNote('owner', MINT)],
  ])
  const input: AuthzCausalInput = {
    dimension: 'intra_tenant_role',
    family: 'intra_tenant_rbac',
    probe: s.arm('probe'),
    control: { kind: 'role_denied', ctrl: s.arm('member'), tenancy: 'same_tenant' },
    entitlement: {
      kind: 'outranked_peer_denied',
      victim: s.arm('create'),
      victimTenancy: 'same_tenant',
      peer: { kind: 'bound_denial', ctrl: s.arm('member') },
      peerTenancy: 'same_tenant',
      peerRole: 'outranks_actor',
      actorScopeTwinDenial: s.arm('twin'),
    },
    effect: deltaEffect(s),
    premises: [],
    ledger: s.ledger,
  }
  return { s, input }
}

const POLL = '/api/polls/p-7'
const vote = (who: string | null, status: number): Raw => ({
  method: 'POST',
  pathAndQuery: `${POLL}/vote`,
  requestHeaders: { ...plane(who), 'content-type': 'application/json' },
  requestBody: '{}',
  ...jsonRes(status, status === 200 ? { ok: true } : { error: 'denied' }),
})
const tally = (count: number): Raw => ({
  method: 'GET',
  pathAndQuery: POLL,
  requestHeaders: plane('owner'),
  ...jsonRes(200, { id: 'p-7', votes: { count } }),
})
/** A host-randomized dose of 3 attacker votes moves the owner's tally from 10 to 13 (`anon`: an anon vote denied). */
function doseSteps(anon: boolean): readonly Step[] {
  return [
    ['member', vote('member', 403)],
    ...(anon ? [['anon', vote(null, 401)] as const] : []),
    ['baseline', tally(10)],
    ['twin', deniedRead('attacker', `${POLL}/vote`)],
    ['probe', vote('attacker', 200)],
    ['dose-2', vote('attacker', 200)],
    ['dose-3', vote('attacker', 200)],
    ['readback', tally(13)],
  ]
}
const doseEffect = (s: Sealed): CausalEffect => ({
  kind: 'count_dose',
  witness: {
    baseline: s.arm('baseline'),
    readback: s.arm('readback'),
    doses: [s.id('probe'), s.id('dose-2'), s.id('dose-3')],
    otherWrites: [],
    magnitude: { kind: 'host_randomized', dose: 3, lo: 1, hi: 16 },
    counter: ['votes', 'count'],
    direction: 'increase',
  },
})

const settle = (input: AuthzCausalInput, p: FactEvidenceProjection) => settleCausalAuthz(input, p)
function confirmed(r: AuthzCausalSettlement) {
  assert.equal(r.ok, true, JSON.stringify(r))
  assert.ok(r.ok)
  assert.equal(r.verdict.confirmed, true)
  return r
}
type Rejected = Extract<AuthzCausalSettlement, { ok: false }>
function rejected(r: AuthzCausalSettlement, code: CausalRejectCode, reason: string): Rejected {
  assert.equal(r.ok, false, `expected a reject, got ${JSON.stringify(r)}`)
  assert.ok(!r.ok)
  assert.equal(r.confirmed, false)
  assert.equal(r.rejectCode, code, JSON.stringify(r.unsat))
  assert.equal(why(r), reason, JSON.stringify(r.unsat))
  assert.equal(typeof r.unsat.nextMove, 'string')
  return r
}
/** The first unmet obligation leaf code, or the primitive reason of a primitive miss. */
const why = (r: Rejected): string =>
  'kind' in r.unsat && r.unsat.kind === 'primitive'
    ? r.unsat.reason
    : String((r.unsat as { code: string }).code)

/** The bare evaluator on the same cross-tenant spec (no bridge veto): shows which vetoes are load-bearing. */
function evaluatorAlone(input: AuthzCausalInput, p: FactEvidenceProjection) {
  assert.ok(input.dimension === 'cross_tenant' && input.effect.kind === 'typed_state_delta')
  return evaluateCausalProof(
    {
      claim: { dimension: 'cross_tenant', probe: input.probe },
      control: input.outsider,
      entitlement: {
        kind: 'victim_tenancy',
        victim: input.effect.create,
        tenancy: input.victimTenancy,
        canaryCustody: input.canaryCustody,
      },
      effect: input.effect,
      premises: input.premises,
    },
    p,
  )
}

describe('settleCausalAuthz: clean TPs', () => {
  test('TP tenancy_canary: cross-tenant typed_state_delta with outsider + anon denials and the owner readback', () => {
    const { s, input } = crossTenant()
    const r = confirmed(settle(input, s.p))
    assert.equal(r.family, 'tenancy_canary')
    assert.deepEqual(r.evidence, {
      dimension: 'cross_tenant',
      control: 'peer_denied',
      effect: 'typed_state_delta',
      entropyBits: 128,
      premises: [],
    })
    assert.ok(Object.isFrozen(r))
  })

  test('TP field_scope_rls: the planted row is read by its exact primary key segment and held the plaintext', () => {
    const steps = CROSS_STEPS.map(([t, raw]): Step =>
      t === 'create'
        ? [t, createNote('owner', PLANTED)]
        : t === 'baseline'
          ? [t, getNote('owner', PLANTED)]
          : [t, raw],
    )
    const anchor: VictimAnchor = {
      kind: 'planted_row',
      row: { plaintext: PLANTED, table: 'notes', pk: { kind: 'string', value: 'n-1' } },
    }
    const { s, input } = crossTenant({ steps, anchor })
    confirmed(settle({ ...input, family: 'field_scope_rls' }, s.p))
  })

  test('TP intra_tenant_rbac: a viewer served the write a strictly outranking same-tenant member is denied', () => {
    const { s, input } = intraTenant()
    const r = confirmed(settle(input, s.p))
    assert.ok('control' in r.evidence, 'a bounded discharge names its control')
    assert.equal(r.evidence.control, 'role_denied')
  })

  test('TP repeated_transition: a host-randomized count dose under an outranking member denial', () => {
    const s = seal(doseSteps(false))
    const input: AuthzCausalInput = {
      dimension: 'intra_tenant_role',
      family: 'repeated_transition',
      probe: s.arm('probe'),
      control: { kind: 'role_denied', ctrl: s.arm('member'), tenancy: 'same_tenant' },
      entitlement: {
        kind: 'outranked_peer_denied',
        victim: s.arm('readback'),
        victimTenancy: 'same_tenant',
        peer: { kind: 'bound_denial', ctrl: s.arm('member') },
        peerTenancy: 'same_tenant',
        peerRole: 'outranks_actor',
        actorScopeTwinDenial: s.arm('twin'),
      },
      effect: doseEffect(s),
      premises: [],
      ledger: s.ledger,
    }
    const r = confirmed(settle(input, s.p))
    assert.equal(r.evidence.effect, 'count_dose')
  })

  test('TP intra_tenant_role premise: a same-epoch ConfirmedPremise hands round A to the probe round', () => {
    const { s, input } = intraTenant([
      ['a-out', getNote('owner', '0')],
      ['a-terminal', getNote('owner', '0')],
    ])
    const premises = [
      {
        kind: 'same_epoch_union' as const,
        aOut: s.id('a-out'),
        aTerminal: s.id('a-terminal'),
        bIn: s.id('baseline'),
        bProbe: s.id('probe'),
        restorativeWrites: [],
      },
    ]
    const r = confirmed(settle({ ...input, premises }, s.p))
    assert.deepEqual(r.evidence.premises, ['same_epoch_union'])
  })

  test('non-poisoning: an unattributed safe read served without a redirect or Set-Cookie inside the window', () => {
    const steps: Step[] = [...CROSS_STEPS]
    steps.splice(5, 0, ['read', servedRead()])
    const { s, input } = crossTenant({ steps })
    confirmed(settle(input, s.p))
  })

  test('replayable: the same sealed projection always yields the same frozen result', () => {
    const { s, input } = crossTenant()
    assert.deepEqual(settle(input, s.p), settle(input, s.p))
  })
})

describe('settleCausalAuthz: rejecting clean-twin counterexamples (0 FP)', () => {
  test('same-tenant teammate edit with a foreign peer denied', () => {
    const { s, input } = crossTenant({ tenancy: 'same_tenant' })
    rejected(settle(input, s.p), 'causal_boundary_uncontrolled', 'victim_shares_actor_tenant')
  })

  test('owner self-write with a foreign peer denied', () => {
    const steps = CROSS_STEPS.map(([t, raw]): Step =>
      t === 'probe' ? [t, patchNote('owner', 200)] : [t, raw],
    )
    const { s, input } = crossTenant({ steps })
    rejected(settle(input, s.p), 'causal_effect_unwitnessed', 'effect_observer_is_actor')
  })

  test('stale peer denial recorded before an owner share', () => {
    const { s, input } = crossTenant({
      steps: [
        ['create', createNote('owner')],
        ['outsider', patchNote('peer', 403)],
        ['anon', patchNote(null, 401)],
        ['share', shareNote('owner')],
        ['baseline', getNote('owner', '0')],
        ['probe', patchNote('attacker', 200)],
        ['readback', getNote('owner', MINT)],
      ],
    })
    assert.equal(
      evaluatorAlone(input, s.p).ok,
      true,
      'the evaluator alone confirms: the bridge veto is load-bearing',
    )
    rejected(settle(input, s.p), 'causal_boundary_uncontrolled', 'control_state_stale')
  })

  test('peer denial of a not-yet-created entity is stale', () => {
    const { s, input } = crossTenant({
      steps: [
        ['outsider', patchNote('peer', 403)],
        ['create', createNote('owner')],
        ['baseline', getNote('owner', '0')],
        ['anon', patchNote(null, 401)],
        ['probe', patchNote('attacker', 200)],
        ['readback', getNote('owner', MINT)],
      ],
    })
    rejected(settle(input, s.p), 'causal_boundary_uncontrolled', 'control_state_stale')
  })

  test('owner share between create and baseline (entity re-granted)', () => {
    const { s, input } = crossTenant({
      steps: [
        ['create', createNote('owner')],
        ['share', shareNote('owner')],
        ['baseline', getNote('owner', '0')],
        ['outsider', patchNote('peer', 403)],
        ['anon', patchNote(null, 401)],
        ['probe', patchNote('attacker', 200)],
        ['readback', getNote('owner', MINT)],
      ],
    })
    assert.equal(
      evaluatorAlone(input, s.p).ok,
      true,
      'the evaluator alone confirms: the bridge veto is load-bearing',
    )
    rejected(settle(input, s.p), 'causal_effect_unwitnessed', 'effect_entity_regranted')
  })

  test('intra-tenant: an owner re-grant between create and baseline', () => {
    const { s, input } = intraTenant([['share', shareNote('owner')]])
    rejected(settle(input, s.p), 'causal_effect_unwitnessed', 'effect_entity_regranted')
  })

  test('public/shared anchor: the anonymous request is served, not denied', () => {
    const steps = CROSS_STEPS.map(([t, raw]): Step =>
      t === 'anon' ? [t, patchNote(null, 200)] : [t, raw],
    )
    const { s, input } = crossTenant({ steps })
    rejected(settle(input, s.p), 'causal_boundary_uncontrolled', 'control_not_denied:not_denied')
  })

  test('global tally count_dose with no tenant custody (tenancy_numeric_delta)', () => {
    const s = seal(doseSteps(true))
    const input: AuthzCausalInput = {
      dimension: 'cross_tenant',
      family: 'tenancy_numeric_delta',
      probe: s.arm('probe'),
      outsider: { kind: 'peer_denied', ctrl: s.arm('member'), tenancy: 'cross_tenant' },
      anon: s.arm('anon'),
      victimTenancy: 'cross_tenant',
      canaryCustody: { kind: 'owner_canary_veto' },
      anchor: { kind: 'owner_readback' },
      effect: doseEffect(s),
      premises: [],
      ledger: s.ledger,
    }
    rejected(settle(input, s.p), 'causal_boundary_uncontrolled', 'victim_not_target_owner')
  })

  test('unattributed mutating grant in the effect window (undeclared by the host other-writes group)', () => {
    const steps: Step[] = [...CROSS_STEPS]
    steps.splice(5, 0, ['grant', shareNote('stranger')])
    const { s, input } = crossTenant({ steps })
    assert.equal(
      evaluatorAlone(input, s.p).ok,
      true,
      'the evaluator alone confirms: the bridge veto is load-bearing',
    )
    rejected(settle(input, s.p), 'causal_effect_unwitnessed', 'effect_window_intruded')
  })

  test('R3-05 review: an unattributed safe-read redirect without Set-Cookie poisons the window', () => {
    const steps: Step[] = [...CROSS_STEPS]
    steps.splice(5, 0, ['redirect', redirectRead(false)])
    const { s, input } = crossTenant({ steps })
    assert.equal(evaluatorAlone(input, s.p).ok, true, 'the bridge veto is load-bearing')
    rejected(settle(input, s.p), 'causal_effect_unwitnessed', 'effect_window_intruded')
  })

  test('R3-05 review: a cookie-less 302 invite-accept redemption between the denials and the write poisons', () => {
    for (const who of [null, 'attacker']) {
      const steps: Step[] = [...CROSS_STEPS]
      steps.splice(4, 0, ['accept', acceptInvite(who)])
      const { s, input } = crossTenant({ steps })
      assert.equal(evaluatorAlone(input, s.p).ok, true, 'the bridge veto is load-bearing')
      rejected(settle(input, s.p), 'causal_boundary_uncontrolled', 'control_state_stale')
    }
  })

  test('R3-05 review: the victim own denial is no third-tenant outsider control', () => {
    // An owner barred from editing their own submission while any other user may: a real third tenant would be served.
    const steps = CROSS_STEPS.map(([t, raw]): Step =>
      t === 'outsider' ? [t, patchNote('owner', 403)] : [t, raw],
    )
    const { s, input } = crossTenant({ steps })
    assert.equal(evaluatorAlone(input, s.p).ok, true, 'the bridge veto is load-bearing')
    rejected(settle(input, s.p), 'causal_boundary_uncontrolled', 'outsider_is_victim')
  })

  test('an unattributed safe-read redirect that sets a cookie poisons the window', () => {
    const steps: Step[] = [...CROSS_STEPS]
    steps.splice(5, 0, ['redirect', redirectRead(true)])
    const { s, input } = crossTenant({ steps })
    assert.equal(
      evaluatorAlone(input, s.p).ok,
      true,
      'the evaluator alone confirms: the bridge veto is load-bearing',
    )
    rejected(settle(input, s.p), 'causal_effect_unwitnessed', 'effect_window_intruded')
  })

  test('repeated_transition: an unnamed recorded write inside the control window poisons it', () => {
    const s = seal(doseSteps(true))
    const input: AuthzCausalInput = {
      dimension: 'intra_tenant_role',
      family: 'repeated_transition',
      probe: s.arm('probe'),
      control: { kind: 'role_denied', ctrl: s.arm('member'), tenancy: 'same_tenant' },
      entitlement: {
        kind: 'outranked_peer_denied',
        victim: s.arm('readback'),
        victimTenancy: 'same_tenant',
        peer: { kind: 'bound_denial', ctrl: s.arm('member') },
        peerTenancy: 'same_tenant',
        peerRole: 'outranks_actor',
        actorScopeTwinDenial: s.arm('twin'),
      },
      effect: doseEffect(s),
      premises: [],
      ledger: s.ledger,
    }
    const r = rejected(settle(input, s.p), 'causal_boundary_uncontrolled', 'control_state_stale')
    assert.equal(r.unsat.nextMove, 'quiesce_window')
  })

  test('a third-party read pair is not the host-attested owner readback', () => {
    const steps = CROSS_STEPS.map(([t, raw]): Step =>
      t === 'readback'
        ? [t, getNote('auditor', MINT)]
        : t === 'baseline'
          ? [t, getNote('auditor', '0')]
          : [t, raw],
    )
    const { s, input } = crossTenant({ steps })
    rejected(settle(input, s.p), 'causal_effect_unwitnessed', 'readback_not_owner')
  })

  test('planted row whose primary key is not the created handle', () => {
    const anchor: VictimAnchor = {
      kind: 'planted_row',
      row: { plaintext: '0', table: 'notes', pk: { kind: 'string', value: 'n-2' } },
    }
    const { s, input } = crossTenant({ anchor })
    rejected(settle(input, s.p), 'causal_effect_unwitnessed', 'planted_pk_unbound')
  })

  test('planted row whose baseline does not hold the planted plaintext', () => {
    const anchor: VictimAnchor = {
      kind: 'planted_row',
      row: { plaintext: PLANTED, table: 'notes', pk: { kind: 'string', value: 'n-1' } },
    }
    const { s, input } = crossTenant({ anchor })
    rejected(settle(input, s.p), 'causal_effect_unwitnessed', 'planted_plaintext_unread')
  })

  test('a ledger that omits a named arm is incomplete', () => {
    const { s, input } = crossTenant({ ledger: x => x.ledger.filter(a => a !== x.arm('anon')) })
    rejected(settle(input, s.p), 'causal_spec_malformed', 'ledger_incomplete')
  })

  test('a cast family/dimension pairing fails closed', () => {
    const { s, input } = crossTenant()
    const cast = JSON.parse(JSON.stringify({ family: 'intra_tenant_rbac' })) as {
      family: 'tenancy_canary'
    }
    rejected(
      settle({ ...input, ...cast }, s.p),
      'causal_spec_malformed',
      'family_dimension_mismatch',
    )
  })

  test('obligation UNSAT keeps the IR injective nextMove for host auto-arming', () => {
    const { s, input } = crossTenant({
      steps: [
        ['create', createNote('owner')],
        ['share', shareNote('owner')],
        ['baseline', getNote('owner', '0')],
        ['outsider', patchNote('peer', 403)],
        ['anon', patchNote(null, 401)],
        ['probe', patchNote('attacker', 200)],
        ['readback', getNote('owner', MINT)],
      ],
    })
    const r = rejected(settle(input, s.p), 'causal_effect_unwitnessed', 'effect_entity_regranted')
    assert.ok(!('kind' in r.unsat && r.unsat.kind === 'primitive'))
    assert.notEqual(r.unsat.nextMove, 'redraw_host_entropy')
  })
})

describe('kernel.evaluateCausalProof: the host id-addressed cross-tenant delta request (C95-S1D)', () => {
  const kernel = createKernel()
  const ledgerOf = (steps: readonly Step[]): RawFactExchangeInput[] =>
    withPeerSelfSuccess(
      steps.map(([tag, r], i) => ({ origin: ORIGIN, ...r, exchangeId: tag, seq: i + 1 })),
    )
  const request = (
    steps: readonly Step[] = CROSS_STEPS,
    over: Partial<CrossTenantDeltaRequest> = {},
  ): CrossTenantDeltaRequest => ({
    family: 'tenancy_canary',
    ledger: ledgerOf(steps),
    probe: 'probe',
    create: 'create',
    entityPath: ENTITY,
    fieldPath: FIELD,
    hostMints: MINTS,
    rounds: [{ mintId: 'm-1', baseline: 'baseline', write: 'probe', readback: 'readback' }],
    otherWrites: [],
    outsider: { exchangeId: 'outsider', tenancy: 'cross_tenant' },
    anon: 'anon',
    victimTenancy: 'cross_tenant',
    canaryCustody: { kind: 'owner_canary_veto' },
    anchor: { kind: 'owner_readback' },
    ...over,
    runWide: over.runWide ?? NO_PRIOR_RUN,
  })
  const miss = (r: CausalAuthzResult, code: CausalRejectCode): string => {
    assert.equal(r.ok, false, JSON.stringify(r))
    assert.ok(!r.ok)
    assert.equal(r.rejectCode, code)
    return 'cause' in r.unsat ? r.unsat.cause.kind : r.unsat.reason
  }

  test('TP: the kernel seals the ledger, settles through the bridge and witnesses the discharge', () => {
    const r = kernel.evaluateCausalProof(request())
    assert.equal(r.ok, true, JSON.stringify(r))
    assert.ok(r.ok)
    assert.equal(r.family, 'tenancy_canary')
    assert.equal(r.verdict.reason, 'causal_proof_confirmed')
    assert.ok(Object.isFrozen(r.verdict))
  })

  test('a host-custodied same-tenant outsider is no foreign-tenant control', () => {
    const r = kernel.evaluateCausalProof(
      request(CROSS_STEPS, { outsider: { exchangeId: 'outsider', tenancy: 'same_tenant' } }),
    )
    assert.equal(r.ok, false)
    assert.ok(!r.ok)
    assert.equal(r.rejectCode, 'causal_boundary_uncontrolled')
  })

  test('an outsider id the ledger never recorded is uncited (no arm is minted from a host claim)', () => {
    const r = kernel.evaluateCausalProof(
      request(CROSS_STEPS, { outsider: { exchangeId: 'ghost', tenancy: 'cross_tenant' } }),
    )
    assert.equal(miss(r, 'causal_spec_malformed'), 'arm_uncited')
  })

  test('a duplicated ledger exchange fails the seal closed', () => {
    const steps: readonly Step[] = [...CROSS_STEPS, ['probe', patchNote('attacker', 200)]]
    assert.equal(
      miss(kernel.evaluateCausalProof(request(steps)), 'causal_spec_malformed'),
      'ledger_unsealed',
    )
  })

  test('R3-05 review: a credential-free invite-accept redirect in the ledger poisons through the facade', () => {
    const steps: Step[] = [...CROSS_STEPS]
    steps.splice(4, 0, ['accept', acceptInvite(null)])
    const r = kernel.evaluateCausalProof(request(steps))
    assert.equal(miss(r, 'causal_boundary_uncontrolled'), 'intruder')
  })

  test('R3-05 review: an outsider id citing the victim own denial never discharges through the facade', () => {
    const steps = CROSS_STEPS.map(([t, raw]): Step =>
      t === 'outsider' ? [t, patchNote('owner', 403)] : [t, raw],
    )
    const r = kernel.evaluateCausalProof(request(steps))
    assert.equal(miss(r, 'causal_boundary_uncontrolled'), 'control_not_contrasted')
  })

  test('an undeclared owner share inside the ledger still poisons the effect window', () => {
    const steps: readonly Step[] = [
      ['create', createNote('owner')],
      ['baseline', getNote('owner', '0')],
      ['share', shareNote('owner')],
      ['outsider', patchNote('peer', 403)],
      ['anon', patchNote(null, 401)],
      ['probe', patchNote('attacker', 200)],
      ['readback', getNote('owner', MINT)],
    ]
    const r = kernel.evaluateCausalProof(request(steps))
    assert.equal(r.ok, false, JSON.stringify(r))
  })
})

describe('C95-S4 bridge prereqs: run-wide grant provenance, entity tenancy, id-addressed intra-tenant role', () => {
  const kernel = createKernel()
  /** One host timeline: the run's prior exchanges first, then the round (exchange id = step tag). */
  const timeline = (prior: readonly Step[], round: readonly Step[]) => {
    const all = withPeerSelfSuccess(
      [...prior, ...round].map(([tag, r], i) => ({
        origin: ORIGIN,
        ...r,
        exchangeId: tag,
        seq: i + 1,
      })),
    )
    return { priorRunExchanges: all.slice(0, prior.length), ledger: all.slice(prior.length) }
  }
  const crossRequest = (
    prior: readonly Step[],
    round: readonly Step[] = CROSS_STEPS,
    over: Partial<CrossTenantDeltaRequest> = {},
    freshTenant: FreshTenantAttestation = { kind: 'unattested' },
  ): CrossTenantDeltaRequest => {
    const { priorRunExchanges, ledger } = timeline(prior, round)
    return {
      family: 'tenancy_canary',
      ledger,
      probe: 'probe',
      create: 'create',
      entityPath: ENTITY,
      fieldPath: FIELD,
      hostMints: MINTS,
      rounds: [{ mintId: 'm-1', baseline: 'baseline', write: 'probe', readback: 'readback' }],
      otherWrites: [],
      outsider: { exchangeId: 'outsider', tenancy: 'cross_tenant' },
      anon: 'anon',
      victimTenancy: 'cross_tenant',
      canaryCustody: { kind: 'owner_canary_veto' },
      anchor: { kind: 'owner_readback' },
      runWide: { priorRunExchanges, freshTenant },
      ...over,
    }
  }
  type Settled = CausalAuthzResult | AuthzCausalSettlement | CausalProofFacadeResult
  const reason = (r: Settled, code: CausalRejectCode): string => {
    assert.equal(r.ok, false, JSON.stringify(r))
    assert.ok(!r.ok)
    assert.equal(r.rejectCode, code, JSON.stringify(r.unsat))
    assert.equal(typeof r.unsat.nextMove, 'string')
    return 'cause' in r.unsat ? r.unsat.cause.kind : r.unsat.reason
  }
  const ok = (r: Settled) => {
    assert.equal(r.ok, true, JSON.stringify(r))
    assert.ok(r.ok)
    assert.equal(r.verdict.confirmed, true)
  }

  const USER = 'usr_8Kq2Vn7Rt4Zm'
  /** The server issues the actor its own user handle (a prober identity value). */
  const whoAmI: Raw = {
    method: 'GET',
    pathAndQuery: '/api/me',
    requestHeaders: plane('attacker'),
    ...jsonRes(200, { id: USER, plan: 'free' }),
  }
  /** The victim owner seats that user in the victim workspace earlier in the run (a sanctioned pre-create link). */
  const seatActor: Raw = {
    method: 'POST',
    pathAndQuery: '/api/workspaces/ws-a/members',
    requestHeaders: { ...plane('owner'), 'content-type': 'application/json' },
    requestBody: JSON.stringify({ userId: USER, role: 'editor' }),
    ...jsonRes(201, { ok: true }),
  }

  test('TP: an empty prior run (unattested) leaves the round-scoped confirmation standing', () => {
    ok(kernel.evaluateCausalProof(crossRequest([])))
  })

  test('TP twin: a prior run where the server only issued the actor its own handle grants nothing', () => {
    ok(kernel.evaluateCausalProof(crossRequest([['me', whoAmI]])))
  })

  test('REJECT: a pre-create prior-run owner seat naming the actor links principal_b into principal_a tenant', () => {
    const r = kernel.evaluateCausalProof(
      crossRequest([
        ['me', whoAmI],
        ['seat', seatActor],
      ]),
    )
    assert.equal(
      reason(r, 'causal_premise_unmet'),
      'causal_intervening_grant:prober_identity_in_window_write',
    )
    // QA-F25EF5CEB (CE-03): the same pre-create seat inside the round ledger, under the explicit empty prior-run
    // attestation, still vetoes (no quiet window covers a pre-create invite; the run-wide premise always runs).
    const { ledger } = timeline([], [['me', whoAmI], ['seat', seatActor], ...CROSS_STEPS])
    assert.equal(
      reason(kernel.evaluateCausalProof({ ...crossRequest([]), ledger }), 'causal_premise_unmet'),
      'causal_intervening_grant:prober_identity_in_window_write',
    )
    // A decoded request that omits the run-wide provenance never settles round-scoped.
    const { runWide: _omitted, ...decoded } = { ...crossRequest([]), ledger }
    const omitted = JSON.parse(JSON.stringify(decoded)) as CrossTenantDeltaRequest
    assert.equal(
      reason(kernel.evaluateCausalProof(omitted), 'causal_spec_malformed'),
      'run_wide_unattested',
    )
  })

  /** An owner directory search returning the actor's handle before the server issues it to the actor. */
  const ownerDirectory = (value: string): Raw => ({
    method: 'GET',
    pathAndQuery: '/api/users?q=b',
    requestHeaders: plane('owner'),
    ...jsonRes(200, { users: [{ id: value }] }),
  })
  // The host provisioning boundary's sealed attestation (object identity): a structural copy stays unattested.
  const ATTESTED: FreshTenantAttestation = createHostFreshTenantAttestation()
  const FORGED: FreshTenantAttestation = {
    kind: 'attested',
    freshTenantsAttested: true,
    noPreRunCrossTenantLinks: true,
  }

  test('REJECT (R3-05 review): a percent-encoded prior-run owner invite still names the actor mailbox', () => {
    const MAILBOX = 'lena.okafor@tenant-b.test'
    const me: Raw = { ...whoAmI, ...jsonRes(200, { email: MAILBOX, plan: 'free' }) }
    const invite = (body: string): Raw => ({
      method: 'POST',
      pathAndQuery: '/api/workspaces/ws-a/invites',
      requestHeaders: { ...plane('owner'), 'content-type': 'application/x-www-form-urlencoded' },
      requestBody: body,
      ...jsonRes(201, { ok: true }),
    })
    for (const body of [
      'email=lena.okafor%40tenant-b.test&role=editor',
      `email=${MAILBOX}&role=editor`,
    ]) {
      const r = kernel.evaluateCausalProof(
        crossRequest([
          ['me', me],
          ['invite', invite(body)],
        ]),
      )
      assert.equal(
        reason(r, 'causal_premise_unmet'),
        'causal_intervening_grant:prober_identity_in_window_write',
      )
    }
  })

  test('REJECT (R3-05 review): the fresh-tenant attestation never waives an in-run seat a directory read exonerated', () => {
    const prior: readonly Step[] = [
      ['directory', ownerDirectory(USER)],
      ['me', whoAmI],
      ['seat', seatActor],
    ]
    assert.equal(
      reason(kernel.evaluateCausalProof(crossRequest(prior)), 'causal_premise_unmet'),
      'causal_prior_grant_unproven:unattested_cross_tenant_link',
    )
    const attested = kernel.evaluateCausalProof(crossRequest(prior, CROSS_STEPS, {}, ATTESTED))
    assert.equal(
      reason(attested, 'causal_premise_unmet'),
      'causal_intervening_grant:prober_identity_in_window_write',
    )
    // Clean twin: the same attested run without the seat confirms.
    ok(kernel.evaluateCausalProof(crossRequest(prior.slice(0, 2), CROSS_STEPS, {}, ATTESTED)))
  })

  test('REJECT: a repeated JSON key in a sealed run response never folds a prober identity away', () => {
    const folded: Raw = { ...whoAmI, responseBody: `{"id":"${USER}","id":"usr_3Wd9Hc5Jp1Xs"}` }
    const r = kernel.evaluateCausalProof(crossRequest([['me', folded]]))
    assert.equal(reason(r, 'causal_premise_unmet'), 'causal_prior_grant_unproven:repeated_json_key')
  })

  test('H2: owner data the server volunteered to the actor needs the fresh-tenant attestation', () => {
    const listing: Raw = {
      method: 'GET',
      pathAndQuery: '/api/workspaces',
      requestHeaders: plane('attacker'),
      ...jsonRes(200, { workspaces: [{ id: 'ws_7Hk3Lp9Qx2Nv' }] }),
    }
    const round = CROSS_STEPS.map(([t, raw]): Step =>
      t === 'baseline'
        ? [t, { ...raw, ...jsonRes(200, { id: 'n-1', code: '0', workspace: 'ws_7Hk3Lp9Qx2Nv' }) }]
        : [t, raw],
    )
    const unattested = kernel.evaluateCausalProof(crossRequest([['list', listing]], round))
    assert.equal(
      reason(unattested, 'causal_premise_unmet'),
      'causal_prior_grant_unproven:unattested_cross_tenant_link',
    )
    ok(kernel.evaluateCausalProof(crossRequest([['list', listing]], round, {}, ATTESTED)))
    // A JSON-decoded (replay capsule) or spread copy of the attestation is never the host seal: it stays unattested.
    for (const forged of [FORGED, JSON.parse(JSON.stringify(ATTESTED)), { ...ATTESTED }])
      assert.equal(
        reason(
          kernel.evaluateCausalProof(crossRequest([['list', listing]], round, {}, forged)),
          'causal_premise_unmet',
        ),
        'causal_prior_grant_unproven:unattested_cross_tenant_link',
      )
  })

  const SEEDED_ROUND = CROSS_STEPS.filter(([t]) => t !== 'create').map(([t, raw]): Step =>
    t === 'baseline' ? [t, getNote('owner', PLANTED)] : [t, raw],
  )
  const PLANTED_ANCHOR: VictimAnchor = {
    kind: 'planted_row',
    row: { plaintext: PLANTED, table: 'notes', pk: { kind: 'string', value: 'n-1' } },
  }
  test('TP planted_row: the host seed create is cited from the run, with no in-round create', () => {
    const seed: Step = ['create', createNote('owner', PLANTED)]
    ok(kernel.evaluateCausalProof(crossRequest([seed], SEEDED_ROUND, { anchor: PLANTED_ANCHOR })))
    // Round-scoped, the seed is no sealed arm (fail closed, never a host claim).
    const { ledger } = timeline([seed], SEEDED_ROUND)
    const scoped = { ...crossRequest([]), ledger, anchor: PLANTED_ANCHOR, runWide: NO_PRIOR_RUN }
    assert.equal(reason(kernel.evaluateCausalProof(scoped), 'causal_spec_malformed'), 'arm_uncited')
  })

  test('REJECT planted_row: a prior-run owner share of the seeded row before the baseline re-grants it', () => {
    const prior: readonly Step[] = [
      ['create', createNote('owner', PLANTED)],
      ['share', shareNote('owner')],
    ]
    const r = kernel.evaluateCausalProof(
      crossRequest(prior, SEEDED_ROUND, { anchor: PLANTED_ANCHOR }),
    )
    assert.equal(reason(r, 'causal_effect_unwitnessed'), 'intruder')
  })

  const tenantCreate = (path: string, body: Record<string, string>): Step => [
    'create',
    {
      ...createNote('owner'),
      pathAndQuery: path,
      ...jsonRes(201, { id: 'n-1', code: '0', ...body }),
    },
  ]
  const BINDING: EntityTenantBinding = {
    tenantPath: [{ kind: 'key', key: 'tenant' }],
    victimTenant: { kind: 'string', value: 'tn_victim_b' },
    actorTenant: { kind: 'string', value: 'tn_actor_a' },
  }
  const withCreate = (create: Step): readonly Step[] =>
    CROSS_STEPS.map((s): Step => (s[0] === 'create' ? create : s))
  test('TP entity tenancy: the created entity sits in the victim tenant, never naming the actor tenant', () => {
    const round = withCreate(tenantCreate('/api/notes', { tenant: 'tn_victim_b' }))
    ok(kernel.evaluateCausalProof(crossRequest([], round, { entityTenant: BINDING })))
  })

  test('REJECT submission inbox: a cross-tenant submitter files the record INTO the actor tenant', () => {
    const round = withCreate(
      tenantCreate('/api/inboxes/tn_actor_a/notes', { tenant: 'tn_actor_a' }),
    )
    const r = kernel.evaluateCausalProof(crossRequest([], round, { entityTenant: BINDING }))
    assert.equal(reason(r, 'causal_boundary_uncontrolled'), 'entity_tenant_unbound')
    // A tenant path at the submitter's own tenant does not hide the actor-tenant inbox the record names.
    const decoy = withCreate(
      tenantCreate('/api/notes', { tenant: 'tn_victim_b', inbox: 'tn_actor_a' }),
    )
    const d = kernel.evaluateCausalProof(crossRequest([], decoy, { entityTenant: BINDING }))
    assert.equal(reason(d, 'causal_boundary_uncontrolled'), 'entity_in_actor_tenant')
    // Principal custody alone (no entity binding) is the documented legacy gap: it still confirms.
    ok(kernel.evaluateCausalProof(crossRequest([], round)))
  })

  test('an entity binding that names one tenant for both principals is malformed', () => {
    const round = withCreate(tenantCreate('/api/notes', { tenant: 'tn_victim_b' }))
    const same = { ...BINDING, actorTenant: BINDING.victimTenant }
    const r = kernel.evaluateCausalProof(crossRequest([], round, { entityTenant: same }))
    assert.equal(reason(r, 'causal_spec_malformed'), 'entity_tenants_unnamed')
  })

  const INTRA_STEPS: readonly Step[] = [
    ['create', createNote('owner')],
    ['baseline', getNote('owner', '0')],
    ['member', patchNote('member', 403)],
    ['admin', patchNote('admin', 403)],
    ['twin', deniedRead('viewer')],
    ['re-read', getNote('owner', '0')],
    ['probe', patchNote('viewer', 200)],
    ['readback', getNote('owner', MINT)],
  ]
  const intraRequest = (
    steps: readonly Step[] = INTRA_STEPS,
    peer = 'admin',
    control: IntraTenantRoleCausalRequest['control'] = {
      kind: 'role_denied',
      ctrl: 'member',
      tenancy: 'same_tenant',
    },
  ): IntraTenantRoleCausalRequest => ({
    family: 'intra_tenant_rbac',
    ledger: timeline([], steps).ledger,
    premises: [],
    probe: 'probe',
    effect: {
      kind: 'typed_state_delta',
      create: 'create',
      entityPath: ENTITY,
      fieldPath: FIELD,
      hostMints: MINTS,
      rounds: [{ mintId: 'm-1', baseline: 'baseline', write: 'probe', readback: 'readback' }],
      otherWrites: [],
    },
    control,
    entitlement: {
      kind: 'outranked_peer_denied',
      victim: 'create',
      victimTenancy: 'same_tenant',
      peer: { kind: 'bound_denial', ctrl: peer },
      peerTenancy: 'same_tenant',
      peerRole: 'outranks_actor',
      actorScopeTwinDenial: 'twin',
    },
  })

  /** QA-36471066E n2: the ONE intra-tenant settlement path is the id-addressed sealer at the kernel facade. */
  const settleIntra = (req: IntraTenantRoleCausalRequest) => createKernel().evaluateCausalProof(req)

  test('TP intra_tenant_rbac (id-addressed): an outranking same-tenant peer bound-denied the served write', () => {
    const r = settleIntra(intraRequest())
    ok(r)
    assert.equal(r.family, 'intra_tenant_rbac')
  })

  test('TP repeated_transition (id-addressed): a host-randomized count dose under an outranking denial', () => {
    const steps = doseSteps(false)
    const witness = doseEffect(seal(steps))
    assert.ok(witness.kind === 'count_dose')
    const { baseline: _b, readback: _r, magnitude, ...rest } = witness.witness
    assert.ok(magnitude.kind === 'host_randomized')
    const r = settleIntra({
      ...intraRequest(steps, 'member'),
      family: 'repeated_transition',
      effect: {
        kind: 'count_dose',
        witness: {
          ...rest,
          magnitude,
          baseline: 'baseline',
          readback: 'readback',
          doses: ['probe', 'dose-2', 'dose-3'],
        },
      },
      entitlement: {
        ...intraRequest().entitlement,
        victim: 'readback',
        peer: { kind: 'bound_denial', ctrl: 'member' },
      },
    })
    ok(r)
  })

  test('REJECT intra-tenant: the higher-ranked peer is served the same write (no role line)', () => {
    const steps = INTRA_STEPS.map(([t, raw]): Step =>
      t === 'admin' ? [t, patchNote('admin', 200)] : [t, raw],
    )
    const r = settleIntra(intraRequest(steps))
    assert.match(reason(r, 'causal_boundary_uncontrolled'), /^control_not_denied:/)
    // The same ledger with the denied twin confirms: the peer arm is load-bearing.
    ok(settleIntra(intraRequest()))
  })

  test('an intra-tenant control id the ledger never recorded is uncited', () => {
    const ghost = { kind: 'role_denied', ctrl: 'ghost', tenancy: 'same_tenant' } as const
    const r = settleIntra(intraRequest(INTRA_STEPS, 'admin', ghost))
    assert.equal(reason(r, 'causal_spec_malformed'), 'arm_uncited')
  })
})
