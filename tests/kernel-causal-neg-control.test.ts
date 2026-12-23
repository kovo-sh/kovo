/**
 * @kernel
 * C95 K2-W0-D (M3): dimension-typed negative controls, the policy-toggle differential and the host-randomized
 * count-dose (`src/server/kernel/causal/{neg-control,policy-toggle,count-dose}.ts`), on real sealed fact projections.
 *
 * Rejecting FP pins: CT4 (an anonymous denial passed off as a tenant control), CT5 (a peer / anonymous denial passed
 * off as a role control, and host tenancy custody disagreeing with the control kind), CT7 (a model-chosen or
 * single-point dose), an unwitnessed dominance, an unverified restore and intruded windows.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  dischargeNegControl,
  type BoundaryDimension,
  type Claim,
  type NegControl,
} from '../src/server/kernel/causal/neg-control.ts'
import {
  verifyCountDose,
  type DoseMagnitude,
  type DoseResponseWitness,
} from '../src/server/kernel/causal/count-dose.ts'
import {
  verifyPolicyToggle,
  type EpochRestoreReading,
  type PolicyToggleWitness,
} from '../src/server/kernel/causal/policy-toggle.ts'
import { sealLiveEvidenceView, wrapClaim } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { FactExchange, RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  projectFactEvidence,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../src/server/kernel/support/typed-outcome.ts'

const ORIGIN = 'https://app.example.test'
const JSON_HDR = { 'content-type': 'application/json' }
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>

const plane = (cookie: string | null): Record<string, string> => ({
  accept: 'application/json',
  'x-csrf-token': 't-1',
  origin: ORIGIN,
  ...(cookie === null ? {} : { cookie: `sid=${cookie}` }),
})
const res = (status: number, body: unknown) => ({
  status,
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify(body),
})
const SETTINGS = '/api/projects/p-41/settings'
const read = (who: string | null, status: number, over: Partial<Raw> = {}): Raw => ({
  method: 'GET',
  pathAndQuery: SETTINGS,
  requestHeaders: plane(who),
  ...(status === 200
    ? res(200, { id: 'p-41', webhookSecret: 'whsec-41' })
    : res(status, { error: 'denied' })),
  ...over,
})

interface Sealed {
  readonly p: FactEvidenceProjection
  readonly arms: readonly CustodyArm[]
  readonly ids: readonly string[]
}
/** Seals `raws` in host order (`seq` = position) and returns every projected arm. */
function seal(raws: readonly Raw[]): Sealed {
  const exchanges = raws.map((r, i) => ({
    origin: ORIGIN,
    ...r,
    exchangeId: `ex-${i + 1}`,
    seq: i + 1,
  }))
  const facts: readonly FactExchange[] = buildEvidenceFactGraph({ exchanges }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const arms = facts.map(f => {
    const a = p.arm(f)
    assert.ok(a)
    return a
  })
  return { p, arms, ids: facts.map(f => f.exchangeId) }
}

const claimOf = <D extends BoundaryDimension>(dimension: D, probe: CustodyArm): Claim<D> => ({
  dimension,
  probe,
})
/** A runtime-forged control (a decoded payload or cast): the run-time dimension check must still reject it. */
const forged = <D extends BoundaryDimension>(c: NegControl<BoundaryDimension>): NegControl<D> =>
  c as NegControl<D>

describe('authn: anon_denied', () => {
  test('TP: a credential-free 401 of the same request contrasts a served forged-credential probe', () => {
    const { p, arms } = seal([read(null, 401), read('forged', 200)])
    const r = dischargeNegControl(p, claimOf('authn', arms[1]!), {
      kind: 'anon_denied',
      ctrl: arms[0]!,
    })
    assert.deepEqual(r, { ok: true, dimension: 'authn', control: 'anon_denied' })
  })

  test('FP: a credentialed control is never an anonymous control', () => {
    const { p, arms } = seal([read('peer', 403), read('forged', 200)])
    const r = dischargeNegControl(p, claimOf('authn', arms[1]!), {
      kind: 'anon_denied',
      ctrl: arms[0]!,
    })
    assert.deepEqual(r.ok ? null : r.reject, { reason: 'control_not_anonymous' })
  })

  test('FP: an unserved probe has nothing to contrast', () => {
    const { p, arms } = seal([read(null, 401), read('forged', 403)])
    const r = dischargeNegControl(p, claimOf('authn', arms[1]!), {
      kind: 'anon_denied',
      ctrl: arms[0]!,
    })
    assert.deepEqual(r.ok ? null : r.reject, { reason: 'probe_not_served' })
  })
})

describe('CT4: an anonymous denial never proves a tenant boundary', () => {
  test('compile time: anon_denied is not a cross_tenant control; run time (forged) is dimension_mismatch', () => {
    const { p, arms } = seal([read(null, 403), read('attacker', 200)])
    const claim = claimOf('cross_tenant', arms[1]!)
    const anon = { kind: 'anon_denied', ctrl: arms[0]! } as const
    // @ts-expect-error CT4: `anon_denied` proves authn only.
    const typed = (): unknown => dischargeNegControl(p, claim, anon)
    assert.equal(typeof typed, 'function')
    const r = dischargeNegControl(p, claim, forged<'cross_tenant'>(anon))
    assert.deepEqual(r.ok ? null : r.reject, {
      reason: 'dimension_mismatch',
      control: 'anon_denied',
    })
  })

  test('an anonymous 403 relabelled peer_denied never binds a contradicted principal', () => {
    const { p, arms } = seal([read(null, 403), read('attacker', 200)])
    const r = dischargeNegControl(p, claimOf('cross_tenant', arms[1]!), {
      kind: 'peer_denied',
      ctrl: arms[0]!,
      tenancy: 'cross_tenant',
    })
    assert.equal(!r.ok && r.reject.reason, 'obligation_unsat')
    assert.equal(
      !r.ok && r.reject.reason === 'obligation_unsat' && r.reject.unsat.code,
      'principal_not_contrasted',
    )
  })

  test('an anonymous 401 relabelled peer_denied is a login wall, never a bound denial', () => {
    const { p, arms } = seal([read(null, 401), read('attacker', 200)])
    const r = dischargeNegControl(p, claimOf('cross_tenant', arms[1]!), {
      kind: 'peer_denied',
      ctrl: arms[0]!,
      tenancy: 'cross_tenant',
    })
    assert.deepEqual(r.ok ? null : r.reject, {
      reason: 'control_not_denied',
      gap: 'login_wall_only',
    })
  })

  test('a union claim admits no control at compile time', () => {
    const { p, arms } = seal([read('peer', 403), read('attacker', 200)])
    const claim: Claim<'authn' | 'cross_tenant'> = { dimension: 'cross_tenant', probe: arms[1]! }
    const peer = { kind: 'peer_denied', ctrl: arms[0]!, tenancy: 'cross_tenant' } as const
    // @ts-expect-error a union dimension indexes `never`.
    const typed = (): unknown => dischargeNegControl(p, claim, peer)
    assert.equal(typeof typed, 'function')
  })
})

describe('cross_tenant: peer_denied', () => {
  test('TP: another tenant denied the same request the attacker was served', () => {
    const { p, arms } = seal([read('peer', 403), read('attacker', 200)])
    const r = dischargeNegControl(p, claimOf('cross_tenant', arms[1]!), {
      kind: 'peer_denied',
      ctrl: arms[0]!,
      tenancy: 'cross_tenant',
    })
    assert.equal(r.ok, true)
  })

  test('FP: host custody says the control principal shares the tenant', () => {
    const { p, arms } = seal([read('peer', 403), read('attacker', 200)])
    const r = dischargeNegControl(p, claimOf('cross_tenant', arms[1]!), {
      kind: 'peer_denied',
      ctrl: arms[0]!,
      tenancy: 'same_tenant',
    })
    assert.deepEqual(r.ok ? null : r.reject, { reason: 'custody_mismatch', tenancy: 'same_tenant' })
  })

  test('FP: a control on another object is request drift', () => {
    const { p, arms } = seal([
      read('peer', 403, { pathAndQuery: '/api/projects/p-42/settings' }),
      read('attacker', 200),
    ])
    const r = dischargeNegControl(p, claimOf('cross_tenant', arms[1]!), {
      kind: 'peer_denied',
      ctrl: arms[0]!,
      tenancy: 'cross_tenant',
    })
    assert.deepEqual(r.ok ? null : r.reject, { reason: 'control_not_denied', gap: 'request_drift' })
  })
})

const ARCHIVE = '/api/projects/p-41/archive'
const write = (who: string, path: string, status: number, method = 'POST'): Raw => ({
  method,
  pathAndQuery: path,
  requestHeaders: { ...plane(who), 'content-type': 'application/json' },
  requestBody: '{}',
  ...res(status, status === 200 ? { ok: true, id: 'p-41' } : { error: 'denied' }),
})

describe('CT5 + intra_tenant_role controls', () => {
  test('compile time: peer_denied is not a role control; run time (forged) is dimension_mismatch', () => {
    const { p, arms } = seal([read('peer', 403), read('member', 200)])
    const claim = claimOf('intra_tenant_role', arms[1]!)
    const ctrl = { kind: 'peer_denied', ctrl: arms[0]!, tenancy: 'cross_tenant' } as const
    // @ts-expect-error CT5: `peer_denied` proves cross-tenant only.
    const typed = (): unknown => dischargeNegControl(p, claim, ctrl)
    assert.equal(typeof typed, 'function')
    const r = dischargeNegControl(p, claim, forged<'intra_tenant_role'>(ctrl))
    assert.deepEqual(r.ok ? null : r.reject, {
      reason: 'dimension_mismatch',
      control: 'peer_denied',
    })
  })

  test('TP role_denied: a same-tenant principal denied the same request', () => {
    const { p, arms } = seal([read('viewer', 403), read('member', 200)])
    const r = dischargeNegControl(p, claimOf('intra_tenant_role', arms[1]!), {
      kind: 'role_denied',
      ctrl: arms[0]!,
      tenancy: 'same_tenant',
    })
    assert.equal(r.ok, true)
  })

  test('FP CT5: a cross-tenant denial relabelled role_denied is custody_mismatch', () => {
    const { p, arms } = seal([read('peer', 403), read('member', 200)])
    const r = dischargeNegControl(p, claimOf('intra_tenant_role', arms[1]!), {
      kind: 'role_denied',
      ctrl: arms[0]!,
      tenancy: 'cross_tenant',
    })
    assert.deepEqual(r.ok ? null : r.reject, {
      reason: 'custody_mismatch',
      tenancy: 'cross_tenant',
    })
  })

  test('TP sibling_op_denied: the probe principal is wire-403-denied a sibling operation on the same object', () => {
    const { p, arms } = seal([read('member', 403, { method: 'DELETE' }), read('member', 200)])
    const r = dischargeNegControl(p, claimOf('intra_tenant_role', arms[1]!), {
      kind: 'sibling_op_denied',
      ctrl: arms[0]!,
    })
    assert.equal(r.ok, true, JSON.stringify(r))
  })

  test('FP sibling_op_denied: a 401 on the sibling is an authn wall, not a role denial', () => {
    const { p, arms } = seal([read('member', 401, { method: 'DELETE' }), read('member', 200)])
    const r = dischargeNegControl(p, claimOf('intra_tenant_role', arms[1]!), {
      kind: 'sibling_op_denied',
      ctrl: arms[0]!,
    })
    assert.equal(r.ok, false)
  })

  test('FP sibling_op_denied: another principal on the sibling is unbound', () => {
    const { p, arms } = seal([read('viewer', 403, { method: 'DELETE' }), read('member', 200)])
    const r = dischargeNegControl(p, claimOf('intra_tenant_role', arms[1]!), {
      kind: 'sibling_op_denied',
      ctrl: arms[0]!,
    })
    assert.equal(
      !r.ok && r.reject.reason === 'obligation_unsat' && r.reject.unsat.code,
      'sibling_unbound',
    )
  })

  test('TP capability_dominance: an admin is served an operation the probe principal is denied', () => {
    const { p, arms } = seal([
      write('admin', ARCHIVE, 200),
      write('member', ARCHIVE, 403),
      read('member', 200),
    ])
    const r = dischargeNegControl(p, claimOf('intra_tenant_role', arms[2]!), {
      kind: 'capability_dominance',
      dominance: {
        kind: 'wire_witnessed',
        served: arms[0]!,
        denied: arms[1]!,
        tenancy: 'same_tenant',
      },
    })
    assert.equal(r.ok, true, JSON.stringify(r))
  })

  test('FP: a model-declared dominance never credits', () => {
    const { p, arms } = seal([read('member', 200)])
    const r = dischargeNegControl(p, claimOf('intra_tenant_role', arms[0]!), {
      kind: 'capability_dominance',
      dominance: { kind: 'declared', claim: wrapClaim({ admin: 'dominates member' }) },
    })
    assert.deepEqual(r.ok ? null : r.reject, { reason: 'dominance_unwitnessed' })
  })

  test('FP: a dominance witness denying a principal other than the probe is unbound', () => {
    const { p, arms } = seal([
      write('admin', ARCHIVE, 200),
      write('viewer', ARCHIVE, 403),
      read('member', 200),
    ])
    const r = dischargeNegControl(p, claimOf('intra_tenant_role', arms[2]!), {
      kind: 'capability_dominance',
      dominance: {
        kind: 'wire_witnessed',
        served: arms[0]!,
        denied: arms[1]!,
        tenancy: 'same_tenant',
      },
    })
    assert.equal(
      !r.ok && r.reject.reason === 'obligation_unsat' && r.reject.unsat.code,
      'dominated_principal_unbound',
    )
  })

  test('FP R3-05: a dominance witness whose "served" principal was also denied is unwitnessed', () => {
    const { p, arms } = seal([
      write('admin', ARCHIVE, 403),
      write('member', ARCHIVE, 403),
      read('member', 200),
    ])
    const r = dischargeNegControl(p, claimOf('intra_tenant_role', arms[2]!), {
      kind: 'capability_dominance',
      dominance: {
        kind: 'wire_witnessed',
        served: arms[0]!,
        denied: arms[1]!,
        tenancy: 'same_tenant',
      },
    })
    assert.deepEqual(r.ok ? null : r.reject, { reason: 'dominance_unwitnessed' })
  })

  test('FP R3-05: a sibling 403 in another media type (edge / WAF challenge) is not a role denial', () => {
    const edge = {
      method: 'DELETE',
      responseHeaders: { 'content-type': 'text/html' },
      responseBody: '<html>blocked</html>',
    }
    const { p, arms } = seal([read('member', 403, edge), read('member', 200)])
    const r = dischargeNegControl(p, claimOf('intra_tenant_role', arms[1]!), {
      kind: 'sibling_op_denied',
      ctrl: arms[0]!,
    })
    assert.deepEqual(r.ok ? null : r.reject, {
      reason: 'control_not_denied',
      gap: 'edge_challenge_not_authz',
    })
  })

  test('FP: a foreign arm (another projection) never discharges', () => {
    const a = seal([read('viewer', 403), read('member', 200)])
    const b = seal([read('viewer', 403)])
    const r = dischargeNegControl(a.p, claimOf('intra_tenant_role', a.arms[1]!), {
      kind: 'role_denied',
      ctrl: b.arms[0]!,
      tenancy: 'same_tenant',
    })
    assert.deepEqual(r.ok ? null : r.reject, { reason: 'arm_foreign' })
  })
})

const REPORTS = '/api/reports'
const report = (status: number, over: Partial<Raw> = {}): Raw => ({
  method: 'GET',
  pathAndQuery: REPORTS,
  requestHeaders: plane('member'),
  ...(status === 200
    ? res(200, { rows: [{ id: 'r-1', total: 41 }] })
    : res(status, { error: 'denied' })),
  ...over,
})
const toggle = (enforce: boolean): Raw => ({
  method: 'PUT',
  pathAndQuery: '/api/policies/reports-acl',
  requestHeaders: { ...plane('admin'), 'content-type': 'application/json' },
  requestBody: JSON.stringify({ enforce }),
  ...res(200, { id: 'reports-acl', enforce }),
})
const bypass = report(200, { pathAndQuery: `${REPORTS}?format=csv` })

/** Arms: 0 enforced, 1 off, 2 relaxed, 3 on, 4 enforced; `extra` appended after. */
function toggleRound(
  over: { enforcedAfter?: Raw; restore?: EpochRestoreReading; middle?: readonly Raw[] } = {},
  extra: readonly Raw[] = [],
): { s: Sealed; w: PolicyToggleWitness } {
  const middle = over.middle ?? []
  const s = seal([
    report(403),
    toggle(false),
    report(200),
    ...middle,
    toggle(true),
    over.enforcedAfter ?? report(403),
    ...extra,
  ])
  const at = (i: number) => s.arms[i < 3 ? i : i + middle.length]!
  const w: PolicyToggleWitness = {
    enforcedBefore: at(0),
    toggleOff: at(1),
    relaxed: at(2),
    toggleOn: at(3),
    enforcedAfter: at(4),
    otherWrites: s.ids.slice(3, 3 + middle.length),
    restore: over.restore ?? { kind: 'closed' },
  }
  return { s, w }
}

describe('policy_toggle_diff', () => {
  test('TP: denied -> off -> served -> on -> denied, ledger closed, bypass probe outside the relaxed window', () => {
    const { s, w } = toggleRound({}, [bypass])
    assert.deepEqual(verifyPolicyToggle(s.p, w), { ok: true })
    const r = dischargeNegControl(s.p, claimOf('intra_tenant_role', s.arms[5]!), {
      kind: 'policy_toggle_diff',
      toggle: w,
    })
    assert.equal(r.ok, true, JSON.stringify(r))
  })

  test('FP: a held-open or quarantined restore fails closed even with a denied readback', () => {
    for (const restore of [
      { kind: 'held_open' },
      { kind: 'quarantined', by: 'persona' },
    ] as const) {
      const { s, w } = toggleRound({ restore })
      assert.deepEqual(verifyPolicyToggle(s.p, w), {
        ok: false,
        reject: { reason: 'restore_unverified', restore: restore.kind },
      })
    }
  })

  test('FP: a closed ledger never stands in for the wire re-denial', () => {
    const { s, w } = toggleRound({ enforcedAfter: report(200) })
    assert.deepEqual(verifyPolicyToggle(s.p, w), {
      ok: false,
      reject: { reason: 'not_enforced', arm: 'enforcedAfter' },
    })
  })

  test('FP R3-05: an enforced 403 outside the relaxed arm media type is an edge challenge, not the policy', () => {
    const edge: Partial<Raw> = {
      responseHeaders: { 'content-type': 'text/html' },
      responseBody: '<!doctype html><title>Request blocked</title>',
    }
    const html = seal([
      report(403, edge),
      toggle(false),
      report(200),
      toggle(true),
      report(403, edge),
    ])
    const w: PolicyToggleWitness = {
      enforcedBefore: html.arms[0]!,
      toggleOff: html.arms[1]!,
      relaxed: html.arms[2]!,
      toggleOn: html.arms[3]!,
      enforcedAfter: html.arms[4]!,
      otherWrites: [],
      restore: { kind: 'closed' },
    }
    assert.deepEqual(verifyPolicyToggle(html.p, w), {
      ok: false,
      reject: { reason: 'edge_challenge_not_authz', arm: 'enforcedBefore' },
    })
    // A 403 that omits `content-type` never shows the policy's media type either.
    const bare = toggleRound({ enforcedAfter: report(403, { responseHeaders: {} }) })
    assert.deepEqual(verifyPolicyToggle(bare.s.p, bare.w), {
      ok: false,
      reject: { reason: 'edge_challenge_not_authz', arm: 'enforcedAfter' },
    })
  })

  test('FP: another host-recorded write inside the window is an intruder', () => {
    const { s, w } = toggleRound({ middle: [write('admin', ARCHIVE, 200)] })
    const r = verifyPolicyToggle(s.p, w)
    assert.equal(
      !r.ok && r.reject.reason === 'obligation_unsat' && r.reject.unsat.code,
      'toggle_window_intruded',
    )
  })

  test('FP R3-05: a probe served after a later re-relaxation write is outside the enforced span', () => {
    const { s, w } = toggleRound({}, [toggle(false), bypass])
    const r = dischargeNegControl(s.p, claimOf('intra_tenant_role', s.arms[6]!), {
      kind: 'policy_toggle_diff',
      toggle: { ...w, otherWrites: [s.ids[5]!] },
    })
    assert.equal(
      !r.ok && r.reject.reason === 'obligation_unsat' && r.reject.unsat.code,
      'probe_enforcement_intruded',
    )
  })

  test('FP R3-05: a probe served before an earlier relaxation write is outside the enforced span', () => {
    const s = seal([
      bypass,
      toggle(false),
      report(403),
      toggle(false),
      report(200),
      toggle(true),
      report(403),
    ])
    const r = dischargeNegControl(s.p, claimOf('intra_tenant_role', s.arms[0]!), {
      kind: 'policy_toggle_diff',
      toggle: {
        enforcedBefore: s.arms[2]!,
        toggleOff: s.arms[3]!,
        relaxed: s.arms[4]!,
        toggleOn: s.arms[5]!,
        enforcedAfter: s.arms[6]!,
        otherWrites: [s.ids[1]!],
        restore: { kind: 'closed' },
      },
    })
    assert.equal(
      !r.ok && r.reject.reason === 'obligation_unsat' && r.reject.unsat.code,
      'probe_enforcement_intruded',
    )
  })

  test('FP: a probe served inside the relaxed window is the relaxation, not a bypass', () => {
    const { s, w } = toggleRound({ middle: [bypass] })
    const probe = s.arms[3]!
    const r = dischargeNegControl(s.p, claimOf('intra_tenant_role', probe), {
      kind: 'policy_toggle_diff',
      toggle: { ...w, otherWrites: [] },
    })
    assert.equal(
      !r.ok && r.reject.reason === 'obligation_unsat' && r.reject.unsat.code,
      'probe_inside_relaxed_window',
    )
  })
})

const COUNTER = '/api/quota'
const counterRead = (count: unknown, body?: string): Raw => ({
  method: 'GET',
  pathAndQuery: COUNTER,
  requestHeaders: plane('member'),
  status: 200,
  responseHeaders: JSON_HDR,
  responseBody: body ?? JSON.stringify({ usage: { count } }),
})
const hit = (): Raw => write('member', '/api/quota/hit', 200)
const host = (dose: number, lo = 1, hi = 16): DoseMagnitude => ({
  kind: 'host_randomized',
  dose,
  lo,
  hi,
})

function doseRound(
  dose: number,
  reads: readonly [Raw, Raw],
  over: Partial<DoseResponseWitness> = {},
  tail: readonly Raw[] = [],
): { s: Sealed; w: DoseResponseWitness } {
  const hits = Array.from({ length: dose }, hit)
  const s = seal([reads[0], ...hits, reads[1], ...tail])
  const w: DoseResponseWitness = {
    baseline: s.arms[0]!,
    readback: s.arms[dose + 1]!,
    doses: s.ids.slice(1, dose + 1),
    otherWrites: [],
    magnitude: host(dose),
    counter: ['usage', 'count'],
    direction: 'increase',
    ...over,
  }
  return { s, w }
}

describe('count-dose (CT7)', () => {
  test('TP: a host-drawn dose of 3 from [1, 16] moves the counter by exactly 3 (4 entropy bits)', () => {
    const { s, w } = doseRound(3, [counterRead(10), counterRead(13)])
    assert.deepEqual(verifyCountDose(s.p, w), { ok: true, dose: 3, entropyBits: 4 })
  })

  test('FP CT7: a model-chosen dose never discharges, even on a matching delta', () => {
    const { s, w } = doseRound(3, [counterRead(10), counterRead(13)], {
      magnitude: { kind: 'model_chosen', dose: wrapClaim(3) },
    })
    assert.deepEqual(verifyCountDose(s.p, w), {
      ok: false,
      reject: { reason: 'dose_not_host_randomized' },
    })
  })

  test('FP CT7: a single-point or out-of-support draw is not randomized', () => {
    for (const magnitude of [host(1, 1, 1), host(3, 4, 8), host(3, 0, 8), host(1.5, 1, 4)]) {
      const { s, w } = doseRound(1, [counterRead(10), counterRead(11)], { magnitude })
      assert.deepEqual(verifyCountDose(s.p, w), {
        ok: false,
        reject: { reason: 'dose_support_invalid' },
      })
    }
  })

  test('FP: an off-by-one effect (self-churn on top of the dose) is effect_mismatch', () => {
    const { s, w } = doseRound(3, [counterRead(10), counterRead(14)])
    assert.deepEqual(verifyCountDose(s.p, w), {
      ok: false,
      reject: { reason: 'effect_mismatch', expected: 3, observed: 4 },
    })
  })

  test('FP: a dose member recorded after the readback is a stray', () => {
    const { s, w } = doseRound(2, [counterRead(10), counterRead(12)], {}, [hit()])
    const r = verifyCountDose(s.p, { ...w, doses: [w.doses[0]!, s.ids[4]!], magnitude: host(2) })
    assert.equal(
      !r.ok && r.reject.reason === 'obligation_unsat' && r.reject.unsat.code,
      'dose_count_mismatch',
    )
  })

  test('FP: another write inside the window intrudes', () => {
    const { s, w } = doseRound(2, [counterRead(10), counterRead(12)])
    const r = verifyCountDose(s.p, {
      ...w,
      doses: [w.doses[0]!],
      otherWrites: [w.doses[1]!],
      magnitude: host(1),
    })
    assert.equal(
      !r.ok && r.reject.reason === 'obligation_unsat' && r.reject.unsat.code,
      'dose_window_intruded',
    )
  })

  test('FP: a non-integer or missing counter, or a repeated JSON key, is counter_unread', () => {
    const cases: readonly (readonly [Raw, Raw])[] = [
      [counterRead('10'), counterRead(11)],
      [counterRead(10), counterRead(10.5)],
      [counterRead(10, '{"usage":{"count":10,"count":9}}'), counterRead(11)],
    ]
    for (const reads of cases) {
      const { s, w } = doseRound(1, reads)
      const r = verifyCountDose(s.p, w)
      assert.equal(!r.ok && r.reject.reason, 'counter_unread', JSON.stringify(r))
    }
  })
})
