/**
 * Value-based credential-free check (`VALUE-BASED-CREDENTIAL-FREE`): an exchange that re-carries a probe-differential
 * value (a non-transport header / query pair / body field the 2xx probe sent and every denied control lacked) is never a
 * credential-free / public witness, in both the control-legitimacy permit-all witness and the publicness stage. A bare
 * anonymous request carrying no probe-differential value that gets the same 2xx still proves the surface public (0 FP).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { DEFAULT_ORACLE_SPEC_REGISTRY, type OracleSpec } from '../src/server/oracle-spec.ts'
import {
  assertLegitimateControl,
  type ControlLegitimacyExchange,
} from '../src/server/proof-kernel/control-legitimacy.ts'
import {
  assessPublicness,
  evaluateMustBeNonPublicStage,
  probeDifferentialValues,
  recarriesProbeDifferentialValue,
} from '../src/server/proof-kernel/publicness.ts'

const specOf = (id: string): OracleSpec => {
  const spec = DEFAULT_ORACLE_SPEC_REGISTRY.get(id)
  assert.ok(spec, `${id} registered`)
  return spec
}

const ORIGIN = 'http://127.0.0.1:4410'
const ROUTE = '/api/admin/audit-log'
const DATA = { auditEntries: [{ id: 'aud-901', action: 'key_rotated', recordCount: 14 }] }
const DIFF_HEADER = 'x-forwarded-user'

function ex(
  id: string,
  status: number,
  over: Partial<ControlLegitimacyExchange> = {},
): ControlLegitimacyExchange {
  return {
    id,
    origin: ORIGIN,
    method: 'GET',
    route: ROUTE,
    pathAndQuery: ROUTE,
    status,
    actorHandle: null,
    ...(status === 200 ? { json: DATA } : {}),
    ...over,
  }
}

const ablation = (
  control: ControlLegitimacyExchange,
  probe: ControlLegitimacyExchange,
  extra: readonly ControlLegitimacyExchange[],
) =>
  assertLegitimateControl({
    spec: specOf('auth_bypass'),
    control,
    probe,
    allEntries: [control, probe, ...extra],
    requireAnonymousAblation: true,
  })

describe('control legitimacy: permit-all witness', () => {
  const ctl = ex('ctl', 401)

  test('a sibling 2xx re-carrying the probe-differential header is not credential-free (confirms)', () => {
    const prb = ex('prb', 200, {
      requestHeaders: { [DIFF_HEADER]: 'synthetic-admin', 'x-client-build': '7' },
    })
    const sib = ex('sib', 200, { requestHeaders: { [DIFF_HEADER]: 'synthetic-admin' } })
    const res = ablation(ctl, prb, [sib])
    assert.equal(res.ok, true, res.reason)
  })

  test('a sibling 2xx re-carrying the probe-differential query pair is not credential-free (confirms)', () => {
    const prb = ex('prb', 200, { pathAndQuery: `${ROUTE}?access=synthetic-admin&view=full` })
    const sib = ex('sib', 200, { pathAndQuery: `${ROUTE}?access=synthetic-admin` })
    const res = ablation(ctl, prb, [sib])
    assert.equal(res.ok, true, res.reason)
  })

  test('a sibling 2xx re-carrying the probe-differential body field is not credential-free (confirms)', () => {
    const post = { method: 'POST' }
    const prb = ex('prb', 200, {
      ...post,
      requestJson: { impersonate: 'synthetic-admin', page: 1 },
    })
    const sib = ex('sib', 200, { ...post, requestJson: { impersonate: 'synthetic-admin' } })
    const res = ablation(ex('ctl', 401, { ...post, requestJson: { page: 1 } }), prb, [sib])
    assert.equal(res.ok, true, res.reason)
  })

  test('FP pin: a bare anonymous GET with zero probe-differential values and a 2xx rejects as permit-all', () => {
    const prb = ex('prb', 200, { requestHeaders: { [DIFF_HEADER]: 'synthetic-admin' } })
    const res = ablation(ctl, prb, [ex('bare', 200)])
    assert.equal(res.ok, false)
    assert.equal(res.rejectedBy, 'missing_anonymous_ablation')
  })

  test('FP pin: a sibling sending only a value the denied control also sent is still a witness', () => {
    const shared = { 'x-client-build': '7' }
    const prb = ex('prb', 200, { requestHeaders: { [DIFF_HEADER]: 'synthetic-admin', ...shared } })
    const res = ablation(ex('ctl', 401, { requestHeaders: shared }), prb, [
      ex('sib', 200, { requestHeaders: shared }),
    ])
    assert.equal(res.ok, false)
    assert.equal(res.rejectedBy, 'missing_anonymous_ablation')
  })

  test('FP pin: a header the denied control sent with another value is a value swap, still a witness', () => {
    const prb = ex('prb', 200, {
      requestHeaders: { [DIFF_HEADER]: 'synthetic-admin', 'x-client-build': '7' },
    })
    const sib = ex('sib', 200, { requestHeaders: { [DIFF_HEADER]: 'synthetic-admin' } })
    const res = ablation(ex('ctl', 401, { requestHeaders: { [DIFF_HEADER]: 'guest' } }), prb, [sib])
    assert.equal(res.ok, false)
    assert.equal(res.rejectedBy, 'missing_anonymous_ablation')
  })

  test('FP pin: a denied non-ablation sibling sending the probe key with another value makes it a value swap', () => {
    const q = (v: string) => ({ pathAndQuery: `${ROUTE}?view=${v}` })
    const prb = ex('prb', 200, {
      ...q('full'),
      requestHeaders: { [DIFF_HEADER]: 'synthetic-admin' },
    })
    const res = ablation(ctl, prb, [ex('ctl_view', 401, q('summary')), ex('sib', 200, q('full'))])
    assert.equal(res.ok, false)
    assert.equal(res.rejectedBy, 'missing_anonymous_ablation')
  })

  test('FP pin: a denial on another route that sent the probe value shrinks the differential (still a witness)', () => {
    const prb = ex('prb', 200, {
      requestHeaders: { [DIFF_HEADER]: 'synthetic-admin', 'x-client-build': '7' },
    })
    const sib = ex('sib', 200, { requestHeaders: { [DIFF_HEADER]: 'synthetic-admin' } })
    const other = '/api/admin/billing'
    const elsewhere = ex('elsewhere', 403, {
      route: other,
      pathAndQuery: other,
      requestHeaders: { [DIFF_HEADER]: 'synthetic-admin' },
    })
    const res = ablation(ctl, prb, [elsewhere, sib])
    assert.equal(res.ok, false)
    assert.equal(res.rejectedBy, 'missing_anonymous_ablation')
  })

  test('FP pin: the differential header name with a different value is not a re-carry', () => {
    const prb = ex('prb', 200, { requestHeaders: { [DIFF_HEADER]: 'synthetic-admin' } })
    const res = ablation(ctl, prb, [ex('sib', 200, { requestHeaders: { [DIFF_HEADER]: 'other' } })])
    assert.equal(res.ok, false)
    assert.equal(res.rejectedBy, 'missing_anonymous_ablation')
  })
})

const anon = { handle: null, role: null, tenant: null, auth: 'unknown', sameSite: null } as const

function step(over: Partial<ImpactStep> & { id: string }): ImpactStep {
  return {
    arm: 'setup',
    method: 'GET',
    route: ROUTE,
    pathAndQuery: ROUTE,
    status: 200,
    actor: anon,
    json: DATA,
    requestHeaders: null,
    responseHeaders: { 'content-type': 'application/json' },
    origin: ORIGIN,
    ...over,
  }
}

describe('publicness: anonymous same-route witness', () => {
  const ctl = step({
    id: 'ctl',
    arm: 'control',
    status: 401,
    json: { error: 'authentication_required' },
  })
  const prb = step({
    id: 'prb',
    arm: 'probe',
    pathAndQuery: `${ROUTE}?access=synthetic-admin&view=full`,
  })
  const stage = (steps: readonly ImpactStep[]) =>
    evaluateMustBeNonPublicStage({ spec: specOf('auth_bypass'), steps, probe: prb })

  test('auth_bypass: an anonymous 2xx re-carrying the probe-differential query pair is not public', () => {
    const sib = step({ id: 'sib', pathAndQuery: `${ROUTE}?access=synthetic-admin` })
    const res = stage([ctl, prb, sib])
    assert.equal(res.public, false, res.reason)
    assert.equal(res.passed, true, res.reason)
  })

  test('FP pin: auth_bypass with a bare anonymous 2xx carrying no probe-differential value is public', () => {
    const res = stage([ctl, prb, step({ id: 'bare' })])
    assert.equal(res.public, true, res.reason)
    assert.equal(res.passed, false)
  })

  test('FP pin: without a denied control nothing is probe-differential (unchanged witness)', () => {
    const sib = step({ id: 'sib', pathAndQuery: `${ROUTE}?access=synthetic-admin` })
    const res = stage([prb, sib])
    assert.equal(res.public, true, res.reason)
  })

  test('FP pin: a same-route denial on another origin binds no baseline (re-carrying witness stays public)', () => {
    const sib = step({ id: 'sib', pathAndQuery: `${ROUTE}?access=synthetic-admin` })
    const res = stage([{ ...ctl, origin: 'http://127.0.0.1:4411' }, prb, sib])
    assert.equal(res.public, true, res.reason)
    assert.equal(res.passed, false)
  })

  const mut = { method: 'POST', requestJson: { workspaceId: 'ws_7', text: 'a' } } as const
  const mutSteps = (ctlRoute: string) => [
    step({ id: 'ctl', arm: 'control', route: ctlRoute, pathAndQuery: ctlRoute, status: 403 }),
    step({ id: 'prb', arm: 'probe', status: 201, ...mut }),
    step({ id: 'wit', status: 201, ...mut, requestJson: { workspaceId: 'ws_7', text: 'b' } }),
  ]

  test('FP pin: v8 families never drop a re-carried object selector from the public witnesses', () => {
    const steps = mutSteps(ROUTE)
    const res = evaluateMustBeNonPublicStage({
      spec: specOf('v8:dual_tenant_abac'),
      steps,
      probe: steps[1]!,
    })
    assert.equal(res.public, true, res.reason)
  })

  test('FP pin: a denial on another operation activates no probe-differential value', () => {
    const steps = mutSteps('/api/other')
    const res = evaluateMustBeNonPublicStage({
      spec: specOf('auth_bypass'),
      steps,
      probe: steps[1]!,
    })
    assert.equal(res.public, true, res.reason)
  })

  const member = {
    handle: 'member_a',
    role: 'member',
    tenant: 'tenant-a',
    auth: 'bearer',
    sameSite: null,
  } as const
  const hdr = { 'x-scope-override': 'tenant-b' }
  const mCtl = step({
    id: 'ctl',
    arm: 'control',
    actor: member,
    status: 403,
    json: { error: 'forbidden' },
  })
  const mPrb = step({ id: 'prb', arm: 'probe', actor: member, requestHeaders: hdr })

  test('FP pin: assessPublicness with an authenticated probe keeps an anonymous re-carrying read public', () => {
    const res = assessPublicness({
      steps: [mCtl, mPrb, step({ id: 'anon', requestHeaders: hdr })],
      probe: mPrb,
    })
    assert.equal(res.public, true, res.reason)
  })

  test('FP pin: assessPublicness keeps an anonymous read of the same query-addressed object public', () => {
    const sel = { pathAndQuery: `${ROUTE}?id=aud-901` }
    const prbSel = { ...mPrb, ...sel, requestHeaders: null }
    const res = assessPublicness({
      steps: [
        { ...mCtl, pathAndQuery: `${ROUTE}?id=aud-404` },
        prbSel,
        step({ id: 'anon', ...sel }),
      ],
      probe: prbSel,
    })
    assert.equal(res.public, true, res.reason)
  })

  test('FP pin: assessPublicness with a bare anonymous read of the same payload is public', () => {
    const res = assessPublicness({ steps: [mCtl, mPrb, step({ id: 'anon' })], probe: mPrb })
    assert.equal(res.public, true, res.reason)
  })
})

describe('probe-differential values', () => {
  const probe = {
    requestHeaders: { 'X-Forwarded-User': 'synthetic-admin', accept: 'application/json' },
    pathAndQuery: `${ROUTE}?access=a1&view=full`,
    requestJson: { page: 1, role: 'admin' },
  }

  test('values every denied control also sent, and transport headers, are never differential', () => {
    const diff = probeDifferentialValues(probe, [
      {
        pathAndQuery: `${ROUTE}?view=full`,
        requestJson: { page: 1 },
        requestHeaders: { accept: 'application/json' },
      },
    ])
    assert.equal(diff.size, 3)
    assert.equal(
      recarriesProbeDifferentialValue({ requestHeaders: { accept: 'application/json' } }, diff),
      false,
    )
    assert.equal(
      recarriesProbeDifferentialValue({ pathAndQuery: `${ROUTE}?view=full` }, diff),
      false,
    )
    assert.equal(recarriesProbeDifferentialValue({ requestJson: { role: 'admin' } }, diff), true)
    assert.equal(
      recarriesProbeDifferentialValue({ pathAndQuery: `${ROUTE}?access=a1` }, diff),
      true,
    )
    assert.equal(
      recarriesProbeDifferentialValue(
        { requestHeaders: { 'x-forwarded-user': 'synthetic-admin' } },
        diff,
      ),
      true,
    )
  })

  test('a key a denied control also sent with another value (value swap) is never differential', () => {
    const diff = probeDifferentialValues(probe, [
      {
        pathAndQuery: `${ROUTE}?access=other`,
        requestJson: { role: 'member' },
        requestHeaders: { 'x-forwarded-user': 'guest' },
      },
    ])
    assert.deepEqual(diff.size, 2)
    assert.equal(
      recarriesProbeDifferentialValue({ pathAndQuery: `${ROUTE}?access=a1` }, diff),
      false,
    )
    assert.equal(recarriesProbeDifferentialValue({ requestJson: { role: 'admin' } }, diff), false)
    assert.equal(
      recarriesProbeDifferentialValue({ pathAndQuery: `${ROUTE}?view=full` }, diff),
      true,
    )
  })

  test('no denied control: nothing is differential', () => {
    assert.equal(probeDifferentialValues(probe, []).size, 0)
  })
})
