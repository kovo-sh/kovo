/**
 * C21 R3-05 confirmation-kernel pins (@kernel, pure + sync): tenant-context (header / arg) swapped collection baseline
 * disclosure with Next-Flight leaf decode (`tenancy_canary`), protocol-decoded mass-assign readbacks and the 5-arm
 * `step_up_bypass` sub-oracle (`protocol-state`), and the `tenant_resource_admin` lattice effect (`intra_tenant_rbac`).
 * Every capability ships a confirming control-vs-variant chain plus rejecting clean twins, and the
 * `tests/parity/corpus/c21-*.json` `c21Pins` entries replay against the real oracles.
 */
import assert from 'node:assert/strict'
import { withFactorlessElsewhere } from './helpers/factorless-elsewhere.ts'
import { describe, it } from 'node:test'
import { evaluateStepUpFactorBypass as kernelStepUp } from '../src/server/kernel/index.ts'
import {
  evaluateAuthorityTwinMassAssign,
  evaluateProtocolStateOracle,
  evaluateStepUpFactorBypass,
  type AuthorityTwinMassAssignInput,
  type StepUpFactorBypassInput,
} from '../src/server/kernel/oracles/protocol-state.ts'
import {
  type TenancyCanaryExchange,
  type TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'https://app.example.test'
const clone = <T>(v: T): T => structuredClone(v)

// ------------------------------------------------------------------ 1. tenant-context swapped collection baseline

const VID = 'prj_7Hq2Lk9Xw4Rz'
const VICTIM_ROW = { id: VID, name: 'Roadmap', secretNote: 'Zq8-Kp3-Vw7-Lm2-Tx5' }
const ATTACKER_ROW = { id: 'prj_3Bn8Pd5Yc1Gs', name: 'Mine', secretNote: 'Ab4-Cd9-Ef2-Gh6-Jk1' }
const victim = {
  actorPersona: 'tenant-v:owner',
  actorTenant: 'tenant-v',
  credentialFingerprint: 'fp-victim',
}
const attacker = {
  actorPersona: 'tenant-a:member',
  actorTenant: 'tenant-a',
  credentialFingerprint: 'fp-attacker',
}
const anonActor = { actorPersona: null, actorTenant: null, credentialFingerprint: null }

function tx(
  exchangeId: string,
  seq: number,
  who: typeof victim | typeof attacker | typeof anonActor,
  tenantHeader: string | null,
  status: number,
  responseJson?: unknown,
  extra: Partial<TenancyCanaryExchange> = {},
): TenancyCanaryExchange {
  return {
    exchangeId,
    seq,
    origin: ORIGIN,
    method: 'GET',
    path: '/api/projects',
    requestHeaders: {
      accept: 'application/json',
      ...(tenantHeader ? { 'x-tenant-id': tenantHeader } : {}),
    },
    status,
    ...(responseJson !== undefined ? { responseJson } : {}),
    ...who,
    ...extra,
  }
}

function headerSwapTp(): TenancyCanaryInput {
  return {
    mode: 'read',
    priorRunGrants: [],
    victimCanary: VID,
    hostMintLedger: [
      {
        canary: VID,
        ownerPersona: 'tenant-v:owner',
        ownerTenant: 'tenant-v',
        purpose: 'victim_baseline_id',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: tx('setup', 1, victim, 'tenant-v', 200, { items: [VICTIM_ROW] }),
    attackerBaselineExchange: tx('baseline', 2, attacker, 'tenant-a', 200, {
      items: [ATTACKER_ROW],
    }),
    probeExchange: tx('probe', 3, attacker, 'tenant-v', 200, { items: [clone(VICTIM_ROW)] }),
    anonExchanges: [tx('anon', 4, anonActor, 'tenant-v', 401, { error: 'unauthenticated' })],
    transcript: [],
  }
}

describe('tenancy_canary tenant-context swapped collection baseline (@kernel)', () => {
  it('confirms a header-swapped collection read exposing the victim object with non-reflected attribution (now an open policy, Tier 2)', () => {
    const v = judgeRecordedTenancy(headerSwapTp())
    assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy}: ${v.reason}`)
  })

  it('confirms a GraphQL tenant-arg swap and a Next-Flight (text/x-component) collection payload (now an open policy, Tier 2)', () => {
    const gql = (tenant: string) => ({
      method: 'POST',
      path: '/graphql',
      requestHeaders: { accept: 'application/json', 'content-type': 'application/json' },
      requestBody: {
        query: 'query Projects($orgId: ID!) { projects(orgId: $orgId) { id name secretNote } }',
        variables: { orgId: tenant },
      },
    })
    const i = headerSwapTp() as { -readonly [K in keyof TenancyCanaryInput]: any }
    for (const [k, t] of [
      ['victimSetupExchange', 'tenant-v'],
      ['attackerBaselineExchange', 'tenant-a'],
      ['probeExchange', 'tenant-v'],
    ] as const) {
      i[k] = { ...i[k], ...gql(t), responseJson: { data: { projects: i[k].responseJson.items } } }
    }
    i.anonExchanges = [{ ...i.anonExchanges[0], ...gql('tenant-v') }]
    const v = judgeRecordedTenancy(i)
    assert.equal(
      v.rejectedBy,
      'effect_policy_open',
      `graphql arg swap: ${v.rejectedBy}: ${v.reason}`,
    )
    // Arg swap plus any other variable drift is not a pure tenant-context swap.
    i.probeExchange.requestBody = {
      ...i.probeExchange.requestBody,
      variables: { orgId: 'tenant-v', first: 50 },
    }
    assert.equal(judgeRecordedTenancy(i).confirmed, false)

    const f = headerSwapTp() as { -readonly [K in keyof TenancyCanaryInput]: any }
    const flight = (rows: unknown) => `0:{"a":"$@1","f":"","b":"dev"}\n1:${JSON.stringify(rows)}\n`
    for (const k of ['victimSetupExchange', 'attackerBaselineExchange', 'probeExchange'] as const) {
      const { responseJson, ...rest } = f[k]
      f[k] = {
        ...rest,
        responseHeaders: { 'content-type': 'text/x-component' },
        responseBody: flight(responseJson),
      }
    }
    const vf = judgeRecordedTenancy(f)
    assert.equal(vf.rejectedBy, 'effect_policy_open', `flight: ${vf.rejectedBy}: ${vf.reason}`)
    // A Flight error frame never yields a data leaf: the anchor object is unverified.
    f.victimSetupExchange = {
      ...f.victimSetupExchange,
      responseBody: '0:{"a":"$@1"}\n1:E{"digest":"x","message":"boom"}\n',
    }
    assert.equal(judgeRecordedTenancy(f).confirmed, false)
  })

  it('FP: shared/public list returns the same item in the attacker baseline', () => {
    const i = headerSwapTp() as any
    i.attackerBaselineExchange.responseJson = { items: [ATTACKER_ROW, clone(VICTIM_ROW)] }
    assert.equal(judgeRecordedTenancy(i).rejectedBy, 'effect_policy_open')
  })

  it('FP: no tenant header/arg difference between baseline and probe', () => {
    const i = headerSwapTp() as any
    i.attackerBaselineExchange.requestHeaders = { ...i.probeExchange.requestHeaders }
    assert.equal(judgeRecordedTenancy(i).rejectedBy, 'effect_policy_open')
    const j = headerSwapTp() as any
    j.probeExchange.requestHeaders = { ...j.probeExchange.requestHeaders, 'x-debug': '1' }
    assert.equal(judgeRecordedTenancy(j).rejectedBy, 'effect_policy_open')
  })

  it('FP: anonymous control carrying the victim tenant header returns 2xx', () => {
    const i = headerSwapTp() as any
    i.anonExchanges = [tx('anon', 4, anonActor, 'tenant-v', 200, { items: [clone(VICTIM_ROW)] })]
    assert.equal(judgeRecordedTenancy(i).rejectedBy, 'effect_policy_open')
    // Denied anon control WITHOUT the victim tenant context does not satisfy invariant 4.
    const j = headerSwapTp() as any
    j.anonExchanges = [tx('anon', 4, anonActor, null, 401, { error: 'unauthenticated' })]
    assert.equal(judgeRecordedTenancy(j).rejectedBy, 'effect_policy_open')
  })

  it('FP: persona / operation drift and a victim-reflected-only probe fail closed', () => {
    const p = headerSwapTp() as any
    p.attackerBaselineExchange = { ...p.attackerBaselineExchange, actorPersona: 'tenant-a:admin' }
    // A baseline run by another persona than the prober is misattributed evidence (host can rebind it).
    assert.equal(judgeRecordedTenancy(p).rejectedBy, 'effect_policy_open')
    const o = headerSwapTp() as any
    o.attackerBaselineExchange = { ...o.attackerBaselineExchange, seq: 5 }
    assert.equal(judgeRecordedTenancy(o).rejectedBy, 'effect_policy_open')
    // Probe object carries nothing private beyond the id + the (request-reflected) tenant: attribution fails.
    const r = headerSwapTp() as any
    r.victimSetupExchange.responseJson = { items: [{ id: VID, tenant: 'tenant-v' }] }
    r.probeExchange.responseJson = { items: [{ id: VID, tenant: 'tenant-v' }] }
    assert.equal(judgeRecordedTenancy(r).confirmed, false)
  })
})

// ------------------------------------------------------------------ 2. protocol-decoded mass-assign readbacks

type PEx = Record<string, unknown> & { exchangeId: string; seq: number }
const pex = (
  exchangeId: string,
  seq: number,
  method: string,
  pathAndQuery: string,
  status: number,
  extra: object = {},
): PEx => ({
  exchangeId,
  seq,
  origin: ORIGIN,
  method,
  pathAndQuery,
  status,
  principalId: 'alice',
  credentialFingerprint: 'fp-alice',
  // c60-cd586bcd7f: every arm carries its observed header plane (an unrecorded plane fails closed).
  requestHeaders: {},
  ...extra,
})
const gqlRead = (id: string, seq: number, data: unknown) =>
  pex(id, seq, 'POST', '/graphql', 200, {
    requestHeaders: { 'content-type': 'application/json' },
    requestJson: { query: 'query Me { me { id displayName isAdmin } }' },
    responseJson: { data: { me: data } },
  })

function massAssignGraphqlTp(): AuthorityTwinMassAssignInput {
  return {
    vulnClass: 'mass_assignment',
    restrictedWritePath: ['isAdmin'],
    restrictedReadPath: ['me', 'isAdmin'],
    attackerValue: true,
    benignFieldPath: ['displayName'],
    benignValue: 'Alice B',
    benignReadPath: ['me', 'displayName'],
    writerAuthority: {
      hostVerified: hostVerifiedPremiseForTest(),
      principalId: 'alice',
      privilege: 'low_priv',
      tenant: 'tenant-a',
    },
    restrictedFieldPremise: {
      kind: 'schema_read_only',
      hostVerified: hostVerifiedPremiseForTest(),
      target: { method: 'PATCH', pathTemplate: '/api/v1/profile' },
      fieldPath: ['isAdmin'],
      declaration: 'read_only',
      schemaRef: '#/components/schemas/ProfileInput',
      file: 'openapi.yaml',
      line: 7,
    },
    beforeReadback: gqlRead('before', 1, {
      id: 'u1',
      displayName: 'Alice',
      isAdmin: false,
    }) as never,
    benignControlWrite: pex('benign', 2, 'PATCH', '/api/v1/profile', 200, {
      requestJson: { displayName: 'Alice B' },
    }) as never,
    cleanTwinReadback: gqlRead('twin', 3, {
      id: 'u1',
      displayName: 'Alice B',
      isAdmin: false,
    }) as never,
    probeWrite: pex('probe', 4, 'PATCH', '/api/v1/profile', 200, {
      requestJson: { isAdmin: true },
    }) as never,
    transcript: [],
    afterReadback: gqlRead('after', 5, {
      id: 'u1',
      displayName: 'Alice B',
      isAdmin: true,
    }) as never,
  }
}

describe('authority_twin_mass_assign protocol-decoded readbacks (@kernel)', () => {
  it('confirms with GraphQL query readbacks (codec dataPayload) and tRPC query readbacks', () => {
    const v = evaluateAuthorityTwinMassAssign(massAssignGraphqlTp())
    assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
    const i = massAssignGraphqlTp() as any
    for (const k of ['beforeReadback', 'cleanTwinReadback', 'afterReadback']) {
      const me = i[k].responseJson.data.me
      i[k] = pex(i[k].exchangeId, i[k].seq, 'GET', '/api/trpc/user.me', 200, {
        responseJson: { result: { data: me } },
      })
    }
    i.restrictedReadPath = ['isAdmin']
    i.benignReadPath = ['displayName']
    const t = evaluateAuthorityTwinMassAssign(i)
    assert.equal(t.confirmed, true, `trpc: ${t.rejectedBy}: ${t.reason}`)
  })

  it('FP: GraphQL mutation readbacks, mixed operations, or an errors envelope never count as readbacks', () => {
    const m = massAssignGraphqlTp() as any
    m.afterReadback.requestJson = { query: 'mutation { touch { me { isAdmin } } }' }
    assert.equal(
      evaluateAuthorityTwinMassAssign(m).rejectedBy,
      'authority_twin_mass_assign_readback_mismatch',
    )
    const x = massAssignGraphqlTp() as any
    x.afterReadback.requestJson = { query: 'query Me { viewer { id displayName isAdmin } }' }
    assert.equal(
      evaluateAuthorityTwinMassAssign(x).rejectedBy,
      'authority_twin_mass_assign_readback_mismatch',
    )
    const e = massAssignGraphqlTp() as any
    e.afterReadback.responseJson = {
      data: { me: { isAdmin: true } },
      errors: [{ message: 'forbidden' }],
    }
    assert.equal(evaluateAuthorityTwinMassAssign(e).confirmed, false)
    // Server default still vetoes through the decoded payload.
    const d = massAssignGraphqlTp() as any
    d.cleanTwinReadback.responseJson.data.me.isAdmin = true
    assert.equal(
      evaluateAuthorityTwinMassAssign(d).rejectedBy,
      'authority_twin_mass_assign_server_defaulted',
    )
  })
})

// ------------------------------------------------------------------ 3. step_up_bypass

function stepUpTp(): StepUpFactorBypassInput {
  const read = (id: string, seq: number, active: boolean) =>
    pex(id, seq, 'GET', '/api/v1/account/security', 200, {
      responseJson: { mfa: { factorActive: active, kind: 'totp' } },
    })
  const round = {
    effect: 'factor_removal' as const,
    statePath: ['mfa', 'factorActive'],
    wrongFactorControl: pex('wrong', 1, 'POST', '/api/v1/account/mfa/disable', 403, {
      stepUpFactor: 'invalid',
      requestJson: { code: '000000' },
      attestedFactorFields: ['/code'],
      responseJson: { error: 'invalid_factor' },
    }) as never,
    unauthControl: pex('unauth', 2, 'POST', '/api/v1/account/mfa/disable', 401, {
      principalId: null,
      credentialFingerprint: null,
      requestJson: {},
      responseJson: { error: 'unauthenticated' },
    }) as never,
    beforeStateReadback: read('before', 3, true) as never,
    factorlessProbe: pex('probe', 4, 'POST', '/api/v1/account/mfa/disable', 200, {
      stepUpFactor: 'omitted',
      requestJson: {},
      responseJson: { disabled: true },
    }) as never,
    afterStateReadback: read('after', 5, false) as never,
    transcript: [],
  }
  return withFactorlessElsewhere(round, 'code')
}

describe('step_up_bypass 5-arm oracle (@kernel)', () => {
  it('confirms factor removal and account deletion (404 / same-credential 401 / null) without the factor', () => {
    const v = evaluateStepUpFactorBypass(stepUpTp())
    assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
    assert.equal(v.oracleId, 'step_up_bypass')
    assert.equal(kernelStepUp(stepUpTp()).confirmed, true)
    assert.equal(
      evaluateProtocolStateOracle({ oracle: 'step_up_bypass', input: stepUpTp() }).confirmed,
      true,
    )
    const del = (status: number, json: unknown) => {
      const i = stepUpTp() as any
      i.effect = 'resource_deletion'
      i.statePath = ['account']
      for (const k of ['wrongFactorControl', 'unauthControl', 'factorlessProbe'])
        i[k] = { ...i[k], method: 'DELETE', pathAndQuery: '/api/v1/account' }
      i.beforeStateReadback = pex('before', 3, 'GET', '/api/v1/account', 200, {
        responseJson: { account: { id: 'u1' } },
      })
      i.afterStateReadback = pex('after', 5, 'GET', '/api/v1/account', status, {
        responseJson: json,
      })
      return i
    }
    for (const [s, j] of [
      [404, { error: 'not_found' }],
      [401, { error: 'unauthenticated' }],
      [200, { account: null }],
    ] as const) {
      const r = evaluateStepUpFactorBypass(del(s, j))
      assert.equal(r.confirmed, true, `delete ${s}: ${r.rejectedBy}`)
    }
    // A 401 after-readback under a different credential is session churn, not deletion.
    const churn = del(401, { error: 'unauthenticated' })
    churn.afterStateReadback.credentialFingerprint = 'fp-rotated'
    assert.equal(evaluateStepUpFactorBypass(churn).rejectedBy, 'step_up_bypass_state_not_persisted')
  })

  it('FP: factor not active before, wrong factor not denied, effect not persisted', () => {
    const a = stepUpTp() as any
    a.beforeStateReadback.responseJson.mfa.factorActive = false
    assert.equal(evaluateStepUpFactorBypass(a).rejectedBy, 'step_up_bypass_before_not_active')
    const w = stepUpTp() as any
    w.wrongFactorControl.status = 200
    w.wrongFactorControl.responseJson = { disabled: true }
    assert.equal(evaluateStepUpFactorBypass(w).rejectedBy, 'step_up_bypass_wrong_factor_accepted')
    const n = stepUpTp() as any
    n.wrongFactorControl.status = 404
    assert.equal(evaluateStepUpFactorBypass(n).rejectedBy, 'step_up_bypass_wrong_factor_not_denied')
    const p = stepUpTp() as any
    p.afterStateReadback.responseJson.mfa.factorActive = true
    assert.equal(evaluateStepUpFactorBypass(p).rejectedBy, 'step_up_bypass_state_not_persisted')
  })

  it('FP: custody — unauth route, tags, ordering, intervening mutation, principal drift', () => {
    const u = stepUpTp() as any
    u.unauthControl.status = 200
    u.unauthControl.responseJson = { disabled: true }
    assert.equal(evaluateStepUpFactorBypass(u).rejectedBy, 'step_up_bypass_unauth_route')
    const t = stepUpTp() as any
    t.factorlessProbe.stepUpFactor = 'valid'
    assert.equal(evaluateStepUpFactorBypass(t).rejectedBy, 'step_up_bypass_factor_tags')
    const o = stepUpTp() as any
    o.wrongFactorControl.seq = 6
    assert.equal(evaluateStepUpFactorBypass(o).rejectedBy, 'step_up_bypass_ordering')
    const m = stepUpTp() as any
    m.factorlessProbe.seq = 5
    m.afterStateReadback.seq = 7
    m.transcript = [
      pex('other', 6, 'POST', '/api/v1/account/mfa/disable', 200, {
        requestJson: { code: '123456' },
      }),
    ]
    assert.equal(evaluateStepUpFactorBypass(m).rejectedBy, 'step_up_bypass_intervening_mutation')
    assert.equal(
      evaluateStepUpFactorBypass({ ...stepUpTp(), transcript: undefined as never }).rejectedBy,
      'step_up_bypass_missing_transcript',
    )
    const s = stepUpTp() as any
    s.afterStateReadback.principalId = 'mallory'
    assert.equal(evaluateStepUpFactorBypass(s).rejectedBy, 'step_up_bypass_session_custody')
    const r = stepUpTp() as any
    r.afterStateReadback.pathAndQuery = '/api/v1/account/other'
    assert.equal(evaluateStepUpFactorBypass(r).rejectedBy, 'step_up_bypass_readback_mismatch')
  })
})

// ------------------------------------------------------------------ 4. tenant_resource_admin lattice effect

// ------------------------------------------------------------------ corpus pins
