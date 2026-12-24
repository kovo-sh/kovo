/**
 * @kernel Route-keyed binding follow-up (kernel P1 c60-d0952c460f / recall P1 c60-f923305f96, pmr-6d2ef2cf0a31).
 *
 * Mode B (`one_shot_transcript`) pre-chain controls and post-chain readbacks bind the probe's principal and selector
 * planes, and a safe-method `GET` pre-chain control still binds a mutating probe:
 * 1. a persona-less capability probe carrying a session sheds only its host-attested capability carrier: an anonymous
 *    control never stands in for it (a carrier-only probe still pairs with a credential-free control);
 * 2. a pre-chain control by another method carries no body or the probe's body values (a body field selects another
 *    object);
 * 3. the pre-chain control is the probe's own host-attested principal (`actorPersona`), and a cross-principal readback
 *    (`principal: 'other'`) re-carries the probe's cookie plane (a selector cookie rides it beside the session);
 * 4. a safe-method `GET` pre-chain control may drop the write probe's initiator context and anti-forgery token carrier
 *    (never add or swap one), and real-transcript `[redacted]` cookie planes bind only where they are masked alike.
 * Every rejecting case has a binding clean twin. Zero internal mocks.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, it } from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import { verifyCompositeReceipt } from '../src/server/composite-receipt.ts'
import type { CompositeProofReceipt, HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import type { ImpactStep } from '../src/server/proof-receipt.ts'
import {
  sameTargetExceptValue,
  type SealedRequestPlanes,
} from '../src/server/kernel/support/evidence-binding.ts'
import {
  credentialPlaneMatch,
  nonCredHeadersCover,
} from '../src/server/kernel/support/request-credentials.ts'
import { PRE_W1_ARM_IDENTITY } from './helpers/pre-w1-arm-identity.ts'

const ORIGIN = 'https://api.rkp1.example.test'
const CROSS_SITE = 'https://elsewhere.rkp1.example.test'
const CAP = 'cap:hop_1:invite_code'
const ROLES = '/api/org/roles'
const VAULT = '/api/audit/vault'
const BODY = '{"role":"admin"}'
const actor = (handle: string) =>
  ({
    handle,
    role: 'member',
    tenant: 'org-a',
    auth: 'bearer',
    sameSite: null,
  }) as ImpactStep['actor']
const MEMBER = actor('member_a')

/** The write probe's same-origin framing: initiator context plus its anti-forgery token carrier. */
const PROBE_HEADERS = Object.freeze({
  origin: ORIGIN,
  referer: `${ORIGIN}/settings`,
  'sec-fetch-site': 'same-origin',
  'x-csrf-token': 'rkp1-anti-forgery-1',
  'content-type': 'application/json',
})

type Headers = Readonly<Record<string, string>>
type S = Partial<ImpactStep> & Pick<ImpactStep, 'id' | 'arm' | 'method' | 'status'>
type Extra = Partial<HostTranscriptEntry>
const ex = (s: S, seq: number, extra: Extra = {}): HostTranscriptEntry => ({
  exchangeId: s.id,
  // systemic-26b15aeae5: the host records an observed (possibly empty) request header plane on every step.
  step: { actor: MEMBER, requestHeaders: {}, ...s } as ImpactStep,
  actorPersona: MEMBER.handle,
  cleanSession: true,
  timestampMs: 1000 + seq * 100,
  seq,
  ...extra,
})

/** One Mode B transcript: every arm is overridable (step fields and host-entry fields). */
interface Arms {
  readonly preCtl?: { readonly step?: Partial<S>; readonly extra?: Extra }
  readonly probe?: { readonly step?: Partial<S>; readonly extra?: Extra }
  readonly rb?: { readonly step?: Partial<S>; readonly extra?: Extra }
}
function modeB(arms: Arms = {}) {
  const probeStep: S = {
    id: 'ex_2',
    arm: 'probe',
    method: 'POST',
    status: 200,
    route: ROLES,
    pathAndQuery: ROLES,
    requestHeaders: { ...PROBE_HEADERS },
    requestBody: BODY,
    requestJson: { role: 'admin' },
    ...arms.probe?.step,
  }
  const probeExtra: Extra = { consumedCapabilities: [CAP], ...arms.probe?.extra }
  const entries = [
    ex(
      {
        id: 'vault_ctl',
        arm: 'control',
        method: 'GET',
        status: 403,
        route: VAULT,
        pathAndQuery: VAULT,
      },
      1,
    ),
    ex(
      {
        id: 'pre_ctl',
        arm: 'control',
        method: 'POST',
        status: 403,
        route: ROLES,
        pathAndQuery: ROLES,
        requestHeaders: { ...PROBE_HEADERS },
        requestBody: BODY,
        requestJson: { role: 'admin' },
        json: { error: 'forbidden' },
        ...arms.preCtl?.step,
      },
      2,
      arms.preCtl?.extra,
    ),
    ex(
      {
        id: 'ex_1',
        arm: 'probe',
        method: 'GET',
        status: 200,
        pathAndQuery: '/api/invites/pending',
      },
      3,
      {
        emittedCapabilities: [CAP],
      },
    ),
    ex(probeStep, 4, probeExtra),
    ex(
      {
        id: 'rb',
        arm: 'control',
        method: 'GET',
        status: 200,
        route: ROLES,
        pathAndQuery: ROLES,
        json: { role: 'admin' },
        ...arms.rb?.step,
      },
      5,
      arms.rb?.extra,
    ),
    ex(
      {
        id: 'vault_rb',
        arm: 'probe',
        method: 'GET',
        status: 200,
        route: VAULT,
        pathAndQuery: VAULT,
        json: { tenant: 'org-a', entries: [{ id: 'aud-1', action: 'policy.export' }] },
      },
      6,
    ),
    ex({ ...probeStep, id: 'mode_a', status: 409 }, 7, { ...probeExtra, replayAttempt: 'mode_a' }),
  ]
  const hop = (
    hopId: string,
    pathAndQuery: string,
    ids: string[],
    produced: string[],
    consumed: string[],
  ) => ({
    hopId,
    surface: 'http' as const,
    target: { origin: ORIGIN, pathAndQuery },
    exchangeIds: ids,
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: hopId === 'h1' ? 'Found one-time invite' : 'Redeemed one-time invite',
    producedCapabilities: produced,
    consumedCapabilities: consumed,
  })
  const receipt: CompositeProofReceipt = {
    chainId: 'rkp1-chain',
    terminalVulnClass: 'privilege_escalation',
    hops: [
      hop('h1', '/api/invites/pending', ['ex_1'], [CAP], []),
      hop('h2', ROLES, ['ex_2'], [], [CAP]),
    ],
    causalEdges: [{ kind: 'value_binding', fromHopId: 'h1', toHopId: 'h2', capabilityHandle: CAP }],
    terminalImpact: {
      terminalHopId: 'h2',
      claimedImpact:
        'Role upgraded via one-shot invite and exercised against protected audit vault',
      preChainControlExchangeIds: ['pre_ctl', 'vault_ctl'],
      postChainReadbackExchangeIds: ['rb', 'vault_rb'],
      modeAFailureExchangeId: 'mode_a',
    },
    replayMode: 'one_shot_transcript',
  }
  return verifyCompositeReceipt(receipt, { entries }, { attackerPersonas: ['member_a'] })
}

const PRE_CHAIN_REASON = /pre-chain 401\/403 control on the terminal target/
const rejectsPreChain = (r: ReturnType<typeof modeB>): void => {
  assert.equal(r.confirmed, false, r.reason)
  assert.equal(r.failedStage, 'replay_mode', r.reason)
  assert.match(r.reason, PRE_CHAIN_REASON)
}
const clearsPreChain = (r: ReturnType<typeof modeB>): void => {
  assert.doesNotMatch(r.reason ?? '', PRE_CHAIN_REASON)
  assert.notEqual(r.failedStage, 'replay_mode', r.reason)
}

describe('route-keyed P1 clean twin', () => {
  it('@kernel the persona probe with a same-framing pre-chain control confirms', () => {
    const r = modeB()
    assert.equal(r.confirmed, true, r.reason)
    assert.equal(r.modeBVerified, true)
  })
})

// --- 1. capability control carrying a session ----------------------------------------------------------------------

/** The broker's sealed provenance of a capability send whose value rode a caller `authorization` header. */
const CAP_WIRE = {
  callerAuthHeaderNames: ['authorization'],
  vaultHeaderNames: [],
} as unknown as NonNullable<HostTranscriptEntry['wireCredentialProvenance']>
const SESSION = { cookie: 'sid=s1; current_org=org-a' }
const capabilityProbe = (headers: Headers, wire = true) => ({
  step: { requestHeaders: { ...headers } },
  extra: { actorPersona: null, ...(wire ? { wireCredentialProvenance: CAP_WIRE } : {}) },
})
const personaLessControl = (headers: Headers) => ({
  step: { requestHeaders: { ...headers } },
  extra: { actorPersona: null },
})
const CAP_AND_SESSION = { ...PROBE_HEADERS, ...SESSION, authorization: 'Bearer inv-7f3a91c2' }

describe('capability pre-chain control (c60-d0952c460f)', () => {
  it('@kernel FP: an anonymous control never stands in for a capability probe carrying a session', () => {
    rejectsPreChain(
      modeB({ probe: capabilityProbe(CAP_AND_SESSION), preCtl: personaLessControl(PROBE_HEADERS) }),
    )
  })
  it('@kernel FP: an unattested carrier never sheds (only host custody names the capability carrier)', () => {
    const control = personaLessControl({ ...PROBE_HEADERS, ...SESSION })
    rejectsPreChain(modeB({ probe: capabilityProbe(CAP_AND_SESSION, false), preCtl: control }))
  })
  it('@kernel clean twins: the session-bearing control shedding only the host-injected carrier, and a carrier-only probe', () => {
    const injected = (headers: Headers) => {
      const probe = capabilityProbe(headers)
      const digest = createHash('sha256').update('inv-7f3a91c2').digest('hex')
      return { ...probe, extra: { ...probe.extra, injectedRequestDigests: [digest] } }
    }
    const shed = personaLessControl({ ...PROBE_HEADERS, ...SESSION })
    clearsPreChain(modeB({ probe: injected(CAP_AND_SESSION), preCtl: shed }))
    const carrierOnly = injected({ ...PROBE_HEADERS, authorization: 'Bearer inv-7f3a91c2' })
    clearsPreChain(modeB({ probe: carrierOnly, preCtl: personaLessControl(PROBE_HEADERS) }))
  })
  it('@kernel FP (P0 340b0e03a0): a caller-set or vault credential header never sheds as the capability carrier', () => {
    // The caller's own bearer session beside a non-session cookie: a control keeping the cookie, dropping the bearer,
    // is denied for missing authentication alone. `callerAuthHeaderNames` attests who set the header, not what it carries.
    const keepsCookie = personaLessControl({ ...PROBE_HEADERS, ...SESSION })
    rejectsPreChain(modeB({ probe: capabilityProbe(CAP_AND_SESSION), preCtl: keepsCookie }))
    const vault = {
      callerAuthHeaderNames: [],
      vaultHeaderNames: ['authorization'],
    } as unknown as NonNullable<HostTranscriptEntry['wireCredentialProvenance']>
    const vaultProbe = capabilityProbe(CAP_AND_SESSION)
    const viaVault = {
      ...vaultProbe,
      extra: { ...vaultProbe.extra, wireCredentialProvenance: vault },
    }
    rejectsPreChain(modeB({ probe: viaVault, preCtl: keepsCookie }))
    const carrierOnly = capabilityProbe({ ...PROBE_HEADERS, authorization: 'Bearer inv-7f3a91c2' })
    rejectsPreChain(modeB({ probe: carrierOnly, preCtl: personaLessControl(PROBE_HEADERS) }))
  })
  it('@kernel FP (R3-05 review of 340b0e03a0): a host-injected value riding a cookie pair never sheds', () => {
    // Pin r305-review-capability-cookie-carrier-shed-340b0e03a0-fp: only a non-cookie header carries a sheddable
    // capability, so a control dropping the injected cookie pair (keeping the selector cookie) stays unbound.
    const digest = createHash('sha256').update('inv-7f3a91c2').digest('hex')
    const probe = capabilityProbe({
      ...PROBE_HEADERS,
      cookie: 'invite=inv-7f3a91c2; current_org=org-a',
    })
    const viaCookie = { ...probe, extra: { ...probe.extra, injectedRequestDigests: [digest] } }
    const keepsSelector = personaLessControl({ ...PROBE_HEADERS, cookie: 'current_org=org-a' })
    rejectsPreChain(modeB({ probe: viaCookie, preCtl: keepsSelector }))
    rejectsPreChain(modeB({ probe: viaCookie, preCtl: personaLessControl(PROBE_HEADERS) }))
  })
  it('@kernel the emitter persona sheds a host-injected carrier; another persona never stands in (twin + FP)', () => {
    const raw = 'rkp1-exported-token-7f3a'
    const probe = {
      step: { requestHeaders: { ...PROBE_HEADERS, authorization: `Bearer ${raw}` } },
      extra: {
        actorPersona: null,
        injectedRequestDigests: [createHash('sha256').update(raw).digest('hex')],
      },
    }
    clearsPreChain(modeB({ probe, preCtl: { step: { requestHeaders: { ...PROBE_HEADERS } } } }))
    const stranger = { step: { actor: actor('member_b'), requestHeaders: { ...PROBE_HEADERS } } }
    rejectsPreChain(modeB({ probe, preCtl: { ...stranger, extra: { actorPersona: 'member_b' } } }))
    const withSession = {
      ...probe,
      step: { requestHeaders: { ...probe.step.requestHeaders, ...SESSION } },
    }
    rejectsPreChain(
      modeB({ probe: withSession, preCtl: { step: { requestHeaders: { ...PROBE_HEADERS } } } }),
    )
  })
  it('@kernel carrier_shed: never a swapped session value, never an added entry', () => {
    const plane = (h: Headers, attested: readonly string[] = []) => ({
      requestHeaders: h,
      attestedAuthHeaders: attested,
    })
    const probe = plane({ authorization: 'Bearer cap', cookie: 'sid=s1' }, ['authorization'])
    assert.equal(credentialPlaneMatch(probe, plane({ cookie: 'sid=s1' }), 'carrier_shed'), true)
    assert.equal(credentialPlaneMatch(probe, plane({ cookie: 'sid=s2' }), 'carrier_shed'), false)
    assert.equal(credentialPlaneMatch(probe, plane({}), 'carrier_shed'), false)
    const added = plane({ cookie: 'sid=s1; current_org=org-b' })
    assert.equal(credentialPlaneMatch(probe, added, 'carrier_shed'), false)
  })
})

// --- 2. different-method pre-chain control body --------------------------------------------------------------------

describe('different-method pre-chain control body (c60-d0952c460f)', () => {
  it('@kernel FP: a pre-chain control by another method whose body names another object never binds', () => {
    const del = {
      method: 'DELETE',
      requestBody: '{"userId":"usr_other"}',
      requestJson: { userId: 'usr_other' },
    }
    rejectsPreChain(modeB({ preCtl: { step: del } }))
    const planes = (method: string, body: string): SealedRequestPlanes => ({
      origin: ORIGIN,
      method,
      pathAndQuery: ROLES,
      headers: { requestHeaders: { authorization: 'Bearer a' }, attestedAuthHeaders: [] },
      body,
      armIdentity: PRE_W1_ARM_IDENTITY,
    })
    const denied = { kind: 'any_operation', principal: 'denied', body: 'same_method' } as const
    const probe = planes('POST', BODY)
    assert.equal(sameTargetExceptValue(probe, planes('DELETE', '{"role":"owner"}'), denied), false)
    assert.equal(sameTargetExceptValue(probe, planes('DELETE', BODY), denied), true)
    // QA route-keyed P2 (COUNCIL-ARM-IDENTITY W1-KERNEL): a bodyless DELETE is no bodiless read, so its empty body never
    // stands in for the write's body; only a bodiless GET / HEAD control may carry none.
    assert.equal(sameTargetExceptValue(probe, planes('DELETE', ''), denied), false)
    assert.equal(sameTargetExceptValue(probe, planes('GET', ''), denied), true)
  })
})

// --- 3. cross-principal readbacks & pre-chain actor equality -------------------------------------------------------

describe('pre-chain principal & cross-principal readbacks (c60-d0952c460f)', () => {
  it('@kernel FP: a pre-chain control by another persona never binds (credentials ride host custody)', () => {
    rejectsPreChain(
      modeB({
        preCtl: { step: { actor: actor('member_b') }, extra: { actorPersona: 'member_b' } },
      }),
    )
  })
  it('@kernel FP: a cross-principal readback with a swapped selector cookie beside the session never binds', () => {
    const p = (cookie: string, method = 'POST'): SealedRequestPlanes => ({
      origin: ORIGIN,
      method,
      pathAndQuery: '/api/settings',
      headers: { requestHeaders: { cookie }, attestedAuthHeaders: [] },
      body: method === 'GET' ? '' : BODY,
      armIdentity: PRE_W1_ARM_IDENTITY,
    })
    const other = { kind: 'any_operation', principal: 'other', body: 'free' } as const
    const probe = p('sid=s1; current_org=org-a')
    assert.equal(sameTargetExceptValue(probe, p('sid=s1; current_org=org-b', 'GET'), other), false)
    assert.equal(sameTargetExceptValue(probe, p('sid=s1', 'GET'), other), false)
    assert.equal(
      sameTargetExceptValue(probe, p('sid=s1; current_org=org-a; org=b', 'GET'), other),
      false,
    )
    // Which shared pair is the session the wire never tells, so one shared pair beside a differing one fails closed.
    assert.equal(sameTargetExceptValue(probe, p('sid=s2; current_org=org-a', 'GET'), other), false)
    // Clean twins: the probe's own cookie plane, a wholly other jar (another principal's own session), or a
    // cookie-free reader (its principal rides another credential).
    assert.equal(sameTargetExceptValue(probe, p('sid=s1; current_org=org-a', 'GET'), other), true)
    assert.equal(sameTargetExceptValue(probe, p('sid=owner-session', 'GET'), other), true)
    const bearer: SealedRequestPlanes = {
      ...p('', 'GET'),
      headers: { requestHeaders: { authorization: 'Bearer owner' }, attestedAuthHeaders: [] },
    }
    assert.equal(sameTargetExceptValue(probe, bearer, other), true)
  })
  it('@kernel FP: a Mode B readback re-carrying the probe session beside a swapped org cookie proves no persisted impact', () => {
    const withSession = { step: { requestHeaders: { ...PROBE_HEADERS, ...SESSION } } }
    const r = modeB({
      probe: withSession,
      preCtl: withSession,
      rb: { step: { requestHeaders: { cookie: 'sid=s1; current_org=org-b' } } },
    })
    assert.equal(r.confirmed, false, r.reason)
    assert.equal(r.failedStage, 'replay_mode', r.reason)
    assert.match(r.reason, /post-chain 2xx readback/)
  })
})

// --- 4. safe-method GET pre-chain control (recall P1) & redacted credential planes ---------------------------------

const {
  origin: _o,
  referer: _r,
  'sec-fetch-site': _s,
  'x-csrf-token': _t,
  ...READ_HEADERS
} = PROBE_HEADERS
const getControl = (headers: Headers) => ({
  step: { method: 'GET', requestHeaders: { ...headers }, requestBody: '', requestJson: undefined },
})

describe('safe-method pre-chain control (c60-f923305f96 / pmr-6d2ef2cf0a31)', () => {
  it('@kernel TP: a GET pre-chain control dropping the write initiator context and token carrier confirms', () => {
    const r = modeB({ preCtl: getControl(READ_HEADERS) })
    assert.equal(r.confirmed, true, r.reason)
    assert.equal(r.modeBVerified, true)
  })
  it('@kernel FP: a GET pre-chain control adding or swapping initiator context never binds', () => {
    rejectsPreChain(
      modeB({ preCtl: getControl({ ...READ_HEADERS, 'sec-fetch-site': 'cross-site' }) }),
    )
    rejectsPreChain(modeB({ preCtl: getControl({ ...PROBE_HEADERS, origin: CROSS_SITE }) }))
  })
  it('@kernel FP: an unsafe other-method control dropping the token carrier stays bound (P0 8372d3c44e)', () => {
    rejectsPreChain(
      modeB({
        preCtl: {
          step: { method: 'DELETE', requestHeaders: { ...READ_HEADERS }, requestBody: '' },
        },
      }),
    )
  })
  it('@kernel real-transcript [redacted] cookie planes bind where masked alike, never on a visible mismatch', () => {
    const plane = (cookie: string) => ({ requestHeaders: { cookie }, attestedAuthHeaders: [] })
    const live = plane('[redacted]')
    assert.equal(credentialPlaneMatch(live, plane('[redacted]'), 'other_principal'), true)
    const masked = plane('sid=[redacted]; current_org=org-a')
    assert.equal(
      credentialPlaneMatch(masked, plane('sid=[redacted]; current_org=org-a'), 'other_principal'),
      true,
    )
    assert.equal(
      credentialPlaneMatch(masked, plane('sid=[redacted]; current_org=org-b'), 'other_principal'),
      false,
    )
    assert.equal(
      credentialPlaneMatch(masked, plane('sid=s2; current_org=org-a'), 'other_principal'),
      false,
    )
    assert.equal(
      credentialPlaneMatch(masked, plane('sid=s2; current_org=org-b'), 'other_principal'),
      false,
    )
    assert.equal(credentialPlaneMatch(live, plane('sid=s2'), 'other_principal'), false)
    // A masked plane never proves the probe's own principal (c60-80c664c601 G8 stays fail-closed there).
    assert.equal(
      credentialPlaneMatch(masked, plane('sid=[redacted]; current_org=org-a'), 'identical'),
      false,
    )
  })
})

// --- 5. rk2: session custody never sheds, reader identity, content negotiation (c60-f5e7249f93 / P0 340b0e03a0) ------

const CAP_VALUE = 'inv-7f3a91c2'
const capDigest = (v: string): string => createHash('sha256').update(v).digest('hex')
const CAP_BODY = `{"role":"admin","inviteCode":"${CAP_VALUE}"}`
/** A capability whose value rides the body beside a caller-set session Bearer (caller-auth custody). */
const bodyCapProbe = (headers: Headers) => ({
  step: {
    requestHeaders: { ...headers },
    requestBody: CAP_BODY,
    requestJson: JSON.parse(CAP_BODY),
  },
  extra: {
    actorPersona: null,
    wireCredentialProvenance: CAP_WIRE,
    injectedRequestDigests: [capDigest(CAP_VALUE)],
  },
})
const bodyCapControl = (headers: Headers, extra: Extra = { actorPersona: null }) => ({
  step: {
    requestHeaders: { ...headers },
    requestBody: CAP_BODY,
    requestJson: JSON.parse(CAP_BODY),
  },
  extra,
})
const BEARER_SESSION = { ...PROBE_HEADERS, authorization: 'Bearer rk2-session-a' }
const OFF_PLANE = { cookie: 'current_org=org-a' }
const withHeaders = (headers: Headers) => ({ step: { requestHeaders: { ...headers } } })
const READBACK_REASON = /post-chain 2xx readback/

describe('rk2 session custody never sheds (P0 340b0e03a0)', () => {
  it('@kernel FP: a session Bearer beside a body-carried capability never sheds (an anonymous 401 never binds)', () => {
    rejectsPreChain(
      modeB({ probe: bodyCapProbe(BEARER_SESSION), preCtl: bodyCapControl(PROBE_HEADERS) }),
    )
  })
  it('@kernel clean twin: the control re-carrying the session Bearer binds', () => {
    clearsPreChain(
      modeB({ probe: bodyCapProbe(BEARER_SESSION), preCtl: bodyCapControl(BEARER_SESSION) }),
    )
  })
  it('@kernel FP: a pre-chain control with no host-attested persona, or a non-login cap: actor, is never anonymous', () => {
    const probe = bodyCapProbe(PROBE_HEADERS)
    clearsPreChain(modeB({ probe, preCtl: bodyCapControl(PROBE_HEADERS) }))
    rejectsPreChain(
      modeB({ probe, preCtl: bodyCapControl(PROBE_HEADERS, { actorPersona: undefined }) }),
    )
    const capActor = { actorPersona: 'cap:hop_9:foreign_token' }
    rejectsPreChain(modeB({ probe, preCtl: bodyCapControl(PROBE_HEADERS, capActor) }))
  })
})

describe('rk2 readback reader identity (c60-f5e7249f93)', () => {
  const probe = withHeaders({ ...PROBE_HEADERS, ...OFF_PLANE })
  it('@kernel FP: the probe persona reading on a selector-only disjoint cookie swap credits no persisted impact', () => {
    const r = modeB({ probe, preCtl: probe, rb: withHeaders({ cookie: 'current_org=org-b' }) })
    assert.equal(r.confirmed, false, r.reason)
    assert.equal(r.failedStage, 'replay_mode', r.reason)
    assert.match(r.reason, READBACK_REASON)
    const dropped = modeB({ probe, preCtl: probe, rb: withHeaders({}) })
    assert.match(dropped.reason, READBACK_REASON)
  })
  it('@kernel FP: another persona of another tenant on its own disjoint jar never binds', () => {
    const owner = actor('owner_b')
    const rb = {
      step: {
        actor: { ...owner, tenant: 'org-b' },
        requestHeaders: { cookie: 'current_org=org-b' },
      },
      extra: { actorPersona: 'owner_b' },
    }
    const r = modeB({ probe, preCtl: probe, rb })
    assert.equal(r.confirmed, false, r.reason)
    assert.match(r.reason, READBACK_REASON)
  })
  it('@kernel clean twins: the probe persona on its own cookie plane; another same-tenant persona on its own jar', () => {
    const own = modeB({ probe, preCtl: probe, rb: withHeaders(OFF_PLANE) })
    assert.equal(own.confirmed, true, own.reason)
    const rb = {
      step: { actor: actor('owner_a'), requestHeaders: { cookie: 'sid=owner-session' } },
      extra: { actorPersona: 'owner_a' },
    }
    const other = modeB({ probe, preCtl: probe, rb })
    assert.equal(other.confirmed, true, other.reason)
  })
  it('@kernel unattested_reader: never a wholly disjoint jar; cookie-free or the same plane binds', () => {
    const plane = (h: Headers) => ({ requestHeaders: h, attestedAuthHeaders: [] })
    const p = plane(OFF_PLANE)
    const swap = plane({ cookie: 'current_org=org-b' })
    assert.equal(credentialPlaneMatch(p, swap, 'unattested_reader'), false)
    assert.equal(credentialPlaneMatch(p, swap, 'other_principal'), true)
    assert.equal(credentialPlaneMatch(p, plane(OFF_PLANE), 'unattested_reader'), true)
    assert.equal(
      credentialPlaneMatch(p, plane({ authorization: 'Bearer b' }), 'unattested_reader'),
      true,
    )
  })
})

describe('rk2 G9 content negotiation binds (c60-f5e7249f93)', () => {
  const vendor = (org: string): Headers => ({
    ...PROBE_HEADERS,
    accept: `application/vnd.${org}+json`,
  })
  it('@kernel FP: a pre-chain control negotiating another org vendor media type never binds', () => {
    rejectsPreChain(
      modeB({ probe: withHeaders(vendor('org-a')), preCtl: withHeaders(vendor('org-b')) }),
    )
    rejectsPreChain(
      modeB({ probe: withHeaders(vendor('org-a')), preCtl: withHeaders(PROBE_HEADERS) }),
    )
  })
  it('@kernel FP: a readback negotiating another org vendor media type credits no persisted impact', () => {
    const probe = withHeaders(vendor('org-a'))
    const r = modeB({
      probe,
      preCtl: probe,
      rb: withHeaders({ accept: 'application/vnd.org-b+json' }),
    })
    assert.equal(r.confirmed, false, r.reason)
    assert.match(r.reason, READBACK_REASON)
  })
  it('@kernel clean twin: every arm negotiating the probe media type confirms', () => {
    const probe = withHeaders(vendor('org-a'))
    const r = modeB({
      probe,
      preCtl: probe,
      rb: withHeaders({ accept: 'application/vnd.org-a+json' }),
    })
    assert.equal(r.confirmed, true, r.reason)
  })
  it('@kernel denied_control and readback planes bind Accept; content-type stays free off a compared body', () => {
    const planes = (h: Headers, method = 'POST', body = BODY): SealedRequestPlanes => ({
      origin: ORIGIN,
      method,
      pathAndQuery: ROLES,
      headers: { requestHeaders: h, attestedAuthHeaders: [] },
      body,
      armIdentity: PRE_W1_ARM_IDENTITY,
    })
    const a = planes({ accept: 'application/vnd.org-a+json', 'content-type': 'application/json' })
    const denied = { kind: 'denied_control', principal: 'same', body: { kind: 'equal' } } as const
    const read = { kind: 'any_operation', principal: 'other', body: 'free' } as const
    const b = planes({ accept: 'application/vnd.org-b+json' })
    assert.equal(sameTargetExceptValue(a, b, denied), false)
    assert.equal(
      sameTargetExceptValue(a, planes({ accept: 'application/vnd.org-b+json' }, 'GET', ''), read),
      false,
    )
    assert.equal(
      sameTargetExceptValue(a, planes({ accept: 'application/vnd.org-a+json' }), denied),
      true,
    )
    assert.equal(
      sameTargetExceptValue(a, planes({ accept: 'application/vnd.org-a+json' }, 'GET', ''), read),
      true,
    )
  })
})

describe('rk2 repeated header names under a denied control', () => {
  const plane = (h: Headers) => ({ requestHeaders: h, attestedAuthHeaders: [] })
  const probe = plane({ cookie: 'sid=s1', accept: 'a', Accept: 'b', 'x-org-id': 'org-a' })
  const noSkip = () => false
  it('@kernel an anonymous control may drop a whole repeated name (clean twin)', () => {
    assert.equal(nonCredHeadersCover(probe, plane({ 'x-org-id': 'org-a' }), noSkip), true)
  })
  it('@kernel FP: never one reading of a repeated name, never a swapped header, never a credentialed drop', () => {
    assert.equal(
      nonCredHeadersCover(probe, plane({ accept: 'a', 'x-org-id': 'org-a' }), noSkip),
      false,
    )
    assert.equal(nonCredHeadersCover(probe, plane({ 'x-org-id': 'org-b' }), noSkip), false)
    const credentialed = plane({ cookie: 'sid=s1', 'x-org-id': 'org-a' })
    assert.equal(nonCredHeadersCover(probe, credentialed, noSkip), false)
  })
})

describe('rk2 G9 read pairings: negotiation binds exactly, one-sided or differing never does', () => {
  const read = (h: Headers): SealedRequestPlanes => ({
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: ROLES,
    headers: { requestHeaders: h, attestedAuthHeaders: [] },
    body: '',
    armIdentity: PRE_W1_ARM_IDENTITY,
  })
  const none = { kind: 'none' } as const
  const readback = { kind: 'any_operation', principal: 'other', body: 'free' } as const
  it('@kernel FP: a repeated reader adding its own Accept never binds (COUNCIL-ARM-IDENTITY W1-KERNEL strict negotiation)', () => {
    // Absent binds only absent: host controls carry the probe's recorded wire negotiation (`withRecordedNegotiation`).
    assert.equal(sameTargetExceptValue(read({}), read({ accept: 'application/json' }), none), false)
    assert.equal(
      sameTargetExceptValue(read({}), read({ accept: 'application/vnd.org-b+json' }), readback),
      false,
    )
  })
  it('@kernel TP twin: a state readback adding its own lone generic Accept binds (recall-0e2d272afe)', () => {
    const stateReadback = { ...readback, body: 'state_readback' } as const
    assert.equal(
      sameTargetExceptValue(read({}), read({ accept: 'application/json' }), stateReadback),
      true,
    )
  })
  it('@kernel FP: a free readback (a media-type reference) binds a lone generic Accept exactly (P0 afd12d4401)', () => {
    assert.equal(
      sameTargetExceptValue(read({}), read({ accept: 'application/json' }), readback),
      false,
    )
  })
  it('@kernel TP twin: a write sending generic Accept confirms beside a readback that omits it (recall-0e2d272afe)', () => {
    const probe = withHeaders({ ...PROBE_HEADERS, accept: 'application/json' })
    const r = modeB({ probe, preCtl: probe, rb: withHeaders({}) })
    assert.equal(r.confirmed, true, r.reason)
  })
  it('@kernel clean twins: the same recorded Accept (or none on both) binds (repeated read and readback)', () => {
    const json = { accept: 'application/json' }
    assert.equal(sameTargetExceptValue(read(json), read({ ...json }), none), true)
    assert.equal(sameTargetExceptValue(read(json), read({ ...json }), readback), true)
    assert.equal(sameTargetExceptValue(read({}), read({}), readback), true)
  })
  it('@kernel FP: a repeated read or readback negotiating another vendor media type never binds', () => {
    const [a, b] = [
      read({ accept: 'application/vnd.org-a+json' }),
      read({ accept: 'application/vnd.org-b+json' }),
    ]
    assert.equal(sameTargetExceptValue(a, b, none), false)
    assert.equal(sameTargetExceptValue(a, b, readback), false)
  })
})
