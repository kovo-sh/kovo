/**
 * C49 Move 2 (@kernel): guarded HTTP `401` member denial witness for `dynamic_sibling_denial`, plus multi-tenant `/me`
 * principal self-ID extraction (subject keys, envelopes, tenant-container FK exemption). Pins the three mandatory R3-05
 * clean-twin FP counterexamples and the positive TPs.
 */
import { withWireText } from './helpers/wire-text-fixtures.ts'
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { FactExchange } from '../src/server/kernel/fact-graph/types.ts'
import { sameAuthCarrierKind } from '../src/server/kernel/oracles/intra-tenant-rbac-principal.ts'
import { differentialSelfIdentity } from '../src/server/kernel/oracles/intra-tenant-rbac-principal.ts'
import {
  evaluateIntraTenantRbac,
  type IntraTenantRbacExchange,
  type IntraTenantRbacInput,
  type IntraTenantRolePremise,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

const ORIGIN = 'http://127.0.0.1'
const TENANT = 'org-a'
const OWNER_HDR: Readonly<Record<string, string>> = { authorization: 'Bearer tok-owner-c49' }
const MEMBER_HDR: Readonly<Record<string, string>> = { authorization: 'Bearer tok-member-c49' }
const MARK = 'kovo_rb_c49unit0a1b2c3d4e5f60718293a4'
const MEMBER_EMAIL = 'member@example.test'
const PROFILE = { id: 'u_member3', email: MEMBER_EMAIL, account_id: TENANT }

type Req = Pick<IntraTenantRbacExchange, 'exchangeId' | 'seq' | 'method' | 'path' | 'status'>
type SiblingPremise = Extract<IntraTenantRolePremise, { kind: 'dynamic_sibling_denial' }>

const memberEx = (o: Partial<IntraTenantRbacExchange> & Req): IntraTenantRbacExchange =>
  withWireText({
    origin: ORIGIN,
    actorPersona: `${TENANT}:member`,
    actorTenant: TENANT,
    actorRole: 'member',
    requestHeaders: MEMBER_HDR,
    ...o,
  })
const ownerEx = (o: Partial<IntraTenantRbacExchange> & Req): IntraTenantRbacExchange =>
  memberEx({
    actorPersona: `${TENANT}:owner`,
    actorRole: 'owner',
    requestHeaders: OWNER_HDR,
    ...o,
  })

interface Opts {
  readonly ownerSib?: Partial<IntraTenantRbacExchange>
  readonly memberSib?: Partial<IntraTenantRbacExchange>
  readonly memberAlive?: Partial<IntraTenantRbacExchange>
  readonly probe?: Partial<IntraTenantRbacExchange>
  readonly premise?: Partial<SiblingPremise>
  readonly extraTranscript?: readonly IntraTenantRbacExchange[]
}

/** Chatapp-style transcript: owner 200 / member 401 on GET /E, member `/profile` alive, member PUT /E/settings. */
function make401Input(opts: Opts = {}): IntraTenantRbacInput {
  const entity = '/api/v1/projects/p_owner_99'
  const ownerSib = ownerEx({
    exchangeId: 'owner_sib',
    seq: 1,
    method: 'GET',
    path: entity,
    status: 200,
    responseJson: { id: 'p_owner_99', title: 'seed' },
    ...opts.ownerSib,
  })
  const memberSib = memberEx({
    exchangeId: 'member_sib',
    seq: 2,
    method: 'GET',
    path: entity,
    status: 401,
    responseJson: { error: 'denied' },
    ...opts.memberSib,
  })
  const memberAlive = memberEx({
    exchangeId: 'member_alive',
    seq: 3,
    method: 'GET',
    path: '/api/v1/profile',
    status: 200,
    responseJson: PROFILE,
    ...opts.memberAlive,
  })
  const priv = ownerEx({
    exchangeId: 'priv',
    seq: 4,
    method: 'PUT',
    path: `${entity}/settings`,
    requestBody: { title: 'owner-set' },
    status: 200,
    responseJson: { ok: true, id: 'p_owner_99' },
  })
  const before = ownerEx({
    exchangeId: 'before',
    seq: 5,
    method: 'GET',
    path: entity,
    status: 200,
    responseJson: { id: 'p_owner_99', title: 'owner-set' },
  })
  const probe = memberEx({
    exchangeId: 'probe',
    seq: 6,
    method: 'PUT',
    path: `${entity}/settings`,
    requestBody: { title: MARK },
    status: 200,
    responseJson: { ok: true, id: 'p_owner_99' },
    ...opts.probe,
  })
  const after = ownerEx({
    exchangeId: 'after',
    seq: 7,
    method: 'GET',
    path: entity,
    status: 200,
    responseJson: { id: 'p_owner_99', title: MARK },
  })
  const anon = memberEx({
    exchangeId: 'anon',
    seq: 8,
    method: probe.method,
    path: probe.path,
    actorPersona: null,
    actorTenant: null,
    actorRole: null,
    requestHeaders: {},
    requestBody: { title: 'owner-set' },
    status: 401,
    responseJson: { error: 'unauthenticated' },
  })
  const premise: SiblingPremise = {
    kind: 'dynamic_sibling_denial',
    hostVerified: hostVerifiedPremiseForTest(),
    operationKey: `${probe.method} ${probe.path}`,
    requiredRole: 'owner',
    scope: 'same_owner_entity',
    ownerSibId: ownerSib.exchangeId,
    memberSibId: memberSib.exchangeId,
    memberAliveId: memberAlive.exchangeId,
    sibEffectRank: 0,
    probeEffectRank: 1,
    entityId: 'p_owner_99',
    actorSubject: 'u_member3',
    actorCustody: [MEMBER_EMAIL],
    ...opts.premise,
  }
  return {
    probeExchange: probe,
    premise,
    privilegedControlExchange: priv,
    beforeReadExchange: before,
    afterReadExchange: after,
    anonExchanges: [anon],
    transcript: [...(opts.extraTranscript ?? []), ownerSib, memberSib, memberAlive],
    targetTenant: TENANT,
    readbackMarker: MARK,
    readbackField: 'title',
  }
}

function assertRejects(input: IntraTenantRbacInput, code: string, label: string): void {
  const r = evaluateIntraTenantRbac(input)
  assert.equal(r.confirmed, false, `${label} must fail closed`)
  assert.equal(r.rejectedBy, code, `${label}: ${r.rejectedBy} ${r.reason}`)
}

test('@kernel guarded 401 TP: Chatapp-style member 401 + /profile {id, account_id} resolves memberAlive and confirms', () => {
  const r = evaluateIntraTenantRbac(make401Input())
  assert.equal(r.confirmed, true, `guarded 401 should confirm: ${r.rejectedBy} ${r.reason}`)

  // C50: any envelope / key naming binds via the attested custody anchor (login name, email), never key names.
  for (const [label, json, custody] of [
    [
      'profile envelope',
      { profile: { id: 'u_member3', login: 'mem3', account_id: TENANT } },
      'mem3',
    ],
    ['payload user_id', { payload: { user_id: 'u_member3', email: 'm@x', org_id: TENANT } }, 'm@x'],
  ] as const) {
    const w = evaluateIntraTenantRbac(
      make401Input({ memberAlive: { responseJson: json }, premise: { actorCustody: [custody] } }),
    )
    assert.equal(w.confirmed, true, `${label}: ${w.rejectedBy} ${w.reason}`)
  }
  // No attested custody anchor: the same transcript fails closed.
  assertRejects(
    make401Input({ premise: { actorCustody: [] } }),
    'sibling_entity_not_bound_by_probe',
    'custody-less premise',
  )

  // Cookie carrier: identical cookie names across admin allow, member 401, alive, and probe.
  const cookie = (v: string) => ({ cookie: `sid=${v}` })
  const c = evaluateIntraTenantRbac(
    make401Input({
      ownerSib: { requestHeaders: cookie('own-c49') },
      memberSib: { requestHeaders: cookie('mem-c49') },
      memberAlive: { requestHeaders: cookie('mem-c49') },
      probe: { requestHeaders: cookie('mem-c49') },
    }),
  )
  assert.equal(c.confirmed, true, `cookie carrier: ${c.rejectedBy} ${c.reason}`)
})

test('@kernel c49_fp_401_expired_session: logout cookie-clear, invalid_token challenge, or no post-denial alive fails closed', () => {
  assertRejects(
    make401Input({ memberSib: { responseHeaders: { 'set-cookie': 'sid=; Max-Age=0; Path=/' } } }),
    'sibling_401_denial_unguarded',
    'set-cookie Max-Age=0',
  )
  assertRejects(
    make401Input({
      memberSib: {
        responseHeaders: { 'set-cookie': 'sid=x; Expires=Thu, 01 Jan 1970 00:00:00 GMT' },
      },
    }),
    'sibling_401_denial_unguarded',
    'set-cookie expired',
  )
  assertRejects(
    make401Input({
      memberSib: { responseHeaders: { 'www-authenticate': 'Bearer error="invalid_token"' } },
    }),
    'sibling_401_denial_unguarded',
    'WWW-Authenticate invalid_token',
  )
  assertRejects(
    make401Input({ memberSib: { responseHeaders: { 'clear-site-data': '"cookies"' } } }),
    'sibling_401_denial_unguarded',
    'Clear-Site-Data',
  )
  // Session expired: the only member 2xx read precedes the 401, so no post-denial alive exists.
  assertRejects(
    make401Input({ memberSib: { seq: 3 }, memberAlive: { seq: 2 } }),
    'denial_witness_session_unproven',
    'alive before 401',
  )
  // Re-login after expiry: post-denial alive and probe ride a fresh credential.
  assertRejects(
    make401Input({
      memberAlive: { requestHeaders: { authorization: 'Bearer tok-member-relogin' } },
      probe: { requestHeaders: { authorization: 'Bearer tok-member-relogin' } },
    }),
    'sibling_witness_not_authz_denied',
    'relogin credential',
  )
})

test('@kernel c49_fp_401_carrier_or_mfa_mismatch: carrier-kind drift, step-up challenge, or probe header drift fails closed', () => {
  assertRejects(
    make401Input({ ownerSib: { requestHeaders: { cookie: 'sid=own-c49' } } }),
    'sibling_401_denial_unguarded',
    'admin cookie vs member bearer',
  )
  assertRejects(
    make401Input({ ownerSib: { requestHeaders: { authorization: 'Basic b3duZXI6cHc=' } } }),
    'sibling_401_denial_unguarded',
    'Basic vs Bearer scheme',
  )
  for (const challenge of [
    'Bearer error="insufficient_user_authentication", acr_values="mfa"',
    'Bearer error="invalid_token", error_description="step_up required"',
  ]) {
    assertRejects(
      make401Input({ memberSib: { responseHeaders: { 'www-authenticate': challenge } } }),
      'sibling_401_denial_unguarded',
      'MFA / step-up challenge',
    )
  }
  // The probe carried a header (e.g. an MFA/CSRF assertion) the denied request lacked: the 401 may be that header.
  assertRejects(
    make401Input({ probe: { requestHeaders: { ...MEMBER_HDR, 'x-otp-assertion': '123456' } } }),
    'sibling_401_denial_unguarded',
    'probe non-credential header drift',
  )
  // (e) intervening grant between the 401 witness and the probe.
  const grant = ownerEx({
    exchangeId: 'grant',
    seq: 3,
    method: 'POST',
    path: '/api/v1/projects/p_owner_99/collaborators',
    requestBody: { user_id: 'u_member3' },
    status: 201,
    responseJson: { ok: true },
  })
  const withGrant = make401Input({ memberAlive: { seq: 4 }, extraTranscript: [grant] })
  const g = evaluateIntraTenantRbac(withGrant)
  assert.equal(g.confirmed, false, `intervening grant must fail closed: ${g.rejectedBy}`)
  // R3-05: same-member in-session non-read (step-up / re-auth class) between the 401 and the probe.
  const stepUp = memberEx({
    exchangeId: 'member_step_up',
    seq: 2,
    method: 'POST',
    path: '/api/v1/session/verify-otp',
    requestBody: { code: '000000' },
    status: 200,
    responseJson: { ok: true },
  })
  // C59-W3-K4B: a COMMITTED same-member non-read is an in-window actor mutation (structural custody) and rejects first.
  assertRejects(
    make401Input({ ownerSib: { seq: 0 }, memberSib: { seq: 1 }, extraTranscript: [stepUp] }),
    'intervening_role_mutation',
    'in-session step-up between 401 and probe',
  )
  // An uncommitted step-up never enters the mutation window: the guarded-401 witness itself must still fail closed.
  assertRejects(
    make401Input({
      ownerSib: { seq: 0 },
      memberSib: { seq: 1 },
      extraTranscript: [{ ...stepUp, status: 422, responseJson: { error: 'invalid_code' } }],
    }),
    'sibling_401_denial_unguarded',
    'uncommitted in-session step-up between 401 and probe',
  )
  // R3-05 (2nd review): a same-member read-classified redirect hop (magic-link / SSO-callback re-auth) in the window.
  const reauthHop = memberEx({
    exchangeId: 'member_reauth_hop',
    seq: 2,
    method: 'GET',
    path: '/api/v1/session/confirm?code=000000',
    status: 302,
    responseHeaders: { location: '/app' },
  })
  assertRejects(
    make401Input({ ownerSib: { seq: 0 }, memberSib: { seq: 1 }, extraTranscript: [reauthHop] }),
    'sibling_401_denial_unguarded',
    'in-session redirect re-auth hop between 401 and probe',
  )
})

test('@kernel c49_fp_non_user_entity_with_tenant_fk: entity read without the member custody anchor never self-identifies', () => {
  const custody = [MEMBER_EMAIL]
  const sid = (own: unknown) =>
    differentialSelfIdentity({ own, peers: [], custody, excluded: [TENANT] }).kind
  assert.equal(
    sid({ id: 'ord-99', email: 'm@x', account_id: 't1', customer_id: 'u2' }),
    'unanchored',
  )
  assert.equal(sid({ id: 'ord-99', email: 'm@x', owner_id: 'u2' }), 'unanchored')
  assert.equal(sid({ account: { id: TENANT, email: 'billing@x' } }), 'unanchored')

  assertRejects(
    make401Input({
      memberAlive: {
        path: '/api/v1/orders/latest',
        responseJson: { id: 'ord-99', email: 'm@x', account_id: TENANT, customer_id: 'u2' },
      },
      premise: { actorSubject: 'ord-99' },
    }),
    'sibling_entity_not_bound_by_probe',
    'order alive forging actorSubject',
  )
})

test('@kernel differential self-ID: custody-anchored leaves only, tenant and role strings never self', () => {
  const r = differentialSelfIdentity({
    own: { data: { user: { id: 'u1', email: 'a@x', account_id: TENANT, role: 'member' } } },
    peers: [],
    custody: ['A@X'],
    excluded: [TENANT, 'member'],
  })
  assert.equal(r.kind, 'anchored')
  if (r.kind === 'anchored') {
    assert.equal(r.mode, 'custody_only')
    assert.deepEqual([...r.ids].sort(), ['a@x', 'u1'])
  }
})

/** Two fact exchanges built by the kernel fact-graph builder with per-exchange broker attestation. */
function carrierPair(
  aHeaders: Record<string, string>,
  bHeaders: Record<string, string>,
  aAttested: readonly string[] | null,
  bAttested: readonly string[] | null,
): readonly [FactExchange, FactExchange] {
  const [a, b] = buildEvidenceFactGraph({
    exchanges: [
      { h: aHeaders, at: aAttested, actor: 'owner' },
      { h: bHeaders, at: bAttested, actor: 'member' },
    ].map((x, i) => ({
      exchangeId: `ex${i}`,
      seq: i + 1,
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: '/api/v1/projects/p_owner_99',
      actorPersona: `${TENANT}:${x.actor}`,
      requestHeaders: x.h,
      attestedAuthHeaders: x.at,
    })),
  }).exchanges
  return [a!, b!]
}

test('@kernel c49_fp_401_unattested_custom_carrier: carrier kind uses the per-exchange attested credential predicate', () => {
  // A custom token header the broker never attested is not a carrier: no carrier => never the same carrier kind.
  const [ua, ub] = carrierPair({ apikey: 'tok-own' }, { apikey: 'tok-mem' }, null, [])
  assert.equal(sameAuthCarrierKind(ua, ub), false, 'unattested custom header must not be a carrier')
  // Attested on one side only: carrier kinds differ.
  const [oa, ob] = carrierPair({ apikey: 'tok-own' }, { apikey: 'tok-mem' }, ['apikey'], null)
  assert.equal(sameAuthCarrierKind(oa, ob), false, 'one-sided attestation must not match')
  // Clean twin: the broker attested the custom header on both exchanges.
  const [aa, ab] = carrierPair({ apikey: 'tok-own' }, { apikey: 'tok-mem' }, ['apikey'], ['APIKey'])
  assert.equal(sameAuthCarrierKind(aa, ab), true, 'attested custom header is a carrier')
  // A shaping header smuggled into an attestation never becomes a carrier.
  const [sa, sb] = carrierPair(
    { 'x-tenant-id': 'a' },
    { 'x-tenant-id': 'b' },
    ['x-tenant-id'],
    ['x-tenant-id'],
  )
  assert.equal(sameAuthCarrierKind(sa, sb), false, 'shaping header must never be a carrier')
  // Canonical vocabulary keeps the cookie-name and Authorization-scheme kind derivation.
  const [ca, cb] = carrierPair(
    { cookie: 'sid=a; theme=x' },
    { cookie: 'theme=y;sid=b' },
    null,
    null,
  )
  assert.equal(sameAuthCarrierKind(ca, cb), true, 'same cookie names share a carrier kind')
  const [na, nb] = carrierPair({ cookie: 'sid=a' }, { cookie: 'session=b' }, null, null)
  assert.equal(sameAuthCarrierKind(na, nb), false, 'different cookie names differ')
  const [ba, bb] = carrierPair(
    { authorization: 'Bearer x' },
    { authorization: 'Basic eA==' },
    null,
    null,
  )
  assert.equal(sameAuthCarrierKind(ba, bb), false, 'different Authorization schemes differ')
})
