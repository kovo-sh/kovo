/**
 * C71-SIGNOFF a + b: denied-control contract parity is name-free.
 *   a. An extra control key the probe lacks is admitted only when every value of it is custodied (served by an earlier
 *      2xx response, issued by a response header / `Set-Cookie`, or host-attached as a jar cookie on the control), never
 *      by how its name sounds: an unattested `csrf_token` / `token` rejects, a custodied key named anything passes.
 *   b. Parity route templates collapse a segment only when it is a shape id or an id the target served: a denial on
 *      `/users/billing` never stands in for a served `/users/profile`.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { DEFAULT_ORACLE_SPEC_REGISTRY } from '../src/server/oracle-spec.ts'
import {
  assertLegitimateControl,
  type ControlLegitimacyExchange,
} from '../src/server/proof-kernel/control-legitimacy.ts'
import { isCustodiedExtraKey } from '../src/server/proof-kernel/control-extra-key-custody.ts'
import {
  attestedServedIds,
  parityRouteTemplate,
} from '../src/server/proof-kernel/control-route-template.ts'

const scopeSpec = DEFAULT_ORACLE_SPEC_REGISTRY.get('v8:cryptographic_scope_replay')!
const authzSpec = DEFAULT_ORACLE_SPEC_REGISTRY.get('impact:authorization')!
const FILE = '/api/v1/files/f-b9/content'
const SERVED = 'srv-nonce-7f3a91c2'
const noEcho = {
  echoText: (e: ControlLegitimacyExchange): string => e.pathAndQuery ?? '',
  is2xx: (status: number | null | undefined): boolean => status === 200,
  isRedirect: (status: number | null | undefined): boolean => status === 302,
  sameOrigin: (a: ControlLegitimacyExchange, b: ControlLegitimacyExchange): boolean =>
    (a.origin ?? null) === (b.origin ?? null),
}

const ex = (
  id: string,
  pathAndQuery: string,
  status: number,
  more: Partial<ControlLegitimacyExchange> = {},
): ControlLegitimacyExchange => ({
  id,
  method: 'GET',
  route: pathAndQuery.split('?')[0]!,
  pathAndQuery,
  actorHandle: 'member_a',
  actorRole: 'member',
  actorAuth: 'bearer',
  status,
  requestHeaders: { accept: 'application/json' },
  body: status === 200 ? '{"fileId":"f-b9","content":"summary"}' : '{"error":"invalid_signature"}',
  timestampMs: 2000,
  ...more,
})
const probe = ex('prb', `${FILE}?sig=validsig0001`, 200, { timestampMs: 3000 })
const issuer = (
  body: unknown,
  more: Partial<ControlLegitimacyExchange> = {},
): ControlLegitimacyExchange =>
  ex('issuer', '/api/v1/files/f-a1/share-link', 200, {
    method: 'POST',
    body: JSON.stringify(body),
    timestampMs: 1000,
    ...more,
  })
const scoped = (control: ControlLegitimacyExchange, prior: ControlLegitimacyExchange[] = []) =>
  assertLegitimateControl({
    spec: scopeSpec,
    control,
    probe,
    allEntries: [...prior, control, probe],
  })
const extraKeyRejection = /extraneous query parameter\(s\) \[/

test('a: an unattested extra control key rejects whatever its name sounds like', () => {
  for (const key of ['csrf_token', 'token', 'nonce', 'aud', 'x_c71']) {
    const r = scoped(ex('ctl', `${FILE}?sig=tampered01&${key}=parity-unattested-value`, 403))
    assert.equal(r.ok, false, key)
    assert.match(r.reason, extraKeyRejection, key)
  }
})

test('a: a custodied extra control key is admitted whatever its name is', () => {
  const ctl = (key: string, more: Partial<ControlLegitimacyExchange> = {}) =>
    ex('ctl', `${FILE}?sig=tampered01&${key}=${SERVED}`, 403, more)
  for (const key of ['csrf_token', 'zq', 'tenant_id']) {
    const r = scoped(ctl(key), [issuer({ link: { nonce: SERVED } })])
    assert.doesNotMatch(r.reason, extraKeyRejection, `${key}: ${r.reason}`)
  }
  const setCookie = issuer(
    {},
    { responseHeaders: { 'set-cookie': `k7=${SERVED}; Path=/; HttpOnly` } },
  )
  assert.doesNotMatch(scoped(ctl('csrf_token'), [setCookie]).reason, extraKeyRejection)
  const header = issuer({}, { responseHeaders: { 'x-request-nonce': SERVED } })
  assert.doesNotMatch(scoped(ctl('csrf_token'), [header]).reason, extraKeyRejection)
  const markup = issuer(null, { body: `<form><input type="hidden" value="${SERVED}"></form>` })
  assert.doesNotMatch(scoped(ctl('csrf_token'), [markup]).reason, extraKeyRejection)
  const jar = ctl('csrf_token', {
    requestHeaders: { accept: 'application/json', cookie: `csrf=${SERVED}` },
    wireCredentialProvenance: {
      authenticated: true,
      source: 'session_jar',
      sources: ['session_jar'],
      personaHandle: null,
      session: 's1',
      headerNames: [],
      cookieNames: ['csrf'],
      vaultCookieNames: [],
      jarCookieNames: ['csrf'],
      vaultHeaderNames: [],
      callerAuthHeaderNames: [],
      authMutated: false,
    },
  })
  assert.equal(isCustodiedExtraKey([SERVED], jar, probe.id, [jar, probe], noEcho), true)
})

test('a: reflected, later, arm-served, or partially custodied values are not custody', () => {
  const ctl = ex('ctl', `${FILE}?sig=tampered01&csrf_token=${SERVED}`, 403)
  const echoed = issuer({ nonce: SERVED }, { pathAndQuery: `/api/v1/echo?v=${SERVED}` })
  assert.match(scoped(ctl, [echoed]).reason, extraKeyRejection)
  const later = issuer({ nonce: SERVED }, { timestampMs: 2500 })
  assert.match(scoped(ctl, [later]).reason, extraKeyRejection)
  const denied = issuer({ nonce: SERVED }, { status: 403 })
  assert.match(scoped(ctl, [denied]).reason, extraKeyRejection)
  const fromProbe = { ...probe, body: JSON.stringify({ nonce: SERVED }) }
  assert.equal(isCustodiedExtraKey([SERVED], ctl, fromProbe.id, [ctl, fromProbe], noEcho), false)
  const src = issuer({ nonce: SERVED })
  assert.equal(
    isCustodiedExtraKey([SERVED, 'forged'], ctl, probe.id, [src, ctl, probe], noEcho),
    false,
  )
  assert.equal(isCustodiedExtraKey([], ctl, probe.id, [src, ctl, probe], noEcho), false)
})

test('a: generic or case-variant served values are coincidence, not custody (R3-05 review)', () => {
  const generic = issuer(
    { ok: 'true', mode: 'no-cache' },
    {
      responseHeaders: { 'access-control-allow-credentials': 'true', 'cache-control': 'no-cache' },
    },
  )
  for (const value of ['true', 'no-cache']) {
    const r = scoped(ex('ctl', `${FILE}?sig=tampered01&download=${value}`, 403), [generic])
    assert.equal(r.ok, false, value)
    assert.match(r.reason, extraKeyRejection, value)
  }
  const flipped = SERVED.toUpperCase()
  const r = scoped(ex('ctl', `${FILE}?sig=tampered01&zq=${flipped}`, 403), [
    issuer({ nonce: SERVED }),
  ])
  assert.match(r.reason, extraKeyRejection)
  const src = issuer({ nonce: SERVED })
  assert.equal(isCustodiedExtraKey([flipped], src, probe.id, [src, probe], noEcho), false)
})

test('a: a custodied value never relaxes a contract without a persona/role/signature axis', () => {
  const authBypass = DEFAULT_ORACLE_SPEC_REGISTRY.get('auth_bypass')!
  const ctl = ex('ctl', `${FILE}?csrf_token=${SERVED}`, 401, {
    actorHandle: null,
    actorAuth: 'unknown',
  })
  const anonProbe = ex('prb', FILE, 200, {
    actorHandle: null,
    actorAuth: 'unknown',
    timestampMs: 3000,
  })
  const r = assertLegitimateControl({
    spec: authBypass,
    control: ctl,
    probe: anonProbe,
    allEntries: [issuer({ nonce: SERVED }), ctl, anonProbe],
  })
  assert.equal(r.ok, false)
  assert.match(r.reason, extraKeyRejection)
})

test('a 4D-14: control and probe query keys read one decoded plane (percent-encoded spellings match)', () => {
  const run = (ctlQuery: string, prbQuery: string) => {
    const prb = ex('prb', `${FILE}?sig=validsig0001&${prbQuery}`, 200, { timestampMs: 3000 })
    const ctl = ex('ctl', `${FILE}?sig=tampered01&${ctlQuery}`, 403)
    return assertLegitimateControl({
      spec: scopeSpec,
      control: ctl,
      probe: prb,
      allEntries: [ctl, prb],
    })
  }
  for (const [ctlQuery, prbQuery] of [
    ['filter%5Bid%5D=1', 'filter[id]=1'],
    ['filter[id]=1', 'filter%5Bid%5D=1'],
    ['Filter%5BId%5D=1', 'filter%5bid%5d=1'],
  ]) {
    const r = run(ctlQuery!, prbQuery!)
    assert.equal(r.ok, true, `${ctlQuery} vs ${prbQuery}: ${r.reason}`)
  }
  // Clean twins: a genuinely added key, or an encoded `&` inside one key, stays an extraneous control key.
  for (const [ctlQuery, prbQuery, key] of [
    ['filter%5Bid%5D=1&extra=1', 'filter[id]=1', 'extra'],
    ['a%26b=1', 'a=1&b=1', 'a&b'],
    ['a%3Db=1', 'a=b%3D1', 'a=b'],
  ]) {
    const r = run(ctlQuery!, prbQuery!)
    assert.equal(r.ok, false, ctlQuery)
    assert.match(r.reason, new RegExp(`extraneous query parameter\\(s\\) \\[${key}\\]`), ctlQuery)
  }
})

const authz = (
  control: ControlLegitimacyExchange,
  served: ControlLegitimacyExchange,
  prior: ControlLegitimacyExchange[] = [],
) =>
  assertLegitimateControl({
    spec: authzSpec,
    control,
    probe: served,
    allEntries: [...prior, control, served],
  })
const routeRejection = /does not match probe route/

test('b: unattested literal siblings never collapse onto one parity template', () => {
  const ctl = ex('ctl', '/api/users/billing', 403, { actorHandle: 'bob' })
  const prb = ex('prb', '/api/users/profile', 200, { actorHandle: 'alice', timestampMs: 3000 })
  const r = authz(ctl, prb)
  assert.equal(r.ok, false)
  assert.match(r.reason, routeRejection)
  assert.equal(parityRouteTemplate('/api/users/billing', new Map(), null), '/api/users/billing')
})

test('b: shape ids and target-served ids collapse cleanly', () => {
  const none = new Map<string, Map<string, Set<string>>>()
  assert.equal(parityRouteTemplate('/api/v2/users/1042/', none, null), '/api/v2/users/:id')
  assert.equal(
    parityRouteTemplate('/api/users/7c9e6679-7425-40de-944b-e07fc1f90ae7', none, null),
    '/api/users/:id',
  )
  const shapeCtl = ex('ctl', '/api/users/1042', 403, { actorHandle: 'bob' })
  const shapePrb = ex('prb', '/api/users/2087', 200, { actorHandle: 'alice', timestampMs: 3000 })
  assert.doesNotMatch(authz(shapeCtl, shapePrb).reason, routeRejection)

  const listing = ex('list', '/api/users', 200, {
    body: JSON.stringify({ items: [{ slug: 'billing' }, { slug: 'profile' }] }),
    timestampMs: 500,
  })
  const ctl = ex('ctl', '/api/users/billing', 403, { actorHandle: 'bob' })
  const prb = ex('prb', '/api/users/profile', 200, { actorHandle: 'alice', timestampMs: 3000 })
  assert.doesNotMatch(authz(ctl, prb, [listing]).reason, routeRejection)
  const ids = attestedServedIds([listing, ctl, prb], new Set(['ctl', 'prb']), noEcho, ctl)
  assert.equal(
    parityRouteTemplate('/api/users/Billing', ids, '/api/users/profile'),
    '/api/users/:id',
  )
  // Only one side attested: the other literal stays literal.
  const half = ex('list', '/api/users', 200, {
    body: JSON.stringify({ items: [{ slug: 'billing' }] }),
    timestampMs: 500,
  })
  assert.match(authz(ctl, prb, [half]).reason, routeRejection)
  // A listing that merely echoes its own request target (even percent-encoded) attests nothing.
  const echo = ex('list', '/api/users?q=profile&r=billing', 200, {
    body: JSON.stringify({ q: 'profile', r: 'billing' }),
    timestampMs: 500,
  })
  assert.match(authz(ctl, prb, [echo]).reason, routeRejection)
  const encodedEcho = ex('list', '/api/users?q=%70rofile&r=%62illing', 200, {
    body: JSON.stringify({ q: 'profile', r: 'billing' }),
    timestampMs: 500,
  })
  assert.match(authz(ctl, prb, [encodedEcho]).reason, routeRejection)
  // A leaf another collection served (a role value on a profile read) never attests a segment here.
  const elsewhere = ex('other', '/api/accounts', 200, {
    body: JSON.stringify({ items: [{ role: 'billing' }, { role: 'profile' }] }),
    timestampMs: 500,
  })
  assert.match(authz(ctl, prb, [elsewhere]).reason, routeRejection)
  const admin = ex('ctl', '/api/users/admin', 403, { actorHandle: 'bob' })
  const roleLeaf = ex('me', '/api/me', 200, { body: '{"role":"admin"}', timestampMs: 500 })
  assert.match(authz(admin, shapePrb, [roleLeaf]).reason, routeRejection)
  // R3-05 review: a static action segment (e.g. `admin`) never collapses even when `/api/users` serves `"role":"admin"`.
  const usersWithAdminRole = ex('list', '/api/users', 200, {
    body: JSON.stringify({ items: [{ id: '1042', role: 'admin' }] }),
    timestampMs: 500,
  })
  assert.match(authz(admin, shapePrb, [usersWithAdminRole]).reason, routeRejection)
  // R3-05 review: a cross-origin listing never attests route segments on the target origin.
  const foreignListing = ex('list', '/api/users', 200, {
    origin: 'https://other.example',
    body: JSON.stringify({ items: [{ slug: 'billing' }, { slug: 'profile' }] }),
    timestampMs: 500,
  })
  const origCtl = { ...ctl, origin: 'https://target.example' }
  const origPrb = { ...prb, origin: 'https://target.example' }
  assert.match(authz(origCtl, origPrb, [foreignListing]).reason, routeRejection)
})

test('b: served ids equate only under one JSON field path, never by route vocabulary (pmr-88e30a6bc8b0)', () => {
  // Two served literals of different evidence (a slug vs a role value) never share `:id`.
  const mixed = ex('list', '/api/users', 200, {
    body: JSON.stringify({ items: [{ slug: 'billing', role: 'profile' }] }),
    timestampMs: 500,
  })
  const ctl = ex('ctl', '/api/users/billing', 403, { actorHandle: 'bob' })
  const prb = ex('prb', '/api/users/profile', 200, { actorHandle: 'alice', timestampMs: 3000 })
  assert.match(authz(ctl, prb, [mixed]).reason, routeRejection)
  // A served role value never stands in for a shape id, whatever the segment spells.
  const roles = ex('list', '/api/users', 200, {
    body: JSON.stringify({ items: [{ id: '1042', role: 'billing' }] }),
    timestampMs: 500,
  })
  const shapePrb = ex('prb', '/api/users/2087', 200, { actorHandle: 'alice', timestampMs: 3000 })
  assert.match(authz(ctl, shapePrb, [roles]).reason, routeRejection)
  const ids = attestedServedIds([roles], new Set(), noEcho, roles)
  assert.equal(
    parityRouteTemplate('/api/users/billing', ids, '/api/users/2087'),
    '/api/users/billing',
  )
  assert.equal(parityRouteTemplate('/api/users/billing', ids, null), '/api/users/:id')
  // Name-free: any literal the collection served under the peer's own field path collapses, however it reads.
  const names = ex('list', '/api/users', 200, {
    body: JSON.stringify({ items: [{ name: 'alice' }, { name: 'settings' }, { name: 'admin' }] }),
    timestampMs: 500,
  })
  const namePrb = ex('prb', '/api/users/alice', 200, { actorHandle: 'alice', timestampMs: 3000 })
  for (const seg of ['settings', 'admin']) {
    const named = ex('ctl', `/api/users/${seg}`, 403, { actorHandle: 'bob' })
    assert.doesNotMatch(authz(named, namePrb, [names]).reason, routeRejection, seg)
  }
})

test('b: literal :id placeholder segment never collapses onto a concrete served or shape id (R3-05 review)', () => {
  const listing = ex('list', '/api/users', 200, {
    body: JSON.stringify({ items: [{ slug: 'billing', role: 'profile' }] }),
    timestampMs: 500,
  })
  const ids = attestedServedIds([listing], new Set(), noEcho, listing)
  assert.equal(
    parityRouteTemplate('/api/users/profile', ids, '/api/users/:id'),
    '/api/users/profile',
  )
  assert.equal(parityRouteTemplate('/api/users/2087', ids, '/api/users/:id'), '/api/users/2087')
  assert.equal(parityRouteTemplate('/api/users/2087', ids, '/api/users/:ID'), '/api/users/2087')
  const literalCtl = ex('ctl', '/api/users/:id', 403, { actorHandle: 'bob' })
  const upperCtl = ex('ctl', '/api/users/:ID', 403, { actorHandle: 'bob' })
  const servedPrb = ex('prb', '/api/users/profile', 200, {
    actorHandle: 'alice',
    timestampMs: 3000,
  })
  const shapePrb = ex('prb', '/api/users/2087', 200, { actorHandle: 'alice', timestampMs: 3000 })
  const subMutPrb = ex('prb', '/api/users/2087/export', 200, {
    method: 'POST',
    actorHandle: 'alice',
    timestampMs: 3000,
  })
  assert.match(authz(literalCtl, servedPrb, [listing]).reason, routeRejection)
  assert.match(authz(literalCtl, shapePrb, [listing]).reason, routeRejection)
  assert.match(authz(upperCtl, shapePrb, [listing]).reason, routeRejection)
  assert.match(authz(literalCtl, subMutPrb, [listing]).reason, routeRejection)
  const servedCtl = ex('ctl', '/api/users/profile', 403, { actorHandle: 'bob' })
  const literalPrb = ex('prb', '/api/users/:id', 200, { actorHandle: 'alice', timestampMs: 3000 })
  assert.match(authz(servedCtl, literalPrb, [listing]).reason, routeRejection)
  // Both arms carrying pre-templated /:id still agree.
  assert.doesNotMatch(authz(literalCtl, literalPrb, [listing]).reason, routeRejection)
})

test('a: encoded/JSON-escaped reflection, metadata/error headers, cross-origin, substring leaf, and untimed later exchanges reject (R3-05 review)', () => {
  // Percent-encoded query reflection and JSON-escaped request body reflection are caller-chosen, not custody.
  const refVal = 'forged:scp01'
  const pctEcho = issuer(
    { ref: refVal },
    { pathAndQuery: '/api/v1/files/f-a1/share-link?ref=forged%3Ascp01' },
  )
  assert.match(
    scoped(ex('ctl', `${FILE}?sig=tampered01&extra=${refVal}`, 403), [pctEcho]).reason,
    extraKeyRejection,
  )
  const jsonEscVal = 'forged-scp01'
  const jsonEscEcho = issuer({ ref: jsonEscVal }, { requestBody: '{"ref":"forged\\u002dscp01"}' })
  assert.match(
    scoped(ex('ctl', `${FILE}?sig=tampered01&extra=${jsonEscVal}`, 403), [jsonEscEcho]).reason,
    extraKeyRejection,
  )
  // Case-folded reflection in a response header is still reflection.
  const hdrEcho = issuer(
    {},
    {
      pathAndQuery: '/api/v1/files/f-a1/share-link?ref=FORGED-SCP01',
      responseHeaders: { 'x-request-nonce': jsonEscVal },
    },
  )
  assert.match(
    scoped(ex('ctl', `${FILE}?sig=tampered01&extra=${jsonEscVal}`, 403), [hdrEcho]).reason,
    extraKeyRejection,
  )
  // Standard HTTP response metadata headers and 4xx error-response headers never issue custody.
  const metaHdrs = issuer(
    {},
    {
      responseHeaders: {
        vary: 'Accept-Encoding',
        'cache-control': 'must-revalidate',
        'referrer-policy': 'strict-origin-when-cross-origin',
        'x-request-id': 'req-7f3a91c2',
      },
    },
  )
  for (const val of [
    'Accept-Encoding',
    'must-revalidate',
    'strict-origin-when-cross-origin',
    'req-7f3a91c2',
  ]) {
    assert.match(
      scoped(ex('ctl', `${FILE}?sig=tampered01&extra=${val}`, 403), [metaHdrs]).reason,
      extraKeyRejection,
      val,
    )
  }
  const errHdr = issuer({}, { status: 403, responseHeaders: { 'x-request-nonce': SERVED } })
  assert.match(
    scoped(ex('ctl', `${FILE}?sig=tampered01&extra=${SERVED}`, 403), [errHdr]).reason,
    extraKeyRejection,
  )
  const redirCookie = issuer(
    {},
    { status: 302, responseHeaders: { 'set-cookie': `k7=${SERVED}; Path=/; HttpOnly` } },
  )
  assert.doesNotMatch(
    scoped(ex('ctl', `${FILE}?sig=tampered01&extra=${SERVED}`, 403), [redirCookie]).reason,
    extraKeyRejection,
  )
  // Cross-origin issuer never custodies a value for the target origin.
  const foreignIssuer = issuer({ nonce: SERVED }, { origin: 'https://other.example' })
  const origCtl = ex('ctl', `${FILE}?sig=tampered01&extra=${SERVED}`, 403, {
    origin: 'https://target.example',
  })
  const origPrb = { ...probe, origin: 'https://target.example' }
  assert.match(
    assertLegitimateControl({
      spec: scopeSpec,
      control: origCtl,
      probe: origPrb,
      allEntries: [foreignIssuer, origCtl, origPrb],
    }).reason,
    extraKeyRejection,
  )
  // A case-folded leaf plus a substring match elsewhere in the JSON wire text is not an exact-case leaf.
  const substringTrap = issuer({
    tag: SERVED.toUpperCase(),
    hint: `prefix-${SERVED}-suffix`,
  })
  assert.match(
    scoped(ex('ctl', `${FILE}?sig=tampered01&extra=${SERVED}`, 403), [substringTrap]).reason,
    extraKeyRejection,
  )
  // When timestamps are absent, an exchange appearing after the control in transcript order is not prior custody.
  const untimedCtl = ex('ctl', `${FILE}?sig=tampered01&extra=${SERVED}`, 403, {
    timestampMs: undefined,
  })
  const untimedLater = issuer({ nonce: SERVED }, { timestampMs: undefined })
  assert.equal(
    isCustodiedExtraKey([SERVED], untimedCtl, probe.id, [untimedCtl, untimedLater], noEcho),
    false,
  )
  // When the control itself is absent from an untimed transcript, ordering is unprovable (fail closed).
  assert.equal(
    isCustodiedExtraKey([SERVED], untimedCtl, probe.id, [untimedLater, probe], noEcho),
    false,
  )
})

test('a+b: markup attributes, whitespace padding, case-variant body objects, entity sub-routes, and malformed-prefix echo fail closed (R3-05 review)', () => {
  // Ordinary HTML markup attributes / JSONP keys are never custody; hidden inputs and non-metadata meta tags are.
  const htmlPage = issuer(null, {
    body: [
      '<!doctype html><html><head>',
      '<meta http-equiv="content-security-policy" content="default-src-self">',
      '<meta name="referrer" content="strict-origin-when-cross-origin">',
      `<meta name="csrf-token" content="${SERVED}">`,
      '</head><body>',
      '<div class="dashboard-shell"></div>',
      '<script src="bundle.min.js"></script>',
      '<input type="submit" value="download-report">',
      '<input type="text" autocomplete="current-password">',
      '</body></html>',
    ].join(''),
  })
  for (const bad of [
    'dashboard-shell',
    'bundle.min.js',
    'download-report',
    'current-password',
    'strict-origin-when-cross-origin',
    'default-src-self',
  ]) {
    assert.match(
      scoped(ex('ctl', `${FILE}?sig=tampered01&view=${bad}`, 403), [htmlPage]).reason,
      extraKeyRejection,
      bad,
    )
  }
  assert.doesNotMatch(
    scoped(ex('ctl', `${FILE}?sig=tampered01&csrf=${SERVED}`, 403), [htmlPage]).reason,
    extraKeyRejection,
  )
  const jsonp = issuer(null, { body: `cb({"organization_id":"${SERVED}"})` })
  assert.match(
    scoped(ex('ctl', `${FILE}?sig=tampered01&extra=organization_id`, 403), [jsonp]).reason,
    extraKeyRejection,
  )

  // Whitespace-padded control values must not trim into a custodied match.
  assert.match(
    scoped(ex('ctl', `${FILE}?sig=tampered01&extra=%20${SERVED}%20`, 403), [
      issuer({ nonce: SERVED }),
    ]).reason,
    extraKeyRejection,
  )

  // Case-variant extra body key pairing a custodied scalar with a non-scalar sibling must reject.
  const postProbe = ex('prb', '/api/v1/items/1042/transfer', 200, {
    method: 'POST',
    actorHandle: 'alice',
    requestBody: JSON.stringify({ amount: 100 }),
    timestampMs: 3000,
  })
  for (const extraSibling of [{ sabotage: 'forged' }, null, []]) {
    const postCtl = ex('ctl', '/api/v1/items/1042/transfer', 403, {
      method: 'POST',
      actorHandle: 'bob',
      requestBody: JSON.stringify({ amount: 100, x: SERVED, X: extraSibling }),
    })
    const r = authz(postCtl, postProbe, [issuer({ nonce: SERVED })])
    assert.equal(r.ok, false)
    assert.match(r.reason, /extraneous request body field\(s\) \[x\]/)
  }

  // Malformed `%FF` prefix adjacent to `%66` must not hide percent-encoded reflection; route-only echo still catches it.
  const refVal = 'forged-scp01'
  const malformedPrefixEcho = issuer(
    { ref: refVal },
    { pathAndQuery: '/api/v1/files/f-a1/share-link?ref=%FF%66orged%2Dscp01' },
  )
  assert.match(
    scoped(ex('ctl', `${FILE}?sig=tampered01&extra=${refVal}`, 403), [malformedPrefixEcho]).reason,
    extraKeyRejection,
  )
  const routeOnlyEcho = issuer(
    { ref: refVal },
    { pathAndQuery: null, route: `/api/v1/echo/${refVal}` },
  )
  assert.match(
    scoped(ex('ctl', `${FILE}?sig=tampered01&extra=${refVal}`, 403), [routeOnlyEcho]).reason,
    extraKeyRejection,
  )

  // Single-entity sub-resources and version-prefix roots never collapse via parent leaves; nested collections still do.
  const singleUser = ex('user', '/api/v1/users/1042', 200, {
    body: JSON.stringify({ id: '1042', plan: 'billing', tab: 'profile' }),
    timestampMs: 500,
  })
  const subCtl = ex('ctl', '/api/v1/users/1042/billing', 403, { actorHandle: 'bob' })
  const subPrb = ex('prb', '/api/v1/users/1042/profile', 200, {
    actorHandle: 'alice',
    timestampMs: 3000,
  })
  assert.match(authz(subCtl, subPrb, [singleUser]).reason, routeRejection)

  const versionRoot = ex('v1', '/api/v1', 200, {
    body: JSON.stringify({ endpoints: ['billing', 'profile'] }),
    timestampMs: 500,
  })
  const rootCtl = ex('ctl', '/api/v1/billing', 403, { actorHandle: 'bob' })
  const rootPrb = ex('prb', '/api/v1/profile', 200, { actorHandle: 'alice', timestampMs: 3000 })
  assert.match(authz(rootCtl, rootPrb, [versionRoot]).reason, routeRejection)

  const nestedOrders = ex('orders', '/api/v1/users/1042/orders', 200, {
    body: JSON.stringify({ items: [{ slug: 'alpha' }, { slug: 'beta' }] }),
    timestampMs: 500,
  })
  const ordCtl = ex('ctl', '/api/v1/users/1042/orders/alpha', 403, { actorHandle: 'bob' })
  const ordPrb = ex('prb', '/api/v1/users/1042/orders/beta', 200, {
    actorHandle: 'alice',
    timestampMs: 3000,
  })
  assert.doesNotMatch(authz(ordCtl, ordPrb, [nestedOrders]).reason, routeRejection)
})

test('a+b: document/social <meta>, HTML comments/scripts, non-HTML bodies, CDN/security headers, cookie smuggling, numeric sci-echo, and dot/escaped route segments reject (R3-05 review)', () => {
  // Standard HTML/OpenGraph/Twitter/Apple/SEO <meta>, HTML comments, and <script> raw text are never custody.
  const richHtml = issuer(null, {
    responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
    body: [
      '<!doctype html><html><head>',
      '<meta property="og:title" content="Dashboard-v2">',
      '<meta itemprop="name" content="AcmeWorkspace">',
      '<meta name="twitter:card" content="summary_large_image">',
      '<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">',
      '<meta name="generator" content="WordPress-6.4">',
      '<meta name="robots" content="noimageindex">',
      '<meta content="nameless-meta-01">',
      '<!-- <input type="hidden" value="comment-tok-01"> -->',
      `<script>const tpl = '<input type="hidden" value="script-tok-01">';</script>`,
      `<meta name="csrf-token" content="${SERVED}">`,
      '</head><body></body></html>',
    ].join(''),
  })
  for (const bad of [
    'Dashboard-v2',
    'AcmeWorkspace',
    'summary_large_image',
    'black-translucent',
    'WordPress-6.4',
    'noimageindex',
    'nameless-meta-01',
    'comment-tok-01',
    'script-tok-01',
  ]) {
    assert.match(
      scoped(ex('ctl', `${FILE}?sig=tampered01&extra=${bad}`, 403), [richHtml]).reason,
      extraKeyRejection,
      bad,
    )
  }
  assert.doesNotMatch(
    scoped(ex('ctl', `${FILE}?sig=tampered01&csrf=${SERVED}`, 403), [richHtml]).reason,
    extraKeyRejection,
  )
  // Non-HTML 2xx response (e.g. JS bundle) containing JSX/string <input type="hidden"> is never HTML markup custody.
  const jsBundle = issuer(null, {
    responseHeaders: { 'content-type': 'application/javascript' },
    body: `export const f = () => '<input type="hidden" value="${SERVED}">';`,
  })
  assert.match(
    scoped(ex('ctl', `${FILE}?sig=tampered01&extra=${SERVED}`, 403), [jsBundle]).reason,
    extraKeyRejection,
  )

  // Standard security/CDN/proxy response headers are never custody.
  const cdnHdrs = issuer(
    {},
    {
      responseHeaders: {
        'x-robots-tag': 'noimageindex',
        'x-permitted-cross-domain-policies': 'by-content-type',
        'cf-ray': '8a1b2c3d4e5f6789-SJC',
        'x-amz-request-id': '9F8E7D6C5B4A3210',
      },
    },
  )
  for (const val of [
    'noimageindex',
    'by-content-type',
    '8a1b2c3d4e5f6789-SJC',
    '9F8E7D6C5B4A3210',
  ]) {
    assert.match(
      scoped(ex('ctl', `${FILE}?sig=tampered01&extra=${val}`, 403), [cdnHdrs]).reason,
      extraKeyRejection,
      val,
    )
  }

  // Host-attached cookie check must reject comma-smuggled and duplicated host cookie names.
  const jarProv = {
    authenticated: true,
    source: 'session_jar' as const,
    sources: ['session_jar' as const],
    personaHandle: null,
    session: 's1',
    headerNames: [],
    cookieNames: ['csrf'],
    vaultCookieNames: [],
    jarCookieNames: ['csrf'],
    vaultHeaderNames: [],
    callerAuthHeaderNames: [],
    authMutated: false,
  }
  const forged = 'forged-tok-99a1'
  const commaSmuggled = ex('ctl', `${FILE}?sig=tampered01&extra=${forged}`, 403, {
    requestHeaders: { cookie: `csrf=${SERVED}; note=a,csrf=${forged}` },
    wireCredentialProvenance: jarProv,
  })
  assert.equal(
    isCustodiedExtraKey([forged], commaSmuggled, probe.id, [commaSmuggled, probe], noEcho),
    false,
  )
  const dupHostCookie = ex('ctl', `${FILE}?sig=tampered01&extra=${forged}`, 403, {
    requestHeaders: { cookie: `csrf=${SERVED}; csrf=${forged}` },
    wireCredentialProvenance: jarProv,
  })
  assert.equal(
    isCustodiedExtraKey([forged], dupHostCookie, probe.id, [dupHostCookie, probe], noEcho),
    false,
  )

  // Scientific-notation JSON number reflected in integer form is still caller-chosen echo, not custody.
  const snowflake = '123456789012345'
  const numEcho = issuer({ id: 123456789012345 }, { requestBody: '{"id":1.23456789012345e14}' })
  assert.match(
    scoped(ex('ctl', `${FILE}?sig=tampered01&extra=${snowflake}`, 403), [numEcho]).reason,
    extraKeyRejection,
  )

  // RFC 3986 dot-segments and percent-escaped segments never collapse onto `:id` via collection leaves.
  const dotListing = ex('list', '/api/users', 200, {
    body: JSON.stringify({ items: [{ rel: '..', cur: '.', enc: 'foo%20bar' }] }),
    timestampMs: 500,
  })
  const dotIds = attestedServedIds([dotListing], new Set(), noEcho, dotListing)
  assert.equal(parityRouteTemplate('/api/users/..', dotIds, null), '/api/users/..')
  assert.equal(parityRouteTemplate('/api/users/.', dotIds, null), '/api/users/.')
  assert.equal(parityRouteTemplate('/api/users/foo%20bar', dotIds, null), '/api/users/foo%20bar')
})
