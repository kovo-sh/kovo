// @kernel
/**
 * Cross-site request-forgery sendability (cso-w1): the two impact-receipt CSRF gates confirm only a request a
 * cross-site page can actually make the victim's browser send.
 *   1. `isCrossSiteSendableCsrfRequest` (via `verifyReceipt`): a `SameSite=None` PUT / PATCH / DELETE is preflighted
 *      (Fetch CORS-safelisted methods are GET / HEAD / POST), so it never confirms without preflight clearance.
 *   2. `assessCsrfImpact`: an omitted / unrecorded `SameSite` is Lax (never None), and a non-safelisted method,
 *      `Content-Type` or request header fails closed.
 *   3. Both gates require a provably cross-SITE Origin/Referer (`compareSchemefulSite`): a sibling host under a shared
 *      suffix, another port of the target, or an opaque `null` origin never confirms; IPv4 literals are whole-address
 *      sites (no last-two-octet collision).
 * Every rejecting pin except the receipt-path omitted-SameSite guard confirmed on main (CSO-W1-CSRF-SENDABILITY);
 * each clean twin still confirms. In-memory differential fixtures only.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  assessCsrfImpact,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'
import { verifyReceipt, type ScriptProofExchange } from '../src/server/proof-receipt.ts'
import { compareSchemefulSite } from '../src/server/kernel/support/schemeful-site.ts'
import { buildAgentScriptReceipt } from './helpers/agent-script-receipt.ts'

const ORIGIN = 'https://app.example.invalid'
const CROSS = 'https://forger-site.invalid'
const FORM = 'application/x-www-form-urlencoded'

/** Host-recorded before / probe / after exchanges; the probe's SameSite comes from the host `Set-Cookie`. */
function receiptVerdict(probe: {
  method: string
  headers?: Record<string, string>
  sameSite?: string | null
}) {
  const sameSite = probe.sameSite === undefined ? 'None' : probe.sameSite
  const exchanges: ScriptProofExchange[] = [
    {
      exchangeId: 'pre',
      seq: 1,
      method: 'GET',
      pathAndQuery: '/api/v1/profile',
      origin: ORIGIN,
      status: 200,
      personaHandle: 'alice',
      actorRoleLabel: 'member (acme)',
      requestHeaders: { cookie: 'sid=sess_w1' },
      responseHeaders: {
        'set-cookie': `sid=sess_w1; Path=/${sameSite === null ? '' : `; SameSite=${sameSite}`}; Secure`,
      },
      body: '{"email":"alice@acme.example"}',
    },
    {
      exchangeId: 'prb',
      seq: 2,
      method: probe.method,
      pathAndQuery: '/api/v1/profile',
      origin: ORIGIN,
      status: 200,
      personaHandle: 'alice',
      actorRoleLabel: 'member (acme)',
      requestHeaders: {
        cookie: 'sid=sess_w1',
        origin: CROSS,
        'content-type': FORM,
        ...probe.headers,
      },
      requestBody: 'email=moved%40forger.invalid',
      body: '{"email":"moved@forger.invalid"}',
    },
    {
      exchangeId: 'post',
      seq: 3,
      method: 'GET',
      pathAndQuery: '/api/v1/profile',
      origin: ORIGIN,
      status: 200,
      personaHandle: 'alice',
      actorRoleLabel: 'member (acme)',
      requestHeaders: { cookie: 'sid=sess_w1' },
      body: '{"email":"moved@forger.invalid"}',
    },
  ]
  const built = buildAgentScriptReceipt({
    origin: ORIGIN,
    title: 'cross-site write',
    exchanges,
    claims: [
      {
        kind: 'impact',
        impactClass: 'csrf',
        vulnClass: 'csrf',
        beforeExchangeId: 'pre',
        probeExchangeId: 'prb',
        afterExchangeId: 'post',
      },
    ],
  })
  assert.ok(built)
  return verifyReceipt(built.receipt, built.transcript)
}

describe('verifyReceipt csrf impact: a SameSite=None write must be a CORS simple request', () => {
  test('clean twin: a cross-site form POST on a SameSite=None cookie confirms', () => {
    const v = receiptVerdict({ method: 'POST' })
    assert.equal(v.confirmed, true, v.reason)
  })
  for (const method of ['PUT', 'PATCH', 'DELETE']) {
    test(`${method} on a SameSite=None cookie is preflighted: never confirms (0 FP)`, () => {
      const v = receiptVerdict({ method })
      assert.equal(v.confirmed, false)
      assert.match(v.reason, /not a CORS-safelisted method/)
    })
  }
  test('an omitted SameSite stays Lax: a cross-site POST never confirms', () => {
    const v = receiptVerdict({ method: 'POST', sameSite: null })
    assert.equal(v.confirmed, false)
    assert.match(v.reason, /SameSite/)
  })
  const notCrossSite: [string, string][] = [
    ['sibling host under the target suffix', 'https://forger.example.invalid'],
    ['another port of the target host', 'https://app.example.invalid:8443'],
    ['opaque null origin', 'null'],
    ['same host over another scheme', 'http://app.example.invalid'],
  ]
  for (const [label, origin] of notCrossSite) {
    test(`${label} is not provably cross-site: never confirms (0 FP)`, () => {
      const v = receiptVerdict({ method: 'POST', headers: { origin } })
      assert.equal(v.confirmed, false)
      assert.match(v.reason, /not provably cross-site/)
    })
  }
})

const actor = (sameSite: string | null): ActorIdentity => ({
  handle: 'victim',
  role: 'member',
  tenant: 't1',
  auth: 'cookie',
  sameSite,
})
const NEWS = '/api/settings/newsletter'
function impact(probe: {
  method?: string
  sameSite?: string | null
  headers?: Record<string, string>
}) {
  const who = actor(probe.sameSite === undefined ? 'None' : probe.sameSite)
  const step = (
    id: string,
    arm: ImpactStep['arm'],
    method: string,
    json: unknown,
    extra: Partial<ImpactStep> = {},
  ) =>
    ({
      id,
      arm,
      method,
      route: NEWS,
      pathAndQuery: NEWS,
      status: 200,
      actor: who,
      json,
      body: JSON.stringify(json),
      ...extra,
    }) as ImpactStep
  return assessCsrfImpact({
    impactClass: 'csrf',
    oracleEvents: ['csrf_state_change'],
    targetOrigin: ORIGIN,
    steps: [
      step('before', 'control', 'GET', { subscribed: false }),
      step(
        'prb',
        'probe',
        probe.method ?? 'POST',
        { ok: true },
        {
          requestHeaders: { origin: CROSS, 'content-type': FORM, ...probe.headers },
          requestBody: 'subscribe=1',
        },
      ),
      step('after', 'control', 'GET', { subscribed: true }),
    ],
  })
}

describe('assessCsrfImpact: SameSite default and CORS simple-request fail closed', () => {
  test('clean twin: a SameSite=None cross-site form POST with a bound readback confirms', () => {
    const r = impact({})
    assert.equal(r.satisfied, true, r.reason)
  })
  test('an unrecorded (null) SameSite is Lax by default: a cross-site POST never confirms (0 FP)', () => {
    const r = impact({ sameSite: null })
    assert.equal(r.satisfied, false)
    assert.match(r.reason, /Lax \(omitted, browser default\)/)
  })
  test('an unknown SameSite value never stands in for None (0 FP)', () => {
    assert.equal(impact({ sameSite: 'garbage' }).satisfied, false)
  })
  test('a SameSite=None PUT is preflighted: never confirms (0 FP)', () => {
    const r = impact({ method: 'PUT' })
    assert.equal(r.satisfied, false)
    assert.match(r.reason, /not a CORS simple request/)
  })
  test('a SameSite=None POST with a JSON Content-Type is preflighted: never confirms (0 FP)', () => {
    const r = impact({ headers: { 'content-type': 'application/json' } })
    assert.equal(r.satisfied, false)
    assert.match(r.reason, /content-type/)
  })
  test('a custom request header is preflighted: never confirms (0 FP)', () => {
    assert.equal(impact({ headers: { 'x-requested-with': 'fetch' } }).satisfied, false)
  })
  test('a sibling-host Origin under the target suffix is not cross-site: never confirms (0 FP)', () => {
    const r = impact({ headers: { origin: 'https://forger.example.invalid' } })
    assert.equal(r.satisfied, false)
    assert.match(r.reason, /not provably cross-site/)
  })
})

describe('compareSchemefulSite', () => {
  const kind = (a: string | null, b: string | null) => compareSchemefulSite(a, b).kind
  test('same origin, same site across ports, and default-port canonicalisation', () => {
    assert.equal(kind('https://a.example.invalid', 'https://a.example.invalid:443'), 'same-origin')
    assert.equal(kind('http://127.0.0.1:9999', 'http://127.0.0.1:4410'), 'same-site')
    assert.equal(kind('http://localhost:3000', 'http://localhost:4000'), 'same-site')
  })
  test('IPv4 literals are whole-address sites: no last-two-octet collision', () => {
    assert.equal(kind('http://10.0.1.5', 'http://10.9.1.5'), 'cross-site')
    assert.equal(kind('http://127.0.0.1', 'http://0x7f.1'), 'same-origin')
    assert.equal(kind('http://127.0.0.1', 'http://localhost'), 'cross-site')
  })
  test('IPv6 literals compare canonically', () => {
    assert.equal(kind('http://[::1]:80', 'http://[0:0:0:0:0:0:0:1]'), 'same-origin')
    assert.equal(kind('http://[::1]', 'http://[::2]'), 'cross-site')
    assert.equal(kind('http://[::ffff:7f00:1]', 'http://127.0.0.1'), 'cross-site')
  })
  test('domains: differing last-two labels are cross-site; a shared suffix is indeterminate', () => {
    assert.equal(kind('https://forger-site.invalid', 'https://app.example.invalid'), 'cross-site')
    assert.equal(kind('http://a.localhost', 'http://b.localhost'), 'cross-site')
    assert.equal(kind('https://a.example.invalid', 'https://b.example.invalid'), 'indeterminate')
    // Without a public-suffix list a multi-label suffix (co.invalid) stays unproven: FN, never FP.
    assert.equal(kind('https://x.zone.co.invalid', 'https://y.other.co.invalid'), 'indeterminate')
  })
  test('fail closed on opaque, relative, credentialed, trailing-dot, non-http and scheme-only inputs', () => {
    for (const bad of [
      'null',
      '/relative',
      'https://u:p@a.invalid',
      'https://a.invalid.',
      'ftp://a.invalid',
      '',
      null,
    ]) {
      assert.equal(kind(bad, 'https://b.invalid'), 'indeterminate', String(bad))
    }
    assert.equal(kind('http://app.example.invalid', 'https://app.example.invalid'), 'indeterminate')
    assert.equal(kind('http://forger-site.invalid', 'https://app.example.invalid'), 'cross-site')
  })
})
