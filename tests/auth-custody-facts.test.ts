/**
 * Observed auth custody facts: secret-free frozen facts, RFC 6749 / SAML 2.0 wire auth-sink grammar (no path
 * vocabulary), login-capture population, `HostFactLog` custody/timing threading, and the `anti_abuse_parity` kernel
 * oracle's burst-floor and latency-escalation boundaries.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  captureCustodyManifest,
  deriveObservedAuthCustodyFacts,
} from '../src/server/boundary/auth/observed-custody-manifest.ts'
import { CUSTODY_MANIFEST } from '../src/server/boundary/custody/custody-manifest-schema.ts'
import type { CapturedExchange } from '../src/server/boundary/auth/credential-provenance.ts'
import {
  AuthCustodyFactsError,
  attestPrincipalValue,
  freezeObservedAuthCustodyFacts,
  matchAuthWireSink,
  type AuthWireRequest,
  type ObservedAuthCustodyFacts,
} from '../src/server/core/http/auth-custody-facts.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  evaluateAntiAbuseParity,
  type AntiAbuseExchange,
} from '../src/server/kernel/oracles/anti-abuse-parity.ts'

const EMPTY: ObservedAuthCustodyFacts = {
  verifiedLoginTargets: [],
  idpOrigins: [],
  attestedPrincipalValues: [],
  authLifecycleNamespaces: [],
  publicRoutes: [],
}

const get = (url: string): AuthWireRequest => ({ method: 'GET', url, body: null })
const postForm = (url: string, text: string): AuthWireRequest => ({
  method: 'POST',
  url,
  body: { contentType: 'application/x-www-form-urlencoded; charset=utf-8', text },
})
const b64url = (value: unknown): string => Buffer.from(JSON.stringify(value)).toString('base64url')
const jwtFor = (sub: string): string =>
  `${b64url({ alg: 'HS256', typ: 'JWT' })}.${b64url({ sub, iat: 1_700_000_000, exp: 4_100_000_000 })}.c2ln`

describe('freezeObservedAuthCustodyFacts', () => {
  it('deep-freezes, dedupes, and sorts facts', () => {
    const route = { origin: 'https://app.example.test', method: 'post', path: '/api/s' }
    const facts = freezeObservedAuthCustodyFacts({
      ...EMPTY,
      verifiedLoginTargets: [route, { ...route, method: 'POST' }],
      idpOrigins: ['https://idp.example.test', 'https://idp.example.test'],
      authLifecycleNamespaces: ['header:X-Api-Key', 'cookie:sid'],
    })
    assert.deepEqual(facts.verifiedLoginTargets, [{ ...route, method: 'POST' }])
    assert.deepEqual(facts.idpOrigins, ['https://idp.example.test'])
    assert.deepEqual(facts.authLifecycleNamespaces, ['cookie:sid', 'header:x-api-key'])
    assert.ok(Object.isFrozen(facts) && Object.isFrozen(facts.verifiedLoginTargets[0]))
    assert.throws(() => (facts.idpOrigins as string[]).push('https://evil.example.test'), TypeError)
  })

  it('rejects secret-bearing values without echoing them', () => {
    const cases: Array<[ObservedAuthCustodyFacts, string, string]> = [
      [
        { ...EMPTY, idpOrigins: ['https://u:hunter2pw@idp.example.test'] },
        'origin_not_canonical',
        'hunter2pw',
      ],
      [
        {
          ...EMPTY,
          publicRoutes: [
            { origin: 'https://a.example.test', method: 'GET', path: '/p?token=tk-SECRET' },
          ],
        },
        'path_not_bare',
        'tk-SECRET',
      ],
      [
        { ...EMPTY, attestedPrincipalValues: ['alice@example.test'] },
        'principal_not_digest',
        'alice',
      ],
      [
        { ...EMPTY, authLifecycleNamespaces: ['cookie:sid=v4lue'] },
        'namespace_not_carrier_token',
        'v4lue',
      ],
    ]
    for (const [input, reason, secret] of cases) {
      assert.throws(
        () => freezeObservedAuthCustodyFacts(input),
        (err: unknown) =>
          err instanceof AuthCustodyFactsError &&
          err.reason === reason &&
          !err.message.includes(secret),
      )
    }
  })

  it('attests principals as domain-separated sha256 digests only', () => {
    const digest = attestPrincipalValue('user-42')
    assert.match(digest, /^sha256:[0-9a-f]{64}$/)
    assert.equal(digest, attestPrincipalValue('user-42'))
    assert.ok(!digest.includes('user-42'))
  })
})

describe('authorization-response error codes (RFC 6749 §4.1.2.1 + OIDC §3.1.2.6 only)', () => {
  it('registers authorization-response errors and rejects token / bearer endpoint codes', () => {
    assert.deepEqual(matchAuthWireSink(get('https://app.example.test/cb?error=login_required')), {
      kind: 'oauth2_authorization_response',
      outcome: 'error',
      errorCode: 'login_required',
      carrier: 'query',
    })
    for (const code of ['invalid_grant', 'invalid_token']) {
      assert.equal(matchAuthWireSink(get(`https://app.example.test/cb?error=${code}`)), null)
    }
  })
})

describe('matchAuthWireSink (RFC 6749 / SAML 2.0 grammar, no path vocabulary)', () => {
  it('rejects benign auth-looking paths that carry no protocol grammar', () => {
    assert.equal(matchAuthWireSink(get('https://app.example.test/docs/auth/overview')), null)
    assert.equal(matchAuthWireSink(get('https://app.example.test/oauth/token')), null)
    assert.equal(
      matchAuthWireSink(get('https://app.example.test/docs/auth/overview?response_type=code')),
      null,
    )
    assert.equal(
      matchAuthWireSink(postForm('https://app.example.test/login', 'user=a&pass=b')),
      null,
    )
  })

  it('matches authorization requests on any path by response_type + client_id', () => {
    const sink = matchAuthWireSink(
      get('https://idp.example.test/x/y?response_type=id_token+code&client_id=c1'),
    )
    assert.deepEqual(sink, {
      kind: 'oauth2_authorization_request',
      responseTypes: ['code', 'id_token'],
      carrier: 'query',
    })
    assert.equal(
      matchAuthWireSink(get('https://i.example.test/a?response_type=bogus&client_id=c1')),
      null,
    )
    assert.equal(
      matchAuthWireSink(
        get('https://i.example.test/a?response_type=code&response_type=token&client_id=c'),
      ),
      null,
    )
  })

  it('matches token requests only as POST form bodies and never echoes credentials', () => {
    const sink = matchAuthWireSink(
      postForm('https://idp.example.test/t', 'grant_type=refresh_token&refresh_token=rt-SECRET'),
    )
    assert.deepEqual(sink, { kind: 'oauth2_token_request', grantType: 'refresh_token' })
    assert.ok(!JSON.stringify(sink).includes('rt-SECRET'))
    const ext = 'grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&device_code=d'
    assert.deepEqual(matchAuthWireSink(postForm('https://idp.example.test/t', ext)), {
      kind: 'oauth2_token_request',
      grantType: 'extension_uri',
    })
    assert.equal(matchAuthWireSink(get('https://idp.example.test/t?grant_type=password')), null)
    const json: AuthWireRequest = {
      method: 'POST',
      url: 'https://idp.example.test/t',
      body: { contentType: 'application/json', text: '{"grant_type":"password"}' },
    }
    assert.equal(matchAuthWireSink(json), null)
  })

  it('matches authorization responses (code+state, registered error, implicit fragment)', () => {
    assert.deepEqual(matchAuthWireSink(get('https://app.example.test/cb?code=c-SECRET&state=s')), {
      kind: 'oauth2_authorization_response',
      outcome: 'code',
      errorCode: null,
      carrier: 'query',
    })
    assert.equal(
      matchAuthWireSink(get('https://app.example.test/cb?error=access_denied'))?.kind,
      'oauth2_authorization_response',
    )
    assert.equal(matchAuthWireSink(get('https://app.example.test/cb?error=made_up_code')), null)
    assert.equal(matchAuthWireSink(get('https://app.example.test/cb?code=c')), null)
    const implicit = matchAuthWireSink(
      get('https://app.example.test/cb#access_token=a&token_type=Bearer'),
    )
    assert.deepEqual(implicit, {
      kind: 'oauth2_authorization_response',
      outcome: 'token',
      errorCode: null,
      carrier: 'fragment',
    })
  })

  it('matches SAML redirect / POST bindings and fails closed on ambiguity', () => {
    assert.deepEqual(
      matchAuthWireSink(get('https://idp.example.test/sso?SAMLRequest=fZJNb4M%3D&RelayState=r')),
      {
        kind: 'saml2_message',
        binding: 'http_redirect',
        message: 'request',
      },
    )
    assert.deepEqual(
      matchAuthWireSink(postForm('https://sp.example.test/acs', 'SAMLResponse=PHNhbWw%2B')),
      {
        kind: 'saml2_message',
        binding: 'http_post',
        message: 'response',
      },
    )
    assert.equal(
      matchAuthWireSink(get('https://i.example.test/s?SAMLRequest=a&SAMLResponse=b')),
      null,
    )
    assert.equal(matchAuthWireSink(get('https://i.example.test/s?SAMLRequest=not*base64')), null)
    assert.equal(
      matchAuthWireSink(get('https://app.example.test/docs/auth/overview?SAMLRequest=')),
      null,
    )
  })
})

describe('deriveObservedAuthCustodyFacts', () => {
  const jwt = jwtFor('user-42')
  const exchanges: CapturedExchange[] = [
    {
      requestBody: { kind: 'empty' },
      method: 'GET',
      url: 'https://app.example.test/',
      requestHeaders: {},
      status: 302,
      responseHeaders: {
        location: 'https://idp.example.test/authz?response_type=code&client_id=app&state=s1',
      },
    },
    {
      requestBody: { kind: 'empty' },
      method: 'GET',
      url: 'https://app.example.test/docs/auth/overview',
      requestHeaders: {},
      status: 200,
      responseHeaders: { 'content-type': 'text/html' },
    },
    {
      requestBody: { kind: 'empty' },
      method: 'POST',
      url: 'https://app.example.test/api/s?pw=hunter2pw',
      requestHeaders: { 'content-type': 'application/json' },
      status: 200,
      responseHeaders: { 'set-cookie': `sid=${jwt}; Path=/; HttpOnly` },
    },
    {
      requestBody: { kind: 'empty' },
      method: 'GET',
      url: 'https://app.example.test/api/me',
      requestHeaders: { cookie: `sid=${jwt}` },
      status: 200,
      responseHeaders: { 'content-type': 'application/json' },
    },
  ]

  it('populates facts from observed custody and stays secret-free', () => {
    const facts = deriveObservedAuthCustodyFacts({ manifest: null, exchanges })
    assert.deepEqual(facts.verifiedLoginTargets, [
      { origin: 'https://app.example.test', method: 'POST', path: '/api/s' },
    ])
    assert.deepEqual(facts.idpOrigins, ['https://idp.example.test'])
    assert.deepEqual(facts.attestedPrincipalValues, [attestPrincipalValue('user-42')])
    assert.deepEqual(facts.authLifecycleNamespaces, ['cookie:sid'])
    assert.deepEqual(facts.publicRoutes, [
      { origin: 'https://app.example.test', method: 'GET', path: '/docs/auth/overview' },
    ])
    const serialized = JSON.stringify(facts)
    for (const secret of [jwt, 'user-42', 'hunter2pw', 'client_id'])
      assert.ok(!serialized.includes(secret))
    assert.ok(Object.isFrozen(facts) && Object.isFrozen(facts.publicRoutes))
  })

  it('merges vault manifest tuples and never defaults a login path', () => {
    assert.deepEqual(deriveObservedAuthCustodyFacts({ manifest: null, exchanges: [] }), EMPTY)
    const manifest = {
      v: 1 as const,
      capturedAt: 0,
      loginEntryRoutes: [],
      sessionEndRoutes: [],
      truncated: false,
      refreshTuples: [{ origin: 'https://idp.example.test', method: 'POST', path: '/r' }],
    }
    const facts = deriveObservedAuthCustodyFacts({ manifest, exchanges: [] })
    assert.deepEqual(facts.verifiedLoginTargets, manifest.refreshTuples)
    assert.deepEqual(facts.idpOrigins, [])
  })

  /** The names a run knows after the manifest of `captured` was saved and read back. */
  const savedNames = (captured: readonly CapturedExchange[]) => {
    const saved = JSON.stringify(captureCustodyManifest({ exchanges: captured, onEvent: () => {} }))
    const manifest = CUSTODY_MANIFEST.parse(JSON.parse(saved))
    return { saved, facts: deriveObservedAuthCustodyFacts({ manifest, exchanges: [] }) }
  }

  it('a saved manifest keeps the name of the session cookie, never its value', () => {
    const { saved, facts } = savedNames(exchanges)
    assert.deepEqual(facts.authLifecycleNamespaces, ['cookie:sid'])
    assert.ok(!saved.includes(jwt))
  })

  it('a cookie that a guest got is no session, also when the sign-in sets the same value again', () => {
    const visitor = 'visitor=v1s1t0rA9b8C7d6E5f4G3h2J1k0'
    const [, page, signIn, me] = exchanges as [unknown, ...CapturedExchange[]]
    const { facts } = savedNames([
      { ...page!, responseHeaders: { 'set-cookie': [visitor, 'lang=de-DE'] } },
      {
        ...signIn!,
        requestHeaders: { cookie: `${visitor}; lang=de-DE` },
        responseHeaders: { 'set-cookie': [visitor, `sid=${jwt}; Path=/; HttpOnly`, 'lang=de-DE'] },
      },
      { ...me!, requestHeaders: { cookie: `${visitor}; lang=de-DE; sid=${jwt}` } },
    ])
    assert.deepEqual(facts.authLifecycleNamespaces, ['cookie:sid'])
  })

  it('an anonymous session renewed by the sign-in under its old name counts', () => {
    const before = 'sid=an0nym0usA9b8C7d6E5f4G3h2J1k0'
    const [, page, signIn, me] = exchanges as [unknown, ...CapturedExchange[]]
    const { facts } = savedNames([
      { ...page!, responseHeaders: { 'set-cookie': before } },
      { ...signIn!, requestHeaders: { cookie: before } },
      me!,
    ])
    assert.deepEqual(facts.authLifecycleNamespaces, ['cookie:sid'])
  })

  it('a manifest saved before the names were kept gives none', () => {
    const old = { v: 1, capturedAt: 0, refreshTuples: [], truncated: false }
    const manifest = CUSTODY_MANIFEST.parse(old)
    const facts = deriveObservedAuthCustodyFacts({ manifest, exchanges: [] })
    assert.deepEqual(facts.authLifecycleNamespaces, [])
  })

  const FORM = 'application/x-www-form-urlencoded; charset=utf-8'
  const formPost = (
    url: string,
    requestBody: string | undefined,
    type = FORM,
  ): CapturedExchange => ({
    method: 'POST',
    url,
    requestHeaders: { 'Content-Type': type },
    status: 200,
    responseHeaders: { 'content-type': 'text/html' },
    requestBody:
      requestBody === undefined
        ? { kind: 'unobserved', why: 'unread' }
        : { kind: 'text', text: requestBody },
  })
  const idpOriginsOf = (...posts: CapturedExchange[]) =>
    deriveObservedAuthCustodyFacts({ manifest: null, exchanges: posts }).idpOrigins

  it('registers the IdP of a form-POST SAML or OAuth authorization request', () => {
    const facts = deriveObservedAuthCustodyFacts({
      manifest: null,
      exchanges: [
        formPost('https://saml.example.test/sso', 'SAMLRequest=PHNhbWw%2B&RelayState=rs-SECRET'),
        formPost('https://oidc.example.test/start', 'response_type=code&client_id=c1&state=s'),
        formPost('https://app-a.example.test/acs', 'SAMLResponse=PHNhbWw%2B'),
      ],
    })
    assert.deepEqual(facts.idpOrigins, ['https://oidc.example.test', 'https://saml.example.test'])
    assert.ok(!JSON.stringify(facts).includes('rs-SECRET'))
  })

  it('clean twin: SP-bound replies, plain logins, non-form and unkept bodies name no IdP', () => {
    const app = 'https://app-b.example.test'
    assert.deepEqual(
      idpOriginsOf(
        formPost(`${app}/acs`, 'SAMLResponse=PHNhbWw%2B&RelayState=r'),
        formPost(`${app}/login`, 'user=a&pass=b'),
        formPost(`${app}/notes`, 'SAMLRequest=PHNhbWw%2B', 'text/plain'),
        formPost(`${app}/sso`, undefined),
      ),
      [],
    )
  })
})

describe('HostFactLog auth custody + exchange timing', () => {
  it('binds frozen facts, reports unobserved by default, and rejects unfrozen facts', () => {
    assert.deepEqual(new HostFactLog().authCustody(), {
      kind: 'unobserved',
      reason: 'no_auth_custody_bound',
    })
    const facts = freezeObservedAuthCustodyFacts({
      ...EMPTY,
      idpOrigins: ['https://idp.example.test'],
    })
    const custody = new HostFactLog({ authCustodyFacts: facts }).authCustody()
    assert.equal(custody.kind, 'observed')
    assert.equal(custody.kind === 'observed' ? custody.facts : null, facts)
    assert.ok(Object.isFrozen(custody))
    assert.throws(() => new HostFactLog({ authCustodyFacts: { ...EMPTY } }), TypeError)
  })

  it('derives startedAtMs/endedAtMs windows from host-stamped exchange times', () => {
    const log = new HostFactLog()
    const base = {
      method: 'GET',
      origin: 'https://app.example.test',
      pathAndQuery: '/',
      status: 200,
    }
    log.recordExchange({ ...base, exchangeId: 'ex-1', startedAt: 1_000, endedAt: 1_250 })
    log.recordExchange({ ...base, exchangeId: 'ex-2' })
    log.recordExchange({ ...base, exchangeId: 'ex-3', startedAt: 2_000, endedAt: 1_999 })
    log.recordExchange({ ...base, exchangeId: 'ex-4', startedAt: 3_000 })
    assert.deepEqual(log.getExchangeTiming('ex-1'), {
      kind: 'windowed',
      startedAtMs: 1_000,
      endedAtMs: 1_250,
      durationMs: 250,
    })
    assert.equal(log.getExchangeTiming('ex-2')?.kind, 'unwindowed')
    assert.deepEqual(log.getExchangeTiming('ex-3'), {
      kind: 'unwindowed',
      reason: 'non_monotonic_window',
    })
    assert.deepEqual(log.getExchangeTiming('ex-4'), { kind: 'unwindowed', reason: 'end_unstamped' })
    assert.equal(log.getExchangeTiming('ex-missing'), undefined)
    assert.ok(Object.isFrozen(log.getExchangeTiming('ex-1')))
  })
})

describe('anti_abuse_parity kernel oracle burst-floor and latency-escalation boundaries', () => {
  /** The kernel oracle's own literals (`kernel/oracles/anti-abuse-parity.ts`); a drift there must fail these pins. */
  const MIN_DISTINCT_GUESSES = 15
  const ANTI_ABUSE_LATENCY_ESCALATION = { tailToHeadMedianRatio: 3, minTailMedianMs: 400 } as const
  const ORIGIN = 'https://auth.example.test'
  const guess = (i: number, latencyMs?: number): AntiAbuseExchange => ({
    exchangeId: `g-${i}`,
    seq: i + 1,
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/v1/session',
    status: 401,
    timestampMs: 1_796_200_000_000 + i * 1000,
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: { email: 'alice@example.test', password: `wrong-${i}` },
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"ok":false,"error":"invalid_credentials"}',
    ...(latencyMs !== undefined ? { latencyMs } : {}),
  })
  const control = (seq: number): AntiAbuseExchange => ({
    exchangeId: 'ctrl',
    seq,
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/v1/session',
    status: 200,
    timestampMs: 1_796_200_000_000 + (seq - 1) * 1000,
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: { email: 'alice@example.test', password: 'valid-account-credential' },
    responseHeaders: { 'content-type': 'application/json', 'set-cookie': 'sid=v; HttpOnly' },
    responseBody: '{"ok":true,"sessionId":"s1"}',
  })
  const authCustody = freezeObservedAuthCustodyFacts({
    verifiedLoginTargets: [{ origin: ORIGIN, method: 'POST', path: '/api/v1/session' }],
    attestedPrincipalValues: [attestPrincipalValue('alice@example.test')],
    authLifecycleNamespaces: ['cookie:sid'],
    idpOrigins: [],
    publicRoutes: [],
  })
  const burst = (latencies: ReadonlyArray<number | undefined>) =>
    evaluateAntiAbuseParity({
      invalidBurst: latencies.map((l, i) => guess(i, l)),
      validControl: control(latencies.length + 1),
      authCustody,
    })
  /** First third at `head`, last third at `tail`, middle between: a monotone slow-down profile. */
  const thirds = (head: number, tail: number): number[] => {
    const k = Math.floor(MIN_DISTINCT_GUESSES / 3)
    return Array.from({ length: MIN_DISTINCT_GUESSES }, (_, i) =>
      i < k ? head : i >= MIN_DISTINCT_GUESSES - k ? tail : (head + tail) / 2,
    )
  }

  it('pins the minimum distinct-guess burst to the kernel floor', () => {
    assert.equal(burst(Array(MIN_DISTINCT_GUESSES).fill(undefined)).confirmed, true)
    const short = burst(Array(MIN_DISTINCT_GUESSES - 1).fill(undefined))
    assert.equal(short.confirmed, false)
    assert.match(short.rejectedBy ?? '', /insufficient_invalid_burst/)
  })

  it('pins the latency-escalation ratio and tail floor to the kernel detector', () => {
    const { tailToHeadMedianRatio: ratio, minTailMedianMs: floor } = ANTI_ABUSE_LATENCY_ESCALATION
    const head = floor / ratio + 100
    assert.match(burst(thirds(head, head * ratio)).rejectedBy ?? '', /tarpit_backoff_detected/)
    assert.equal(burst(thirds(head, head * ratio - 1)).confirmed, true)
    const lowHead = floor / (ratio + 1)
    assert.match(burst(thirds(lowHead, floor)).rejectedBy ?? '', /tarpit_backoff_detected/)
    assert.equal(burst(thirds(lowHead, floor - 1)).confirmed, true)
  })
})
