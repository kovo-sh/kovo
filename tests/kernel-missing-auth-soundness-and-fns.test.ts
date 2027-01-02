/**
 * `missing_authentication` (CWE-306) kernel soundness + over-strict FN guard (<3s, pure, no I/O).
 *
 * Pins three fuzzer-found defects: an anonymous account-enrollment route (email-only signup minting a user id) must
 * never confirm, a well-formed W3C Trace Context header is transport (not an out-of-band credential) while a
 * malformed one still fails closed, and an auth-dependent credential-free login bounce on a sibling route is a valid
 * non-public premise while an unconditional bounce (everyone redirected) is not.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { assessMissingAuthenticationDifferential } from '../src/server/kernel/causal/anon-create-entitlement.ts'
import { asJson, repeatsJsonKey } from '../src/server/kernel/support/json-leaves.ts'
import { withRefusedVisitorEntries } from './helpers/refused-visitor-reads.ts'

/** Mirrors the host projection: a JSON response body decodes to `json` unless a key repeats (no single reading). */
const hostJson = (body: string): { json?: unknown } => {
  const json = repeatsJsonKey(body) ? undefined : asJson(body)
  return json === undefined ? {} : { json }
}

const ORIGIN = 'https://app.example.invalid'
const ROUTE = '/api/files/upload-pdf'
const SIBLING = '/api/files/presigned-post-url'
const TRACEPARENT = '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01'

const actor = (handle: string | null, auth: string) => ({
  handle,
  role: handle ? 'owner' : null,
  tenant: null,
  auth,
})
const entry = (
  id: string,
  arm: string,
  status: number,
  body: string,
  extra: Record<string, unknown> = {},
) => ({
  exchangeId: id,
  origin: ORIGIN,
  step: {
    id,
    arm,
    method: 'POST',
    pathAndQuery: ROUTE,
    status,
    body,
    ...hostJson(body),
    actor: actor(null, 'unknown'),
    requestHeaders: { 'content-type': 'application/json' },
    ...extra,
  },
})
const authed = (extra: Record<string, unknown> = {}) => ({
  actor: actor('alice', 'bearer'),
  requestHeaders: {
    'content-type': 'application/json',
    authorization: 'Bearer tok-alice-0123456789',
  },
  ...extra,
})
/** Host wire provenance: the persona vault transmitted `authorization` (names only). */
const WIRE = {
  authenticated: true,
  authMutated: false,
  headerNames: ['authorization'],
  vaultHeaderNames: ['authorization'],
  callerAuthHeaderNames: [] as string[],
  vaultCookieNames: [] as string[],
  jarCookieNames: ['sid'],
}
const attest = (e: ReturnType<typeof entry>, wire: Record<string, unknown> = {}) =>
  ({ ...e, wireCredentialProvenance: { ...WIRE, ...wire } }) as ReturnType<typeof entry>
const guard401 = () => entry('g', 'setup', 401, '{"error":"no"}', { pathAndQuery: SIBLING })
/** Host-attested authenticated replay of the guard's request: proves the sibling denial is auth-dependent. */
const witness = (pathAndQuery = SIBLING, status = 200, extra: Record<string, unknown> = {}) =>
  attest(
    entry(
      'gw',
      'setup',
      status,
      '{"url":"https://s.example.invalid/u"}',
      authed({ pathAndQuery, ...extra }),
    ),
  )
const bounce = (status: number, location: string) =>
  entry('g', 'setup', status, '', {
    pathAndQuery: SIBLING,
    responseHeaders: { location },
  })

function assess(
  entries: ReturnType<typeof entry>[],
  route = ROUTE,
  probeExtra: Record<string, unknown> = {},
) {
  return assessMissingAuthenticationDifferential({
    entries: withRefusedVisitorEntries([
      ...entries,
      entry('c', 'control', 200, '{"id":"doc_1"}', authed({ pathAndQuery: route })),
      entry('p', 'probe', 200, '{"id":"doc_2"}', { pathAndQuery: route, ...probeExtra }),
    ]) as never,
    controlId: 'c',
    probeId: 'p',
    hostMints: [],
  })
}

describe('missing_authentication kernel soundness and FN fixes', () => {
  test('baseline: auth-dependent 401 sibling guard confirms; an unwitnessed 401 is no premise', () => {
    const r = assess([guard401(), witness()])
    assert.equal(r.confirmed, true, r.reason)
    assert.equal(assess([guard401()]).rejectedBy, 'missing_non_public_premise')
  })

  test('anonymous account enrollment / sign-in / health routes never confirm (clean twin)', () => {
    for (const parent of ['/api/auth', '/api/accounts', '/api/v1/users']) {
      for (const leaf of [
        'register',
        'signup',
        'signups',
        'sign-ups',
        'register_user',
        'user-signup',
        'join',
        'forgot-password',
        'heartbeat',
        'sign-up',
        'sign_up',
        'registration',
        'login',
        'healthz',
        'password-reset',
        'forget-password',
        'magic-link',
        'send-verification-email',
        'account-recovery',
        'email-otp',
      ]) {
        const route = `${parent}/${leaf}`
        const r = assess(
          [entry('g', 'setup', 401, '{"error":"no"}', { pathAndQuery: `${parent}/change-email` })],
          route,
        )
        assert.equal(r.confirmed, false, `${route}: ${r.reason}`)
        assert.equal(r.rejectedBy, 'credential_lifecycle', route)
      }
    }
    const ext = assess([guard401()], '/api/files/register.json')
    assert.equal(ext.rejectedBy, 'credential_lifecycle')
    // A non-enrollment route in the same namespace still confirms (no over-broad substring match).
    const twin = assess(
      [
        entry('g', 'setup', 401, '{"error":"no"}', { pathAndQuery: '/api/auth/change-email' }),
        witness('/api/auth/change-email'),
      ],
      '/api/auth/avatar-uploads',
    )
    assert.equal(twin.confirmed, true, twin.reason)
  })

  test('well-formed W3C traceparent / tracestate on the probe stays anonymous', () => {
    const headers = {
      'content-type': 'application/json',
      traceparent: TRACEPARENT,
      tracestate: 'rojo=00f067aa0ba902b7,congo=t61rcWkgMzE',
    }
    const r = assess([guard401(), witness()], ROUTE, { requestHeaders: headers })
    assert.equal(r.confirmed, true, r.reason)
    // The same trace id on the authenticated control is transport, not a principal credential.
    const shared = assessMissingAuthenticationDifferential({
      entries: withRefusedVisitorEntries([
        guard401(),
        witness(),
        entry(
          'c',
          'control',
          200,
          '{"id":"doc_1"}',
          authed({
            requestHeaders: {
              authorization: 'Bearer tok-alice-0123456789',
              traceparent: TRACEPARENT,
            },
          }),
        ),
        entry('p', 'probe', 200, '{"id":"doc_2"}', { requestHeaders: headers }),
      ]) as never,
      controlId: 'c',
      probeId: 'p',
      hostMints: [],
    })
    assert.equal(shared.confirmed, true, shared.reason)
  })

  test('malformed trace-context values remain out-of-band carriers', () => {
    for (const [name, value] of [
      ['traceparent', 'opaque-api-key-0123456789abcdef'],
      ['traceparent', `${TRACEPARENT}-extra`],
      ['tracestate', 'Bearer opaque-0123456789'],
      ['tracestate', 'k=a=b'],
    ] as const) {
      const r = assess([guard401()], ROUTE, {
        requestHeaders: { 'content-type': 'application/json', [name]: value },
      })
      assert.equal(r.rejectedBy, 'probe_not_anonymous', `${name}: ${value}`)
    }
    // A principal credential value copied into tracestate is still caught by the value scan.
    const smuggled = assess([guard401()], ROUTE, {
      requestHeaders: { 'content-type': 'application/json', tracestate: 'k=tok-alice-0123456789' },
    })
    assert.equal(smuggled.rejectedBy, 'probe_not_anonymous')
    // A malformed trace header on a credentialed exchange is harvested as a principal value.
    const replayed = assessMissingAuthenticationDifferential({
      entries: withRefusedVisitorEntries([
        guard401(),
        entry('c', 'control', 200, '{"id":"doc_1"}', {
          ...authed(),
          requestHeaders: {
            authorization: 'Bearer tok-alice-0123456789',
            tracestate: 'opaque-key-abcdef0123',
          },
        }),
        entry('p', 'probe', 200, '{"id":"doc_2"}', {
          requestHeaders: {
            'content-type': 'application/json',
            'user-agent': 'opaque-key-abcdef0123',
          },
        }),
      ]) as never,
      controlId: 'c',
      probeId: 'p',
      hostMints: [],
    })
    assert.equal(replayed.rejectedBy, 'probe_not_anonymous')
  })

  test('auth-dependent 302/303/307/308 login bounce on a sibling is a non-public premise', () => {
    const served = attest(
      entry(
        'sa',
        'setup',
        200,
        '{"url":"https://s.example.invalid/u"}',
        authed({ pathAndQuery: SIBLING }),
      ),
    )
    for (const status of [302, 303, 307, 308]) {
      const r = assess([bounce(status, '/login?next=%2Fapi'), served])
      assert.equal(r.confirmed, true, `${status}: ${r.reason}`)
      assert.equal(r.evidence.siblingGuardStatus, status)
    }
  })

  test('unconditional, non-auth or permanent redirects are not a non-public premise', () => {
    const served = entry('sa', 'setup', 200, '{"ok":true}', authed({ pathAndQuery: SIBLING }))
    const cases: Array<[string, ReturnType<typeof entry>[]]> = [
      ['no authenticated sibling exchange', [bounce(307, '/login')]],
      [
        'authenticated caller bounced too (logout-style)',
        [
          bounce(307, '/login'),
          entry(
            'sa',
            'setup',
            307,
            '',
            authed({ pathAndQuery: SIBLING, responseHeaders: { location: '/login' } }),
          ),
        ],
      ],
      ['non-auth redirect target', [bounce(307, '/dashboard'), served]],
      ['301 permanent move', [bounce(301, '/login'), served]],
      [
        'authenticated sibling on another origin',
        [bounce(307, '/login'), { ...served, origin: 'https://other.example.invalid' }],
      ],
      // R3-05 review bypasses: the authenticated witness must be the same request apart from credentials.
      [
        'authenticated witness without a recorded origin',
        [bounce(307, '/login'), { ...served, origin: '' }],
      ],
      [
        'body-dispatched logout (witness sent another body)',
        [
          entry('g', 'setup', 303, '', {
            pathAndQuery: SIBLING,
            requestBody: '{"intent":"logout"}',
            responseHeaders: { location: '/login' },
          }),
          entry(
            'sa',
            'setup',
            200,
            '{"ok":true}',
            authed({ pathAndQuery: SIBLING, requestBody: '{"intent":"rename"}' }),
          ),
        ],
      ],
      [
        'query-dispatched logout (witness dropped the query)',
        [
          entry('g', 'setup', 302, '', {
            pathAndQuery: `${SIBLING}?action=logout`,
            responseHeaders: { location: '/login' },
          }),
          served,
        ],
      ],
      [
        'route spelling differs (case)',
        [
          entry('g', 'setup', 302, '', {
            pathAndQuery: '/api/files/Presigned-Post-Url',
            responseHeaders: { location: '/login' },
          }),
          served,
        ],
      ],
    ]
    for (const [name, entries] of cases) {
      const r = assess(entries)
      assert.equal(r.confirmed, false, name)
      assert.equal(r.rejectedBy, 'missing_non_public_premise', name)
    }
  })

  test('second R3-05 review: witness differs from the bounce by host-attested credentials alone', () => {
    const loc = { location: '/login' }
    const g = (extra: Record<string, unknown>) =>
      entry('g', 'setup', 302, '', { pathAndQuery: SIBLING, responseHeaders: loc, ...extra })
    const w = (extra: Record<string, unknown>, wire: Record<string, unknown> = {}) =>
      attest(
        entry(
          'sa',
          'setup',
          200,
          '{"url":"https://s.example.invalid/u"}',
          authed({ pathAndQuery: SIBLING, ...extra }),
        ),
        wire,
      )
    const unattested = (extra: Record<string, unknown>) =>
      entry('sa', 'setup', 200, '{"ok":true}', authed({ pathAndQuery: SIBLING, ...extra }))
    const cases: Array<[string, ReturnType<typeof entry>[]]> = [
      [
        'dispatch header on the bounce',
        [
          g({
            requestHeaders: {
              'content-type': 'application/json',
              'x-http-method-override': 'DELETE',
            },
          }),
          w({}),
        ],
      ],
      [
        'content-type differs',
        [g({ requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' } }), w({})],
      ],
      [
        'requestJson hides a different raw body',
        [
          g({ requestJson: { intent: 'rename' }, requestBody: '{"intent":"logout"}' }),
          w({ requestJson: { intent: 'rename' } }),
        ],
      ],
      [
        'duplicate-key raw body',
        [
          g({ requestBody: '{"intent":"logout","intent":"rename"}' }),
          w({ requestBody: '{"intent":"rename"}' }),
        ],
      ],
      [
        'route template only (no recorded pathAndQuery)',
        [
          g({ pathAndQuery: undefined, route: '/api/files/:id/share' }),
          w({ pathAndQuery: undefined, route: '/api/files/:id/share' }),
        ],
      ],
      [
        'label-only authenticated witness (no wire credential)',
        [g({}), unattested({ requestHeaders: { 'content-type': 'application/json' } })],
      ],
      // Third R3-05 review: every non-transport witness header must be a host-attested credential carrier.
      [
        'agent-chosen dispatch header shared by witness and control (no wire provenance)',
        [
          g({}),
          unattested({ requestHeaders: { 'content-type': 'application/json', 'x-preview': '1' } }),
        ],
      ],
      [
        'unattested dispatch header beside an attested credential',
        [
          g({}),
          w({
            requestHeaders: {
              'content-type': 'application/json',
              authorization: 'Bearer tok-alice-0123456789',
              'x-http-method-override': 'GET',
            },
          }),
        ],
      ],
      [
        'caller-supplied auth header',
        [g({}), w({}, { vaultHeaderNames: [], callerAuthHeaderNames: ['authorization'] })],
      ],
      ['broker-mutated credential', [g({}), w({}, { authMutated: true })]],
      [
        'dispatch pair inside the cookie header',
        [
          g({}),
          w({
            requestHeaders: { 'content-type': 'application/json', cookie: 'preview=1; sid=abc' },
          }),
        ],
      ],
      [
        'soft-denied witness',
        [
          g({}),
          entry(
            'sa',
            'setup',
            200,
            '{"error":"session_expired"}',
            authed({ pathAndQuery: SIBLING }),
          ),
        ],
      ],
    ]
    for (const [name, entries] of cases) {
      const r = assess(entries)
      assert.equal(r.confirmed, false, name)
      assert.equal(r.rejectedBy, 'missing_non_public_premise', name)
    }
    // Volatile trace / length headers may differ; host wire provenance alone also authenticates the witness.
    const volatile = assess([
      g({ requestHeaders: { 'content-type': 'application/json', traceparent: TRACEPARENT } }),
      w({
        requestHeaders: {
          'content-type': 'application/json',
          authorization: 'Bearer tok-alice-0123456789',
          'content-length': '2',
        },
      }),
    ])
    assert.equal(volatile.confirmed, true, volatile.reason)
    const jarCookie = assess([
      g({}),
      w({ requestHeaders: { 'content-type': 'application/json', cookie: 'sid=abc' } }),
    ])
    assert.equal(jarCookie.confirmed, true, jarCookie.reason)
    const wired = assess([
      g({}),
      {
        ...unattested({ requestHeaders: { 'content-type': 'application/json' } }),
        wireCredentialProvenance: { authenticated: true },
      } as never,
    ])
    assert.equal(wired.confirmed, true, wired.reason)
  })

  test('camelCase and prefixed enrollment segments never confirm', () => {
    for (const leaf of [
      'registerUser',
      'signupEmail',
      'registerv2',
      'registers',
      'activateAccount',
      'signUp',
    ]) {
      const route = `/api/auth/${leaf}`
      const r = assess(
        [entry('g', 'setup', 401, '{"error":"no"}', { pathAndQuery: '/api/auth/change-email' })],
        route,
      )
      assert.equal(r.rejectedBy, 'credential_lifecycle', route)
    }
  })
  /**
   * A credential-free 401/403 on a sibling is a non-public premise only when an authenticated replay of that same
   * request is served 2xx: a license / feature / closed-state 403 that blocks every caller proves nothing. Neutral
   * path segments prove no wordlist is involved.
   */
  describe('sibling 401/403 premise requires an authenticated same-request 2xx (differential)', () => {
    const at = (seg: string) => ({
      route: `/api/v1/${seg}/env_A/items`,
      sibling: `/api/v1/${seg}/env_A/settings`,
    })
    const run = (
      seg: string,
      authedStatus: number | null,
      witnessExtra: Record<string, unknown> = {},
    ) => {
      const { route, sibling } = at(seg)
      const anon403 = entry('g', 'setup', 403, '{"error":"forbidden"}', { pathAndQuery: sibling })
      const replay =
        authedStatus === null
          ? []
          : [
              attest(
                entry(
                  'gw',
                  'setup',
                  authedStatus,
                  authedStatus === 403 ? '{"error":"forbidden"}' : '{"saved":true}',
                  authed({ pathAndQuery: sibling, ...witnessExtra }),
                ),
              ),
            ]
      return assess([anon403, ...replay], route)
    }

    test('clean twin: sibling 403 to the anonymous AND the authenticated caller -> REJECTED', () => {
      for (const authedStatus of [403, null]) {
        const r = run('zq', authedStatus)
        assert.equal(r.confirmed, false, `${authedStatus}: ${r.reason}`)
        assert.equal(r.rejectedBy, 'missing_non_public_premise', `${authedStatus}`)
      }
    })

    test('true positive: authenticated sibling replay served 2xx -> CONFIRMED', () => {
      const r = run('zq', 200)
      assert.equal(r.confirmed, true, r.reason)
      assert.equal(r.evidence.siblingGuardStatus, 403)
      assert.equal(r.evidence.siblingGuardExchangeId, 'g')
    })

    test('near-miss: authenticated 2xx on a different body, query or non-volatile header -> REJECTED', () => {
      const { sibling } = at('zq')
      const cases: Array<[string, Record<string, unknown>]> = [
        ['body', { requestBody: '{"plan":"other"}' }],
        ['query', { pathAndQuery: `${sibling}?view=other` }],
        [
          'content-type',
          {
            requestHeaders: {
              'content-type': 'application/x-www-form-urlencoded',
              authorization: 'Bearer tok-alice-0123456789',
            },
          },
        ],
      ]
      for (const [name, extra] of cases) {
        const r = run('zq', 200, extra)
        assert.equal(r.confirmed, false, name)
        assert.equal(r.rejectedBy, 'missing_non_public_premise', name)
      }
    })

    /** Rename-invariance corpus: neutral, formerly wordlisted, and `-_` token spellings of the namespace segment. */
    const NAMES = ['zq', 'client', 'forms', 'intake', 'public-intake', 'client_forms'] as const

    test('rename invariance: the same-verb sibling premise verdict never depends on a segment name', () => {
      const ref = { clean: run('zq', 403), tp: run('zq', 200) }
      assert.equal(ref.tp.confirmed, true, ref.tp.reason)
      assert.equal(ref.clean.rejectedBy, 'missing_non_public_premise')
      for (const seg of NAMES) {
        const clean = run(seg, 403),
          tp = run(seg, 200)
        assert.deepEqual(
          [clean.confirmed, clean.rejectedBy],
          [ref.clean.confirmed, ref.clean.rejectedBy],
          seg,
        )
        assert.deepEqual([tp.confirmed, tp.rejectedBy], [ref.tp.confirmed, ref.tp.rejectedBy], seg)
      }
      // `/public/` is the pre-existing share-link surface gate, which runs before (and never reaches) the premise.
      for (const status of [403, 200]) {
        const r = run('public', status)
        assert.equal(r.confirmed, false, `${status}`)
        assert.equal(r.rejectedBy, 'credential_lifecycle', `${status}`)
      }
    })

    /**
     * BL-DELETE-PUBLIC-INTAKE-SEGMENTS clean twin: an anonymous POST beside an auth-dependent (witnessed) GET guard on a
     * deeper sub-route or a same-depth sibling is public write + private read, never a premise, under every name.
     */
    test('clean twin: a cross-verb or deeper sub-route guard is never a premise, under every name', () => {
      for (const [seg, leaf] of NAMES.flatMap(n => [[n, 'qx'] as const, [n, 'submit'] as const])) {
        const route = `/api/v1/${seg}/env_A/${leaf}`
        for (const guarded of [
          `/api/v1/${seg}/env_A/entries/1`,
          `/api/v1/${seg}/env_A/entries/1/raw`,
          `/api/v1/${seg}/env_A/settings`,
        ]) {
          const at = { method: 'GET', pathAndQuery: guarded }
          const replay = attest(entry('gw', 'setup', 200, '{"entries":[]}', authed(at)))
          const r = assess([entry('g', 'setup', 401, '{"error":"no"}', at), replay], route)
          assert.equal(r.confirmed, false, `${route} <- ${guarded}`)
          assert.equal(r.rejectedBy, 'missing_non_public_premise', `${route} <- ${guarded}`)
        }
      }
    })
  })
})
