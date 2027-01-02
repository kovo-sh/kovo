/**
 * C51-W1 codecs: the unauthenticated-vs-forbidden split is structural (the wire signal partitioned on the
 * `DENIAL_CODES` table / HTTP status, never an English token scan); header reads live in neutral `header-read.ts`;
 * Flight framing lives in `flight-framing.ts`; the JSON parse window is registered in the run-safety registry.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { MAX_JSON_PARSE_CHARS as REGISTERED_JSON_PARSE_CHARS } from '../src/server/core/budgets/run-safety-budgets-transport.ts'
import * as framing from '../src/server/core/http/flight-framing.ts'
import * as headerRead from '../src/server/core/http/header-read.ts'
import * as nextFlight from '../src/server/core/http/next-flight.ts'
import * as requestCredentials from '../src/server/kernel/support/request-credentials.ts'
import {
  DENIAL_CODES,
  classifyErrorCode,
  decodeRestResponse,
  headerCI,
  isAuthRedirect,
} from '../src/server/protocol/codecs/rest.ts'
import { decodeWsResponse } from '../src/server/protocol/codecs/ws.ts'
import {
  jsonValueOf,
  MAX_JSON_PARSE_CHARS,
  wireBodyOf,
} from '../src/server/protocol/wire-payload.ts'
import { decodeSocketIoResponse } from '../src/server/protocol/codecs/socketio.ts'
import { decodeProtocolResponse } from '../src/server/protocol/operation-ir.ts'
import type { HostCeilingFacts, OutcomeFacts } from '../src/server/protocol/operation-types.ts'
import { frameTypeFacts } from '../src/server/protocol/wire-error.ts'
import { foldOutcome, outcomeIsRefusalControl } from '../src/server/kernel/support/typed-outcome.ts'

/** REST / Socket.IO response decodes read the request's operation kind (a read's 2xx answer is the resource). */
const GENERIC = { kind: 'generic', typeCandidates: new Map<string, string>() } as const
const READ = { isReadOperation: true } as const

/** The minted 401 / 403 kind; `null` when the reply is no denial. */
const kindOf = (f: OutcomeFacts | HostCeilingFacts | null) =>
  f?.outcome === 'denied' ? f.denial.kind : null
/** The kind a WebSocket frame type spells (the one place a compound token is read). */
const typeKind = (type: string) => kindOf(frameTypeFacts(type))

const UNAUTH = new Set([
  'UNAUTHENTICATED',
  'UNAUTHORIZED',
  'UNAUTHORISED',
  'NOT_AUTHENTICATED',
  'AUTH_REQUIRED',
  'AUTHENTICATION_REQUIRED',
  'LOGIN_REQUIRED',
  'SESSION_EXPIRED',
  'INVALID_SESSION',
])

describe('structural denial kind', () => {
  test('every DENIAL_CODES entry partitions through the code table in every codec spelling (bare and tRPC-named)', () => {
    for (const code of DENIAL_CODES) {
      const want = UNAUTH.has(code) ? 'unauthenticated' : 'forbidden'
      for (const spelling of [
        code,
        code.toLowerCase(),
        code.replace(/_/g, ' '),
        code.replace(/_/g, '-'),
        `trpc_${code}`,
      ])
        assert.equal(typeKind(spelling), want, spelling)
    }
  })

  test('status denials partition on the HTTP status alone', () => {
    for (const [status, kind] of [
      [401, 'unauthenticated'],
      [403, 'forbidden'],
    ] as const)
      for (const json of [{ code: status, message: 'x' }, { error: { status } }])
        assert.equal(
          kindOf(decodeRestResponse({ status: 200, headers: {}, json }, READ)),
          kind,
          JSON.stringify(json),
        )
    assert.equal(nextFlight.httpAuthDenialKind(401), 'unauthenticated')
    assert.equal(nextFlight.httpAuthDenialKind(403), 'forbidden')
    assert.equal(nextFlight.httpAuthDenialKind(404), null)
    assert.equal(nextFlight.isHttpAuthDeniedStatus(500), false)
  })

  test('clean twins: prose, unknown codes, near-miss statuses and generic labels never read as a denial', () => {
    for (const reason of [
      'please log in',
      'rsc_auth_denial',
      'message',
      'envelope',
      'graphql_error',
      'http_4010',
      'trpc_error',
      'NOT_LOGGED_IN',
      '',
    ])
      assert.equal(typeKind(reason), null, reason)
    for (const type of ['trpc_FORBIDDEN', 'error:forbidden', 'access_denied_error'])
      assert.equal(typeKind(type), 'forbidden', type)
  })

  test('R3-05: compound WS frame types read the whole table segments they spell; unauthenticated wins', () => {
    for (const reason of [
      'error:unauthorized',
      'unauthorized_error',
      'session.unauthorized',
      'auth/unauthenticated',
      'sessionExpired:error',
      'notAuthenticatedError',
      'loginRequiredError',
      'forbidden:unauthorized',
      // R3-05 (C51-W1-R305-02): a refusal code beside a dead-session signal is never a 403: an unauthenticated-only key
      // segment, a 401 status segment, or a whole raw token a camelCase split would break.
      'login_forbidden',
      'login:access_denied',
      'error:401:forbidden',
      'LogIn_forbidden',
      'unAuthorized_forbidden',
    ])
      assert.equal(typeKind(reason), 'unauthenticated', reason)
    // A dead-session word that spells no table key is no denial at all, so never a refusal control either.
    for (const type of [
      'auth.login',
      'LOGIN',
      'login please',
      'xhttp_401',
      'status_401 ',
      'session_invalid_error',
      'sign_in_required_error',
    ])
      assert.equal(typeKind(type), null, type)
    for (const reason of [
      'error:forbidden',
      'notAuthorizedError',
      'insufficient-permissions:error',
    ])
      assert.equal(typeKind(reason), 'forbidden', reason)
  })

  test('R3-05: a 2xx WS dead-session reply frame folds unauthenticated, never a forbidden refusal control', () => {
    const wsFold = (type: string) => {
      const body = JSON.stringify({ id: '2', type, message: 'x' })
      return foldOutcome({
        status: 200,
        method: 'WS',
        pathAndQuery: '/ws',
        origin: 'http://ws.test',
        requestBody: '{"id":"2","type":"subscribe"}',
        responseBody: body,
        responseJson: JSON.parse(body),
      })
    }
    for (const type of [
      'error:unauthorized',
      'unauthorized_error',
      'session.unauthorized',
      'login_forbidden',
      'login:access_denied',
      'error:401:forbidden',
    ]) {
      const o = wsFold(type)
      assert.equal(o.kind, 'unauthenticated', type)
      assert.equal(outcomeIsRefusalControl(o), false, type)
    }
    assert.equal(wsFold('error:forbidden').kind, 'forbidden')
  })

  test('the REST codec mints the kind of each signal (envelope code, status, redirect, whole-message code)', () => {
    const fold = (status: number, json?: unknown, headers: Record<string, string> = {}) =>
      decodeRestResponse(
        { status, headers, json, bodyText: json === undefined ? '' : JSON.stringify(json) },
        READ,
      )
    assert.equal(kindOf(fold(200, { error: { code: 'sessionExpired' } })), 'unauthenticated')
    assert.equal(kindOf(fold(200, { error: { code: 'ACCESS_DENIED' } })), 'forbidden')
    assert.equal(kindOf(fold(401)), 'unauthenticated')
    assert.equal(kindOf(fold(302, undefined, { location: '/login' })), 'unauthenticated')
    // Prose-only error: no table code, so no denial at all (fail closed to `error`, never a denial control).
    const prose = fold(200, { error: 'You must be logged in to continue' })
    assert.equal(prose.outcome, 'error')
    // A message that is, as a whole, a table code keeps its structural kind.
    assert.equal(kindOf(fold(200, { error: true, message: 'Session expired' })), 'unauthenticated')
  })
})

describe('one denial-code table behind REST prose, WS frame types and envelope status (BL-WS-REST-DENIAL)', () => {
  const restReq = Object.freeze({
    origin: 'https://app.example.test',
    method: 'GET',
    path: '/api/me',
  })
  const rest = (json: unknown) =>
    decodeRestResponse({ status: 200, headers: {}, json, bodyText: JSON.stringify(json) }, READ)
  const ws = (json: unknown) =>
    decodeWsResponse({ status: 101, headers: {}, json, bodyText: JSON.stringify(json) }, GENERIC)

  test('a 2xx whole-message table code reads its kind (401 vs. 403), never a flat forbidden', () => {
    for (const message of ['Session expired', 'Login required', 'Unauthenticated']) {
      const d = decodeProtocolResponse(restReq, {
        status: 200,
        body: JSON.stringify({ error: true, message }),
      })
      assert.equal(d.outcome, 'denied', message)
      assert.equal(d.denial.kind, 'unauthenticated', message)
    }
    for (const message of ['Access denied', 'Insufficient permissions', 'Forbidden']) {
      const d = rest({ error: true, message })
      assert.equal(d.outcome, 'denied', message)
      assert.equal(d.denial.kind, 'forbidden', message)
    }
    // A mixed refusal + dead-session phrase is prose, not a code: `error` (never a refusal control).
    const mixed = rest({ error: 'Forbidden: session expired' })
    assert.equal(mixed.outcome, 'error')
  })

  test('every AUTH_DENIAL_CODE_KINDS key as a WS frame type is a denial carrying its table kind', () => {
    for (const [key, kind] of Object.entries(nextFlight.AUTH_DENIAL_CODE_KINDS)) {
      for (const type of [key, key.toLowerCase()]) {
        const d = ws({ type })
        assert.equal(d.outcome, 'denied', type)
        assert.equal(d.hasSubstantiveData, false, type)
        assert.equal(d.denial.kind, kind, type)
      }
    }
    // Generic failure tokens still mark error frames; non-failure data frames stay ok.
    assert.equal(ws({ type: 'subscribe_failed' }).outcome, 'error')
    assert.equal(ws({ type: 'item:not_found_error' }).outcome, 'not_found')
    assert.equal(ws({ type: 'bad_request_error' }).outcome, 'invalid')
    assert.equal(ws({ type: 'doc_update', payload: { id: 'd1' } }).outcome, 'ok')
  })

  test('a bare WS record reply reads its error envelope exactly as the same record as a tuple member', () => {
    for (const env of [
      { success: false, code: 'FORBIDDEN', data: { id: 1 } },
      { success: false, code: 'UNAUTHENTICATED' },
    ]) {
      const bare = ws(env)
      const tuple = ws(['topic', env])
      assert.equal(bare.outcome, 'denied', JSON.stringify(env))
      assert.equal(bare.hasSubstantiveData, false, JSON.stringify(env))
      assert.ok(tuple.outcome === 'denied', JSON.stringify(env))
      assert.deepEqual(bare.denial, tuple.denial)
      // Inside a multi-frame envelope the bare record is never ok either.
      assert.equal(ws({ frames: [{ type: 'ack' }, env] }).outcome, 'denied', JSON.stringify(env))
    }
    // Clean twin: a success record with data stays ok + substantive.
    const clean = ws({ success: true, data: { id: 1 } })
    assert.equal(clean.outcome, 'ok')
    assert.equal(clean.hasSubstantiveData, true)
  })

  test('a bare envelope status naming a table code or a generic failure is never ok', () => {
    for (const status of [
      'access_denied',
      'unauthenticated',
      'forbidden',
      'denied',
      'error',
      'rejected',
    ])
      assert.notEqual(rest({ status }).outcome, 'ok', status)
    assert.equal(rest({ status: 'access_denied' }).outcome, 'denied')
    assert.equal(kindOf(rest({ status: 'unauthenticated' })), 'unauthenticated')
    // Payload-bearing records keep their own `status` field (no envelope), and success words stay ok.
    assert.equal(rest({ id: 'r1', owner: 'u1', status: 'access_denied' }).outcome, 'ok')
    assert.equal(rest({ status: 'active' }).outcome, 'ok')
  })
})

describe('neutral header reads + Flight framing split', () => {
  test('one header-read implementation behind every import path', () => {
    assert.equal(headerCI, headerRead.headerCI)
    assert.equal('headerCI' in nextFlight, false, 'next-flight.ts re-exports no header reader')
    assert.equal(
      headerRead.headerCI({ ' Content-Type ': ' text/x-component ' }, 'content-type'),
      'text/x-component',
    )
    assert.equal(
      headerRead.hasMediaType(
        { 'content-type': 'Text/X-Component; charset=utf-8' },
        'text/x-component',
      ),
      true,
    )
    assert.equal(
      headerRead.hasMediaType({ 'content-type': 'text/x-componentx' }, 'text/x-component'),
      false,
    )
  })

  test('one Flight framer; the body ceiling fails closed at bound + 1', () => {
    assert.equal(
      'readFlightRows' in nextFlight,
      false,
      'flight-framing.ts is the one framer import',
    )
    assert.equal('MAX_FLIGHT_BODY_CHARS' in framing, false, 'the body ceiling is module-private')
    const ceiling = 65_536 // FLIGHT_BODY_DOS_GUARD
    const pad = (n: number) => `0:"${'a'.repeat(n - 5)}"\n`
    assert.equal(framing.readFlightRows(pad(ceiling)).truncated, false)
    assert.equal(framing.readFlightRows(pad(ceiling + 1)).truncated, true)
    const cyc = framing.resolveFlightRefs(
      '$@1',
      new Map<string, unknown>([['1', { x: '$@1' }]]),
      false,
    )
    assert.equal(cyc.bad, true)
    const dangling = framing.resolveFlightRefs({ a: '$@9' }, new Map(), true)
    assert.deepEqual([dangling.bad, dangling.dangling], [false, true])
  })

  test('dead request-body helper is module-private', () => {
    assert.equal('hasMalformedNextActionRequestBody' in nextFlight, false)
    assert.equal(
      nextFlight.nextActionRequestBodiesAgree(undefined, '{"a":', undefined, '{"a":'),
      false,
    )
  })

  test('framing / trace headers never differ a request; host compares case-folded; real headers still differ', () => {
    const diff = (a: Record<string, string>, b: Record<string, string>) =>
      nextFlight.hasNextActionRequestDifferential('/p', a, '/p', b)
    const base = { 'next-action': 'abc', host: 'App.Example' }
    for (const h of [
      'content-length',
      'connection',
      'accept-encoding',
      'x-request-id',
      'x-kovo-trace-id',
      'traceparent',
      'tracestate',
      'x-trace-id',
      'user-agent',
      'date',
      'accept',
      'accept-language',
      'content-type',
    ])
      assert.equal(diff(base, { ...base, [h]: 'x' }), false, h)
    assert.equal(diff(base, { ...base, host: 'app.example' }), false)
    assert.equal(diff(base, { ...base, host: 'other.example' }), true)
    assert.equal(diff(base, { ...base, cookie: 's=1' }), true)
    assert.equal(
      diff(base, { ...base, 'x-tenant-id': 't2' }),
      true,
      'a tenant selector is a real differential',
    )
  })

  test('one volatile-transport vocabulary in header-read: trace + framing, never host', () => {
    assert.equal('IGNORED_DIFF_HEADERS' in nextFlight, false)
    for (const h of [
      'traceparent',
      'tracestate',
      'user-agent',
      'content-length',
      'x-kovo-trace-id',
    ])
      assert.equal(headerRead.isVolatileTransportHeader(h), true, h)
    for (const h of ['host', 'cookie', 'authorization', 'x-tenant-id', 'next-action'])
      assert.equal(headerRead.isVolatileTransportHeader(h), false, h)
  })

  test('pmr-dbfe3479d8e8: the kernel reads the same volatile predicate; content negotiation stays request identity', () => {
    // One implementation: the kernel export IS the core header-read binding, never a second set.
    assert.equal(requestCredentials.isVolatileTransportHeader, headerRead.isVolatileTransportHeader)
    // Content negotiation is a different request to the kernel's same-request identity checks: never volatile ...
    for (const h of ['content-type', 'accept', 'accept-language']) {
      assert.equal(headerRead.isVolatileTransportHeader(h), false, h)
      assert.equal(headerRead.isContentNegotiationHeader(h), true, h)
    }
    // ... while the Server Action differential-existence check still skips it on top of the volatile set.
    const base = { 'Next-Action': 'a'.repeat(40), cookie: 's=1' }
    for (const h of ['content-type', 'accept', 'accept-language'])
      assert.equal(
        nextFlight.hasNextActionRequestDifferential('/a', base, '/a', { ...base, [h]: 'x' }),
        false,
        h,
      )
  })
})

describe('one auth-redirect target + one denial-code table (BL-UNIFY-FLIGHT-REST-AUTH-DENIAL)', () => {
  const ORIGIN = 'https://app.test'
  const ACTION = { 'Next-Action': 'a'.repeat(40) }
  const nextRedirect = (target: string) =>
    nextFlight.classifyNextActionResponse({
      status: 303,
      requestHeaders: ACTION,
      requestOrigin: ORIGIN,
      headers: { 'x-action-redirect': target },
      body: '',
    }) === 'auth_redirect'

  test('REST isAuthRedirect and the Next Server Action classifier agree on every target', () => {
    const cases: ReadonlyArray<readonly [string, boolean]> = [
      ['/docs/auth/overview', false],
      ['/blog/auth-guide', false],
      ['/products/sso', false],
      ['/dashboard/login', false],
      ['/dashboard', false],
      ['/login', true],
      ['/en/login', true],
      ['/oidc/start', true],
      ['/saml', true],
      ['/reauth', true],
      ['/authenticate', true],
      ['/authentication', true],
      ['/unauthenticated', true],
      ['/login;jsessionid=1', true],
      ['/login.php?next=/x', true],
      ['/#/login', true],
      ['/#!/signin?r=1', true],
      ['https://idp.test/authorize?response_type=code&client_id=c', true],
    ]
    for (const [target, want] of cases) {
      assert.equal(isAuthRedirect(target), want, `rest ${target}`)
      assert.equal(nextRedirect(target), want, `next ${target}`)
      assert.equal(nextFlight.isAuthRedirectTarget(target), want, `canonical ${target}`)
    }
  })

  test('origin-less REST reads an absolute / protocol-relative hop positionally on its own origin (R3-05 review)', () => {
    // REST folds a non-auth 3xx to `ok` (PRG / redeem success), so a login `Location` may never escape as non-auth there;
    // Next folds a non-auth redirect to fail-closed `rsc_error`, so it keeps the stricter same-origin rule.
    for (const t of [
      '//idp.test/login',
      '\\\\idp.test/login',
      `${ORIGIN}/login?next=/x`,
      `${ORIGIN}/#!/signin`,
    ])
      assert.equal(isAuthRedirect(t), true, t)
    for (const t of [`${ORIGIN}/docs/auth/overview`, '//idp.test/products/sso', 'mailto:x@y.test'])
      assert.equal(isAuthRedirect(t), false, t)
    assert.equal(nextRedirect('//idp.test/login'), false)
    assert.equal(nextRedirect('\\\\idp.test/login'), false)
  })

  test('relative / path-absolute Location (RFC 9110) resolves from the root: a login hop never folds to non-auth ok', () => {
    const cases: ReadonlyArray<readonly [string, boolean]> = [
      ['login', true],
      ['./login', true],
      ['../login?next=/x', true],
      ['../../en/login', true],
      ['signin.php', true],
      ['#/login', true],
      ['#!/signin?r=1', true],
      ['authorize?response_type=code&client_id=c', true],
      // Path-absolute dot segments, `%2e`, and tabs resolve like a client would (R3-05 review): no hidden or forged hop.
      ['/x/../login', true],
      ['/workspaces/../login?next=%2Fx', true],
      ['/./login', true],
      ['/%2e%2e/login', true],
      ['/x/%2e%2e/login', true],
      ['/en/../login', true],
      ['/log\tin', true],
      ['/login/../dashboard', false],
      ['login/../dashboard', false],
      ['dashboard/login', false],
      ['./docs/auth/overview', false],
      ['../products/sso', false],
      ['?page=2', false],
      ['dashboard', false],
    ]
    for (const [target, want] of cases) {
      assert.equal(isAuthRedirect(target), want, `rest ${target}`)
      assert.equal(nextRedirect(target), want, `next ${target}`)
      assert.equal(nextFlight.isAuthRedirectTarget(target), want, `canonical ${target}`)
      const res = { status: 302, headers: { Location: target } }
      assert.equal(
        decodeRestResponse(res, READ).outcome,
        want ? 'denied' : 'ok',
        `rest 3xx ${target}`,
      )
      for (const [name, d] of [
        ['ws', decodeWsResponse(res, GENERIC)],
        ['socketio', decodeSocketIoResponse(res, { ...READ, ackIds: [] })],
      ] as const)
        assert.equal(
          d.outcome === 'denied' && d.denial.basis === 'auth_redirect',
          want,
          `${name} ${target}`,
        )
    }
  })

  test('absolute targets: same-origin path with an origin; cross-origin only by OAuth / SAML grammar', () => {
    assert.equal(nextFlight.isAuthRedirectTarget(`${ORIGIN}/login`, ORIGIN), true)
    assert.equal(nextFlight.isAuthRedirectTarget(`${ORIGIN}/login`), false)
    assert.equal(nextFlight.isAuthRedirectTarget('https://evil.test/login', ORIGIN), false)
    assert.equal(
      nextFlight.isAuthRedirectTarget('https://idp.test/o/oauth2/v2/auth', ORIGIN),
      false,
    )
    const idp = 'https://login.idp.test/t/oauth2/v2.0/authorize?client_id=c&response_type=code'
    assert.equal(nextFlight.isAuthRedirectTarget(idp, ORIGIN), true)
    assert.equal(nextRedirect(idp), true)
    // An authorization *response* (code + state back to the app) is not a login redirect.
    assert.equal(
      nextFlight.isAuthRedirectTarget('https://idp.test/cb?code=x&state=y', ORIGIN),
      false,
    )
  })

  test('Flight 200 with a structured denial code is rsc_auth_denial; every table key is a denial in Flight and REST', () => {
    const flight = (code: string) =>
      nextFlight.classifyNextActionResponse({
        status: 200,
        requestHeaders: ACTION,
        requestOrigin: ORIGIN,
        headers: { 'content-type': 'text/x-component' },
        body: `0:{"a":"$@1"}\n1:${JSON.stringify({ code })}\n`,
      })
    assert.equal(flight('INSUFFICIENT_PERMISSIONS'), 'rsc_auth_denial')
    const keys = Object.keys(nextFlight.AUTH_DENIAL_CODE_KINDS)
    assert.deepEqual([...DENIAL_CODES].sort(), [...keys].sort())
    for (const code of keys) {
      assert.equal(flight(code), 'rsc_auth_denial', `flight ${code}`)
      assert.equal(flight(code.toLowerCase()), 'rsc_auth_denial', `flight ${code} lower`)
      assert.equal(classifyErrorCode(code), 'denied', `rest code ${code}`)
      assert.equal(
        decodeRestResponse({ status: 200, headers: {}, json: { code }, bodyText: '' }, READ)
          .outcome,
        'denied',
        `rest envelope ${code}`,
      )
    }
    // Clean twins: an unknown code and a data row stay non-denials.
    assert.notEqual(flight('INSUFFICIENT_FUNDS'), 'rsc_auth_denial')
    assert.equal(flight('OK'), 'success')
  })
})

describe('registered JSON parse window', () => {
  test('the run-safety registry lists the codec window; parse fails closed past it', () => {
    assert.equal(REGISTERED_JSON_PARSE_CHARS, MAX_JSON_PARSE_CHARS)
    const at = `"${'a'.repeat(MAX_JSON_PARSE_CHARS - 2)}"`
    assert.equal(typeof jsonValueOf(at), 'string')
    assert.equal(jsonValueOf(`[${at}]`), undefined)
    assert.equal(wireBodyOf(`[${at}]`).kind, 'json_oversized')
  })
})
