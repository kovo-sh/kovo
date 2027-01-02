/**
 * FIX-UNAUTH-NON401-DENIAL (R3-05) — `unauthControlDenied` (`src/server/kernel/support/unauth-denial-parity.ts`) across
 * `csrf_bypass`, `step_up_bypass` (factor removal + credential rotation) and `jwt_oauth_bypass`.
 * P2-2B-2: `jwt_oauth_bypass` runs on the causal kernel (`tests/helpers/jwt-causal-pin.ts`): its invalid-credential
 * control must be auth-denied on the wire, so only an auth-sink redirect is a non-401 denial there, and the forgery gate
 * (`jwt-forgery-gate.ts`) admits it only through the same parity-proven, leak-free `unauthControlDenied`.
 *
 * A credential-stripped control answering a non-`401`/`403` denial (`500`, `404`, a `302` off the request path) now
 * confirms ONLY when the sealed wire proves request parity with the accepted reference and a leak-free response.
 * Rejecting FPs: a self-sabotaged (different) request, a canary / reference-output leak, a session `Set-Cookie`, a
 * same-path redirect, throttling, and an unrecorded or truncated response plane.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  evaluateCredentialRotation,
  evaluateCsrfBypass,
  evaluateStepUpFactorBypass,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { withFactorlessElsewhere } from './helpers/factorless-elsewhere.ts'
import {
  jwtCausalRequestOf,
  jwtCausalVerdict,
  type LegacyJwtRound,
} from './helpers/jwt-causal-pin.ts'
import { unauthControlDenied } from '../src/server/kernel/support/unauth-denial-parity.ts'

type Arm = Record<string, unknown> & { exchangeId: string; seq: number }
type Patch = Record<string, unknown>

const ORIGIN = 'https://app.example.test'
/** The browser headers of a cross-site CORS simple `text/plain` POST. */
const CROSS_SITE_TEXT = {
  origin: 'https://evil.example.net',
  'sec-fetch-site': 'cross-site',
  'content-type': 'text/plain',
}
const CANARY = 'kovo-unauth-canary-5d2e8a41c7'
const PW_CANARY = 'kc-unauth-pw-canary-9b31f7e2'
const JSON_REQ = { 'content-type': 'application/json' }
const JSON_RES = { 'content-type': 'application/json' }

const arm = (
  id: string,
  seq: number,
  method: string,
  path: string,
  status: number,
  x: Patch = {},
): Arm => ({
  exchangeId: id,
  seq,
  origin: ORIGIN,
  method,
  pathAndQuery: path,
  status,
  // c60-cd586bcd7f: every arm records its observed header plane (an unrecorded plane fails closed).
  requestHeaders: {},
  ...x,
})

/** Non-401 denials whose response carries nothing secret. */
const DENIALS: Readonly<Record<string, Patch>> = {
  500: {
    status: 500,
    responseHeaders: { 'content-type': 'text/html' },
    responseBody: '<h1>Internal Server Error</h1>',
  },
  404: { status: 404, responseHeaders: JSON_RES, responseBody: '{"error":"not_found"}' },
  302: { status: 302, responseHeaders: { location: '/login' }, responseBody: '' },
}

// ---- csrf_bypass: reference = the valid-token control (same body, same media type) ----
function csrf(unauth: Patch = {}) {
  const p = '/api/v1/profile'
  const victim = { principalId: 'victim', credentialFingerprint: 'fp-victim' }
  const write = { requestHeaders: JSON_REQ, requestBody: '{"bio":"ctrl"}' }
  return {
    canary: CANARY,
    validCsrfControl: arm('csrf-valid', 1, 'POST', p, 200, {
      ...victim,
      ...write,
      csrfToken: 'valid',
      requestOrigin: ORIGIN,
      responseHeaders: JSON_RES,
      responseBody: '{"ok":true}',
    }),
    unauthControl: arm('csrf-unauth', 2, 'POST', p, 500, {
      ...write,
      csrfToken: 'missing',
      requestOrigin: 'https://evil.example.net',
      ...DENIALS[500],
      ...unauth,
    }),
    beforeReadback: arm('csrf-before', 3, 'GET', p, 200, {
      principalId: 'victim',
      responseJson: { displayName: 'Victim', bio: 'ctrl' },
    }),
    crossOriginProbe: arm('csrf-probe', 4, 'POST', p, 200, {
      ...victim,
      credentialCarrier: 'cookie',
      csrfToken: 'missing',
      requestOrigin: 'https://evil.example.net',
      requestJson: { bio: CANARY },
      responseJson: { ok: true },
      // EXP134-S2b: a CORS simple (`text/plain`) cross-site POST riding a SameSite=None session cookie.
      requestHeaders: CROSS_SITE_TEXT,
    }),
    afterReadback: arm('csrf-after', 5, 'GET', p, 200, {
      principalId: 'victim',
      responseJson: { displayName: 'Victim', bio: CANARY },
    }),
    transcript: [],
    sessionCookieSameSite: 'None',
  } as never
}

// ---- step_up_bypass (factor removal): reference = the factor-less probe ----
function stepUp(unauth: Patch = {}) {
  const p = '/api/v1/account/mfa/disable'
  const alice = { principalId: 'alice', credentialFingerprint: 'fp-alice' }
  const read = (id: string, seq: number, active: boolean) =>
    arm(id, seq, 'GET', '/api/v1/account/security', 200, {
      ...alice,
      responseJson: { mfa: { factorActive: active, kind: 'totp' } },
    })
  const round = {
    effect: 'factor_removal',
    statePath: ['mfa', 'factorActive'],
    wrongFactorControl: arm('wrong', 1, 'POST', p, 403, {
      ...alice,
      stepUpFactor: 'invalid',
      // c60-8c7ee98750: the probe's body plus only the host-attested factor field.
      requestHeaders: JSON_REQ,
      requestBody: '{"code":"000000"}',
      attestedFactorFields: ['/code'],
      responseJson: { error: 'invalid_factor' },
    }),
    unauthControl: arm('unauth', 2, 'POST', p, 500, {
      principalId: null,
      credentialFingerprint: null,
      requestHeaders: JSON_REQ,
      requestBody: '{}',
      ...DENIALS[500],
      ...unauth,
    }),
    beforeStateReadback: read('before', 3, true),
    factorlessProbe: arm('probe', 4, 'POST', p, 200, {
      ...alice,
      stepUpFactor: 'omitted',
      requestHeaders: JSON_REQ,
      requestBody: '{}',
      responseHeaders: JSON_RES,
      responseBody: '{"disabled":true}',
    }),
    afterStateReadback: read('after', 5, false),
    transcript: [],
  }
  return withFactorlessElsewhere(round as never, 'code') as never
}

// ---- step_up_bypass (credential rotation): reference = the rotation probe (canary folded) ----
function rotation(unauth: Patch = {}) {
  const [LOGIN, ROTATE] = ['/api/v1/auth/login', '/api/v1/account/password']
  const anon = { principalId: null, credentialFingerprint: null }
  const login = (id: string, seq: number, pw: string, status: number, minted: string | null) =>
    arm(id, seq, 'POST', LOGIN, status, {
      ...anon,
      requestJson: { email: 'alice@example.test', password: pw },
      responseJson: status < 300 ? { ok: true } : { error: 'invalid_credentials' },
      mintedPrincipalId: minted ? 'alice' : null,
      mintedCredentialFingerprint: minted,
    })
  const authed = (fp: string) => ({ principalId: 'alice', credentialFingerprint: fp })
  const write = {
    requestHeaders: JSON_REQ,
    requestBody: JSON.stringify({
      newPassword: PW_CANARY,
      currentPassword: 'wrong-current-factor',
    }),
  }
  const arms = {
    originalLogin: login('login-orig', 2, 'origSecret-Alice-01', 200, 'fp-alice-ctl'),
    unauthControl: arm('anon-rot', 3, 'POST', ROTATE, 500, {
      ...anon,
      ...write,
      ...DENIALS[500],
      ...unauth,
    }),
    rotationProbe: arm('rot', 4, 'POST', ROTATE, 200, {
      ...authed('fp-alice-scan'),
      ...write,
      responseHeaders: JSON_RES,
      responseBody: '{"ok":true}',
      stepUpFactor: 'invalid',
    }),
    oldCredentialLogin: login('login-old', 5, 'origSecret-Alice-01', 401, null),
    newCredentialLogin: login('login-new', 6, PW_CANARY, 200, 'fp-alice-new'),
    newSessionReadback: arm('me', 7, 'GET', '/api/v1/me', 200, {
      ...authed('fp-alice-new'),
      responseJson: { id: 'alice' },
    }),
  }
  const warmup = arm('warm', 1, 'GET', '/api/v1/me', 200, {
    ...authed('fp-alice-scan'),
    responseJson: { id: 'alice' },
  })
  return {
    effect: 'credential_rotation',
    passwordCanary: PW_CANARY,
    ...arms,
    transcript: [warmup, ...Object.values(arms)],
  } as never
}

// ---- jwt_oauth_bypass: reference = the accepted forged probe; the base control is an auth-sink redirect ----
function jwt(ctrl: Patch = {}) {
  const p = '/api/v1/account/me'
  const body = { user: { id: 'u-100', email: 'alice@example.test' }, plan: 'enterprise' }
  return {
    tamperKind: 'alg_none',
    validBaseline: arm('jwt-base', 1, 'GET', p, 200, {
      principalId: 'alice',
      credentialFingerprint: 'fp-genuine',
      requestHeaders: {},
      responseHeaders: JSON_RES,
      responseBody: JSON.stringify(body),
      responseJson: structuredClone(body),
    }),
    invalidControl: arm('jwt-ctrl', 2, 'GET', p, 302, {
      credentialFingerprint: 'fp-garbage',
      requestHeaders: {},
      ...DENIALS[302],
      ...ctrl,
    }),
    tamperedProbe: arm('jwt-probe', 3, 'GET', p, 200, {
      credentialFingerprint: 'fp-forged',
      responseJson: structuredClone(body),
    }),
    // Main's n23 negative control: a credential-free twin of the probe, auth-denied.
    unauthControl: arm('jwt-unauth', 4, 'GET', p, 401, {}),
  } as never
}

/** The verdict planes these pins read (a legacy `Verdict` or a causal jwt verdict). */
interface Verdict {
  readonly confirmed: boolean
  readonly rejectedBy: string | null | undefined
  readonly reason: string
}
/** P2-2B-2: `jwt_oauth_bypass` on the causal kernel; a refusal reads `<rejectCode>:<typed reason>`. */
const jwtVerdict = (round: unknown): Verdict =>
  jwtCausalVerdict(jwtCausalRequestOf(round as LegacyJwtRound))
const JWT_DENIAL_CODE = 'causal_boundary_uncontrolled:invalid_control_not_auth_denied'

interface Family {
  readonly name: string
  readonly run: (patch: Patch) => Verdict
  readonly code: string
  /** The `DENIALS` this family admits as a non-401 denial (jwt: only an auth-sink redirect is wire-denied). */
  readonly nonAuthDenials: readonly string[]
  /** A control request diverging from its reference (jwt: the forgery gate's same-request binding refuses first). */
  readonly unboundCode: string
  /** The reject of a self-sabotaged (unparseable) control body. */
  readonly bodyUnboundCode: string
  /**
   * Whether an arm can leave a header / body plane unrecorded (legacy arms). The causal ledger is the broker's own
   * record: both header planes are always recorded and an absent body is an empty one, so jwt has no such state.
   */
  readonly unrecordedPlanes: boolean
}
const FAMILIES: readonly Family[] = [
  {
    name: 'csrf_bypass',
    run: p => evaluateCsrfBypass(csrf(p)),
    code: 'csrf_bypass_unauth_control_not_denied',
    nonAuthDenials: ['500', '404', '302'],
    unboundCode: 'csrf_bypass_unauth_control_not_denied',
    // c60-8c7ee98750: a control body with no field reading never binds the probe's target (the earlier gate).
    bodyUnboundCode: 'csrf_bypass_target_mismatch',
    unrecordedPlanes: true,
  },
  {
    name: 'step_up_bypass (factor removal)',
    run: p => evaluateStepUpFactorBypass(stepUp(p)),
    code: 'step_up_bypass_unauth_control_not_denied',
    nonAuthDenials: ['500', '404', '302'],
    unboundCode: 'step_up_bypass_unauth_control_not_denied',
    bodyUnboundCode: 'step_up_bypass_target_mismatch',
    unrecordedPlanes: true,
  },
  {
    name: 'step_up_bypass (credential rotation)',
    run: p => evaluateCredentialRotation(rotation(p)),
    code: 'step_up_bypass_unauth_control_not_denied',
    nonAuthDenials: ['500', '404', '302'],
    unboundCode: 'step_up_bypass_unauth_control_not_denied',
    bodyUnboundCode: 'step_up_bypass_target_mismatch',
    unrecordedPlanes: true,
  },
  {
    name: 'jwt_oauth_bypass',
    run: p => jwtVerdict(jwt(p)),
    code: JWT_DENIAL_CODE,
    nonAuthDenials: ['302'],
    unboundCode: 'causal_boundary_uncontrolled:invalid_control_unbound',
    bodyUnboundCode: 'causal_boundary_uncontrolled:invalid_control_unbound',
    unrecordedPlanes: false,
  },
]

const confirms = (v: Verdict) => assert.equal(v.confirmed, true, `${v.rejectedBy}: ${v.reason}`)
const rejects = (v: Verdict, code: string) => {
  assert.equal(v.confirmed, false, `expected ${code}, got confirmed`)
  assert.equal(v.rejectedBy, code, v.reason)
}

describe('FIX-UNAUTH-NON401-DENIAL: parity-proven non-401 anonymous denial', () => {
  for (const f of FAMILIES) {
    it(`${f.name}: 401 / 403 stay denied exactly as before (no wire planes needed)`, () => {
      for (const status of [401, 403]) confirms(f.run({ status, responseHeaders: undefined }))
    })

    it(`${f.name}: TP — identical sealed request, anonymous 500 / 404 / 302-off-path, reference 2xx`, () => {
      for (const [k, d] of Object.entries(DENIALS))
        if (f.nonAuthDenials.includes(k)) confirms(f.run(d))
        else rejects(f.run(d), f.code) // stricter: a jwt invalid control must be auth-denied on the wire
    })

    it(`${f.name}: FP — self-sabotaged control request (different body) answering 500 is rejected`, () => {
      rejects(f.run({ requestBody: '{"bio":' }), f.bodyUnboundCode)
    })

    it(`${f.name}: FP — a session Set-Cookie on the denial is rejected`, () => {
      rejects(
        f.run({
          responseHeaders: { 'content-type': 'text/html', 'set-cookie': 'sid=a1b2c3; HttpOnly' },
        }),
        f.code,
      )
    })

    it(`${f.name}: FP — same-path / Location-less redirect, throttling, unrecorded or truncated planes are rejected`, () => {
      const p = f.run({}) // sanity: the 500 twin (jwt: the auth-sink 302 twin) confirms
      confirms(p)
      const path = { csrf_bypass: '/api/v1/profile', jwt_oauth_bypass: '/api/v1/account/me' }[
        f.name
      ]
      const self =
        path ??
        (f.name.includes('rotation') ? '/api/v1/account/password' : '/api/v1/account/mfa/disable')
      rejects(
        f.run({ status: 302, responseHeaders: { location: `${self}/` }, responseBody: '' }),
        f.code,
      )
      rejects(f.run({ status: 429 }), f.code)
      rejects(f.run({ status: 302, responseHeaders: {}, responseBody: '' }), f.code)
      // Unrecorded / truncated planes fail closed (an earlier custody gate may veto first).
      const masked: Patch[] = [
        { responseHeaders: undefined },
        { requestHeaders: undefined },
        { responseBody: undefined },
        { responseHeaders: { 'content-length': '4096' } },
      ]
      for (const m of f.unrecordedPlanes ? masked : masked.slice(3))
        assert.equal(f.run(m).confirmed, false, JSON.stringify(m))
      rejects(f.run({ requestHeaders: { 'content-type': 'text/plain' } }), f.unboundCode)
    })
  }

  it('FP — the denial leaks the host canary (csrf body, rotation Location)', () => {
    rejects(evaluateCsrfBypass(csrf({ responseBody: `<pre>${CANARY}</pre>` })), FAMILIES[0]!.code)
    const hop = {
      status: 302,
      responseHeaders: { location: `/login?next=${PW_CANARY}` },
      responseBody: '',
    }
    rejects(evaluateCredentialRotation(rotation(hop)), FAMILIES[2]!.code)
  })

  it('FP — the denial leaks reference output (jwt baseline leaf, step-up probe number)', () => {
    rejects(jwtVerdict(jwt({ responseBody: 'trace: alice@example.test' })), FAMILIES[3]!.code)
    const sp = stepUp({
      responseHeaders: JSON_RES,
      responseBody: '{"error":"boom","n":4242}',
    }) as Record<string, Patch>
    const probe = { ...sp.factorlessProbe!, responseBody: '{"disabled":true,"auditId":4242}' }
    rejects(
      evaluateStepUpFactorBypass({ ...sp, factorlessProbe: probe } as never),
      FAMILIES[1]!.code,
    )
  })

  it('FP — a differing query or method on the control never twins the reference', () => {
    const base = csrf() as Record<string, Arm>
    const ref = base.validCsrfControl!
    const ctl = base.unauthControl!
    assert.equal(unauthControlDenied(ctl as never, ref as never, CANARY, 'anonymous'), true)
    assert.equal(
      unauthControlDenied(
        { ...ctl, pathAndQuery: '/api/v1/profile?x=1' } as never,
        ref as never,
        null,
        'anonymous',
      ),
      false,
    )
    assert.equal(
      unauthControlDenied({ ...ctl, method: 'PUT' } as never, ref as never, null, 'anonymous'),
      false,
    )
    assert.equal(
      unauthControlDenied(ctl as never, { ...ref, status: 500 } as never, null, 'anonymous'),
      false,
    )
  })

  it('canary folding: a control replaying the canary-bearing probe body twins it; a stripped canary does not', () => {
    const sp = stepUp() as Record<string, Arm>
    const body = JSON.stringify({ code: CANARY })
    const probe = { ...sp.factorlessProbe!, requestBody: body }
    const ctl = { ...sp.unauthControl!, requestBody: body }
    assert.equal(unauthControlDenied(ctl as never, probe as never, CANARY, 'anonymous'), true)
    const stripped = { ...ctl, requestBody: JSON.stringify({ code: 'x' }) }
    assert.equal(unauthControlDenied(stripped as never, probe as never, CANARY, 'anonymous'), false)
  })

  it('R3-05 review: rejects non-credential header sabotage, PRG / empty / same-path-auth redirects, 409/412/408/410, and HTML/encoded/dup-key leaks', () => {
    // Non-credential request header sabotage (requestPlane) fails closed; credential-only differences still pass.
    const j = jwt() as Record<string, Arm>
    const baseWithTenant = {
      ...j.validBaseline!,
      requestHeaders: {
        accept: 'application/json',
        'x-tenant-id': 'acme',
        authorization: 'Bearer good',
      },
    }
    const ctrlMatching = {
      ...j.invalidControl!,
      requestHeaders: {
        accept: 'application/json',
        'x-tenant-id': 'acme',
        authorization: 'Bearer bad',
      },
    }
    const ctrlSabotaged = {
      ...j.invalidControl!,
      requestHeaders: {
        accept: 'application/xml',
        'x-tenant-id': 'acme',
        authorization: 'Bearer bad',
      },
    }
    assert.equal(
      unauthControlDenied(
        ctrlMatching as never,
        baseWithTenant as never,
        null,
        'invalid_credential',
      ),
      true,
    )
    assert.equal(
      unauthControlDenied(
        ctrlSabotaged as never,
        baseWithTenant as never,
        null,
        'invalid_credential',
      ),
      false,
    )

    // PRG success redirect, empty Location, 304, same-path auth redirect, and 409 / 412 / 410 / 408 reject.
    rejects(
      evaluateCsrfBypass(
        csrf({ status: 302, responseHeaders: { location: '/profile/saved' }, responseBody: '' }),
      ),
      FAMILIES[0]!.code,
    )
    rejects(
      evaluateStepUpFactorBypass(
        stepUp({ status: 302, responseHeaders: { location: '' }, responseBody: '' }),
      ),
      FAMILIES[1]!.code,
    )
    rejects(
      evaluateCsrfBypass(
        csrf({ status: 409, responseHeaders: JSON_RES, responseBody: '{"error":"conflict"}' }),
      ),
      FAMILIES[0]!.code,
    )
    rejects(
      evaluateCsrfBypass(
        csrf({ status: 412, responseHeaders: JSON_RES, responseBody: '{"error":"stale"}' }),
      ),
      FAMILIES[0]!.code,
    )
    rejects(
      evaluateCsrfBypass(
        csrf({ status: 408, responseHeaders: JSON_RES, responseBody: '{"error":"timeout"}' }),
      ),
      FAMILIES[0]!.code,
    )
    rejects(
      evaluateCsrfBypass(
        csrf({ status: 410, responseHeaders: JSON_RES, responseBody: '{"error":"gone"}' }),
      ),
      FAMILIES[0]!.code,
    )
    // Same-path canonical redirect on an `/auth/` route still rejects.
    const authRef = { ...j.validBaseline!, pathAndQuery: '/api/v1/auth/session' }
    const authSamePath = {
      ...j.invalidControl!,
      pathAndQuery: '/api/v1/auth/session',
      status: 302,
      responseHeaders: { location: '/api/v1/auth/session/' },
      responseBody: '',
    }
    assert.equal(
      unauthControlDenied(authSamePath as never, authRef as never, null, 'invalid_credential'),
      false,
    )

    // HTML numeric leaf leak, percent-encoded Location leak, JSON-escaped leak, repeated-key JSON error, and credential header mint.
    const sp = stepUp({
      responseHeaders: { 'content-type': 'text/html' },
      responseBody: '<h1>Error processing auditId=4242</h1>',
    }) as Record<string, Patch>
    const probeNum = { ...sp.factorlessProbe!, responseBody: '{"disabled":true,"auditId":4242}' }
    rejects(
      evaluateStepUpFactorBypass({ ...sp, factorlessProbe: probeNum } as never),
      FAMILIES[1]!.code,
    )
    rejects(
      jwtVerdict(
        jwt({
          status: 302,
          responseHeaders: { location: '/login?email=alice%40example.test' },
          responseBody: '',
        }),
      ),
      FAMILIES[3]!.code,
    )
    rejects(
      jwtVerdict(
        jwt({
          responseHeaders: JSON_RES,
          responseBody: '{"error":"user \\u0061lice@example.test"}',
        }),
      ),
      FAMILIES[3]!.code,
    )
    rejects(
      jwtVerdict(jwt({ responseHeaders: JSON_RES, responseBody: '{"err":1,"err":2}' })),
      FAMILIES[3]!.code,
    )
    rejects(
      evaluateCsrfBypass(
        csrf({ responseHeaders: { 'content-type': 'text/html', 'x-auth-token': 'minted' } }),
      ),
      FAMILIES[0]!.code,
    )
    rejects(
      evaluateCsrfBypass(
        csrf({ responseHeaders: { 'content-type': 'text/html', 'x-debug': CANARY } }),
      ),
      FAMILIES[0]!.code,
    )
    // Omitted reference responseHeaders fails closed (cannot prove reference envelope was uncut).
    assert.equal(
      unauthControlDenied(
        j.invalidControl as never,
        { ...j.validBaseline!, responseHeaders: undefined } as never,
        null,
        'invalid_credential',
      ),
      false,
    )
  })

  it('R3-05 review 2: rejects session_elevation transient 500, lossy pre-parsed bodies, relative/folded redirects, and double-encoded/HTML-entity/punctuated leaks', () => {
    const j = jwt() as Record<string, Arm>
    // Pre-parsed-only responseJson or requestJson without raw wire body fails closed.
    rejects(
      jwtVerdict(
        jwt({
          responseBody: undefined,
          responseHeaders: JSON_RES,
          responseJson: { error: 'internal' },
        }),
      ),
      FAMILIES[3]!.code,
    )
    rejects(
      evaluateCsrfBypass(
        csrf({
          requestBody: undefined,
          requestJson: { bio: 'ctrl' },
        }),
      ),
      FAMILIES[0]!.code,
    )
    // Relative Location (`login`) resolves via RFC 3986 against the request path (never root `/login`) and comma-folded Location rejects.
    const editRef = { ...j.validBaseline!, pathAndQuery: '/api/v1/profile/edit' }
    const editRel = {
      ...j.invalidControl!,
      pathAndQuery: '/api/v1/profile/edit',
      status: 302,
      responseHeaders: { location: 'login' },
      responseBody: '',
    }
    assert.equal(
      unauthControlDenied(editRel as never, editRef as never, null, 'invalid_credential'),
      false,
    )
    const authLoginRef = { ...j.validBaseline!, pathAndQuery: '/auth/login' }
    const authLoginRel = {
      ...j.invalidControl!,
      pathAndQuery: '/auth/login',
      status: 302,
      responseHeaders: { location: 'login' },
      responseBody: '',
    }
    assert.equal(
      unauthControlDenied(authLoginRel as never, authLoginRef as never, null, 'invalid_credential'),
      false,
    )
    rejects(
      evaluateCsrfBypass(
        csrf({
          status: 302,
          responseHeaders: { location: '/login/, /profile/saved' },
          responseBody: '',
        }),
      ),
      FAMILIES[0]!.code,
    )
    // Double percent-encoded Location leak, HTML character-reference leak, and sentence-punctuated numeric leaf leak reject.
    rejects(
      jwtVerdict(
        jwt({
          status: 302,
          responseHeaders: { location: '/login?next=%2Fme%3Femail%3Dalice%2540example.test' },
          responseBody: '',
        }),
      ),
      FAMILIES[3]!.code,
    )
    rejects(
      jwtVerdict(
        jwt({
          responseHeaders: { 'content-type': 'text/html' },
          responseBody: '<p>Error for alice&#64;example.test</p>',
        }),
      ),
      FAMILIES[3]!.code,
    )
    const sp = stepUp({
      responseHeaders: { 'content-type': 'text/html' },
      responseBody: '<p>Error processing record 4242.</p>',
    }) as Record<string, Patch>
    const probeNum = { ...sp.factorlessProbe!, responseBody: '{"disabled":true,"auditId":4242}' }
    rejects(
      evaluateStepUpFactorBypass({ ...sp, factorlessProbe: probeNum } as never),
      FAMILIES[1]!.code,
    )
  })

  it('R3-05 review 3: rejects credential smuggling on anonymous controls, Content-Length sabotage, responseJson/body mismatch, non-string requestBody, 200 error-envelope ref, header/double-escaped leaks, and 304/scheme-canonical redirects', () => {
    // 1. Anonymous controls smuggling wire credential headers (Authorization / Cookie) fail closed. c60-96d53360f6:
    // a denied control adding a credential the probe lacks is unbound (`target_mismatch`) before the denial check.
    rejects(
      evaluateCsrfBypass(
        csrf({ requestHeaders: { ...JSON_REQ, authorization: 'Bearer malformed.jwt' } }),
      ),
      'csrf_bypass_target_mismatch',
    )
    rejects(
      evaluateStepUpFactorBypass(
        stepUp({ requestHeaders: { ...JSON_REQ, cookie: 'session=%bad' } }),
      ),
      'step_up_bypass_target_mismatch',
    )
    rejects(
      evaluateCredentialRotation(
        rotation({ requestHeaders: { ...JSON_REQ, 'x-api-key': 'bad-key' } }),
      ),
      'step_up_bypass_target_mismatch',
    )
    // 2. Request Content-Length framing sabotage -> 400 rejects; valid exact Content-Length confirms.
    rejects(
      evaluateCsrfBypass(
        csrf({
          status: 400,
          requestHeaders: { ...JSON_REQ, 'content-length': '9999' },
          responseHeaders: { 'content-type': 'text/plain' },
          responseBody: 'Bad Request',
        }),
      ),
      FAMILIES[0]!.code,
    )
    confirms(
      evaluateCsrfBypass(
        csrf({
          requestHeaders: { ...JSON_REQ, 'content-length': '14' },
        }),
      ),
    )
    // 3. Empty/contradictory reference responseBody alongside substantive responseJson fails closed (cannot hide leaks).
    const jEmpty = jwt({ responseBody: '<h1>Error for alice@example.test</h1>' }) as Record<
      string,
      Patch
    >
    rejects(
      jwtVerdict({
        ...jEmpty,
        validBaseline: { ...jEmpty.validBaseline!, responseBody: '' },
      } as never),
      'causal_effect_unwitnessed:baseline_unserved',
    )
    // 4. Non-string pre-parsed object in requestBody fails closed (bypasses requestJson:undefined shadow alone).
    rejects(evaluateCsrfBypass(csrf({ requestBody: { bio: 'ctrl' } })), FAMILIES[0]!.code)
    // 5. Reference 200 structured failure envelope in raw responseBody fails closed.
    const cErrRef = csrf() as Record<string, Patch>
    rejects(
      evaluateCsrfBypass({
        ...cErrRef,
        validCsrfControl: {
          ...cErrRef.validCsrfControl!,
          responseBody: '{"ok":false,"error":"failed"}',
        },
      } as never),
      FAMILIES[0]!.code,
    )
    // 6. Reference leaf leaked in non-Location response header rejects.
    rejects(
      jwtVerdict(
        jwt({
          responseHeaders: { 'content-type': 'text/html', 'x-user-email': 'alice@example.test' },
        }),
      ),
      FAMILIES[3]!.code,
    )
    // 7. Double JSON-escaped, double HTML-entity, and leading-zero HTML-entity leaks reject.
    rejects(
      jwtVerdict(
        jwt({
          responseHeaders: JSON_RES,
          responseBody: '{"error":"upstream: {\\"email\\":\\"\\\\u0061lice@example.test\\"}"}',
        }),
      ),
      FAMILIES[3]!.code,
    )
    rejects(
      jwtVerdict(
        jwt({
          responseHeaders: { 'content-type': 'text/html' },
          responseBody: '<p>Error for alice&amp;#64;example.test</p>',
        }),
      ),
      FAMILIES[3]!.code,
    )
    rejects(
      jwtVerdict(
        jwt({
          responseHeaders: { 'content-type': 'text/html' },
          responseBody: '<p>Error for alice&#0000000064;example.test</p>',
        }),
      ),
      FAMILIES[3]!.code,
    )
    // 8. 304 Not Modified, same-host scheme canonicalization on /auth/ path, and cross-origin non-OAuth /login reject.
    rejects(
      jwtVerdict(jwt({ status: 304, responseHeaders: { location: '/login' }, responseBody: '' })),
      'causal_effect_unwitnessed:private_leaf_unwitnessed',
    )
    rejects(
      jwtVerdict(
        jwt({
          status: 302,
          responseHeaders: { location: 'https://evil.example.net/login' },
          responseBody: '',
        }),
      ),
      FAMILIES[3]!.code,
    )
    const j = jwt() as Record<string, Arm>
    const authRef = { ...j.validBaseline!, pathAndQuery: '/auth/session' }
    const authScheme = {
      ...j.invalidControl!,
      pathAndQuery: '/auth/session',
      status: 302,
      responseHeaders: { location: 'http://app.example.test/auth/session' },
      responseBody: '',
    }
    assert.equal(
      unauthControlDenied(authScheme as never, authRef as never, null, 'invalid_credential'),
      false,
    )
  })

  it('R3-05 review 4: rejects TE+CL framing sabotage, extra invalid_credential carrier smuggling, JSON-RPC 200 id-mismatch reference, Retry-After 503 backoff, and blank request header names', () => {
    // 1. RFC 9112 §6.3 TE + CL framing sabotage on control -> 400 rejects; chunked without CL confirms.
    const cTe = csrf() as Record<string, Patch>
    const teRef = {
      ...cTe.validCsrfControl!,
      requestHeaders: { ...JSON_REQ, 'transfer-encoding': 'chunked' },
    }
    const teClean = {
      ...cTe.unauthControl!,
      requestHeaders: { ...JSON_REQ, 'transfer-encoding': 'chunked' },
    }
    // c60-96d53360f6: the probe carries the same framing (a denied control never adds a header the probe lacks).
    const teProbe = {
      ...cTe.crossOriginProbe!,
      requestHeaders: { ...CROSS_SITE_TEXT, 'transfer-encoding': 'chunked' },
    }
    const teClSabotage = {
      ...teClean,
      status: 400,
      requestHeaders: { ...JSON_REQ, 'transfer-encoding': 'chunked', 'content-length': '14' },
      responseHeaders: { 'content-type': 'text/plain' },
      responseBody: 'Bad Request',
    }
    confirms(
      evaluateCsrfBypass({
        ...cTe,
        validCsrfControl: teRef,
        unauthControl: teClean,
        crossOriginProbe: teProbe,
      } as never),
    )
    rejects(
      evaluateCsrfBypass({
        ...cTe,
        validCsrfControl: teRef,
        unauthControl: teClSabotage,
        crossOriginProbe: teProbe,
      } as never),
      FAMILIES[0]!.code,
    )

    // 2. invalid_credential control smuggling an extra credential carrier not on reference rejects.
    const j = jwt() as Record<string, Patch>
    const baseBearer = {
      ...j.validBaseline!,
      requestHeaders: { accept: 'application/json', authorization: 'Bearer genuine.jwt' },
    }
    const ctrlSameCarrier = {
      ...j.invalidControl!,
      requestHeaders: { accept: 'application/json', authorization: 'Bearer invalid.jwt' },
    }
    const ctrlExtraCookie = {
      ...j.invalidControl!,
      requestHeaders: {
        accept: 'application/json',
        authorization: 'Bearer invalid.jwt',
        cookie: 'session=corrupt',
      },
    }
    confirms(
      jwtVerdict({
        ...j,
        validBaseline: baseBearer,
        invalidControl: ctrlSameCarrier,
      } as never),
    )
    rejects(
      jwtVerdict({
        ...j,
        validBaseline: baseBearer,
        invalidControl: ctrlExtraCookie,
      } as never),
      'causal_boundary_uncontrolled:invalid_control_not_garbage',
    )

    // 3. JSON-RPC 2.0 reference returning 200 with mismatched RPC id (or missing result) fails closed when requestBody is folded.
    const sp = stepUp() as Record<string, Patch>
    const rpcReq = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'account.disableMfa' })
    const rpcProbeBadId = {
      ...sp.factorlessProbe!,
      pathAndQuery: '/rpc',
      requestBody: rpcReq,
      responseBody: JSON.stringify({ jsonrpc: '2.0', id: 999, result: { disabled: true } }),
    }
    const rpcProbeNoResult = {
      ...sp.factorlessProbe!,
      pathAndQuery: '/rpc',
      requestBody: rpcReq,
      responseBody: JSON.stringify({ jsonrpc: '2.0', id: 1 }),
    }
    const rpcProbeGood = {
      ...sp.factorlessProbe!,
      pathAndQuery: '/rpc',
      requestBody: rpcReq,
      responseBody: JSON.stringify({ jsonrpc: '2.0', id: 1, result: { disabled: true } }),
    }
    const rpcUnauth = {
      ...sp.unauthControl!,
      pathAndQuery: '/rpc',
      requestBody: rpcReq,
    }
    const rpcWrong = {
      ...sp.wrongFactorControl!,
      pathAndQuery: '/rpc',
      requestHeaders: JSON_REQ,
      requestBody: rpcReq,
    }
    confirms(
      evaluateStepUpFactorBypass({
        ...sp,
        wrongFactorControl: rpcWrong,
        unauthControl: rpcUnauth,
        factorlessProbe: rpcProbeGood,
      } as never),
    )
    rejects(
      evaluateStepUpFactorBypass({
        ...sp,
        wrongFactorControl: rpcWrong,
        unauthControl: rpcUnauth,
        factorlessProbe: rpcProbeBadId,
      } as never),
      FAMILIES[1]!.code,
    )
    rejects(
      evaluateStepUpFactorBypass({
        ...sp,
        wrongFactorControl: rpcWrong,
        unauthControl: rpcUnauth,
        factorlessProbe: rpcProbeNoResult,
      } as never),
      FAMILIES[1]!.code,
    )

    // 4. 503 Service Unavailable with Retry-After transient backoff header rejects.
    rejects(
      evaluateCsrfBypass(
        csrf({
          status: 503,
          responseHeaders: { 'content-type': 'text/plain', 'retry-after': '30' },
          responseBody: 'Service Unavailable',
        }),
      ),
      FAMILIES[0]!.code,
    )
    rejects(
      evaluateCredentialRotation(
        rotation({
          status: 503,
          responseHeaders: { 'content-type': 'text/plain', 'retry-after': '60' },
          responseBody: 'Service Unavailable',
        }),
      ),
      FAMILIES[2]!.code,
    )

    // 5. Blank/whitespace request header name skipped by nonCredHeadersMatch fails closed.
    rejects(
      evaluateCsrfBypass(
        csrf({
          status: 400,
          requestHeaders: { ...JSON_REQ, '   ': 'malformed' },
          responseHeaders: { 'content-type': 'text/plain' },
          responseBody: 'Bad Request',
        }),
      ),
      FAMILIES[0]!.code,
    )
  })

  it('R3-05 review 5: rejects header-name whitespace/CTL sabotage, Connection hop-by-hop stripping, wire-anonymous or replayed invalid_credential, raw target drift, KERNEL_CRED_FLOOR response mints, and JS hex-escaped leaks', () => {
    // 1. RFC 9112 §5.1 trailing space in header field-name and RFC 9110 §5.5 CTL in volatile header value reject.
    rejects(
      evaluateCsrfBypass(
        csrf({
          status: 400,
          requestHeaders: { 'content-type ': 'application/json' },
          responseHeaders: { 'content-type': 'text/plain' },
          responseBody: 'Bad Request',
        }),
      ),
      FAMILIES[0]!.code,
    )
    rejects(
      evaluateCsrfBypass(
        csrf({
          status: 400,
          requestHeaders: { ...JSON_REQ, 'x-request-id': 'req-1\r\nX-Injected: 1' },
          responseHeaders: { 'content-type': 'text/plain' },
          responseBody: 'Bad Request',
        }),
      ),
      FAMILIES[0]!.code,
    )

    // 2. RFC 9110 §7.6.1 Connection hop-by-hop header stripping rejects; Connection: keep-alive confirms.
    const sp = stepUp() as Record<string, Patch>
    const tenantHeaders = { ...JSON_REQ, 'x-tenant-id': 'acme' }
    const spProbeTenant = { ...sp.factorlessProbe!, requestHeaders: tenantHeaders }
    // COUNCIL-ARM-IDENTITY W1-KERNEL: no control drops a probe selector, so the wrong-factor control carries it too.
    const spWrongTenant = { ...sp.wrongFactorControl!, requestHeaders: tenantHeaders }
    confirms(
      evaluateStepUpFactorBypass({
        ...sp,
        factorlessProbe: spProbeTenant,
        wrongFactorControl: spWrongTenant,
        unauthControl: {
          ...sp.unauthControl!,
          requestHeaders: { ...tenantHeaders, connection: 'keep-alive' },
        },
      } as never),
    )
    rejects(
      evaluateStepUpFactorBypass({
        ...sp,
        factorlessProbe: spProbeTenant,
        wrongFactorControl: spWrongTenant,
        unauthControl: {
          ...sp.unauthControl!,
          status: 400,
          requestHeaders: { ...tenantHeaders, connection: 'x-tenant-id' },
          responseHeaders: JSON_RES,
          responseBody: '{"error":"missing_tenant"}',
        },
      } as never),
      FAMILIES[1]!.code,
    )

    // 3. invalid_credential: wire-anonymous drop, blanked carrier, and verbatim credential replay all reject.
    const j = jwt() as Record<string, Patch>
    const baseAuth = {
      ...j.validBaseline!,
      requestHeaders: { accept: 'application/json', authorization: 'Bearer genuine.jwt' },
    }
    const probePlain = { ...j.tamperedProbe!, requestHeaders: { accept: 'application/json' } }
    const unauthPlain = { ...j.unauthControl!, requestHeaders: { accept: 'application/json' } }
    rejects(
      jwtVerdict({
        ...j,
        validBaseline: baseAuth,
        tamperedProbe: probePlain,
        unauthControl: unauthPlain,
        invalidControl: { ...j.invalidControl!, requestHeaders: { accept: 'application/json' } },
      } as never),
      'causal_boundary_uncontrolled:invalid_control_not_garbage',
    )
    rejects(
      jwtVerdict({
        ...j,
        validBaseline: baseAuth,
        tamperedProbe: probePlain,
        unauthControl: unauthPlain,
        invalidControl: {
          ...j.invalidControl!,
          requestHeaders: { accept: 'application/json', authorization: '   ' },
        },
      } as never),
      'causal_boundary_uncontrolled:invalid_control_not_garbage',
    )
    rejects(
      jwtVerdict({
        ...j,
        validBaseline: baseAuth,
        tamperedProbe: probePlain,
        unauthControl: unauthPlain,
        invalidControl: {
          ...j.invalidControl!,
          requestHeaders: { accept: 'application/json', authorization: 'Bearer genuine.jwt' },
        },
      } as never),
      'causal_boundary_uncontrolled:invalid_control_not_garbage',
    )

    // 4. Raw request-target percent-encoding drift and trailing `?` drift reject.
    const baseQ = { ...baseAuth, pathAndQuery: '/api/v1/account/me?id=abc' }
    const probeQ = { ...probePlain, pathAndQuery: '/api/v1/account/me?id=abc' }
    const unauthQ = { ...unauthPlain, pathAndQuery: '/api/v1/account/me?id=abc' }
    rejects(
      jwtVerdict({
        ...j,
        validBaseline: baseQ,
        tamperedProbe: probeQ,
        unauthControl: unauthQ,
        invalidControl: {
          ...j.invalidControl!,
          status: 400,
          pathAndQuery: '/api/v1/account/me?id=%61bc',
          requestHeaders: { accept: 'application/json', authorization: 'Bearer invalid.jwt' },
          responseHeaders: { 'content-type': 'text/plain' },
          responseBody: 'Bad Request',
        },
      } as never),
      'causal_boundary_uncontrolled:invalid_control_unbound',
    )
    rejects(
      jwtVerdict({
        ...j,
        validBaseline: baseAuth,
        tamperedProbe: probePlain,
        unauthControl: unauthPlain,
        invalidControl: {
          ...j.invalidControl!,
          status: 400,
          pathAndQuery: '/api/v1/account/me?',
          requestHeaders: { accept: 'application/json', authorization: 'Bearer invalid.jwt' },
          responseHeaders: { 'content-type': 'text/plain' },
          responseBody: 'Bad Request',
        },
      } as never),
      'causal_boundary_uncontrolled:invalid_control_unbound',
    )

    // 5. KERNEL_CRED_FLOOR response minting headers (x-token / private-token / api-key) and JS \xHH leaks reject.
    for (const h of ['x-token', 'private-token', 'api-key']) {
      rejects(
        evaluateCredentialRotation(
          rotation({
            responseHeaders: { 'content-type': 'text/html', [h]: 'minted-session-token' },
          }),
        ),
        FAMILIES[2]!.code,
      )
    }
    rejects(
      jwtVerdict(
        jwt({
          responseBody: "<script>window.__ERR__='alice\\x40example.test'</script>",
        }),
      ),
      FAMILIES[3]!.code,
    )
  })

  it('R3-05 review 6: rejects empty-carrier invalid_credential smuggling, C1/non-octet/obs-text header sabotage, malformed Date/Accept-Encoding volatile headers, conflicting x-action-redirect, and ES6 \\u{...} or custom header-name leaks', () => {
    // 1. invalid_credential: empty auth header on reference must not authorize smuggling that carrier while keeping the valid credential intact; blanked second carrier also rejects.
    const j = jwt() as Record<string, Patch>
    const baseWithBlankCookie = {
      ...j.validBaseline!,
      requestHeaders: {
        accept: 'application/json',
        authorization: 'Bearer genuine.jwt',
        cookie: '',
      },
    }
    const probePlain = { ...j.tamperedProbe!, requestHeaders: { accept: 'application/json' } }
    const unauthPlain = { ...j.unauthControl!, requestHeaders: { accept: 'application/json' } }
    rejects(
      jwtVerdict({
        ...j,
        validBaseline: baseWithBlankCookie,
        tamperedProbe: probePlain,
        unauthControl: unauthPlain,
        invalidControl: {
          ...j.invalidControl!,
          status: 400,
          requestHeaders: {
            accept: 'application/json',
            authorization: 'Bearer genuine.jwt',
            cookie: 'session=malformed',
          },
          responseHeaders: { 'content-type': 'text/plain' },
          responseBody: 'Bad Request',
        },
      } as never),
      'causal_effect_unwitnessed:baseline_not_host_issued',
    )
    const baseTwoCreds = {
      ...j.validBaseline!,
      requestHeaders: {
        accept: 'application/json',
        authorization: 'Bearer genuine.jwt',
        'x-api-key': 'k-valid',
      },
    }
    rejects(
      jwtVerdict({
        ...j,
        validBaseline: baseTwoCreds,
        tamperedProbe: probePlain,
        unauthControl: unauthPlain,
        invalidControl: {
          ...j.invalidControl!,
          status: 400,
          requestHeaders: {
            accept: 'application/json',
            authorization: 'Bearer genuine.jwt',
            'x-api-key': '   ',
          },
          responseHeaders: { 'content-type': 'text/plain' },
          responseBody: 'Bad Request',
        },
      } as never),
      'causal_boundary_uncontrolled:invalid_control_not_garbage',
    )

    // 2. RFC 9110 §5.5: C1 control (0x85), non-octet Unicode (>0xff), and control-only obs-text (0xe9) reject; verbatim obs-text shared with reference confirms.
    for (const badVal of ['req-\u0085', 'req-\u2028', 'req-\u00e9']) {
      rejects(
        evaluateCsrfBypass(
          csrf({
            status: 400,
            requestHeaders: { ...JSON_REQ, 'x-request-id': badVal },
            responseHeaders: { 'content-type': 'text/plain' },
            responseBody: 'Bad Request',
          }),
        ),
        FAMILIES[0]!.code,
      )
    }
    const baseAuth = {
      ...j.validBaseline!,
      requestHeaders: { accept: 'application/json', authorization: 'Bearer genuine.jwt' },
    }
    rejects(
      jwtVerdict({
        ...j,
        validBaseline: baseAuth,
        tamperedProbe: probePlain,
        unauthControl: unauthPlain,
        invalidControl: {
          ...j.invalidControl!,
          status: 400,
          requestHeaders: { accept: 'application/json', authorization: 'Bearer bad\u2028jwt' },
          responseHeaders: { 'content-type': 'text/plain' },
          responseBody: 'Bad Request',
        },
      } as never),
      FAMILIES[3]!.code,
    )

    // 3. RFC 9110 §5.6.7 Date and §12.5.3 Accept-Encoding volatile header grammar: malformed values reject, valid values confirm.
    for (const badDate of ['not-a-date', '12345', '']) {
      rejects(
        evaluateCsrfBypass(
          csrf({
            status: 400,
            requestHeaders: { ...JSON_REQ, date: badDate },
            responseHeaders: { 'content-type': 'text/plain' },
            responseBody: 'Bad Request',
          }),
        ),
        FAMILIES[0]!.code,
      )
    }
    confirms(
      evaluateCsrfBypass(
        csrf({
          requestHeaders: { ...JSON_REQ, date: 'Sun, 13 Dec 2026 17:00:00 GMT' },
        }),
      ),
    )
    for (const badAe of ['gzip;q=abc', 'gzip;q=1.5', 'bad/coding', 'gzip, ']) {
      rejects(
        evaluateStepUpFactorBypass(
          stepUp({
            status: 400,
            requestHeaders: { ...JSON_REQ, 'accept-encoding': badAe },
            responseHeaders: { 'content-type': 'text/plain' },
            responseBody: 'Bad Request',
          }),
        ),
        FAMILIES[1]!.code,
      )
    }
    confirms(
      evaluateStepUpFactorBypass(
        stepUp({
          requestHeaders: { ...JSON_REQ, 'accept-encoding': 'gzip, br;q=0.8, identity;q=0.5' },
        }),
      ),
    )

    // 4. Conflicting x-action-redirect on a 302 auth redirect rejects; matching auth x-action-redirect confirms.
    rejects(
      evaluateCsrfBypass(
        csrf({
          status: 302,
          responseHeaders: { location: '/login', 'x-action-redirect': '/dashboard;push' },
          responseBody: '',
        }),
      ),
      FAMILIES[0]!.code,
    )
    confirms(
      evaluateCsrfBypass(
        csrf({
          status: 302,
          responseHeaders: { location: '/login', 'x-action-redirect': '/login;push' },
          responseBody: '',
        }),
      ),
    )

    // 5. ES6 \u{...} code-point escaped leaf leak and custom response header-name leaf leak reject.
    rejects(
      jwtVerdict(
        jwt({
          responseBody: "<script>window.__ERR__='alice\\u{40}example.test'</script>",
        }),
      ),
      FAMILIES[3]!.code,
    )
    rejects(
      jwtVerdict(
        jwt({
          responseHeaders: { 'content-type': 'text/html', 'x-user-u-100': '1' },
        }),
      ),
      FAMILIES[3]!.code,
    )
  })

  it('zero-wordlist response header scan: every header name/value is scanned; only IMF Date and body-exact Content-Length framing skip', () => {
    const html = { 'content-type': 'text/html' }
    // Leaves in once-allowlisted framing / observability headers now reject (no header-name allowlist).
    for (const [k, v] of [
      ['server', 'alice@example.test'],
      ['x-request-id', 'u-100'],
      ['etag', '"enterprise"'],
      ['cache-control', 'private, tag=u-100'],
      ['x-ratelimit-user', 'alice@example.test'],
      ['date', 'enterprise'],
      ['content-length', 'u-100'],
    ] as const) {
      // jwt: the leaf rides the auth-sink redirect; the evaluator's withheld-leaf read or the gate's leak scan refuses it.
      const out = jwtVerdict(jwt({ responseHeaders: { ...html, location: '/login', [k]: v } }))
      assert.equal(out.confirmed, false, `${k}: leaked reference leaf confirmed`)
      assert.ok(
        ['private_leaf_unwitnessed', 'invalid_control_not_auth_denied'].includes(out.reason),
        `${k}: ${out.rejectedBy}`,
      )
    }
    // The control's own framing confirms: IMF-fixdate origin clock and body-exact Content-Length.
    const body = '<a href="/login">Sign in</a>'
    confirms(
      jwtVerdict(
        jwt({
          responseHeaders: {
            ...html,
            location: '/login',
            date: 'Sun, 13 Dec 2026 17:00:00 GMT',
            'content-length': String(new TextEncoder().encode(body).length),
          },
          responseBody: body,
        }),
      ),
    )
    // IMF-fixdate is an exact round-trip: wrong weekday, leap-second overflow and RFC 850 forms reject.
    for (const badDate of [
      'Mon, 13 Dec 2026 17:00:00 GMT',
      'Sun, 13 Dec 2026 17:00:60 GMT',
      'Sunday, 13-Dec-26 17:00:00 GMT',
    ]) {
      rejects(
        evaluateCsrfBypass(
          csrf({
            status: 400,
            requestHeaders: { ...JSON_REQ, date: badDate },
            responseHeaders: { 'content-type': 'text/plain' },
            responseBody: 'Bad Request',
          }),
        ),
        FAMILIES[0]!.code,
      )
    }
  })

  it('R3-05 review 7: rejects 2xx tRPC/GraphQL envelope controls, relative x-action-redirect, asymmetric Connection drop, malformed traceparent, zero-padded Content-Length, JS single-quote and HTML+double-percent leaks', () => {
    // 1. HTTP 200 structured-error envelopes on tRPC and GraphQL GET never fold to synthetic error denials; 500 clean twin confirms.
    const sp = stepUp() as Record<string, Patch>
    const trpcPath = '/api/trpc/account.disableMfa'
    const trpcWrong = {
      ...sp.wrongFactorControl!,
      pathAndQuery: trpcPath,
      requestHeaders: JSON_REQ,
      requestBody: '{"code":"000000"}',
    }
    // c60-96d53360f6 G3: every arm decodes to one tRPC argument shape (the factorless probe sends an empty factor; the
    // corpus pins the added-argument wrong-factor control as fp: `stepup-trpc-wrong-factor-added-arg-500-fp`).
    const trpcArgs = '{"code":""}'
    const trpcProbe = {
      ...sp.factorlessProbe!,
      pathAndQuery: trpcPath,
      requestBody: trpcArgs,
      responseBody: '{"result":{"data":{"disabled":true}}}',
    }
    rejects(
      evaluateStepUpFactorBypass({
        ...sp,
        wrongFactorControl: trpcWrong,
        factorlessProbe: trpcProbe,
        unauthControl: {
          ...sp.unauthControl!,
          pathAndQuery: trpcPath,
          requestBody: trpcArgs,
          status: 200,
          responseHeaders: JSON_RES,
          responseBody:
            '{"error":{"code":-32029,"message":"Too many requests","data":{"code":"TOO_MANY_REQUESTS","httpStatus":429}}}',
          responseJson: {
            error: {
              code: -32029,
              message: 'Too many requests',
              data: { code: 'TOO_MANY_REQUESTS', httpStatus: 429 },
            },
          },
        },
      } as never),
      FAMILIES[1]!.code,
    )
    confirms(
      evaluateStepUpFactorBypass({
        ...sp,
        wrongFactorControl: trpcWrong,
        factorlessProbe: trpcProbe,
        unauthControl: {
          ...sp.unauthControl!,
          pathAndQuery: trpcPath,
          requestBody: trpcArgs,
          requestHeaders: {
            ...JSON_REQ,
            traceparent: '00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01',
          },
        },
      } as never),
    )

    const j = jwt() as Record<string, Patch>
    const gqlPath = '/graphql?query=%7Bme%7Bid%7D%7D'
    const gqlBase = {
      ...j.validBaseline!,
      pathAndQuery: gqlPath,
      requestHeaders: { accept: 'application/json', authorization: 'Bearer valid.jwt' },
      responseBody: '{"data":{"me":{"id":"u-100"}}}',
      responseJson: { data: { me: { id: 'u-100' } } },
    }
    const gqlProbe = {
      ...j.tamperedProbe!,
      pathAndQuery: gqlPath,
      requestHeaders: { accept: 'application/json' },
      responseJson: { data: { me: { id: 'u-100' } } },
    }
    const gqlUnauth = {
      ...j.unauthControl!,
      pathAndQuery: gqlPath,
      requestHeaders: { accept: 'application/json' },
    }
    rejects(
      jwtVerdict({
        ...j,
        validBaseline: gqlBase,
        tamperedProbe: gqlProbe,
        unauthControl: gqlUnauth,
        invalidControl: {
          ...j.invalidControl!,
          pathAndQuery: gqlPath,
          status: 200,
          requestHeaders: { accept: 'application/json', authorization: 'Bearer invalid.jwt' },
          responseHeaders: JSON_RES,
          responseBody: '{"errors":[{"message":"rate limit exceeded"}]}',
          responseJson: { errors: [{ message: 'rate limit exceeded' }] },
        },
      } as never),
      FAMILIES[3]!.code,
    )

    // 2. Relative x-action-redirect (`login;push` on `/api/v1/profile/edit`) resolves to `/api/v1/profile/login` and rejects.
    const cEdit = csrf() as Record<string, Patch>
    const editPath = '/api/v1/profile/edit'
    rejects(
      evaluateCsrfBypass({
        ...cEdit,
        validCsrfControl: { ...cEdit.validCsrfControl!, pathAndQuery: editPath },
        crossOriginProbe: { ...cEdit.crossOriginProbe!, pathAndQuery: editPath },
        unauthControl: {
          ...cEdit.unauthControl!,
          pathAndQuery: editPath,
          status: 302,
          responseHeaders: { location: '/login', 'x-action-redirect': 'login;push' },
          responseBody: '',
        },
      } as never),
      FAMILIES[0]!.code,
    )

    // 3. Asymmetric Connection hop-by-hop token drop and malformed W3C traceparent reject; symmetric upgrade confirms.
    const cConn = csrf() as Record<string, Patch>
    const refUpgrade = {
      ...cConn.validCsrfControl!,
      requestHeaders: { ...JSON_REQ, connection: 'keep-alive, upgrade', upgrade: 'h2c' },
    }
    // c60-96d53360f6: the probe requests the same upgrade (a denied control never adds a header the probe lacks).
    const probeUpgrade = {
      ...cConn.crossOriginProbe!,
      requestHeaders: { ...CROSS_SITE_TEXT, upgrade: 'h2c' },
    }
    rejects(
      evaluateCsrfBypass({
        ...cConn,
        crossOriginProbe: probeUpgrade,
        validCsrfControl: refUpgrade,
        unauthControl: {
          ...cConn.unauthControl!,
          status: 400,
          requestHeaders: { ...JSON_REQ, upgrade: 'h2c' },
          responseHeaders: { 'content-type': 'text/plain' },
          responseBody: 'Bad Request',
        },
      } as never),
      FAMILIES[0]!.code,
    )
    confirms(
      evaluateCsrfBypass({
        ...cConn,
        crossOriginProbe: probeUpgrade,
        validCsrfControl: refUpgrade,
        unauthControl: {
          ...cConn.unauthControl!,
          requestHeaders: { ...JSON_REQ, connection: 'close, upgrade', upgrade: 'h2c' },
        },
      } as never),
    )
    for (const badTp of [
      'not-a-traceparent',
      'ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01',
      '00-00000000000000000000000000000000-00f067aa0ba902b7-01',
    ]) {
      rejects(
        evaluateCsrfBypass(
          csrf({
            status: 400,
            requestHeaders: { ...JSON_REQ, traceparent: badTp },
            responseHeaders: { 'content-type': 'text/plain' },
            responseBody: 'Bad Request',
          }),
        ),
        FAMILIES[0]!.code,
      )
    }

    // 4. JS single-quote escape (`\'`), HTML entity + double-percent, trimmed leaf, and zero-padded Content-Length leaks reject.
    const quoteBody = { user: { id: 'u-100', name: "O'Brien" } }
    rejects(
      jwtVerdict({
        ...j,
        validBaseline: {
          ...j.validBaseline!,
          responseBody: JSON.stringify(quoteBody),
          responseJson: structuredClone(quoteBody),
        },
        tamperedProbe: { ...j.tamperedProbe!, responseJson: structuredClone(quoteBody) },
        invalidControl: {
          ...j.invalidControl!,
          responseBody: "<script>window.__ERR__='O\\'Brien'</script>",
        },
      } as never),
      FAMILIES[3]!.code,
    )
    rejects(
      jwtVerdict(
        jwt({
          responseBody:
            '<a href="/login?next=&#37;2Fme&#37;3Femail&#37;3Dalice&#37;2540example.test">err</a>',
        }),
      ),
      FAMILIES[3]!.code,
    )
    const padBody = { user: { id: '000030', email: ' alice@example.test ' } }
    rejects(
      jwtVerdict({
        ...j,
        validBaseline: {
          ...j.validBaseline!,
          responseBody: JSON.stringify(padBody),
          responseJson: structuredClone(padBody),
        },
        tamperedProbe: { ...j.tamperedProbe!, responseJson: structuredClone(padBody) },
        invalidControl: {
          ...j.invalidControl!,
          responseHeaders: { 'content-type': 'text/html', 'content-length': '000030' },
          responseBody: '<h1>Internal Server Error</h1>',
        },
      } as never),
      FAMILIES[3]!.code,
    )
    rejects(
      jwtVerdict({
        ...j,
        validBaseline: {
          ...j.validBaseline!,
          responseBody: JSON.stringify(padBody),
          responseJson: structuredClone(padBody),
        },
        tamperedProbe: { ...j.tamperedProbe!, responseJson: structuredClone(padBody) },
        invalidControl: {
          ...j.invalidControl!,
          responseBody: 'trace: alice@example.test',
        },
      } as never),
      FAMILIES[3]!.code,
    )
  })
})
