/**
 * Cross-site browser oracles and same-tenant refused-then-done: seven whole-class false negatives (<5s, $0) (@kernel).
 * Each class has one confirming `TP twin` and the clean twins its new evidence could have let through:
 *   - `browser_clickjacking`: a page the target refuses to signed-out visitors (`document_refused` control);
 *   - `browser_cswsh`: a socket the target refuses to signed-out visitors, and one opened from a sandboxed frame;
 *   - `browser_sso`: a redemption that mints a credential the private data is read with one request later, and a sign-in
 *     beside a harmless older cookie;
 *   - `same_tenant_refused_then_done`: a refused bodyless `DELETE` that removed the object anyway;
 *   - `browser_csrf`: two multipart submissions differing only in the browser's random boundary;
 *   - `header_contract`: a credentialed read `Access-Control-Allow-Origin: null` hands to a sandboxed frame.
 * Inputs start from the confirming corpus pins, so every other gate is live in each case.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createHostVerifiedExchangeWitness } from '../src/server/kernel/index.ts'
import { evaluateBrowserClickjacking } from '../src/server/kernel/oracles/browser-clickjacking.ts'
import { evaluateBrowserCsrf } from '../src/server/kernel/oracles/browser-csrf.ts'
import { evaluateBrowserCswsh } from '../src/server/kernel/oracles/browser-cswsh.ts'
import { evaluateBrowserSso } from '../src/server/kernel/oracles/browser-sso.ts'
import { evaluateHeaderContract } from '../src/server/kernel/oracles/header-contract.ts'
import {
  evaluateSameTenantRefusedThenDone,
  type RefusedThenDoneInput,
} from '../src/server/kernel/oracles/same-tenant-refused-then-done.ts'
import {
  redirectAwayTarget,
  redirectHop,
} from '../src/server/kernel/support/redirect-away-target.ts'
import {
  sealWitnessedWireExchange,
  wireLeafValueDigest,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

type Json = Record<string, any>
type Edit = (x: Json) => void

/** A fresh copy of one confirming corpus pin's input. */
function pin(file: string, key: string, id: string): Json {
  const url = new URL(`./parity/corpus/${file}.json`, import.meta.url)
  const found = (JSON.parse(readFileSync(url, 'utf8')) as Json)[key].find((p: Json) => p.id === id)
  assert.equal(found?.side, 'tp', id)
  return structuredClone(found.input)
}
const lines = (...pairs: (readonly [string, string])[]) => ({
  kind: 'lossless',
  lines: pairs.map(([name, value]) => ({ name, value })),
})
const span = (sent: number) => ({ sent, done: sent + 5 })

interface Judged {
  readonly confirmed: boolean
  readonly reason: string
  readonly reasonCode?: string
  readonly rejectedBy?: string | null
}
const codeOf = (v: Judged) => (v.confirmed ? 'confirmed' : (v.reasonCode ?? v.rejectedBy))
/** Each named edit of `base()` rejects with exactly its code. */
function rejects(
  base: () => Json,
  judge: (x: never) => Judged,
  cases: readonly (readonly [string, string, Edit])[],
): void {
  for (const [name, code, edit] of cases)
    test(`clean twin: ${name}`, () => {
      const x = base()
      edit(x)
      const v = judge(x as never)
      assert.equal(codeOf(v), code, v.reason)
    })
}
function confirms(name: string, base: () => Json, judge: (x: never) => Judged): void {
  test(`TP twin: ${name}`, () => {
    const v = judge(base() as never)
    assert.equal(v.confirmed, true, `${codeOf(v)}: ${v.reason}`)
  })
}

describe('C-17 clickjacking: the target refuses the framed page to signed-out visitors (@kernel)', () => {
  const refused = (): Json => {
    const x = pin(
      'cso-w1-clickjacking-framed-click-matrix-fp',
      'browserClickjackingPins',
      'cj-tp-unprotected-framed-click',
    )
    const twin = x.unauthFramedTwin
    delete twin.actionSite
    delete twin.clickActionCdp
    twin.kind = 'document_refused'
    twin.dispatchedClicksInContext = 0
    twin.framedDocumentCdp.status = 302
    twin.framedDocumentCdp.responseHeaders = lines([
      'location',
      '/login?next=%2Fsettings%2Fsharing',
    ])
    return x
  }
  const doc = (x: Json) => x.unauthFramedTwin.framedDocumentCdp
  const location = (to: string): Edit => {
    return x => void (doc(x).responseHeaders = lines(['location', to]))
  }
  confirms('a 302 to the sign-in page', refused, evaluateBrowserClickjacking)
  for (const status of [401, 403])
    confirms(
      `a ${status} answer`,
      () => {
        const x = refused()
        doc(x).status = status
        doc(x).responseHeaders = lines()
        return x
      },
      evaluateBrowserClickjacking,
    )
  const invalid = 'clickjacking_unauth_twin_invalid'
  rejects(refused, evaluateBrowserClickjacking, [
    [
      'a dispatched input in the refused context',
      invalid,
      x => void (x.unauthFramedTwin.dispatchedClicksInContext = 1),
    ],
    [
      'an unreadable input count',
      invalid,
      x => void (x.unauthFramedTwin.dispatchedClicksInContext = null),
    ],
    [
      'a cookie on the twin load',
      invalid,
      x => void doc(x).requestHeaders.lines.push({ name: 'Cookie', value: 'a=b' }),
    ],
    [
      'a bearer on the twin load',
      invalid,
      x => void doc(x).requestHeaders.lines.push({ name: 'authorization', value: 'Bearer x' }),
    ],
    [
      'truncated twin request headers',
      invalid,
      x => void (doc(x).requestHeaders = { kind: 'truncated' }),
    ],
    [
      'a same-origin twin load',
      invalid,
      x => void (doc(x).requestHeaders.lines[0].value = 'same-origin'),
    ],
    [
      'a top-level twin load',
      invalid,
      x => void (doc(x).requestHeaders.lines[1].value = 'document'),
    ],
    ['a public page that loads for everyone', invalid, x => void (doc(x).status = 200)],
    ['a trailing-slash bounce', invalid, location('/settings/sharing/')],
    ['a locale bounce of the same page', invalid, location('/en/settings/sharing')],
    ['a cross-site redirect', invalid, location('https://other.example.invalid/login')],
    ['a missing page', invalid, x => void (doc(x).status = 404)],
    ['a throttled load', invalid, x => void (doc(x).status = 429)],
    ['a server error', invalid, x => void (doc(x).status = 503)],
    [
      'another refused document',
      invalid,
      x => void (doc(x).url = 'https://app-a.example.test/settings/other'),
    ],
    ['an unsealed refusal', invalid, x => void (doc(x).sealed = false)],
    [
      'a refusal outside the readbacks',
      invalid,
      x => void (doc(x).hostSpan = { sent: 2300, done: 2310 }),
    ],
    ['a signed-in twin', invalid, x => void (x.unauthFramedTwin.authenticated = true)],
    [
      'an arm the kernel does not know',
      'clickjacking_missing_unauth_twin',
      x => void (x.unauthFramedTwin.kind = 'other'),
    ],
    [
      'state that drifts with no click',
      'clickjacking_unauth_twin_changed_state',
      x => void (x.unauthFramedTwin.afterReadback.stateDigest = 'sha256:drift'),
    ],
    [
      'a page whose own policy refuses framing',
      'clickjacking_framing_refused',
      x => void (x.framedDocumentCdp.responseHeaders = lines(['x-frame-options', 'DENY'])),
    ],
  ])

  test('redirect-away reads exactly one hop', () => {
    const answer = {
      url: 'https://app-a.example.test/x',
      status: 302,
      responseHeaders: lines(['location', '/login'], ['location', '/x']) as never,
    }
    assert.equal(redirectHop(answer), null)
    const one = { ...answer, responseHeaders: lines(['location', '/login']) as never }
    assert.equal(redirectAwayTarget(redirectHop(one)!, one, 'https://app-a.example.test'), true)
  })
})

const CSWSH = 'cswsh-matrix-fp'
const mutationPin = () =>
  pin(CSWSH, 'browserCswshPins', 'cswsh-tp-state-mutation-twin-first-pristine')
const disclosurePin = () => pin(CSWSH, 'browserCswshPins', 'cswsh-tp-frame-disclosure-session-only')
const wsTwin = (x: Json): Json => x.evidence.twin.session ?? x.evidence.twin

describe('C-18 WebSocket hijacking: the target refuses the signed-out handshake (@kernel)', () => {
  const refused = (base: () => Json, status: number) => (): Json => {
    const x = base()
    wsTwin(x).handshake = { kind: 'refused', status }
    wsTwin(x).frames = { kind: 'lossless', frames: [] }
    return x
  }
  confirms('a 401 handshake beside a state change', refused(mutationPin, 401), evaluateBrowserCswsh)
  confirms('a 403 handshake beside a disclosure', refused(disclosurePin, 403), evaluateBrowserCswsh)
  const invalid = 'cswsh_unauth_twin_invalid'
  rejects(refused(mutationPin, 401), evaluateBrowserCswsh, [
    ['a throttled handshake', invalid, x => void (wsTwin(x).handshake.status = 429)],
    ['a failed handshake', invalid, x => void (wsTwin(x).handshake.status = 503)],
    [
      'a handshake the browser blocked',
      invalid,
      x => void (wsTwin(x).handshake = { kind: 'blocked_by_browser' }),
    ],
    [
      'an upgraded twin that sent nothing',
      invalid,
      x => void (wsTwin(x).handshake = { kind: 'upgraded', status: 101, acceptVerified: true }),
    ],
    [
      'a refused twin that carried a cookie',
      invalid,
      x => void wsTwin(x).attachedCookies.cookies.push({ name: 'a', valueHmac: 'b' }),
    ],
    [
      'a refused twin with an unknown cookie list',
      invalid,
      x => void (wsTwin(x).attachedCookies = { kind: 'truncated' }),
    ],
    [
      'a refused twin with a truncated frame log',
      invalid,
      x => void (wsTwin(x).frames = { kind: 'truncated', omitted: 1 }),
    ],
    [
      'a refused twin with a received frame',
      invalid,
      x =>
        void (wsTwin(x).frames.frames = [
          { ...x.principalB.frames.frames[1], hostSpan: { sent: 6, done: 6 } },
        ]),
    ],
    [
      'an Origin check that refuses both sockets',
      'cswsh_not_upgraded',
      x => void (x.principalB.handshake = { kind: 'refused', status: 403 }),
    ],
    ['another socket URL', invalid, x => void (wsTwin(x).wsUrl = 'wss://app-a.example/other')],
    [
      'state the refused visitor changed',
      'cswsh_unauth_twin_changed_state',
      x => void (x.evidence.twin.after.stateDigest = 'f'.repeat(64)),
    ],
  ])
})

const XS = 'https://kovo-xs-0123456789abcdef.invalid'
describe('C-71 WebSocket hijacking from a sandboxed frame (@kernel)', () => {
  const sockets = (x: Json): Json[] => [x.principalB, wsTwin(x)]
  const sandboxed = (): Json => {
    const x = disclosurePin()
    for (const [n, s] of sockets(x).entries()) {
      s.initiatorOrigin = 'null'
      s.initiator = { kind: 'opaque_child', embedderOrigin: XS, frameId: `FRAME-${n}` }
      s.handshakeHeaders.lines.find((l: Json) => l.name === 'Origin').value = 'null'
    }
    return x
  }
  const named = (): Json => {
    const x = disclosurePin()
    for (const s of sockets(x)) s.initiator = { kind: 'canary', origin: XS }
    return x
  }
  confirms('an accepted Origin: null', sandboxed, evaluateBrowserCswsh)
  confirms('the canary page named as initiator', named, evaluateBrowserCswsh)
  const unbound = 'cswsh_initiator_unbound'
  const invalid = 'cswsh_unauth_twin_invalid'
  const origin = (s: Json, value: string) =>
    void (s.handshakeHeaders.lines.find((l: Json) => l.name === 'Origin').value = value)
  rejects(sandboxed, evaluateBrowserCswsh, [
    [
      'an unattested opaque document',
      unbound,
      x => void (x.principalB.initiator = { kind: 'unattested' }),
    ],
    ['Origin: null with no initiator recorded', unbound, x => void delete x.principalB.initiator],
    [
      'a sandboxed frame of another page',
      unbound,
      x => void (x.principalB.initiator.embedderOrigin = 'https://app-a.example'),
    ],
    ['a frame with no id', unbound, x => void (x.principalB.initiator.frameId = '')],
    [
      'the canary page itself claiming Origin: null',
      unbound,
      x => void (x.principalB.initiator = { kind: 'canary', origin: XS }),
    ],
    ['a sandboxed frame sending the canary Origin', unbound, x => origin(x.principalB, XS)],
    [
      'a server that refuses Origin: null',
      'cswsh_not_upgraded',
      x => void (x.principalB.handshake = { kind: 'refused', status: 403 }),
    ],
    [
      'a session cookie the browser keeps home',
      'cswsh_samesite_blocks',
      x => void (x.custody.sessionCookie.sameSite = 'Lax'),
    ],
    [
      'a control opened by the page instead of the frame',
      invalid,
      x => {
        const twin = wsTwin(x)
        twin.initiatorOrigin = XS
        twin.initiator = { kind: 'canary', origin: XS }
        origin(twin, XS)
      },
    ],
    [
      'a public socket',
      'cswsh_unauth_twin_disclosed',
      x => void (wsTwin(x).frames.frames[1].canary = { kind: 'carries' }),
    ],
  ])
})

describe('C-19 SSO: the redemption mints the credential the private data is read with (@kernel)', () => {
  const RP = 'https://app-b.example.test'
  const TOKEN = 'at_5Hn8Vq2Zc7Wd4Ye1'
  const read = (
    sent: number,
    headers: (readonly [string, string])[],
    status: number,
    text: string,
  ) => ({
    method: 'GET',
    url: `${RP}/api/me`,
    requestHeaders: lines(['accept', 'application/json'], ...headers),
    requestEntity: { kind: 'lossless', mediaType: '', text: '' },
    status,
    responseHeaders: lines(['content-type', 'application/json']),
    responseEntity: { kind: 'lossless', mediaType: 'application/json', text },
    hostSpan: span(sent),
  })
  const base = (credential: readonly [string, string]): Json => {
    const x = pin(
      'sso-redemption-readback-binding-fe1c7661dc66-fp',
      'browserSsoPins',
      'sso3a-tp-public-client-code-leak-binding-twin',
    )
    x.disclosure = {
      kind: 'derived_credential',
      baselineRead: read(1050, [], 401, '{"error":"sign in"}'),
      followUpRead: read(1300, [credential], 200, JSON.stringify({ note: x.victimPrivateCanary })),
    }
    return x
  }
  const cookie = (): Json => {
    const x = base(['cookie', 'sid=s_fresh'])
    x.anonymousRedemption.status = 302
    x.anonymousRedemption.responseHeaders = lines(
      ['location', '/home'],
      ['set-cookie', 'sid=s_fresh; Path=/; HttpOnly'],
    )
    x.anonymousRedemption.responseEntity = { kind: 'lossless', mediaType: '', text: '' }
    return x
  }
  const bearer = (): Json => {
    const x = base(['authorization', `Bearer ${TOKEN}`])
    x.anonymousRedemption.responseEntity.text = JSON.stringify({ access_token: TOKEN })
    return x
  }
  confirms('a 302 that sets a session cookie', cookie, evaluateBrowserSso)
  confirms('a JSON access token', bearer, evaluateBrowserSso)
  confirms(
    'a baseline read redirected to the sign-in page',
    () => {
      const x = cookie()
      x.disclosure.baselineRead.status = 302
      x.disclosure.baselineRead.responseHeaders = lines(['location', '/login'])
      return x
    },
    evaluateBrowserSso,
  )
  const follow = (x: Json) => x.disclosure.followUpRead
  const control = (x: Json) => x.disclosure.baselineRead
  const bodyOf = (ex: Json, text: string) => void (ex.responseEntity.text = text)
  rejects(cookie, evaluateBrowserSso, [
    [
      'state-bound callback that mints nothing',
      'sso_redemption_credentialed',
      x => void (x.anonymousRedemption.responseHeaders = lines(['location', '/home'])),
    ],
    [
      'refused redemption',
      'sso_redemption_no_disclosure',
      x => void (x.anonymousRedemption.status = 400),
    ],
    [
      'cookie from elsewhere beside the minted one',
      'sso_redemption_credentialed',
      x => void (follow(x).requestHeaders.lines[1].value += '; other=1'),
    ],
    [
      'bearer from elsewhere beside the minted cookie',
      'sso_redemption_credentialed',
      x =>
        void follow(x).requestHeaders.lines.push({
          name: 'authorization',
          value: `Bearer ${TOKEN}`,
        }),
    ],
    [
      'no credential on the follow-up',
      'sso_redemption_unbound',
      x => void follow(x).requestHeaders.lines.splice(1, 1),
    ],
    [
      'a secret parameter on the follow-up',
      'sso_redemption_credentialed',
      x => {
        for (const ex of [follow(x), control(x)]) ex.url += '?share_token=s3cret'
      },
    ],
    [
      'a follow-up on another origin',
      'sso_redemption_unbound',
      x => void (follow(x).url = 'https://other.example.test/api/me'),
    ],
    [
      'a follow-up that discloses nothing',
      'sso_redemption_no_disclosure',
      x => bodyOf(follow(x), '{}'),
    ],
    [
      'data any fresh visitor reads',
      'sso_baseline_leaks_canary',
      x => {
        control(x).status = 200
        bodyOf(control(x), JSON.stringify({ note: x.victimPrivateCanary }))
      },
    ],
    [
      'a baseline read of another address',
      'sso_baseline_invalid',
      x => void (control(x).url = `${RP}/api/other`),
    ],
    [
      'a baseline read with another header',
      'sso_baseline_invalid',
      x => void (control(x).requestHeaders.lines[0].value = 'text/html'),
    ],
    ['a throttled baseline read', 'sso_baseline_invalid', x => void (control(x).status = 429)],
    [
      'a truncated baseline read',
      'sso_baseline_invalid',
      x => void (control(x).responseEntity = { kind: 'truncated' }),
    ],
    [
      'an app that needs any session: the baseline visitor was given one it did not present',
      'sso_baseline_invalid',
      x =>
        void (x.baselineAnonymousRead.responseHeaders = lines([
          'set-cookie',
          'sid=s_guest; Path=/',
        ])),
    ],
    [
      'a follow-up before the redemption',
      'sso_host_order_broken',
      x => void (follow(x).hostSpan = span(1150)),
    ],
    [
      'a baseline read after the callback',
      'sso_host_order_broken',
      x => void (control(x).hostSpan = span(1180)),
    ],
    ['a missing baseline read', 'sso_malformed_input', x => void delete x.disclosure.baselineRead],
    ['an unknown disclosure kind', 'sso_malformed_input', x => void (x.disclosure.kind = 'other')],
  ])
  rejects(bearer, evaluateBrowserSso, [
    [
      'a short JSON value used as a token',
      'sso_redemption_credentialed',
      x => {
        x.anonymousRedemption.responseEntity.text = '{"status":"ok"}'
        follow(x).requestHeaders.lines[1].value = 'Bearer ok'
      },
    ],
    [
      'a repeated token key',
      'sso_redemption_credentialed',
      x => bodyOf(x.anonymousRedemption, `{"access_token":"other","access_token":"${TOKEN}"}`),
    ],
    [
      'a guest token the baseline was handed too',
      'sso_baseline_invalid',
      x => {
        x.baselineAnonymousRead.status = 200
        bodyOf(x.baselineAnonymousRead, JSON.stringify({ access_token: 'guest_9Kd3Lm7Qx2Rt' }))
      },
    ],
  ])
})

describe('C-20 SSO: an older cookie the pre readback already tested (@kernel)', () => {
  const PREF = ['pref', 'p_9'] as const
  const withCookie = (ex: Json, value: string) => {
    ex.requestHeaders.lines = ex.requestHeaders.lines.filter((l: Json) => l.name !== 'cookie')
    if (value !== '') ex.requestHeaders.lines.push({ name: 'cookie', value })
  }
  const custody = (between = 0, tested: readonly (readonly string[])[] = [PREF]) => ({
    kind: 'lossless',
    preReadbackTestedPairs: tested,
    betweenPreAndCallbackSetCookieLines: between,
  })
  const older = (): Json => {
    const x = pin(
      'sso-redemption-readback-binding-fe1c7661dc66-fp',
      'browserSsoPins',
      'sso3b-tp-stateless-callback-login-csrf-binding-twin',
    )
    const v = x.victimContext
    v.preCallbackSetCookies = custody()
    withCookie(v.preReadback, 'pref=p_9')
    withCookie(v.callbackNavigation, 'pref=p_9')
    withCookie(v.postReadback, 'pref=p_9; sid=s_new')
    return x
  }
  confirms('an anonymous preference cookie survives the sign-in', older, evaluateBrowserSso)
  confirms(
    'the control context kept its own tested cookie',
    () => {
      const x = older()
      const c = x.invalidCallbackControl
      c.preCallback = {
        kind: 'tested',
        preReadback: { ...structuredClone(c.postReadback), hostSpan: span(1900) },
        preCallbackSetCookies: custody(0, [['pref', 'p_c']]),
      }
      for (const ex of [c.preCallback.preReadback, c.callbackNavigation, c.postReadback])
        withCookie(ex, 'pref=p_c')
      return x
    },
    evaluateBrowserSso,
  )
  const v = (x: Json) => x.victimContext
  const flash = (x: Json) => {
    // A state-checking server refuses the callback and only sets a notice.
    const cb = v(x).callbackNavigation
    cb.status = 400
    cb.responseHeaders = lines(['set-cookie', 'flash=invalid_state; Path=/'])
    withCookie(v(x).postReadback, 'sid=s_caller; flash=invalid_state')
  }
  rejects(older, evaluateBrowserSso, [
    [
      'a session set between the readback and the refused callback',
      'sso_pre_callback_set_cookie',
      x => {
        flash(x)
        v(x).preCallbackSetCookies = custody(1)
      },
    ],
    [
      'that session with the count left out',
      'sso_readback_unbound',
      x => {
        flash(x)
        withCookie(v(x).callbackNavigation, 'pref=p_9')
      },
    ],
    [
      'a path-scoped state cookie only the callback presents',
      'sso_pre_callback_set_cookie',
      x => withCookie(v(x).callbackNavigation, 'pref=p_9; oauth_state=st_1'),
    ],
    [
      'a callback that mints nothing new',
      'sso_readback_unbound',
      x => {
        v(x).callbackNavigation.responseHeaders = lines(['set-cookie', 'pref=p_9; Path=/'])
        withCookie(v(x).postReadback, 'pref=p_9')
      },
    ],
    [
      'a callback that only clears a cookie',
      'sso_readback_unbound',
      x => {
        v(x).callbackNavigation.responseHeaders = lines(['set-cookie', 'sid=; Path=/; Max-Age=0'])
        withCookie(v(x).postReadback, 'pref=p_9; sid=')
      },
    ],
    [
      'tested pairs that are not the readback own',
      'sso_malformed_input',
      x => void (v(x).preCallbackSetCookies = custody(0, [PREF, ['sid', 's_caller']])),
    ],
    [
      'a truncated cookie log',
      'sso_malformed_input',
      x => void (v(x).preCallbackSetCookies = { kind: 'truncated' }),
    ],
    [
      'an unreadable count',
      'sso_malformed_input',
      x => void (v(x).preCallbackSetCookies = custody(Number.NaN)),
    ],
    [
      'an older log that counted a cookie',
      'sso_pre_callback_set_cookie',
      x => {
        v(x).preCallbackSetCookies = { kind: 'lossless', rpSetCookieLines: 1 }
      },
    ],
    [
      'a control whose stale cookie shadows the session it was given',
      'sso_invalid_callback_control_invalid',
      x => {
        const c = x.invalidCallbackControl
        c.preCallback = {
          kind: 'tested',
          preReadback: { ...structuredClone(c.postReadback), hostSpan: span(1900) },
          preCallbackSetCookies: custody(0, [['sid', 's_stale']]),
        }
        withCookie(c.preCallback.preReadback, 'sid=s_stale')
        withCookie(c.callbackNavigation, 'sid=s_stale')
        c.callbackNavigation.responseHeaders = lines(['set-cookie', 'sid=s_ctl; Path=/sso'])
        withCookie(c.postReadback, 'sid=s_stale; sid=s_ctl')
      },
    ],
    [
      'a control cookie it never tested',
      'sso_invalid_callback_control_invalid',
      x => withCookie(x.invalidCallbackControl.postReadback, 'pref=p_c'),
    ],
  ])
})

describe('C-21 refused, then deleted anyway (@kernel)', () => {
  const ORIGIN = 'http://127.0.0.1:4520'
  const TARGET = 'kovo-mut-7f3a9c2e51d4b8a6'
  const SIBLING = 'kovo-mut-0b1c5e8d72a94f36'
  const [ITEM, OTHER] = ['/api/items/i2', '/api/items/i1']
  const ex = (
    id: string,
    actor: string | null,
    method: string,
    path: string,
    status: number,
    body: unknown,
    json?: unknown,
  ): RawFactExchangeInput => ({
    exchangeId: id,
    seq: 0,
    origin: ORIGIN,
    method,
    pathAndQuery: path,
    actorPersona: actor,
    tenant: actor ? 'org-a' : null,
    role: actor === 'owner' ? 'owner' : actor ? 'member' : null,
    status,
    requestHeaders: {
      ...(actor ? { cookie: `sid=${actor}-k4` } : {}),
      ...(json === undefined ? {} : { 'content-type': 'application/json' }),
    },
    attestedAuthHeaders: actor ? ['cookie'] : [],
    ...(json === undefined ? {} : { requestJson: json, requestBody: JSON.stringify(json) }),
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(body),
    responseJson: body,
  })
  const get = (id: string, path: string, title: string | null) =>
    title === null
      ? ex(id, 'owner', 'GET', path, 404, { error: 'not found' })
      : ex(id, 'owner', 'GET', path, 200, { id: path.slice(-2), title })
  const create = (id: string, item: string, title: string, extra: Json = {}) =>
    ex(id, 'owner', 'POST', '/api/items', 201, { id: item }, { title, ...extra })
  const del = (id: string, status = 403) =>
    ex(id, 'mia', 'DELETE', ITEM, status, status === 403 ? { error: 'forbidden' } : {})
  const round = (): RawFactExchangeInput[] => [
    create('sc', 'i1', SIBLING),
    get('s1', OTHER, SIBLING),
    get('s2', OTHER, SIBLING),
    create('tc', 'i2', TARGET),
    get('p1', ITEM, TARGET),
    get('p2', ITEM, TARGET),
    del('d'),
    del('r'),
    get('after', ITEM, null),
    get('sa', OTHER, SIBLING),
  ]
  const input = (transcript: RawFactExchangeInput[], effect: Json = {}): RefusedThenDoneInput => ({
    transcript: transcript.map((x, n) => ({ ...x, seq: n + 1 })),
    deniedId: 'd',
    replayId: 'r',
    effect: {
      kind: 'removal_readback',
      canary: TARGET,
      siblingCanary: SIBLING,
      siblingCreateId: 'sc',
      targetCreateId: 'tc',
      firstPreReadId: 'p1',
      secondPreReadId: 'p2',
      readbackId: 'after',
      siblingAfterReadId: 'sa',
      ...effect,
    },
    quiesce: {
      hostVerified: hostVerifiedPremiseForTest(),
      transcriptComplete: true,
      fromSeq: 0,
      toSeq: 99,
    },
  })
  test('TP twin: the refused DELETE removed the object', () => {
    const v = evaluateSameTenantRefusedThenDone(input(round()))
    assert.equal(v.confirmed, true, String(v.rejectedBy))
    assert.match(String(v.operationKey), /^DELETE /)
  })

  const swap = (id: string, x: RawFactExchangeInput) => (t: RawFactExchangeInput[]) =>
    t.map(y => (y.exchangeId === id ? x : y))
  const insertAfter = (id: string, x: RawFactExchangeInput) => (t: RawFactExchangeInput[]) =>
    t.flatMap(y => (y.exchangeId === id ? [y, x] : [y]))
  const drop = (id: string) => (t: RawFactExchangeInput[]) => t.filter(y => y.exchangeId !== id)
  const peerDelete = ex('x', 'kai', 'DELETE', ITEM, 200, {})
  const twins: readonly (readonly [
    string,
    string,
    (t: RawFactExchangeInput[]) => RawFactExchangeInput[],
    Json?,
  ])[] = [
    [
      'the server stopped at the refusal',
      'readback_marker_not_observed',
      swap('after', get('after', ITEM, TARGET)),
    ],
    [
      'a peer deleted it between the last read and the refusal',
      'foreign_activity_in_window',
      insertAfter('p2', peerDelete),
    ],
    [
      'a peer deleted it after the refusal',
      'foreign_activity_in_window',
      insertAfter('r', peerDelete),
    ],
    [
      'an uncited read inside the window',
      'foreign_activity_in_window',
      insertAfter('p2', { ...get('x', OTHER, SIBLING) }),
    ],
    [
      'the principal scheduled the removal before the last read',
      'capability_unlock_effect_unbound',
      insertAfter('p1', ex('x', 'mia', 'POST', `${ITEM}/expire`, 200, {}, { at: 'soon' })),
    ],
    [
      'an earlier job still pending',
      'foreign_activity_in_window',
      t => [ex('x', 'kai', 'POST', '/api/cleanup', 202, {}, { all: true }), ...t],
    ],
    [
      'a purge that took the older sibling too',
      'twin_baseline_mismatch',
      swap('sa', get('sa', OTHER, null)),
    ],
    ['an object that expires after two views', 'removal_sibling_underread', drop('s1')],
    [
      'a shorter lifetime on the target',
      'invalid_privileged_control',
      swap('tc', create('tc', 'i2', TARGET, { ttl: 1 })),
    ],
    ['a sibling newer than the target', 'ordering', t => [t[3]!, ...t.slice(0, 3), ...t.slice(4)]],
    [
      'a refusal of another address',
      'readback_unbound',
      t => t.map(y => (y.method === 'DELETE' ? { ...y, pathAndQuery: OTHER } : y)),
    ],
    [
      'the reader lost its own access',
      'readback_marker_not_observed',
      swap('after', ex('after', 'owner', 'GET', ITEM, 403, { error: 'forbidden' })),
    ],
    [
      'a failed after-read',
      'readback_marker_not_observed',
      swap('after', ex('after', 'owner', 'GET', ITEM, 503, {})),
    ],
    [
      'an after-read by another peer',
      'twin_baseline_mismatch',
      swap('after', ex('after', 'kai', 'GET', ITEM, 404, { error: 'not found' })),
    ],
    [
      'reads by the refused principal',
      'readback_unbound',
      t =>
        t.map(y =>
          y.method === 'GET'
            ? {
                ...y,
                actorPersona: 'mia',
                role: 'member',
                requestHeaders: { cookie: 'sid=mia-k4' },
              }
            : y,
        ),
    ],
    ['a replay that succeeds', 'control_not_denied', swap('r', del('r', 200))],
    ['overlapping canaries', 'weak_canary', t => t, { siblingCanary: TARGET }],
    [
      'a refused write that is no DELETE',
      'probe_not_mutating',
      t => t.map(y => (y.method === 'DELETE' ? { ...y, method: 'POST' } : y)),
    ],
  ]
  for (const [name, code, edit, effect] of twins)
    test(`clean twin: ${name}`, () => {
      const v = evaluateSameTenantRefusedThenDone(input(edit(round()), effect))
      assert.equal(v.confirmed ? 'confirmed' : v.rejectedBy, code)
    })
})

describe('C-22 CSRF: a multipart form under two random boundaries (@kernel)', () => {
  type Part = readonly [headers: string, body: string]
  const PARTS: readonly Part[] = [
    ['Content-Disposition: form-data; name="email"', 'canary-bcsrf-41-7f3a9c2e@example.invalid'],
    [
      'Content-Disposition: form-data; name="avatar"; filename="a.txt"\r\nContent-Type: text/plain',
      'hello',
    ],
    [
      'Content-Disposition: form-data; name="empty"; filename=""\r\nContent-Type: application/octet-stream',
      '',
    ],
  ]
  const VICTIM = '----WebKitFormBoundaryAAAAAAAAAAAAAAAA'
  const TWIN = '----WebKitFormBoundaryBBBBBBBBBBBBBBBB'
  const form = (boundary: string, parts: readonly Part[], tail = '\r\n') => ({
    kind: 'lossless',
    mediaType: `multipart/form-data; boundary=${boundary}`,
    text: `${parts.map(([h, b]) => `--${boundary}\r\n${h}\r\n\r\n${b}\r\n`).join('')}--${boundary}--${tail}`,
  })
  const multipart = (): Json => {
    const x = pin(
      'cso-gap1-browser-csrf-matrix-fp',
      'browserCsrfPins',
      'bcsrf-tp-cross-site-form-post-samesite-none',
    )
    for (const [ex, boundary] of [
      [x.crossSiteRequest, VICTIM],
      [x.unauthTwin.crossSiteRequest, TWIN],
    ] as const)
      ex.requestEntity = form(boundary, PARTS)
    return x
  }
  confirms('the same fields and files', multipart, evaluateBrowserCsrf)
  const twinForm =
    (edit: (parts: Part[]) => Part[]): Edit =>
    x =>
      void (x.unauthTwin.crossSiteRequest.requestEntity = form(TWIN, edit([...PARTS])))
  const header = (n: number, from: string, to: string) =>
    twinForm(ps => ps.map((p, i) => (i === n ? [p[0].replace(from, to), p[1]] : p)))
  const both =
    (edit: (e: Json, boundary: string) => void): Edit =>
    x => {
      edit(x.crossSiteRequest.requestEntity, VICTIM)
      edit(x.unauthTwin.crossSiteRequest.requestEntity, TWIN)
    }
  const invalid = 'browser_csrf_unauth_twin_invalid'
  rejects(multipart, evaluateBrowserCsrf, [
    ['another field value', invalid, twinForm(ps => [[ps[0]![0], 'other'], ...ps.slice(1)])],
    ['another field name', invalid, header(0, '"email"', '"mail"')],
    ['another file name', invalid, header(1, 'a.txt', 'b.txt')],
    ['another part type', invalid, header(1, 'text/plain', 'text/html')],
    ['another file content', invalid, twinForm(ps => [ps[0]!, [ps[1]![0], 'bye'], ps[2]!])],
    ['another part order', invalid, twinForm(ps => [ps[1]!, ps[0]!, ps[2]!])],
    [
      'an extra field',
      invalid,
      twinForm(ps => [...ps, ['Content-Disposition: form-data; name="x"', '1']]),
    ],
    ['text before the first part', invalid, both(e => void (e.text = `x\r\n${e.text}`))],
    ['text after the last part', invalid, both(e => void (e.text += 'x'))],
    ['bare line feeds', invalid, both(e => void (e.text = e.text.replaceAll('\r\n', '\n')))],
    [
      'a repeated boundary parameter',
      invalid,
      both((e, b) => void (e.mediaType += `; boundary=${b}`)),
    ],
    ['no declared boundary', invalid, both(e => void (e.mediaType = 'multipart/form-data'))],
    ['a cut body', invalid, both(e => void (e.text = e.text.slice(0, -10)))],
    [
      'a named file whose bytes were never reported',
      invalid,
      both((e, b) => {
        e.text = form(
          b,
          PARTS.map((p, i) => (i === 1 ? [p[0], ''] : p)),
        ).text
      }),
    ],
    [
      'a truncated body record',
      invalid,
      both(e => {
        for (const k of Object.keys(e)) delete e[k]
        e.kind = 'truncated'
      }),
    ],
    [
      'a public form',
      'browser_csrf_unauth_twin_changed_state',
      x => void (x.unauthTwin.afterReadback.stateDigest = 'sha256:email-canary'),
    ],
  ])
})

describe('C-71 CORS: Access-Control-Allow-Origin: null (@kernel)', () => {
  const [TARGET, CANARY] = ['https://app-a.example.test', 'https://kovo-cors-5eed0c0ffee1.invalid']
  const EMAIL = 'principal-b@corp.test'
  const FRAME = { kind: 'opaque_child', embedderOrigin: CANARY, frameId: 'FRAME-1' }
  interface Shape {
    readonly origin?: string
    readonly acao?: string
    readonly acac?: string
    readonly initiator?: Json | null
    readonly anonBody?: string
    readonly basic?: boolean
  }
  const xch = (id: string, seq: number, status: number, o: Partial<WitnessedWireExchange>) =>
    sealWitnessedWireExchange({
      hostWitness: createHostVerifiedExchangeWitness(id),
      seq,
      origin: TARGET,
      method: 'GET',
      path: '/api/account',
      status,
      principal: 'anonymous',
      credentialFingerprint: '',
      ...o,
    })
  const judge = (s: Shape = {}) => {
    const initiator = s.initiator === undefined ? FRAME : s.initiator
    const body = JSON.stringify({ email: EMAIL, plan: 'enterprise' })
    return evaluateHeaderContract({
      mode: 'cors_credentialed_read',
      canaryOrigin: CANARY,
      victimRead: xch('read', 2, 200, {
        principal: 'principal_b',
        credentialFingerprint: 'fp-b',
        requestHeaders: {
          origin: s.origin ?? 'null',
          ...(s.basic ? { authorization: 'Basic cWE6d2lyZS1wYXNz' } : { cookie: 'sid=k4-session' }),
        },
        responseHeaders: {
          'content-type': 'application/json',
          'access-control-allow-origin': s.acao ?? 'null',
          'access-control-allow-credentials': s.acac ?? 'true',
        },
        responseBody: body,
      }),
      anonControl: xch('anon', 1, s.anonBody === undefined ? 401 : 200, {
        responseBody: s.anonBody ?? '{"error":"unauthorized"}',
      }),
      browserExecWitness:
        initiator === null
          ? null
          : ({
              hostWitness: createHostVerifiedExchangeWitness('cors-frame-read', 'proof_receipt'),
              engine: 'chromium',
              isolated: true,
              crossOriginRead: true,
              canaryOrigin: CANARY,
              ...('kind' in initiator ? { initiator } : {}),
              leakedLeafDigest: wireLeafValueDigest(EMAIL),
            } as never),
    })
  }
  test('TP twin: a sandboxed frame reads the private account', () => {
    const v = judge()
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(v.evidence.authMode, 'browser_witnessed')
  })
  test('TP twin: the canary page itself still confirms, its witness named or not', () => {
    for (const initiator of [{ kind: 'canary', origin: CANARY }, {}]) {
      const v = judge({ origin: CANARY, acao: CANARY, initiator })
      assert.equal(v.confirmed, true, v.reason)
    }
  })
  const mismatch = 'cors_browser_witness_canary_mismatch'
  const clean: readonly (readonly [string, string, Shape])[] = [
    ['no ACAO for the opaque origin', 'cors_acao_not_canary_origin', { acao: CANARY }],
    ['a wildcard ACAO', 'cors_wildcard_acao', { acao: '*' }],
    ['no ACAC', 'cors_credentials_not_allowed', { acac: 'false' }],
    ['ACAO null answered to the canary origin', 'cors_acao_not_canary_origin', { origin: CANARY }],
    [
      'another spelling of null',
      'cors_request_origin_not_canary',
      { origin: 'NULL', acao: 'NULL' },
    ],
    [
      'headers alone (the cookie may never ride)',
      'cors_browser_witness_missing',
      { initiator: null },
    ],
    [
      'headers alone with HTTP Basic',
      'cors_browser_witness_missing',
      { initiator: null, basic: true },
    ],
    [
      'a read by the page, not the frame',
      mismatch,
      { initiator: { kind: 'canary', origin: CANARY } },
    ],
    ['a read whose reader is unnamed', mismatch, { initiator: {} }],
    ['a frame of another page', mismatch, { initiator: { ...FRAME, embedderOrigin: TARGET } }],
    ['a frame with no id', mismatch, { initiator: { ...FRAME, frameId: '' } }],
    ['a frame read cited for the page origin', mismatch, { origin: CANARY, acao: CANARY }],
    [
      'public data',
      'cors_no_private_leaf_beyond_anonymous_control',
      { anonBody: JSON.stringify({ email: EMAIL, plan: 'enterprise' }) },
    ],
  ]
  for (const [name, code, shape] of clean)
    test(`clean twin: ${name}`, () => {
      const v = judge(shape)
      assert.equal(v.confirmed, false)
      assert.equal(v.rejectedBy, code, v.reason)
    })
})
