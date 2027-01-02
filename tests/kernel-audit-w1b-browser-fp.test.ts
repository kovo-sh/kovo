/**
 * Browser cross-site oracles, attribution and control soundness (<5s, no Chromium) (@kernel, KERNEL-AUDIT-DISPATCH
 * FP-02 / FP-03 / FP-27 / FP-28). The four `kernel-audit-w1b-browser-*-fp` corpus cases replay both sides of each boundary;
 * the rest checks the host half: which facts the assembly hands the kernel, so a kernel gate never reads a fact nobody
 * records.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import type {
  CrossSiteRecordedWireExchange,
  CrossSiteWireExchange,
} from '../src/server/core/ports/browser-witness.ts'
import { evaluateBrowserClickjacking } from '../src/server/kernel/oracles/browser-clickjacking.ts'
import { evaluateBrowserCsrf } from '../src/server/kernel/oracles/browser-csrf.ts'
import { evaluateBrowserCswsh } from '../src/server/kernel/oracles/browser-cswsh.ts'
import { evaluateBrowserSso } from '../src/server/kernel/oracles/browser-sso.ts'
import {
  canaryTransition,
  requestFields,
} from '../src/server/kernel/support/browser-stack-custody.ts'
import {
  anonymousControlOf,
  redirectAwayTarget,
  redirectHop,
} from '../src/server/kernel/support/redirect-away-target.ts'
import { HostHop, withHostHop } from '../src/server/verify/coding-prove/prove-host-hop.ts'
import {
  carriedMutationCanaries,
  judgedRequestEntries,
  priorTargetTokensOf,
  readbackOf,
} from '../src/server/verify/coding-prove/prove-cross-site-record-assembly.ts'
import {
  recordExchangeHostSpan,
  type CrossSitePageRecord,
} from '../src/server/verify/coding-prove/prove-cross-site-round-records.ts'
import { judgeCrossSiteClickjacking } from '../src/server/verify/coding-prove/prove-cross-site-clickjacking.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { record } from './helpers/clickjacking-record.ts'

interface Verdict {
  readonly confirmed: boolean
  readonly reasonCode: string
  readonly reason: string
}
interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly input: never
  readonly expected: { readonly confirmed: boolean; readonly reasonCode: string }
}
const FAMILIES: readonly (readonly [string, string, (input: never) => Verdict])[] = [
  ['csrf', 'browserCsrfPins', evaluateBrowserCsrf],
  ['clickjacking', 'browserClickjackingPins', evaluateBrowserClickjacking],
  ['cswsh', 'browserCswshPins', evaluateBrowserCswsh],
  ['sso', 'browserSsoPins', evaluateBrowserSso],
]

for (const [family, key, evaluate] of FAMILIES)
  describe(`browser ${family} audit pins (@kernel)`, () => {
    const file = new URL(
      `./parity/corpus/kernel-audit-w1b-browser-${family}-fp.json`,
      import.meta.url,
    )
    const pins = (JSON.parse(readFileSync(file, 'utf8')) as Record<string, readonly Pin[]>)[key]!
    it('holds both sides of the boundary', () => {
      assert.ok(pins.filter(p => p.side === 'tp').length >= 2)
      assert.ok(pins.filter(p => p.side === 'fp').length >= 5)
    })
    const judge = ({ side, input, expected }: Pin) => {
      const { confirmed, reasonCode, reason } = evaluate(input)
      assert.deepEqual({ confirmed, reasonCode }, expected, reason)
      assert.equal(confirmed, side === 'tp')
    }
    for (const p of pins.filter(x => x.side === 'tp'))
      it(`TP twin: audit pin ${p.id}`, () => judge(p))
    for (const p of pins.filter(x => x.side === 'fp'))
      it(`clean twin: audit pin ${p.id}`, () => judge(p))
  })

const SITE = 'https://app-a.example.test'
const CANARY = 'seed_Hc5Tq8Rm2Lx7Wb4K'
const answer = (path: string, status: number, ...lines: (readonly [string, string])[]) => ({
  url: `${SITE}${path}`,
  status,
  responseHeaders: {
    kind: 'lossless' as const,
    lines: lines.map(([name, value]) => ({ name, value })),
  },
  responseEntity: { kind: 'lossless' as const, mediaType: 'text/html', text: '<p>Loading</p>' },
})

describe('what an anonymous redirect proves (@kernel)', () => {
  const control = (...args: Parameters<typeof answer>) =>
    anonymousControlOf(answer(...args), CANARY, SITE)

  for (const [from, to] of [
    ['/', '/en/home'],
    ['/u/b', '/u/b/overview'],
    ['/settings', '/cookie-consent'],
    ['/admin/settings', '/admin/cookie-consent'],
    ['/account', '/account/welcome'],
    ['/login', '/login/sso'],
    ['/session/new', '/session/new/sso'],
    ['/anmelden', '/anmelden/sso'],
    ['/wp-login.php', '/wp-login.php/sso'],
    ['/items', '/items/new'],
    ['/items', '/sessions/42'],
    ['/items', '/wp-login-help'],
    ['/settings', 'https://other.example.invalid/session/new'],
    ['/settings', 'https://other.example.invalid/login'],
  ] as const)
    it(`${from} -> ${to} is inconclusive`, () =>
      assert.equal(control(from, 302, ['location', to]), 'inconclusive'))

  for (const [from, to] of [
    ['/settings', '/login?next=%2Fsettings'],
    ['/en/settings', '/en/login'],
    ['/', '/signin'],
    ['/account', '/account/login'],
    ['/users', '/users/sign_in'],
    ['/admin/settings', '/admin/login'],
    ['/reports/7', '/portal/auth/login.php'],
    ['/settings', '/session/new'],
    ['/settings', '/sessions/new?next=%2Fsettings'],
    ['/admin/settings', '/admin/session/new/'],
    ['/wp-admin/', '/blog/wp-login.php?redirect_to=%2Fwp-admin%2F'],
    ['/konto', '/anmelden'],
  ] as const)
    it(`${from} -> ${to} withholds the page`, () =>
      assert.equal(control(from, 302, ['location', to]), 'withheld'))

  it('a Location or Refresh line naming the canary leaks it on any status', () => {
    for (const name of ['location', 'refresh'])
      for (const status of [200, 302, 403])
        assert.equal(control('/x', status, [name, `0; url=/w?t=${CANARY}`]), 'leaks', name)
    assert.equal(control('/x', 302, ['location', '/login'], ['location', `/${CANARY}`]), 'leaks')
  })

  it('an answer whose headers were cut proves nothing', () => {
    const cut = { ...answer('/x', 200), responseHeaders: { kind: 'truncated' as const } }
    assert.equal(anonymousControlOf(cut, CANARY, SITE), 'unreadable')
  })

  it('only a redirect to sign in sends the caller away', () => {
    const away = (to: string) => {
      const a = answer('/settings', 302, ['location', to])
      return redirectAwayTarget(redirectHop(a)!, a, SITE)
    }
    assert.deepEqual(['/login', '/cookie-consent', '/'].map(away), [true, false, false])
  })
})

describe('the mutation canary transition (@kernel)', () => {
  const rb = (kind: 'carries' | 'absent' | 'unreadable', status = 200) => ({
    status,
    canary: { kind },
  })
  const [has, lacks] = [rb('carries'), rb('absent')]
  const held = { before: has, after: has }
  const empty = { before: lacks, after: lacks }

  it('names a create and a removal, and nothing else', () => {
    assert.equal(canaryTransition({ before: lacks, after: has }, empty), 'created')
    assert.equal(canaryTransition({ before: has, after: lacks }, held), 'removed')
    assert.equal(canaryTransition(empty, empty), null)
    assert.equal(canaryTransition(held, held), null)
    assert.equal(canaryTransition({ before: lacks, after: has }, held), null)
  })

  it('an object that does not exist yet is absent; an error or an unread body proves no absence', () => {
    const missing = { before: rb('absent', 404), after: rb('absent', 404) }
    assert.equal(canaryTransition({ before: rb('absent', 404), after: has }, missing), 'created')
    for (const status of [404, 410])
      assert.equal(canaryTransition({ before: has, after: rb('absent', status) }, held), 'removed')
    const notGone = [302, 401, 403, 429, 500].map(status => rb('absent', status))
    for (const gone of [...notGone, rb('carries', 404), rb('unreadable', 404), rb('unreadable')])
      assert.equal(canaryTransition({ before: has, after: gone }, held), null)
    for (const before of [rb('absent', 401), rb('absent', 429), rb('unreadable')])
      assert.equal(canaryTransition({ before, after: has }, empty), null)
  })
})

type Json = Record<string, any>
const pinInput = (family: 'csrf' | 'cswsh' | 'clickjacking' | 'sso', id: string): Json => {
  const file = `./parity/corpus/kernel-audit-w1b-browser-${family}-fp.json`
  const corpus = JSON.parse(readFileSync(new URL(file, import.meta.url), 'utf8')) as Json
  const key = FAMILIES.find(([f]) => f === family)![1]
  return (corpus[key] as Json[]).find(p => p.id === id)!.input as Json
}
const csrf = (input: Json): Verdict => evaluateBrowserCsrf(input as never)
const cswsh = (input: Json): Verdict => evaluateBrowserCswsh(input as never)
const confirms = (v: Verdict) => assert.equal(v.confirmed, true, v.reason)
const rejects = (v: Verdict, code: string) =>
  assert.deepEqual([v.confirmed, v.reasonCode], [false, code], v.reason)
const UNBOUND = 'browser_csrf_mutation_canary_unbound'
const FORGED = 'browser_csrf_unforgeable_request'

describe('lost catches of the first review round (@kernel)', () => {
  const both = (i: Json): Json[] => [i.crossSiteRequest, i.unauthTwin.crossSiteRequest]
  /** The POST that stores the mint, with `extra` form fields and request header lines on both arms. */
  const post = (extra: string, headers: Json[] = [], prior: string[] = []): Json => {
    const i = pinInput('csrf', 'w1b-csrf-tp-post-creates-the-minted-value')
    for (const ex of both(i)) {
      ex.requestEntity.text += extra
      ex.requestHeaders.lines.push(...headers)
    }
    i.priorTargetTokens = { kind: 'scanned', values: prior }
    return i
  }
  /** The removal of a minted object, named by `path`. */
  const removal = (path: string | null, method = 'DELETE'): Json => {
    const i = pinInput('csrf', 'w1b-csrf-tp-delete-removes-the-minted-target')
    for (const ex of both(i)) {
      if (path !== null) ex.url = `${i.targetOrigin}${path}`
      ex.method = method
    }
    return i
  }
  const socketRemoval = (): Json =>
    pinInput('cswsh', 'w1b-cswsh-tp-socket-removes-the-minted-target')
  const framesCarry = (i: Json, kind: string) => {
    for (const s of [i.principalB, i.evidence.twin.session])
      for (const f of s.frames.frames ?? []) if (f.direction === 'sent') f.canary = { kind }
    return i
  }

  const relocate = (node: unknown, to: string): number => {
    if (typeof node !== 'object' || node === null) return 0
    const line = node as Json
    if (typeof line.name === 'string' && line.name.toLowerCase() === 'location') {
      line.value = to
      return 1
    }
    return Object.values(node).reduce((n: number, v) => n + relocate(v, to), 0)
  }
  for (const to of ['/session/new', '/sessions/new', '/wp-login.php', '/anmelden']) {
    it(`TP twin: a framed click whose signed-out load is sent to ${to}`, () => {
      const i = pinInput('clickjacking', 'w1b-clickjacking-tp-refused-by-a-redirect-to-sign-in')
      assert.equal(relocate(i.unauthTwin ?? i, to), 1)
      confirms(evaluateBrowserClickjacking(i as never))
    })
    it(`TP twin: an SSO leak whose anonymous read is sent to ${to}`, () => {
      const i = pinInput('sso', 'w1b-sso-tp-anonymous-read-sent-to-sign-in')
      assert.equal(relocate(i.anonymousControl ?? i, to), 1)
      confirms(evaluateBrowserSso(i as never))
    })
  }

  it('TP twin: a stored write that lands on an enrolment page; clean twin: one sent to sign in', () => {
    const landing = (to: string): Json => {
      const i = post('')
      assert.equal(relocate(i.crossSiteRequest, to), 1)
      return i
    }
    for (const to of ['/anmelden', '/de/anmelden?ok=1', '/anmelden/danke'])
      confirms(csrf(landing(to)))
    for (const to of ['/login', '/de/login?next=%2F', '/session-expired'])
      rejects(csrf(landing(to)), 'browser_csrf_request_refused')
  })

  it('TP twin: a deleted object whose page now answers 404 or 410; clean twin: a lost session', () => {
    for (const status of [200, 401, 403, 302, 404, 410]) {
      const [http, ws] = [removal(null), socketRemoval()]
      http.afterReadback.status = status
      ws.evidence.principalBReadback.after.status = status
      if (status === 200 || status === 404 || status === 410) {
        confirms(csrf(http))
        confirms(cswsh(ws))
      } else {
        rejects(csrf(http), 'browser_csrf_mutation_canary_not_persisted')
        rejects(cswsh(ws), 'cswsh_mutation_canary_not_persisted')
      }
    }
  })

  const header = (name: string, value: string) => [{ name, value }]
  it('TP twin: a made-up token value stops nothing', () => {
    confirms(csrf(post('&_csrf=x')))
    confirms(csrf(post('&_csrf=bogus')))
    confirms(csrf(post('', header('X-CSRF-Token', 'x'))))
    confirms(csrf(post('&device_token=12')))
  })
  it('clean twin: a value long enough to be a token still rejects, and so does an issued one', () => {
    for (const extra of [
      '&_csrf=live-token',
      '&_csrf=483920',
      '&form_token=483920',
      '&form_token=a1b2c3',
    ])
      rejects(csrf(post(extra)), FORGED)
    for (const value of ['483920', 'live-token'])
      rejects(csrf(post('', header('X-XSRF-Token', value))), FORGED)
    rejects(csrf(post('&_csrf=x', [], ['x'])), FORGED)
    const cut = post('')
    cut.crossSiteRequest.requestHeaders = { kind: 'truncated' }
    assert.equal(csrf(cut).confirmed, false)
  })

  it('TP twin: a removal that names its target by a small integer id', () => {
    confirms(csrf(removal('/api/tokens/42')))
    const gone = removal('/api/tokens/42')
    gone.afterReadback.status = 404
    confirms(csrf(gone))
    confirms(cswsh(framesCarry(socketRemoval(), 'absent')))
  })
  it('clean twin: a page view that pushes an old entry off a list removed nothing', () => {
    const i = pinInput('csrf', 'w1b-csrf-fp-get-recently-viewed-without-canary')
    i.mutationCanary = CANARY
    for (const r of [i.beforeReadback, i.unauthTwin.beforeReadback, i.unauthTwin.afterReadback])
      r.canary = { kind: 'carries' }
    rejects(csrf(i), UNBOUND)
  })
  it('clean twin: a cross-site sign-out hides the value and removes nothing', () => {
    const answered = (line: string): Json => {
      const i = removal('/session')
      i.crossSiteRequest.responseHeaders.lines.push({ name: 'Set-Cookie', value: line })
      return i
    }
    const { name, valueHmac } = removal(null).custody.sessionCookie
    for (const line of [`${name}=; Max-Age=0; Path=/`, `${name}=0f0f; Path=/`, name])
      rejects(csrf(answered(line)), UNBOUND)
    // A rolling session sends the same cookie again, and any other cookie is no sign-out.
    confirms(csrf(answered(`${name}=${valueHmac}; Path=/`)))
    confirms(csrf(answered('flash=0f0f; Path=/')))
    const cut = removal('/session')
    cut.crossSiteRequest.responseHeaders = { kind: 'truncated' }
    rejects(csrf(cut), UNBOUND)
  })
  it('clean twin: a stored value neither the request nor a frame named is not its write', () => {
    const i = post('')
    for (const ex of both(i)) ex.requestEntity.text = 'email=someone'
    rejects(csrf(i), UNBOUND)
    const ws = pinInput('cswsh', 'w1b-cswsh-tp-socket-creates-the-minted-value')
    rejects(cswsh(framesCarry(ws, 'absent')), 'cswsh_mutation_canary_unbound')
  })
})

describe('the values a request carries (@kernel)', () => {
  const fields = (mediaType: string, text: string) =>
    requestFields(`${SITE}/a/b?q=1`, { kind: 'lossless', mediaType, text })

  it('reads the path, the query and every body a form or a fetch sends', () => {
    const own = [
      ['', 'a'],
      ['', 'b'],
      ['q', '1'],
    ]
    const multipart = '--X\r\nContent-Disposition: form-data; name="_csrf"\r\n\r\nv\r\n--X--\r\n'
    for (const [type, text] of [
      ['application/x-www-form-urlencoded', '_csrf=v'],
      ['multipart/form-data; boundary=X', multipart],
      ['application/json', '{"_csrf":"v"}'],
      ['text/plain', '{"_csrf":"v"}'],
      ['text/plain', '_csrf=v\r\n'],
    ] as const)
      assert.deepEqual(fields(type, text), [...own, ['_csrf', 'v']], type)
  })

  it('a cut body is unreadable, never empty', () => {
    assert.equal(requestFields(SITE, { kind: 'truncated' }), null)
  })

  it('a repeated JSON key keeps both copies', () => {
    const sent = fields('text/plain', '{"_csrf":"v","_csrf":"w"}')?.slice(3)
    assert.deepEqual(sent, [
      ['_csrf', 'v'],
      ['_csrf', 'w'],
    ])
  })

  it('a bare percent sign is a literal one and hides no field beside it', () => {
    const type = 'application/x-www-form-urlencoded'
    assert.deepEqual(fields(type, 'a=50%&_csrf=v')?.slice(3), [
      ['a', '50%'],
      ['_csrf', 'v'],
    ])
    for (const text of ['a=b&%5Fcsrf=50%', 'a=b&%5Fcsrf=%ff', 'a=b&%5Fcsrf=x=%y'])
      assert.equal(fields(type, text)?.at(-1)?.[0], '_csrf', text)
    const inQuery = requestFields(`${SITE}/?a=50%&t=x+y%2Bz`, {
      kind: 'lossless',
      mediaType: '',
      text: '',
    })
    assert.deepEqual(inQuery, [
      ['a', '50%'],
      ['t', 'x+y+z'],
    ])
  })
})

/** One broker exchange of the victim on the host clock. */
function read(over: Partial<RecordedProveExchange>, sent: number): RecordedProveExchange {
  const ex = withHostHop(
    {
      exchangeId: `x${sent}`,
      origin: SITE,
      actorPersona: 'owner',
      status: 200,
      responseHeaders: {},
      responseBody: '',
      ...over,
    } as unknown as RecordedProveExchange,
    new HostHop({ kind: 'stamped', sentOrder: sent, doneOrder: sent + 1 }, 'can_be_sent'),
  )
  recordExchangeHostSpan(ex, { sent, done: sent + 1 })
  return ex
}
const MINT = '0a1b2c3d4e5f60718293a4b5c6d7e8f901'
const ISSUED = '9f8e7d6c5b4a39281706'
const sentRequest = (text: string, path = '/save') =>
  ({
    url: `${SITE}${path}`,
    method: 'POST',
    initiatorOrigin: 'https://xs.example.invalid',
    requestEntity: { kind: 'lossless', mediaType: 'application/x-www-form-urlencoded', text },
    hostSpan: { sent: 100, done: 110 },
  }) as unknown as CrossSiteWireExchange
const roundOf = (...exchanges: RecordedProveExchange[]) =>
  ({
    exchanges,
    canaries: [{ plaintext: MINT }],
  }) as unknown as RoundState
const PAGE = {
  origin: 'https://xs.example.invalid',
  targetOrigin: SITE,
  session: { persona: 'owner' },
} as unknown as CrossSitePageRecord

describe('the facts the host records for the attribution gates', () => {
  it('a readback is scanned for the canary, with its status; a cut body is unreadable', () => {
    const hit = (body: string, headers = {}) =>
      readbackOf(read({ responseBody: body, responseHeaders: headers as never }, 1), MINT)
    assert.deepEqual(hit(`{"name":"${MINT}"}`)?.canary, { kind: 'carries' })
    assert.deepEqual([hit('{}')?.canary, hit('{}')?.status], [{ kind: 'absent' }, 200])
    assert.deepEqual(hit('{}', { 'x-kovo-truncated': '1' })?.canary, { kind: 'unreadable' })
    assert.deepEqual(readbackOf(read({}, 1), null)?.canary, { kind: 'unreadable' })
  })

  it('only a mint the request carries is a candidate', () => {
    assert.deepEqual(carriedMutationCanaries(roundOf(), sentRequest(`name=${MINT}`)), [MINT])
    assert.deepEqual(carriedMutationCanaries(roundOf(), sentRequest('', `/t/${MINT}`)), [MINT])
    assert.deepEqual(carriedMutationCanaries(roundOf(), sentRequest('name=x')), [])
  })

  it('names an opaque request value the target had already given the victim', () => {
    const given = (over: Partial<RecordedProveExchange>, sent = 10) =>
      priorTargetTokensOf(
        roundOf(read({ responseBody: `<input value="${ISSUED}">`, ...over }, sent)),
        PAGE,
        sentRequest(`name=${MINT}&form_ref=${ISSUED}`),
      )
    assert.deepEqual(given({}), { kind: 'scanned', values: [ISSUED] })
    const none = { kind: 'scanned', values: [] }
    assert.deepEqual(given({ actorPersona: 'other' as never }), none, "another principal's own")
    assert.deepEqual(given({}, 200), none, 'issued only after the request')
    assert.deepEqual(given({ responseBody: MINT }), none, "the script's own mint")
    const unread = priorTargetTokensOf(roundOf(), PAGE, {
      ...sentRequest(''),
      requestEntity: { kind: 'truncated' },
    })
    assert.deepEqual(unread, { kind: 'unscanned' })
  })

  it('leaves out the judged request and what it caused, never a rival request', () => {
    const entry = (
      name: string,
      over: Partial<CrossSiteWireExchange>,
      requestId = name,
      redirectFollowUp = false,
    ) =>
      ({
        requestId,
        redirectFollowUp,
        exchange: { ...sentRequest(''), ...over },
      }) as CrossSiteRecordedWireExchange
    const log = [
      entry('app page opened first', { initiatorOrigin: SITE, method: 'GET' }),
      entry('preflight', { method: 'OPTIONS' }),
      entry('judged', {}),
      entry('hop', { method: 'GET', url: `${SITE}/settings` }, 'judged', true),
      entry('landing page asset', { initiatorOrigin: SITE, method: 'GET' }),
      entry('foreign', { url: 'https://cdn.example.invalid/x' }),
    ]
    const own = judgedRequestEntries(PAGE, log)
    assert.deepEqual(
      log.map(e => own.has(e)),
      [false, true, true, true, true, false],
    )
  })

  it('a clickjacking record names each arm, its context and its sign-in; the control runs first', () => {
    const judged = (r: ReturnType<typeof record>) =>
      judgeCrossSiteClickjacking(r, evaluate => evaluate())
    const clean = record(1, 1)
    assert.equal(judged(clean).confirmed, true, judged(clean).reason)
    const signedOut = { ...clean.victim.session, authenticated: false }
    const anonymous = { ...clean, victim: { ...clean.victim, session: signedOut } }
    assert.equal(judged(anonymous).reasonCode, 'clickjacking_malformed_input')
    const swapped = { ...clean.victim.session, browserContextId: 'bctx_other' }
    const foreign = { ...clean, victim: { ...clean.victim, session: swapped } }
    assert.equal(judged(foreign).reasonCode, 'clickjacking_framed_document_unsealed')
  })
})
