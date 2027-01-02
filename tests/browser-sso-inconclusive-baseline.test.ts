/**
 * 3A anonymous baseline status (<5s, no Chromium): a throttled (429) or failed (5xx) anonymous baseline is an
 * inconclusive control, never proof that the endpoint withholds the victim canary from anonymous callers. A sibling
 * 200 baseline that already discloses the canary must keep the case rejected (`sso_baseline_leaks_canary`). The
 * clean twin (a 401 baseline, then a bearer redemption reading the canary) keeps confirming.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { CrossSiteOriginPageSession } from '../src/server/boundary/browser/cross-site-browser-session.ts'
import type { CrossSitePostMessage } from '../src/server/boundary/browser/cross-site-cdp-witness.ts'
import type { RuntimeWireRequestAttestation } from '../src/server/core/ports/kovo-scan-runtime-http.ts'
import { ANONYMOUS_PERSONA } from '../src/server/verify/coding-prove/persona-aliases.ts'
import {
  judgeCrossSiteSso3A,
  type SsoPageRef,
} from '../src/server/verify/coding-prove/prove-cross-site-sso.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { testProveHostCore, testProvePersona } from './helpers/prove-host-test-ports.ts'
import { losslessWire, rootWitness } from './helpers/cross-site-session-fake.ts'

const RP = 'http://127.0.0.1:4100'
const RECEIVER = 'https://receiver.example.invalid'
const TOKEN = 'pat_Wq7Lm2Xr9Kt4Zb8Nv3'
const MARKER = 'seed_Hc5Tq8Rm2Lx7Wb4K'
const CLEAN_WIRE: RuntimeWireRequestAttestation = { hostAddedHeaders: [], csrf: 'not_bound' }

const rpMessage = (token: string): CrossSitePostMessage => ({
  isTrusted: true,
  origin: RP,
  frameUrl: `${RECEIVER}/`,
  dataType: 'string',
  data: { kind: 'text', text: JSON.stringify({ access_token: token }) },
  receivedAt: 1500,
  target: 'page',
  receiver: { frameId: 'F-0', securityOrigin: RECEIVER, selfOrigin: RECEIVER, windowName: '' },
})

const pageOf = (token: string): SsoPageRef => ({
  origin: RECEIVER,
  targetOrigin: RP,
  session: {
    witnesses: rootWitness({
      messageLog: () => ({ kind: 'complete', messages: [rpMessage(token)] }),
    }),
    wireLog: losslessWire([]),
  } as unknown as CrossSiteOriginPageSession,
})

function anonRead(
  id: string,
  auth: string | null,
  status: number,
  body: string,
  extraResponseHeaders: Readonly<Record<string, string>> = {},
) {
  const requestHeaders: Record<string, string> = { accept: 'application/json' }
  if (auth !== null) requestHeaders['authorization'] = auth
  return {
    exchangeId: id,
    actorPersona: ANONYMOUS_PERSONA,
    origin: RP,
    method: 'GET',
    pathAndQuery: '/api/me',
    requestHeaders,
    requestBody: undefined,
    status,
    responseHeaders: { 'content-type': 'application/json', ...extraResponseHeaders },
    responseBody: body,
    wireRequest: CLEAN_WIRE,
  } as unknown as RecordedProveExchange
}

/** Judge 3A over anonymous baselines (sent before the 1500 callback) and one bearer redemption reading `MARKER`. */
type Baseline = readonly [number, string, Readonly<Record<string, string>>?]

function judge(
  baselines: ReadonlyArray<Baseline>,
  delivered = TOKEN,
  onJudge: () => void = () => {},
) {
  const exchanges = baselines.map(([status, body, headers], i): TimedRead => [
    1000 + i * 20,
    anonRead(`x_base_${i}`, null, status, body, headers),
  ])
  const redeem = anonRead('x_redeem', `Bearer ${TOKEN}`, 200, `{"note":"${MARKER}"}`)
  return judgeReads([...exchanges, [2000, redeem]], delivered, onJudge)?.judgement
}

/** An anonymous exchange and when it was sent (the callback lands at 1500). */
type TimedRead = readonly [number, RecordedProveExchange]

function judgeReads(
  reads: readonly TimedRead[],
  delivered = TOKEN,
  onJudge: () => void = () => {},
) {
  const spans = new Map(reads.map(([sent, ex]) => [ex, { sent, done: sent + 10 }]))
  const core = testProveHostCore({
    targetOrigin: RP,
    personas: [{ ...testProvePersona('principal_b', null), seedMarkers: [MARKER] }],
  })
  const state = { exchanges: reads.map(([, ex]) => ex), canaries: [] } as unknown as RoundState
  const spanOf = (ex: RecordedProveExchange) => spans.get(ex) ?? null
  return judgeCrossSiteSso3A(core, state, [pageOf(delivered)], spanOf, evaluate => {
    onJudge()
    return evaluate()
  })
}

const PUBLIC = `{"note":"${MARKER}"}`

describe('browser_sso 3A inconclusive anonymous baseline', () => {
  it('clean twin: a 401 anonymous baseline still confirms', () => {
    assert.equal(judge([[401, '{"error":"invalid_token"}']])?.confirmed, true)
  })

  it('a delivered token the redemption never carries is refused once, not once per baseline', () => {
    const callsOver = (n: number): number => {
      let calls = 0
      const baselines = Array.from({ length: n }, (): Baseline => [401, '{"error":"no"}'])
      const v = judge(baselines, 'pat_never_redeemed_0123456789', () => calls++)
      assert.deepEqual([v?.confirmed, v?.reasonCode], [false, 'sso_redemption_unbound'])
      return calls
    }
    assert.equal(callsOver(20), callsOver(1))
  })

  it('a credential-free follow-up read does not hide a later read presenting the minted session', () => {
    const DENIED = '{"error":"no"}'
    const note = (id: string, cookie: string | null, status: number, body: string) => {
      const ex = anonRead(id, null, status, body)
      const requestHeaders = { ...ex.requestHeaders, ...(cookie === null ? {} : { cookie }) }
      return { ...ex, pathAndQuery: '/api/note', requestHeaders } as RecordedProveExchange
    }
    const session = 'sid=s_Jt6Vn3Qp8Yd2Gk5R'
    const minted = { 'set-cookie': `${session}; Path=/; HttpOnly` }
    const roundWith = (anonymousNote: readonly [number, string]) =>
      judgeReads([
        [1000, anonRead('x_base', null, 401, DENIED)],
        [1100, note('x_note_base', null, ...anonymousNote)],
        [2000, anonRead('x_redeem', `Bearer ${TOKEN}`, 200, '{"ok":true}', minted)],
        [2100, note('x_note_anonymous', null, ...anonymousNote)],
        [2200, note('x_note_session', session, 200, PUBLIC)],
      ])
    const v = roundWith([401, DENIED])
    assert.equal(v?.judgement.confirmed, true, v?.judgement.reason ?? 'no outcome')
    assert.deepEqual(v?.exchangeIds, ['x_base', 'x_redeem', 'x_note_base', 'x_note_session'])
    // Clean twin: the note is public, so the minted session adds nothing.
    assert.equal(roundWith([200, PUBLIC])?.judgement.confirmed, false)
  })

  it('a credential-free read after the redemption does not discard its direct confirmation', () => {
    const roundWith = (anonymous: readonly [number, string]) =>
      judgeReads([
        [1000, anonRead('x_base_0', null, ...anonymous)],
        [1100, anonRead('x_base_1', null, ...anonymous)],
        [2000, anonRead('x_redeem', `Bearer ${TOKEN}`, 200, PUBLIC)],
        [2100, anonRead('x_after', null, ...anonymous)],
      ])?.judgement
    const v = roundWith([401, '{"error":"no"}'])
    assert.equal(v?.confirmed, true, v?.reason ?? 'no outcome')
    assert.equal(roundWith([200, PUBLIC])?.confirmed, false)
  })

  it('a sibling 200 baseline already leaking the canary keeps rejecting', () => {
    assert.equal(judge([[200, PUBLIC]])?.reasonCode, 'sso_baseline_leaks_canary')
  })

  for (const status of [429, 500, 503]) {
    it(`a ${status} anonymous baseline is never credited as a negative control`, () => {
      const alone = judge([[status, '{"error":"try_later"}']])
      assert.equal(alone?.confirmed, false, `lone ${status} baseline confirmed`)
      const withLeak = judge([
        [200, PUBLIC],
        [status, '{"error":"try_later"}'],
      ])
      assert.deepEqual(
        [withLeak?.confirmed, withLeak?.reasonCode],
        [false, 'sso_baseline_leaks_canary'],
        `${status} baseline overrode a leaking 200 sibling`,
      )
    })
  }

  for (const status of [302, 303, 307]) {
    it(`a ${status} anonymous redirect away to a same-site sign-in page is a valid control`, () => {
      for (const location of ['/signin?next=%2Fapi%2Fme', `${RP}/account/login`]) {
        const v = judge([[status, '', { location }]])
        assert.equal(v?.confirmed, true, `${status} -> ${location}: ${v?.reasonCode}`)
      }
    })
  }

  it('a redirect that re-serves the same endpoint, leaves the site or is not one clean hop stays inconclusive', () => {
    const cases: ReadonlyArray<Readonly<Record<string, string>>> = [
      { location: '/api/me/' },
      { location: '/API/ME' },
      { location: '/en/api/me' },
      { location: '/api/me?view=public' },
      { location: '?view=public' },
      // Another page of the site that is no sign-in page may serve the same public content.
      { location: `${RP}/account/enter` },
      { location: '/cookie-consent' },
      { location: 'https://idp.example.invalid/authorize' },
      { location: 'javascript:alert(1)' },
      {},
      { location: '/signin', refresh: '0; url=/api/me/' },
    ]
    for (const headers of cases) {
      const v = judge([[302, '', headers]])
      assert.deepEqual(
        [v?.confirmed, /kernelRejectCodes=\[.*\bsso_baseline_invalid\b.*\]/.test(v?.reason ?? '')],
        [false, true],
        `${JSON.stringify(headers)}: ${v?.reason}`,
      )
    }
  })

  it('a redirect whose Location carries the victim canary is a leaking baseline', () => {
    const v = judge([[302, '', { location: `/signin?hint=${MARKER}` }]])
    assert.deepEqual([v?.confirmed, v?.reasonCode], [false, 'sso_baseline_leaks_canary'])
  })

  it('a sibling 200 baseline leaking the canary vetoes a 302 sign-in or 401 sibling control', () => {
    const siblings: ReadonlyArray<Baseline> = [
      [302, '', { location: '/signin' }],
      [401, '{"error":"invalid_token"}'],
    ]
    for (const sibling of siblings) {
      for (const order of [[[200, PUBLIC], sibling] as const, [sibling, [200, PUBLIC]] as const]) {
        const v = judge(order)
        assert.deepEqual(
          [v?.confirmed, v?.reasonCode],
          [false, 'sso_baseline_leaks_canary'],
          String(sibling[0]),
        )
      }
    }
  })
})
