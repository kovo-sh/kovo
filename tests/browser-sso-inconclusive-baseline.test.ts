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
  const spans = new Map<RecordedProveExchange, { sent: number; done: number }>()
  const exchanges = baselines.map(([status, body, headers], i) => {
    const ex = anonRead(`x_base_${i}`, null, status, body, headers)
    spans.set(ex, { sent: 1000 + i * 20, done: 1010 + i * 20 })
    return ex
  })
  const redeem = anonRead('x_redeem', `Bearer ${TOKEN}`, 200, `{"note":"${MARKER}"}`)
  spans.set(redeem, { sent: 2000, done: 2010 })
  const core = testProveHostCore({
    targetOrigin: RP,
    personas: [{ ...testProvePersona('principal_b', null), seedMarkers: [MARKER] }],
  })
  const state = { exchanges: [...exchanges, redeem], canaries: [] } as unknown as RoundState
  const spanOf = (ex: RecordedProveExchange) => spans.get(ex) ?? null
  return judgeCrossSiteSso3A(core, state, [pageOf(delivered)], spanOf, evaluate => {
    onJudge()
    return evaluate()
  })?.judgement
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
      for (const location of ['/signin?next=%2Fapi%2Fme', `${RP}/account/enter`]) {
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
