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

const RP = 'http://127.0.0.1:4100'
const RECEIVER = 'https://receiver.example.invalid'
const TOKEN = 'pat_Wq7Lm2Xr9Kt4Zb8Nv3'
const MARKER = 'seed_Hc5Tq8Rm2Lx7Wb4K'
const CLEAN_WIRE: RuntimeWireRequestAttestation = { hostAddedHeaders: [], csrf: 'not_bound' }

const rpMessage: CrossSitePostMessage = {
  isTrusted: true,
  origin: RP,
  frameUrl: `${RECEIVER}/`,
  dataType: 'string',
  data: JSON.stringify({ access_token: TOKEN }),
  receivedAt: 1500,
  target: 'page',
  receiver: { kind: 'unbound' },
}

const page: SsoPageRef = {
  origin: RECEIVER,
  targetOrigin: RP,
  session: {
    witness: { postMessages: () => [rpMessage] },
    exchanges: () => [],
  } as unknown as CrossSiteOriginPageSession,
}

function anonRead(id: string, auth: string | null, status: number, body: string) {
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
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: body,
    wireRequest: CLEAN_WIRE,
  } as unknown as RecordedProveExchange
}

/** Judge 3A over anonymous baselines (sent before the 1500 callback) and one bearer redemption reading `MARKER`. */
function judge(baselines: ReadonlyArray<readonly [number, string]>) {
  const spans = new Map<RecordedProveExchange, { sent: number; done: number }>()
  const exchanges = baselines.map(([status, body], i) => {
    const ex = anonRead(`x_base_${i}`, null, status, body)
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
  return judgeCrossSiteSso3A(core, state, [page], ex => spans.get(ex) ?? null)?.judgement
}

const PUBLIC = `{"note":"${MARKER}"}`

describe('browser_sso 3A inconclusive anonymous baseline', () => {
  it('clean twin: a 401 anonymous baseline still confirms', () => {
    assert.equal(judge([[401, '{"error":"invalid_token"}']])?.confirmed, true)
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
})
