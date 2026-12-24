/**
 * recall-c556ec8467 (QA bug-hunt 01af96d64, Gap 2A W0b H1 `renderSuperseded`, Rung 1, <1s, $0): an exchange the broker
 * attests credential-free (zero wire credential atoms, no persona bound or withheld) rides no session, so a truncated
 * or unobserved body on it between the peer's form render and the control never voids the `form_submission` custody.
 * Unprojected custody and cookieless header-only planes stay undecidable and keep vetoing (veto polarity), and a
 * credential-free exchange presenting the rendered token still consumes it.
 *
 * Defensive QA verification only: in-process sealed fixtures, no network.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import type {
  WireAuthCustodyPlane,
  WireBindingHmac,
} from '../src/server/core/ports/kernel-host-ports.ts'
import { assessForgeryPlaneCustody } from '../src/server/kernel/causal/principal-echo.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { projectFactEvidence } from '../src/server/kernel/support/typed-outcome.ts'

const ORIGIN = 'https://app.example.test'
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>
type Step = readonly [string, Raw]

const token = (session: string, hexChar: string) =>
  `[redacted:csrf:${session}:_csrf#sha256-${hexChar.repeat(64)}]`
const PROBER_TOKEN = token('s-attacker', 'a')
const PEER_TOKEN = token('s-outsider', 'b')

const plane = (who: string) => ({
  accept: 'application/json',
  origin: ORIGIN,
  cookie: `sid=${who}`,
})
const write = (who: string, status: number, t: string): Raw => ({
  method: 'PATCH',
  pathAndQuery: '/api/items/it-1',
  requestHeaders: { ...plane(who), 'content-type': 'application/json' },
  requestBody: JSON.stringify({ archived: 'true', _csrf: t }),
  status,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(status < 300 ? { ok: true } : { error: 'forbidden' }),
})
const render = (who: string, rendered: string): Raw => ({
  method: 'GET',
  pathAndQuery: '/items/claim',
  requestHeaders: { ...plane(who), accept: 'text/html' },
  status: 200,
  responseHeaders: { 'content-type': 'text/html' },
  responseBody: `<form method="post"><input type="hidden" name="_csrf" value="${rendered}"></form>`,
})

/** Broker custody of a wire that carried zero credential atoms (optionally withholding a persona atom). */
const credentialFree = (withheld: string | null = null): WireAuthCustodyPlane => ({
  kind: 'projected',
  custody: {
    wireCredentialAtoms: [],
    setCookieTransitions: [],
    livenessAblatedAtomHmac: withheld as WireBindingHmac | null,
    hostPersonaBinding: { kind: 'unbound' },
  },
})

/** A cookieless public read whose response body the capture cut, on the given custody plane. */
const anonTruncated = (
  custody: WireAuthCustodyPlane | null,
  extra: Record<string, string> = {},
): Step => [
  'anon-truncated',
  {
    method: 'GET',
    pathAndQuery: '/api/public/feed',
    requestHeaders: { accept: 'application/json', origin: ORIGIN, ...extra },
    status: 200,
    responseHeaders: { 'content-type': 'application/json', 'x-kovo-truncated': '1' },
    responseBody: '{"items":[',
    ...(custody === null ? {} : { wireAuthCustody: custody }),
  },
]

function kindOf(steps: readonly Step[]) {
  const exchanges = steps.map(([tag, r], i) => ({
    origin: ORIGIN,
    ...r,
    exchangeId: tag,
    seq: i + 1,
  }))
  const facts = buildEvidenceFactGraph({ exchanges }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const arm = (tag: string) => {
    const a = p.arm(facts.find(f => f.exchangeId === tag)!)
    assert.ok(a, tag)
    return a
  }
  const v = assessForgeryPlaneCustody(p, arm('ctrl'), arm('probe'))
  return v.kind === 'unproven' ? v.code : v.kind
}

describe('H1 form_submission: a broker-attested credential-free exchange is never the peer', () => {
  const proberRender: Step = ['prober-render', render('attacker', PROBER_TOKEN)]
  const peerRender: Step = ['peer-render', render('outsider', PEER_TOKEN)]
  const ctrl: Step = ['ctrl', write('outsider', 403, PEER_TOKEN)]
  const probe: Step = ['probe', write('attacker', 200, PROBER_TOKEN)]
  const between = (x: Step) => kindOf([proberRender, peerRender, x, ctrl, probe])

  test('TP: an attested zero-atom exchange with a truncated body keeps the peer custody', () => {
    assert.equal(between(anonTruncated(credentialFree())), 'form_plane')
  })
  test('FP (veto polarity): the same exchange with no broker custody may be the peer', () => {
    assert.equal(between(anonTruncated(null)), 'control_forgery_plane_unproven')
    const unprojected: WireAuthCustodyPlane = { kind: 'unprojected', reason: 'broker_unprojected' }
    assert.equal(between(anonTruncated(unprojected)), 'control_forgery_plane_unproven')
  })
  test('FP (veto polarity): a cookieless header-only plane the broker never attested still vetoes', () => {
    const headerOnly = anonTruncated(null, { 'x-session': 'opaque-session-value' })
    assert.equal(between(headerOnly), 'control_forgery_plane_unproven')
  })
  test('FP: a zero-atom hop whose persona atom the broker withheld may be the peer', () => {
    assert.equal(
      between(anonTruncated(credentialFree('hmac-withheld-persona-atom'))),
      'control_forgery_plane_unproven',
    )
  })
  // P0 b290722ecd: the consumption check reads the request body, so an unobserved one vetoes on any exchange.
  const lossyRequest = (custody: WireAuthCustodyPlane | null, who: string | null): Step => [
    'lossy-request',
    {
      method: 'POST',
      pathAndQuery: '/api/public/claim',
      requestHeaders: {
        accept: 'application/json',
        origin: ORIGIN,
        'content-type': 'application/json',
        ...(who === null ? {} : { cookie: `sid=${who}` }),
      },
      requestJson: { note: 'pre-parsed only' },
      status: 200,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: '{"ok":true}',
      ...(custody === null ? {} : { wireAuthCustody: custody }),
    },
  ]
  test('FP: an attested credential-free exchange whose request body is unobserved may consume the token', () => {
    assert.equal(between(lossyRequest(credentialFree(), null)), 'control_forgery_plane_unproven')
  })
  test('FP: a principal-contradicted exchange whose request body is unobserved may consume the token', () => {
    assert.equal(between(lossyRequest(null, 'attacker')), 'control_forgery_plane_unproven')
  })
  test('FP: an attested credential-free exchange presenting the rendered token consumes it', () => {
    const consume: Step = [
      'anon-consume',
      {
        method: 'POST',
        pathAndQuery: '/api/public/claim',
        requestHeaders: {
          accept: 'application/json',
          origin: ORIGIN,
          'content-type': 'application/json',
        },
        requestBody: JSON.stringify({ _csrf: PEER_TOKEN }),
        status: 200,
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: '{"ok":true}',
        wireAuthCustody: credentialFree(),
      },
    ]
    assert.equal(between(consume), 'control_forgery_plane_unproven')
  })
})
