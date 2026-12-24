/**
 * Post-merge fix-forward 7323f09b0b6b (Gap 2A W0b H1, Rung 1, <1s, $0): a re-armed peer anti-forgery carrier counts as
 * the peer's own forgery plane (`form_submission`) only while the sealed ledger shows nothing superseding the rendered
 * token before the control: no later peer render rotating the carrier, and no exchange presenting (consuming) the token.
 *
 * - Pure `assessForgeryPlaneCustody` pins on HTML form renders (rotated, consumed, re-rendered same token, rotation
 *   only after the control).
 * - R3-05 corpus `r305-gap2a-render-supersession-7323f09b0b6b-fp`: browser_exec cross-tenant typed deltas (no anonymous
 *   control, so no NC-B1 `forgery_plane_drift` backstop) replay through `kernel.evaluateCausalProof`.
 *
 * Defensive QA verification only: in-process sealed fixtures, no network.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'

import { assessForgeryPlaneCustody } from '../src/server/kernel/causal/principal-echo.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  createKernel,
  type CausalProofFacadeResult,
  type CausalProofRequest,
} from '../src/server/kernel/index.ts'
import { projectFactEvidence } from '../src/server/kernel/support/typed-outcome.ts'
import { withSinkCustody } from './helpers/browser-sink-custody.ts'

const ORIGIN = 'https://app.example.test'
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>
type Step = readonly [string, Raw]

const token = (session: string, hexChar: string) =>
  `[redacted:csrf:${session}:_csrf#sha256-${hexChar.repeat(64)}]`
const PROBER_TOKEN = token('s-attacker', 'a')
const PEER_TOKEN = token('s-outsider', 'b')
const PEER_ROTATED = token('s-outsider', 'c')

const plane = (who: string) => ({
  accept: 'application/json',
  origin: ORIGIN,
  cookie: `sid=${who}`,
})
const write = (who: string, status: number, t: string, path = '/api/items/it-1'): Raw => ({
  method: 'PATCH',
  pathAndQuery: path,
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

function custodyOf(steps: readonly Step[]) {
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
  return assessForgeryPlaneCustody(p, arm('ctrl'), arm('probe'))
}

describe('H1 form_submission: a superseded peer render never attests custody', () => {
  const proberRender: Step = ['prober-render', render('attacker', PROBER_TOKEN)]
  const peerRender: Step = ['peer-render', render('outsider', PEER_TOKEN)]
  const ctrl: Step = ['ctrl', write('outsider', 403, PEER_TOKEN)]
  const probe: Step = ['probe', write('attacker', 200, PROBER_TOKEN)]
  const kindOf = (steps: readonly Step[]) => {
    const v = custodyOf(steps)
    return v.kind === 'unproven' ? v.code : v.kind
  }

  test('TP: the peer re-arms its only render', () => {
    assert.equal(kindOf([proberRender, peerRender, ctrl, probe]), 'form_plane')
  })
  test('TP: a re-render of the same token never supersedes it', () => {
    const again: Step = ['peer-render-again', render('outsider', PEER_TOKEN)]
    assert.equal(kindOf([proberRender, peerRender, again, ctrl, probe]), 'form_plane')
  })
  test('TP: a rotation recorded only after the control leaves the re-armed token current', () => {
    const rotated: Step = ['peer-render-rotated', render('outsider', PEER_ROTATED)]
    assert.equal(kindOf([proberRender, peerRender, ctrl, rotated, probe]), 'form_plane')
  })
  test('FP: the peer second render rotates the token before the control re-arms the first', () => {
    const rotated: Step = ['peer-render-rotated', render('outsider', PEER_ROTATED)]
    assert.equal(
      kindOf([proberRender, peerRender, rotated, ctrl, probe]),
      'control_forgery_plane_unproven',
    )
  })
  test('FP: the peer own served write consumes the rendered token before the control', () => {
    const own: Step = [
      'peer-own-write',
      write('outsider', 200, PEER_TOKEN, '/api/items/peer-own-1'),
    ]
    assert.equal(
      kindOf([proberRender, peerRender, own, ctrl, probe]),
      'control_forgery_plane_unproven',
    )
  })
  test('FP: a truncated peer re-render before the control never credits that it kept the token', () => {
    const cut = render('outsider', PEER_TOKEN)
    const truncated: Step = [
      'peer-render-truncated',
      { ...cut, responseHeaders: { ...cut.responseHeaders, 'x-kovo-truncated': '1' } },
    ]
    assert.equal(
      kindOf([proberRender, peerRender, truncated, ctrl, probe]),
      'control_forgery_plane_unproven',
    )
  })
  test('FP: a peer write recorded only pre-parsed before the control may consume the token', () => {
    const { requestBody: _wire, ...rest } = write(
      'outsider',
      200,
      PEER_TOKEN,
      '/api/items/peer-own-1',
    )
    const lossy: Step = ['peer-own-write-lossy', { ...rest, requestJson: { archived: 'true' } }]
    assert.equal(
      kindOf([proberRender, peerRender, lossy, ctrl, probe]),
      'control_forgery_plane_unproven',
    )
  })
  test('TP: a truncated prober exchange never vetoes the peer custody', () => {
    const cut = render('attacker', PROBER_TOKEN)
    const truncated: Step = [
      'prober-render-truncated',
      { ...cut, responseHeaders: { ...cut.responseHeaders, 'x-kovo-truncated': '1' } },
    ]
    assert.equal(kindOf([proberRender, peerRender, truncated, ctrl, probe]), 'form_plane')
  })
  test('FP: a peer Set-Cookie re-issue embedding a rotated placeholder supersedes the render', () => {
    const reissue = (t: string): Step => [
      'peer-session',
      {
        method: 'GET',
        pathAndQuery: '/api/session',
        requestHeaders: plane('outsider'),
        status: 200,
        responseHeaders: { 'content-type': 'application/json', 'set-cookie': `_csrf=${t}; Path=/` },
        responseBody: '{"ok":true}',
      },
    ]
    assert.equal(
      kindOf([proberRender, peerRender, reissue(PEER_ROTATED), ctrl, probe]),
      'control_forgery_plane_unproven',
    )
    assert.equal(kindOf([proberRender, peerRender, reissue(PEER_TOKEN), ctrl, probe]), 'form_plane')
  })
  test("TP: the prober's own later render never rotates the peer's carrier", () => {
    const again: Step = ['prober-render-again', render('attacker', PROBER_TOKEN)]
    assert.equal(kindOf([peerRender, proberRender, again, ctrl, probe]), 'form_plane')
  })
  test('FP (veto polarity): a render whose principal the wire cannot bind may be the peer rotating its carrier', () => {
    const { cookie: _sid, ...anonymous } = plane('outsider')
    const r = render('outsider', token('s-unbound', 'd'))
    const unbound: Step = [
      'unbound-render',
      { ...r, requestHeaders: { ...anonymous, accept: 'text/html' } },
    ]
    assert.equal(
      kindOf([proberRender, peerRender, unbound, ctrl, probe]),
      'control_forgery_plane_unproven',
    )
    // Clean twin: the same unbound render recorded after the control never supersedes the re-armed token.
    assert.equal(kindOf([proberRender, peerRender, ctrl, unbound, probe]), 'form_plane')
  })
})

// ---- R3-05 corpus ----

type Corpus = {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly causalSealerPins: readonly {
    readonly id: string
    readonly side: 'tp' | 'fp'
    readonly request: CausalProofRequest
    readonly expected: { readonly confirmed: boolean; readonly reason?: string }
  }[]
}
const CASES = [
  'r305-gap2a-render-supersession-7323f09b0b6b-fp',
  'r305-gap2a-setcookie-rotation-fp',
  'r305-gap2a-credential-free-lossy-request-4692fec7394d-fp',
  'r305-review-b290722ecd-contradicted-lossy-request-fp',
] as const
const verdictOf = (r: CausalProofFacadeResult): string => {
  if (r.ok) return 'confirmed'
  const u = r.unsat
  return `${r.rejectCode}:${'cause' in u ? `obligation:${u.code}` : u.reason}`
}

const kernel = createKernel()
for (const CASE of CASES) {
  const corpus = JSON.parse(
    readFileSync(new URL(`./parity/corpus/${CASE}.json`, import.meta.url), 'utf8'),
  ) as Corpus
  describe(`R3-05: ${CASE} corpus sealer pins`, () => {
    test('a rejecting FP case pinning superseded peer tokens beside confirming clean twins', () => {
      assert.equal(corpus.id, CASE)
      assert.equal(corpus.side, 'fp')
      assert.equal(corpus.expected.confirmed, false)
      assert.ok(corpus.covers.files.includes('src/server/kernel/causal/principal-echo.ts'))
      const pins = corpus.causalSealerPins
      assert.ok(pins.some(p => p.side === 'tp' && p.expected.confirmed))
      assert.ok(pins.some(p => p.side === 'fp' && !p.expected.confirmed))
      for (const p of pins) assert.equal(p.request.family, 'browser_exec', p.id)
    })
    for (const pin of corpus.causalSealerPins)
      test(`${pin.side} ${pin.id}`, () => {
        const r = kernel.evaluateCausalProof(withSinkCustody(pin.request))
        assert.equal(r.confirmed, pin.expected.confirmed, verdictOf(r))
        if (!pin.expected.confirmed) assert.equal(verdictOf(r), pin.expected.reason)
      })
  })
}
