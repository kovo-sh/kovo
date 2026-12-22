/**
 * R3-05 P0 956001b7294b (production bridge half): the cross-tenant authz bridge's run-wide provenance
 * (`authz-causal-bridge-cross-tenant.ts` `runWideMiss`) vetoes a served prior-run prober hop that presents a handle no
 * sealed response ever issued (an off-wire invite / link redemption), and only that: a refused hop, a wire-born
 * handle and a digit-free route word stay clean twins that still confirm.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'

import { createKernel, type CausalProofRequest } from '../src/server/kernel/index.ts'

const kernel = createKernel()
type Ex = Record<string, unknown>
const CORPUS = 'tests/parity/corpus/r305-a3v2-planted-row-pre-anchor-poison-fp.json'
const PIN = 'tests/parity/corpus/r305-fix-p0-bridge-prior-run-offwire-956001b7294b-fp.json'
const pin = (
  JSON.parse(readFileSync(CORPUS, 'utf8')) as {
    causalSealerPins: { id: string; request: CausalProofRequest & Record<string, unknown> }[]
  }
).causalSealerPins.find(p => p.id === 'tp-planted-row-with-unrelated-prior-write')!
const base = pin.request as unknown as { ledger: Ex[]; runWide: { priorRunExchanges: Ex[] } }
const probe = base.ledger.find(x => x.exchangeId === 'probe')!
const HANDLE = 'inv_Z7p2Kd9xWq4m'

/** The pin's request with `prior` as its whole prior run (seq 1.., before every round exchange). */
function withPrior(prior: readonly Ex[]): CausalProofRequest {
  const shift = (x: Ex): Ex => ({
    ...x,
    seq: (x.seq as number) + 10,
    sentOrder: (x.sentOrder as number) + 20,
    doneOrder: (x.doneOrder as number) + 20,
  })
  const run = prior.map((x, i) => ({
    ...x,
    seq: i + 1,
    sentOrder: 2 * i + 1,
    doneOrder: 2 * i + 2,
  }))
  return {
    ...(pin.request as object),
    ledger: base.ledger.map(shift),
    runWide: { ...base.runWide, priorRunExchanges: run },
  } as unknown as CausalProofRequest
}
const proberHop = (id: string, over: Ex): Ex => ({
  exchangeId: id,
  origin: probe.origin,
  method: 'GET',
  actorPersona: probe.actorPersona,
  requestHeaders: { accept: 'application/json', cookie: (probe.requestHeaders as Ex).cookie },
  requestBody: null,
  status: 200,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: '{"ok":true}',
  wireAuthCustody: probe.wireAuthCustody,
  ...over,
})
const reasonOf = (r: ReturnType<typeof kernel.evaluateCausalProof>): string | null =>
  r.ok ? null : (JSON.stringify(r).match(/"reason":"([^"]*)"/)?.[1] ?? r.rejectCode)
const VETO = 'causal_prior_grant_unproven:off_wire_handle_presented'

test('baseline: the recorded TP (no prober hop in the prior run) confirms', () => {
  assert.equal(kernel.evaluateCausalProof(withPrior([])).ok, true)
})

test('corpus pin r305-fix-p0-bridge-prior-run-offwire-956001b7294b-fp: every causal sealer pin rejects off-wire', () => {
  const corpus = JSON.parse(readFileSync(PIN, 'utf8')) as {
    causalSealerPins: {
      id: string
      side: string
      request: CausalProofRequest
      expected: { confirmed: boolean; reason: string }
    }[]
  }
  assert.equal(corpus.causalSealerPins.length, 5)
  for (const p of corpus.causalSealerPins) {
    assert.equal(p.side, 'fp', p.id)
    const r = kernel.evaluateCausalProof(p.request)
    assert.equal(r.ok, p.expected.confirmed, p.id)
    assert.equal(reasonOf(r), p.expected.reason, p.id)
  }
})

test('REJECT: a served prior-run prober redemption of an off-wire handle (query, path, JSON body, header)', () => {
  const hops = [
    proberHop('redeem-query', { pathAndQuery: `/api/invites/accept?code=${HANDLE}` }),
    proberHop('redeem-path', { pathAndQuery: `/api/join/${HANDLE}` }),
    proberHop('redeem-json', {
      method: 'POST',
      pathAndQuery: '/api/invites/accept',
      requestHeaders: {
        cookie: (probe.requestHeaders as Ex).cookie,
        'content-type': 'application/json',
      },
      requestBody: JSON.stringify({ code: HANDLE }),
    }),
    proberHop('redeem-header', {
      pathAndQuery: '/api/invites/accept',
      requestHeaders: { cookie: (probe.requestHeaders as Ex).cookie, 'x-invite-code': HANDLE },
    }),
  ]
  for (const hop of hops)
    assert.equal(
      reasonOf(kernel.evaluateCausalProof(withPrior([hop]))),
      VETO,
      String(hop.exchangeId),
    )
})

test('clean twin: the same redemption refused (403) redeemed nothing and confirms', () => {
  const refused = proberHop('redeem-refused', {
    pathAndQuery: `/api/invites/accept?code=${HANDLE}`,
    status: 403,
    responseBody: '{"error":"forbidden"}',
  })
  assert.equal(kernel.evaluateCausalProof(withPrior([refused])).ok, true)
})

test('clean twin: a handle an earlier sealed response issued is wire-born (no off-wire veto)', () => {
  const issued = proberHop('issue', {
    pathAndQuery: '/api/me/drafts',
    responseBody: JSON.stringify({ draft: HANDLE }),
  })
  const use = proberHop('use', { pathAndQuery: `/api/me/drafts/${HANDLE}` })
  assert.notEqual(reasonOf(kernel.evaluateCausalProof(withPrior([issued, use]))), VETO)
  // Unordered birth never certifies: the same use before the issue is off-wire again.
  assert.equal(reasonOf(kernel.evaluateCausalProof(withPrior([use, issued]))), VETO)
})

test('clean twin: a digit-free route word on a served prior-run prober read confirms', () => {
  const read = proberHop('route-word', { pathAndQuery: '/api/notifications?filter=unread' })
  assert.equal(kernel.evaluateCausalProof(withPrior([read])).ok, true)
})
