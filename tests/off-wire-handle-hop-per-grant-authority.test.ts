/**
 * R3-05 P0 c8f1f8f62c30 (`off-wire-handle-hop.ts` `requestValues`): only the authority of an origin the round itself
 * (its create, its cited arms, the probe among them) was served on is the app's and never a handle. A prior-run prober
 * hop to a per-grant authority (`<handle>.app`) whose `Origin` / `Referer` header echoes that authority presents the
 * handle and vetoes; a hop on the round's own `host:port` origin echoing it in an `Origin` header still confirms.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'

import { createKernel, type CausalProofRequest } from '../src/server/kernel/index.ts'

const kernel = createKernel()
type Ex = Record<string, unknown>
const SOURCE = 'tests/parity/corpus/r305-a3v2-planted-row-pre-anchor-poison-fp.json'
const PINS = [
  'tests/parity/corpus/r305-fix-p0-off-wire-per-grant-authority-c8f1f8f62c30-fp.json',
  'tests/parity/corpus/r305-review-off-wire-per-grant-target-no-echo-2aefe3cd0834-fp.json',
]
const tp = (
  JSON.parse(readFileSync(SOURCE, 'utf8')) as {
    causalSealerPins: { id: string; request: CausalProofRequest & Record<string, unknown> }[]
  }
).causalSealerPins.find(p => p.id === 'tp-planted-row-with-unrelated-prior-write')!
const base = tp.request as unknown as { ledger: Ex[]; runWide: { priorRunExchanges: Ex[] } }
const probe = base.ledger.find(x => x.exchangeId === 'probe')!
const VETO = 'causal_prior_grant_unproven:off_wire_handle_presented'
/** A per-grant authority: the off-wire invite handle is the leftmost label of the hop's own origin. */
const GRANT_ORIGIN = 'https://inv-z7p2kd9xwq4m.app.example.test'

/** The TP request with `prior` as its whole prior run, every round origin (and `Origin` header) moved to `origin`. */
function withPrior(prior: readonly Ex[], origin?: string): CausalProofRequest {
  const at = (x: Ex): Ex =>
    origin === undefined
      ? x
      : {
          ...x,
          origin,
          requestHeaders: Object.fromEntries(
            Object.entries(x.requestHeaders as Ex).map(([h, v]) => [
              h,
              h === 'origin' ? origin : v,
            ]),
          ),
        }
  const shift = (x: Ex): Ex => ({
    ...at(x),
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
    ...(tp.request as object),
    ledger: base.ledger.map(shift),
    runWide: { ...base.runWide, priorRunExchanges: run },
  } as unknown as CausalProofRequest
}
const proberHop = (id: string, over: Ex): Ex => ({
  exchangeId: id,
  origin: probe.origin,
  method: 'GET',
  pathAndQuery: '/api/invites/accept',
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
const cookie = (probe.requestHeaders as Ex).cookie

test('REJECT: a prior-run hop to a per-grant authority its own Origin / Referer header echoes', () => {
  const hops = [
    proberHop('grant-origin', {
      origin: GRANT_ORIGIN,
      requestHeaders: { accept: 'application/json', cookie, origin: GRANT_ORIGIN },
    }),
    proberHop('grant-referer', {
      origin: GRANT_ORIGIN,
      requestHeaders: { accept: 'application/json', cookie, referer: `${GRANT_ORIGIN}/` },
    }),
  ]
  for (const hop of hops)
    assert.equal(
      reasonOf(kernel.evaluateCausalProof(withPrior([hop]))),
      VETO,
      String(hop.exchangeId),
    )
})

test('REJECT: a prior-run hop served on a per-grant authority with no header echoing it', () => {
  const hop = proberHop('grant-target', { origin: GRANT_ORIGIN })
  assert.equal(reasonOf(kernel.evaluateCausalProof(withPrior([hop]))), VETO)
})

test('per-grant authority corpus pins: every causal sealer pin rejects off-wire', () => {
  for (const pin of PINS) {
    const corpus = JSON.parse(readFileSync(pin, 'utf8')) as {
      causalSealerPins: {
        id: string
        side: string
        request: CausalProofRequest
        expected: { confirmed: boolean; reason: string }
      }[]
    }
    assert.ok(corpus.causalSealerPins.length > 0)
    for (const p of corpus.causalSealerPins) {
      assert.equal(p.side, 'fp', p.id)
      const r = kernel.evaluateCausalProof(p.request)
      assert.equal(r.ok, p.expected.confirmed, p.id)
      assert.equal(reasonOf(r), p.expected.reason, p.id)
    }
  }
})

test("clean twin: a prior-run hop on the round's own host:port origin echoing it in Origin confirms", () => {
  const app = 'http://localhost:4173'
  const own = proberHop('own-origin', {
    origin: app,
    pathAndQuery: '/api/notifications',
    requestHeaders: { accept: 'application/json', cookie, origin: app },
  })
  assert.equal(kernel.evaluateCausalProof(withPrior([], app)).ok, true)
  assert.equal(kernel.evaluateCausalProof(withPrior([own], app)).ok, true)
  const bare = { ...own, requestHeaders: { accept: 'application/json', cookie } }
  assert.equal(kernel.evaluateCausalProof(withPrior([bare], app)).ok, true)
  // The same hop's authority on a sibling port the round never used presents a value no response issued.
  const sibling = {
    ...own,
    origin: 'http://localhost:4174',
    requestHeaders: { ...(own.requestHeaders as Ex), origin: 'http://localhost:4174' },
  }
  assert.equal(reasonOf(kernel.evaluateCausalProof(withPrior([sibling], app))), VETO)
})
