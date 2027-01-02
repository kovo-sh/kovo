// @kernel
/**
 * FIX-QA-D3B9C4FCF: the `tenancy_handle_squat` pre_registration chain `Ca -> Cb -> Wb -> Wa -> Rb, Ra` orders by host
 * span (`host-order.ts` `strictlyBeforeByHostOrder` through the oracle's `before`), never fact-log completion order. A
 * mirror readback `Rb` sent while the variant write `Wa` was still in flight completes after it (fact-log `Wa < Rb`)
 * yet may have been served before `Wa` landed, so its missing mutation canary proves no one-way mirror: it must fail
 * closed. Loads the R3-05 corpus pin `r305-qa-d3b9c4fcf-squat-straddle-fp`; the strictly ordered and the untimed
 * (legacy) twins keep leaving the policy open.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import {
  evaluateTenancyHandleSquat,
  type PreRegistrationInput,
} from '../src/server/kernel/oracles/tenancy-handle-squat.ts'

type Span = readonly [sent: number, done: number]
type Orders = Readonly<Record<string, Span>>
interface PinEx {
  id: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  body: string
  responseHeaders: Record<string, string>
  requestJson?: unknown
}
interface Pin {
  id: string
  side: string
  expected: { confirmed: boolean }
  covers: { files: string[] }
  personas: {
    handle: string
    role: string
    tenant: string
    headerName: string
    headerValue: string
  }[]
  exchanges: PinEx[]
  handleSquat: {
    witness: string
    handle: string
    victimCanary: string
    mutationCanary: string
    cleanHostOrder: Orders
    straddleHostOrder: Orders
  }
}
const CASE_ID = 'r305-qa-d3b9c4fcf-squat-straddle-fp'
const pin = JSON.parse(
  readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${CASE_ID}.json`), 'utf8'),
) as Pin
const ORIGIN = 'http://127.0.0.1:4476'
const hs = pin.handleSquat
const CLEAN = hs.cleanHostOrder

/** Corpus exchange `id` as a host exchange: fact-log stamp = corpus position (completion order), host span optional. */
function hop(id: string, orders: Orders | null): TenancyCanaryExchange {
  const i = pin.exchanges.findIndex(e => e.id === id),
    c = pin.exchanges[i]!,
    p = pin.personas.find(x => x.handle === c.persona),
    span = orders?.[id]
  return {
    exchangeId: c.id,
    seq: i + 1,
    factLogSeq: i + 1,
    ...(span ? { sentOrder: span[0], doneOrder: span[1] } : {}),
    origin: ORIGIN,
    method: c.method,
    path: c.pathAndQuery,
    status: c.status,
    requestHeaders: {
      ...(p ? { [p.headerName]: p.headerValue } : {}),
      ...(c.requestJson === undefined ? {} : { 'content-type': 'application/json' }),
    },
    responseHeaders: c.responseHeaders,
    responseBody: c.body,
    responseJson: JSON.parse(c.body) as unknown,
    ...(c.requestJson === undefined ? {} : { requestBody: c.requestJson }),
    actorPersona: p?.handle ?? null,
    actorTenant: p?.tenant ?? null,
    actorRole: p?.role ?? null,
  }
}
function input(orders: Orders | null): PreRegistrationInput {
  const h = (id: string) => hop(id, orders)
  return {
    witness: 'pre_registration',
    handle: hs.handle,
    victimCanary: hs.victimCanary,
    mutationCanary: hs.mutationCanary,
    hostMintLedger: [
      {
        canary: hs.victimCanary,
        ownerPersona: 'owner_b',
        ownerTenant: 'tenant-b',
        purpose: 'victim_seed',
        mintedInExchangeId: 'wb',
      },
      {
        canary: hs.mutationCanary,
        ownerPersona: 'member_a',
        ownerTenant: 'tenant-a',
        purpose: 'attacker_mutation',
        mintedInExchangeId: 'wa',
      },
    ],
    attackerClaimExchange: h('ca'),
    victimSetupExchange: h('cb'),
    victimWriteExchange: h('wb'),
    attackerWriteExchange: h('wa'),
    victimReadExchange: h('rb'),
    probeExchange: h('ra'),
    controlExchange: h('d'),
    transcript: [h('pub')],
    priorRunGrants: [],
    originQuiesceProof: {
      kind: 'broker_origin_quiesced',
      epochStart: 10,
      epochEnd: 14,
      ownMutatingExchanges: 4,
      foreignMutationsInWindow: 0,
      uncertainEpoch: false,
    },
  }
}
type Verdict = ReturnType<typeof evaluateTenancyHandleSquat>
const verdict = (orders: Orders | null): Verdict => evaluateTenancyHandleSquat(input(orders))
const staysOpen = (v: Verdict): void =>
  assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy}: ${v.reason}`)
const ordersViolation = (v: Verdict): void => {
  assert.equal(v.confirmed, false, v.reason)
  assert.equal(v.rejectedBy, 'order_violation', v.reason)
}

describe('tenancy_handle_squat pre_registration chain orders by host span (FIX-QA-D3B9C4FCF)', () => {
  it('the corpus pin is a pre_registration FP case covering only the handle-squat kernel oracle', () => {
    assert.equal(pin.id, CASE_ID)
    assert.equal(pin.side, 'fp')
    assert.equal(pin.expected.confirmed, false)
    assert.equal(hs.witness, 'pre_registration')
    assert.deepEqual(pin.covers.files, ['src/server/kernel/oracles/tenancy-handle-squat.ts'])
    // The straddle keeps fact-log (completion) order intact: the corpus positions alone order Wa before Rb.
    const [wa, rb] = [hs.straddleHostOrder.wa!, hs.straddleHostOrder.rb!]
    assert.ok(
      wa[0] < rb[0] && rb[0] < wa[1] && wa[1] < rb[1],
      'Wa.sent < Rb.sent < Wa.done < Rb.done',
    )
  })

  it('clean twins: a strictly host-ordered chain and the untimed legacy chain stay open', () => {
    staysOpen(verdict(CLEAN))
    staysOpen(verdict(null))
  })

  it('bh-proof-d3b9c4fcf-6: a mirror readback Rb straddling the variant write Wa rejects', () => {
    ordersViolation(verdict(hs.straddleHostOrder))
  })

  it('an Rb sent before Wa and spanning all of it (overlap) rejects', () => {
    ordersViolation(verdict({ ...CLEAN, wa: [9, 10], rb: [8.5, 12] }))
  })

  it('an Rb sent at the instant Wa completed is no order (strict) and rejects', () => {
    ordersViolation(verdict({ ...CLEAN, wa: [9, 10], rb: [10, 12] }))
  })

  it("the hit Ra straddling Wa rejects (Ra could not observe principal_a's write landing)", () => {
    ordersViolation(verdict({ ...CLEAN, wa: [9, 11], rb: [12, 13], ra: [10, 14] }))
  })

  it('earlier chain links straddling (Cb over Ca, Wa over Wb) reject', () => {
    ordersViolation(verdict({ ...CLEAN, ca: [3, 5], cb: [4, 6] }))
    ordersViolation(verdict({ ...CLEAN, wb: [7, 9.5], wa: [9, 10] }))
  })

  it('a stamped chain with an unstamped Rb fails closed (mixed stamps never order)', () => {
    const { rb: _unstamped, ...rest } = CLEAN
    ordersViolation(verdict(rest))
  })

  it('a malformed (inverted) Rb span fails closed', () => {
    ordersViolation(verdict({ ...CLEAN, rb: [12, 11] }))
  })
})
