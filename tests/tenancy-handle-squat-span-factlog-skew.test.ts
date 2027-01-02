// @kernel
/**
 * R3-05 independent review of FIX-QA-D3B9C4FCF: the `tenancy_handle_squat` pre_registration chain orders through the
 * oracle's host-order comparator, whose legacy base (the sealed fact-log view, `host-window.ts` `precedes`) must keep
 * holding on top of the host spans. Strictly ordered spans that contradict fact-log completion custody (a skewed or
 * cross-round span: `Rb` or `Ra` recorded as completing before `Wa`) never order the chain. A span-only comparator would
 * stay open; the oracle must fail closed. Loads the corpus pin `r305-review-d3b9-squat-span-factlog-skew-fp`; the twin
 * whose fact-log agrees with the same spans keeps leaving the policy open.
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

type Stamps = Readonly<Record<string, number>>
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
  exchanges: {
    id: string
    method: string
    pathAndQuery: string
    persona: string | null
    status: number
    body: string
    responseHeaders: Record<string, string>
    requestJson?: unknown
  }[]
  handleSquat: {
    witness: string
    handle: string
    victimCanary: string
    mutationCanary: string
    hostOrder: Readonly<Record<string, readonly [sent: number, done: number]>>
    consistentFactLog: Stamps
    rbSkewFactLog: Stamps
    raSkewFactLog: Stamps
  }
}
const CASE_ID = 'r305-review-d3b9-squat-span-factlog-skew-fp'
const pin = JSON.parse(
  readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${CASE_ID}.json`), 'utf8'),
) as Pin
const hs = pin.handleSquat

function hop(id: string, factLog: Stamps): TenancyCanaryExchange {
  const c = pin.exchanges.find(e => e.id === id)!,
    p = pin.personas.find(x => x.handle === c.persona),
    span = hs.hostOrder[id]!
  return {
    exchangeId: c.id,
    seq: factLog[id]!,
    factLogSeq: factLog[id]!,
    sentOrder: span[0],
    doneOrder: span[1],
    origin: 'http://127.0.0.1:4477',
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
function verdict(factLog: Stamps): ReturnType<typeof evaluateTenancyHandleSquat> {
  const h = (id: string) => hop(id, factLog)
  const input: PreRegistrationInput = {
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
  return evaluateTenancyHandleSquat(input)
}

describe('tenancy_handle_squat pre_registration: host spans never override fact-log custody (R3-05 review)', () => {
  it('the corpus pin is a pre_registration FP case whose spans alone strictly order the chain', () => {
    assert.equal(pin.id, CASE_ID)
    assert.equal(pin.side, 'fp')
    assert.equal(pin.expected.confirmed, false)
    assert.deepEqual(pin.covers.files, ['src/server/kernel/oracles/tenancy-handle-squat.ts'])
    const o = hs.hostOrder
    const chain = ['ca', 'cb', 'wb', 'wa', 'rb'].map(id => o[id]!)
    assert.ok(chain.every((s, i) => i === 0 || chain[i - 1]![1] < s[0]))
    assert.ok(o.wa![1] < o.ra![0])
  })

  it('clean twin: the same spans with agreeing fact-log stamps stay open', () => {
    const v = verdict(hs.consistentFactLog)
    assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy}: ${v.reason}`)
  })

  it('Rb recorded completing before Wa (span claims after) rejects with order_violation', () => {
    const v = verdict(hs.rbSkewFactLog)
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.rejectedBy, 'order_violation', v.reason)
  })

  it('Ra recorded completing before Wa (span claims after) rejects with order_violation', () => {
    const v = verdict(hs.raSkewFactLog)
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.rejectedBy, 'order_violation', v.reason)
  })
})
