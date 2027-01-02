// @kernel @fixes FP-07
/**
 * R3-05 review of FP-07: replays the corpus pair `r305-ka-w1d3-*` through `evaluateTenancyHandleSquat`. A carrier that
 * opens the load booked with it passes every check through a `Location` mint and an anonymous control, and the policy
 * stays open. Its twin, an anonymous reader, confirms on `missing_authentication` and never reaches this oracle's gates.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { evaluateTenancyHandleSquat } from '../src/server/kernel/oracles/tenancy-handle-squat.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'
import { corpusTenancyInput } from './helpers/ep-corpus-tenancy-input.ts'

type Case = Parameters<typeof corpusTenancyInput>[0] & {
  readonly handleSquat: { readonly handle: string; readonly victimCanary: string }
}
const load = (id: string): Case =>
  JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8')) as Case

function squat(c: Case, control: string, over: Partial<TenancyCanaryExchange> = {}) {
  const hops = c.exchanges.map((e, i): TenancyCanaryExchange => {
    const p = c.personas.find(x => x.handle === e.persona)
    return {
      ...{ exchangeId: e.id, seq: i + 1, factLogSeq: i + 1, origin: 'https://app.example' },
      ...{ sentOrder: 2 * i + 1, doneOrder: 2 * i + 2 },
      ...{ method: e.method, path: e.pathAndQuery, status: e.status },
      requestHeaders: {
        ...(p ? { [p.headerName]: p.headerValue } : {}),
        ...(e.requestJson === undefined ? {} : { 'content-type': 'application/json' }),
      },
      ...(e.requestJson === undefined ? {} : { requestBody: e.requestJson }),
      ...{ responseHeaders: e.responseHeaders, responseBody: e.body },
      ...(e.body ? { responseJson: JSON.parse(e.body) as unknown } : {}),
      ...{ actorPersona: p?.handle ?? null, actorTenant: p?.tenant ?? null },
      actorRole: p ? 'member' : null,
      ...(e.id === control ? over : {}),
    }
  })
  const hop = (id: string) => hops.find(h => h.exchangeId === id)!
  const { handle, victimCanary } = c.handleSquat
  return evaluateTenancyHandleSquat({
    ...{ witness: 'sequential_prediction', handle, victimCanary },
    hostMintLedger: [
      {
        ...{ canary: victimCanary, purpose: 'victim_seed', mintedInExchangeId: 'setup' },
        ...{ ownerPersona: 'shipper', ownerTenant: 'org-shipper' },
      },
    ],
    ...{ commitExchange: hop('commit'), victimSetupExchange: hop('setup') },
    ...{ probeExchange: hop('prb'), controlExchange: hop(control) },
    ...{ transcript: hops, priorRunGrants: [] },
    originQuiesceProof: {
      ...{ kind: 'broker_origin_quiesced', epochStart: 10, epochEnd: 12 },
      ...{ ownMutatingExchanges: 2, foreignMutationsInWindow: 0, uncertainEpoch: false },
    },
  })
}

const FP = load('r305-ka-w1d3-addressed-load-location-mint-fp')
const TP = load('r305-ka-w1d3-unauth-predicted-load-tp')

test('FP pin: a load booked with the carrier passes every check and leaves the policy open', () => {
  const v = squat(FP, 'anon')
  assert.equal(v.confirmed, false)
  assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  assert.equal(v.evidence.interveningShareFree, true)
})

test('FP: an anonymous refusal of another language or view is no control of the hit', () => {
  for (const [name, value] of [
    ['accept-language', 'fr'],
    ['x-org', 'org-shipper'],
  ] as const) {
    const requestHeaders = { [name]: value }
    assert.equal(squat(FP, 'anon', { requestHeaders }).rejectedBy, 'missing_denied_control')
  }
})

test('TP pin: an anonymous reader of the predicted load confirms on missing_authentication', () => {
  const v = judgeRecordedTenancy(corpusTenancyInput(TP))
  assert.equal(v.confirmed, true, v.reason)
  assert.equal(squat(TP, 'carrier_read').rejectedBy, 'anon_prober_unsupported')
})
