// @kernel @fixes FP-07
/**
 * FP-07 `tenancy_handle_squat`: reaching another tenant's object through a handle asked for before it existed shows an
 * effect, never the policy. A supplier opens the quote a buyer sent it, and a shop that moderates a product's questions
 * reads a shopper's pending one: both wires equal a leak's, so both witnesses settle `effect_policy_open` and the source
 * decides. The denied control also has to ask the hit's whole question: a third tenant's `401` judged its session, and a
 * refusal under other non-credential headers judged another view.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import {
  evaluateTenancyHandleSquat,
  type PreRegistrationInput,
  type SequentialPredictionInput,
} from '../src/server/kernel/oracles/tenancy-handle-squat.ts'
import type {
  HostCanaryMintRecord,
  TenancyCanaryExchange,
} from '../src/server/kernel/support/tenancy-types.ts'
import { isKernelRefutation } from '../src/server/verify/leads/reject-lattice.ts'

interface CorpusExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string
  readonly status: number
  readonly responseHeaders: Readonly<Record<string, string>>
  readonly body: string
  readonly requestJson?: unknown
}
interface Round {
  readonly handle: string
  readonly victimCanary: string
}
const CASE = JSON.parse(
  readFileSync(
    new URL(
      './parity/corpus/kernel-audit-w1d-handle-squat-pre-create-404-fp.json',
      import.meta.url,
    ),
    'utf8',
  ),
) as {
  readonly personas: readonly { handle: string; tenant: string; headerValue: string }[]
  readonly exchanges: readonly CorpusExchange[]
  readonly handleSquat: Round & {
    readonly preRegistration: Round & {
      readonly mutationCanary: string
      readonly exchanges: readonly CorpusExchange[]
    }
  }
}
type Over = Partial<TenancyCanaryExchange>

/** The recorded exchanges by id, in host order; `over` edits one. */
function hopsOf(exchanges: readonly CorpusExchange[], over: Readonly<Record<string, Over>>) {
  const hops = new Map<string, TenancyCanaryExchange>()
  for (const [i, e] of exchanges.entries()) {
    const persona = CASE.personas.find(p => p.handle === e.persona)!
    const o = over[e.id] ?? {}
    hops.set(e.id, {
      ...{ exchangeId: e.id, seq: i + 1, factLogSeq: i + 1, origin: 'https://app.example' },
      ...{ sentOrder: 2 * i + 1, doneOrder: 2 * i + 2 },
      ...{ method: e.method, path: e.pathAndQuery, status: e.status },
      ...{ responseHeaders: e.responseHeaders, responseJson: JSON.parse(e.body) as unknown },
      ...(e.requestJson === undefined ? {} : { requestBody: e.requestJson }),
      ...{ actorPersona: e.persona, actorTenant: persona.tenant, actorRole: 'member' },
      ...o,
      requestHeaders: {
        ...(o.actorPersona === null ? {} : { authorization: persona.headerValue }),
        ...(e.requestJson === undefined ? {} : { 'content-type': 'application/json' }),
        ...o.requestHeaders,
      },
    })
  }
  return { all: [...hops.values()], hop: (id: string) => hops.get(id)! }
}

const mint = (
  canary: string,
  owner: 'buyer' | 'supplier',
  mintedInExchangeId: string,
): HostCanaryMintRecord => ({
  ...{ canary, mintedInExchangeId, ownerPersona: owner, ownerTenant: `org-${owner}` },
  purpose: owner === 'buyer' ? 'victim_seed' : 'attacker_mutation',
})
const quiesced = (own: number) =>
  ({
    kind: 'broker_origin_quiesced',
    ...{ epochStart: 10, epochEnd: 10 + own, ownMutatingExchanges: own },
    ...{ foreignMutationsInWindow: 0, uncertainEpoch: false },
  }) as const

/** The supplier's quote round. */
function quote(
  over: Readonly<Record<string, Over>> = {},
  more: Partial<SequentialPredictionInput> = {},
) {
  const { all, hop } = hopsOf(CASE.exchanges, over)
  const { handle, victimCanary } = CASE.handleSquat
  return evaluateTenancyHandleSquat({
    ...{ witness: 'sequential_prediction', handle, victimCanary },
    hostMintLedger: [mint(victimCanary, 'buyer', 'setup')],
    ...{ commitExchange: hop('commit'), victimSetupExchange: hop('setup') },
    ...{ probeExchange: hop('prb'), controlExchange: hop('rival_same_object') },
    ...{ transcript: all, priorRunGrants: [], originQuiesceProof: quiesced(1) },
    ...more,
  })
}

/** The moderated product questions. */
function questions(over: Readonly<Record<string, Over>> = {}) {
  const { exchanges, ...claim } = CASE.handleSquat.preRegistration
  const { all, hop } = hopsOf(exchanges, over)
  const input: PreRegistrationInput = {
    ...{ witness: 'pre_registration', ...claim },
    hostMintLedger: [
      mint(claim.victimCanary, 'buyer', 'wb'),
      mint(claim.mutationCanary, 'supplier', 'wa'),
    ],
    ...{ attackerClaimExchange: hop('ca'), victimSetupExchange: hop('cb') },
    ...{ victimWriteExchange: hop('wb'), attackerWriteExchange: hop('wa') },
    ...{ victimReadExchange: hop('rb'), probeExchange: hop('ra'), controlExchange: hop('d') },
    ...{ transcript: all, priorRunGrants: [], originQuiesceProof: quiesced(4) },
  }
  return evaluateTenancyHandleSquat(input)
}

const ANONYMOUS: Over = {
  ...{ actorPersona: null, actorTenant: null, actorRole: null },
  ...{ status: 401, responseJson: { error: 'authentication_required' } },
}
/** The two witnesses, each with the id of its denied control and of its hit. */
const WITNESSES = [
  { name: 'sequential_prediction', judge: quote, control: 'rival_same_object', hit: 'prb' },
  { name: 'pre_registration', judge: questions, control: 'd', hit: 'ra' },
] as const

for (const { name, judge, control, hit } of WITNESSES) {
  test(`${name}: a safe app that passes every check leaves the policy open`, () => {
    for (const over of [{}, { [control]: ANONYMOUS }]) {
      const v = judge(over)
      assert.equal(v.confirmed, false)
      assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
      assert.equal(v.witness, name)
      assert.equal(v.evidence.interveningShareFree, true)
      assert.equal(v.evidence.controlExchangeId, control)
    }
    assert.equal(isKernelRefutation('effect_policy_open'), false)
  })

  test(`${name}: a third tenant's 401 judged its session, never the object`, () => {
    const v = judge({ [control]: { status: 401, responseJson: { error: 'token_expired' } } })
    assert.equal(v.rejectedBy, 'missing_denied_control', v.reason)
  })

  test(`${name}: a refusal under other non-credential headers is no control of the hit`, () => {
    const view = { requestHeaders: { 'x-workspace': 'archive' } }
    const refused = { status: 403, responseJson: { error: 'forbidden' } }
    for (const drifted of [
      { [control]: { ...refused, ...view } },
      { [control]: { ...ANONYMOUS, ...view } },
      { [hit]: view },
    ])
      assert.equal(
        judge(drifted).rejectedBy,
        name === 'sequential_prediction' && hit in drifted
          ? 'probe_target_object_mismatch'
          : 'missing_denied_control',
      )
  })

  test(`${name}: noisy twin: credentials and transport headers may differ on a third tenant's 403`, () => {
    const noisy = { 'user-agent': 'probe/2', traceparent: '00-4bf92f3577b34da6-00f067aa0ba9-01' }
    const v = judge({
      [control]: { status: 403, responseJson: { error: 'forbidden' }, requestHeaders: noisy },
    })
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })
}

test('a run-wide grant still vetoes before the policy question is asked', () => {
  const { hop } = hopsOf(CASE.exchanges, {})
  const grant: TenancyCanaryExchange = {
    ...hop('setup'),
    ...{ exchangeId: 'run-share', seq: 0, factLogSeq: 0, path: `${hop('prb').path}/shares` },
    ...{ sentOrder: undefined, doneOrder: undefined },
    ...{ requestBody: { grantee: 'supplier' }, responseJson: { ok: true } },
  }
  const v = quote({}, { priorRunGrants: [grant] })
  assert.equal(v.rejectedBy, 'intervening_share_or_grant', v.reason)
  assert.equal(v.evidence.interveningShareFree, false)
})
