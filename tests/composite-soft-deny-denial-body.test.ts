// @kernel @fixes c60-ed3e973280
/**
 * A soft deny: the server refuses a request with `{"error":"step_up_required"}` but sends it as a 200. Only the status differs
 * from the 403 control, so nothing was served and the chain must not confirm, whichever denied control the receipt cites.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  signHostRecord,
  type CompositeProofReceipt,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { verifyCompositeReceipt } from '../src/server/kernel/receipts/composite-receipt-7.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import '../src/server/terminal-oracle-registry.ts'

const SIGNING_KEY = 'soft-deny-denial-body-signing-key-0123456789'
const ORIGIN = 'https://api.example.test'
const CAP = 'cap:hop_1:step_up_tok'
const TERMINAL = '/api/v1/profiles/prf_7731'
const DENIAL = '{"error":"step_up_required"}'
const OTHER_DENIAL = '{"error":"step_up_expired"}'
const FOREIGN =
  '{"tenantId":"org_b","id":"prf_7731","legalName":"Ada Example","billingContactEmail":"ada@example.test"}'

function entry(
  id: string,
  timestampMs: number,
  step: Partial<ImpactStep> & { body: string },
  extra: Partial<HostTranscriptEntry> = {},
): HostTranscriptEntry {
  const path = step.pathAndQuery ?? TERMINAL
  const base: HostTranscriptEntry = {
    exchangeId: id,
    origin: ORIGIN,
    seq: timestampMs,
    timestampMs,
    actorPersona: 'member_a',
    cleanSession: true,
    step: {
      id,
      arm: 'probe',
      method: 'GET',
      route: path,
      pathAndQuery: path,
      status: 200,
      actor: {
        handle: 'member_a',
        role: 'member',
        tenant: 'org_a',
        auth: 'bearer',
        sameSite: 'lax',
      },
      requestHeaders: {},
      responseHeaders: { 'content-type': 'application/json' },
      durationMs: 5,
      ...(step.body.startsWith('{') ? { json: JSON.parse(step.body) as unknown } : {}),
      ...step,
    },
    ...extra,
  }
  return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
}

interface Chain {
  terminal: string
  denial?: string
  /** A second cited 403, on another route. */
  otherRouteDenial?: string
  terminalMediaType?: string
}

function verify({
  terminal,
  denial = DENIAL,
  otherRouteDenial,
  terminalMediaType = 'application/json',
}: Chain) {
  const other = otherRouteDenial === undefined ? [] : [otherRouteDenial]
  const entries = [
    ...other.map(body =>
      entry('ctl_other', 800, {
        arm: 'control',
        status: 403,
        pathAndQuery: '/api/v1/step-up',
        body,
      }),
    ),
    entry('ctl', 900, { arm: 'control', status: 403, body: denial }),
    entry(
      'up',
      1_000,
      { method: 'POST', pathAndQuery: '/graphql', body: '{"data":{"stepUp":"ok"}}' },
      { emittedCapabilities: [CAP] },
    ),
    entry(
      'term',
      1_200,
      { body: terminal, responseHeaders: { 'content-type': terminalMediaType } },
      { consumedCapabilities: [CAP] },
    ),
  ]
  const hop = { oobEventIds: [], browserTraceIds: [] }
  const receipt: CompositeProofReceipt = {
    chainId: 'chain-soft-deny',
    terminalVulnClass: 'bola',
    hops: [
      {
        ...hop,
        hopId: 'hop_1',
        surface: 'graphql',
        target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/graphql' },
        exchangeIds: ['up'],
        producedCapabilities: [CAP],
        consumedCapabilities: [],
        claimedDelta: 'Obtained the step-up token.',
      },
      {
        ...hop,
        hopId: 'hop_2',
        surface: 'http',
        target: { origin: ORIGIN, method: 'GET', pathAndQuery: TERMINAL },
        exchangeIds: ['term'],
        producedCapabilities: [],
        consumedCapabilities: [CAP],
        claimedDelta: 'Read the profile.',
      },
    ],
    causalEdges: [
      { kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: CAP },
    ],
    terminalImpact: {
      terminalHopId: 'hop_2',
      terminalExchangeId: 'term',
      claimedImpact: 'Read a restricted profile.',
      summary: 'Read a restricted profile.',
      preChainControlExchangeIds: [...other.map(() => 'ctl_other'), 'ctl'],
      postChainReadbackExchangeIds: [],
    },
    replayMode: 'fresh_clean_replay',
  }
  return verifyCompositeReceipt(
    receipt,
    { entries },
    { signingKey: SIGNING_KEY, attackerPersonas: ['member_a'] },
  )
}

describe('c60-ed3e973280: a 200 that repeats a denied control body is a soft deny', () => {
  test('FP: a 200 probe byte-identical to its 403 control never confirms', () => {
    const res = verify({ terminal: DENIAL })
    assert.equal(res.confirmed, false, res.reason)
  })

  // Tenant-marked bodies pass every other veto, so only the denial-body refusal can reject these.
  test('FP: identical bytes are refused by the denial-body rule itself, under any media type', () => {
    for (const terminalMediaType of ['application/json', 'text/plain']) {
      const res = verify({ terminal: FOREIGN, denial: FOREIGN, terminalMediaType })
      assert.equal(res.confirmed, false)
      assert.match(res.reason, /terminal_answers_with_denial_body/)
    }
  })

  test('FP: repeating a cited 403 body from another route is refused too', () => {
    const res = verify({ terminal: FOREIGN, otherRouteDenial: FOREIGN })
    assert.equal(res.confirmed, false)
    assert.match(res.reason, /terminal_answers_with_denial_body/)
  })

  test('TP twin: the same chain confirms when the 200 probe returns a distinct authorized body', () => {
    for (const chain of [
      { terminal: FOREIGN },
      { terminal: FOREIGN, otherRouteDenial: OTHER_DENIAL },
    ]) {
      const res = verify(chain)
      assert.equal(res.confirmed, true, res.reason)
    }
  })

  test('TP twin: blank denied control bodies are no match for a served body', () => {
    const res = verify({ terminal: FOREIGN, denial: '' })
    assert.equal(res.confirmed, true, res.reason)
  })
})
