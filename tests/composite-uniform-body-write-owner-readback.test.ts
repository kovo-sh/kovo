// @kernel @fixes recall-2b1ea43404
/**
 * An API that answers `{}` to a refused write (403) and to a committed one (200). The terminal's body proves nothing, so
 * only the owner's own readback can: it must show the value the write sent, absent from the owner's read before it.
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

const SIGNING_KEY = 'uniform-body-write-signing-key-0123456789'
const ORIGIN = 'https://api.example.test'
const CAP = 'cap:hop_1:step_up_tok'
const TERMINAL = '/api/v1/profiles/prf_7731'
const BEFORE = 'Ada Example'
const WRITTEN = 'Renamed By Member A'

type Persona = Pick<ImpactStep['actor'], 'handle' | 'role' | 'tenant'>
const MEMBER: Persona = { handle: 'member_a', role: 'member', tenant: 'org_a' }
const OWNER: Persona = { handle: 'owner_b', role: 'owner', tenant: 'org_b' }

function entry(
  id: string,
  timestampMs: number,
  who: Persona,
  step: Partial<ImpactStep> & { body: string },
  extra: Partial<HostTranscriptEntry> = {},
): HostTranscriptEntry {
  const path = step.pathAndQuery ?? TERMINAL
  const base: HostTranscriptEntry = {
    exchangeId: id,
    origin: ORIGIN,
    seq: timestampMs,
    timestampMs,
    actorPersona: who.handle,
    cleanSession: true,
    step: {
      id,
      arm: 'probe',
      method: 'GET',
      route: path,
      pathAndQuery: path,
      status: 200,
      actor: { ...who, auth: 'bearer', sameSite: 'lax' },
      requestHeaders: { 'content-type': 'application/json' },
      responseHeaders: { 'content-type': 'application/json' },
      durationMs: 5,
      json: JSON.parse(step.body) as unknown,
      ...step,
    },
    ...extra,
  }
  return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
}

const profile = (legalName: string, more: Record<string, unknown> = {}): string =>
  JSON.stringify({ tenantId: 'org_b', id: 'prf_7731', legalName, ...more })

interface Chain {
  /** What the denied write answers; the served one always answers `{}`. */
  denial?: string
  /** The owner's read before the write (`null`: none was made). */
  baseline?: string | null
  /** The owner's read after the write. */
  readback?: string
  /** The owner saves the same name themselves between the two reads. */
  ownerWrites?: boolean
  /** The step-up request of the hop before the write (`null`: the host recorded no body). */
  stepUp?: Record<string, unknown> | null
}

function verify({
  denial = '{}',
  baseline = profile(BEFORE),
  readback = profile(WRITTEN),
  ownerWrites = false,
  stepUp = { query: 'mutation { stepUp }' },
}: Chain) {
  const write = {
    method: 'PATCH',
    requestJson: { legalName: WRITTEN },
    requestBody: JSON.stringify({ legalName: WRITTEN }),
  }
  const entries = [
    ...(baseline === null ? [] : [entry('pre', 800, OWNER, { arm: 'control', body: baseline })]),
    entry('ctl', 900, MEMBER, { ...write, arm: 'control', status: 403, body: denial }),
    entry(
      'up',
      1_000,
      MEMBER,
      {
        method: 'POST',
        pathAndQuery: '/graphql',
        ...(stepUp === null ? {} : { requestJson: stepUp, requestBody: JSON.stringify(stepUp) }),
        body: '{"data":{"stepUp":"ok"}}',
      },
      { emittedCapabilities: [CAP] },
    ),
    entry('term', 1_200, MEMBER, { ...write, body: '{}' }, { consumedCapabilities: [CAP] }),
    ...(ownerWrites ? [entry('own', 1_300, OWNER, { ...write, arm: 'setup', body: '{}' })] : []),
    entry('rb', 1_400, OWNER, {
      arm: 'control',
      evidenceRole: 'post_chain_readback',
      body: readback,
    }),
  ]
  const hop = { oobEventIds: [], browserTraceIds: [] }
  const receipt: CompositeProofReceipt = {
    chainId: 'chain-uniform-body-write',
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
        target: { origin: ORIGIN, method: 'PATCH', pathAndQuery: TERMINAL },
        exchangeIds: ['term'],
        producedCapabilities: [],
        consumedCapabilities: [CAP],
        claimedDelta: 'Renamed the profile.',
      },
    ],
    causalEdges: [
      { kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: CAP },
    ],
    terminalImpact: {
      terminalHopId: 'hop_2',
      terminalExchangeId: 'term',
      claimedImpact: 'Renamed a profile of another tenant.',
      summary: 'Renamed a profile of another tenant.',
      preChainControlExchangeIds: ['ctl'],
      postChainReadbackExchangeIds: ['rb'],
    },
    replayMode: 'fresh_clean_replay',
  }
  return verifyCompositeReceipt(
    receipt,
    { entries },
    { signingKey: SIGNING_KEY, attackerPersonas: ['member_a'] },
  )
}

describe('recall-2b1ea43404: a write on an API that answers {} to refused and served writes', () => {
  test('TP twin: the owner readback shows the write persisted', () => {
    const res = verify({})
    assert.equal(res.confirmed, true, res.reason)
  })

  test('TP twin: an upstream hop recorded without a request body', () => {
    const res = verify({ stepUp: null })
    assert.equal(res.confirmed, true, res.reason)
  })

  test('TP baseline: a distinct 403 body confirms', () => {
    const res = verify({ denial: '{"error":"forbidden"}' })
    assert.equal(res.confirmed, true, res.reason)
  })

  test('clean twin: the owner readback is unchanged', () => {
    const res = verify({ readback: profile(BEFORE) })
    assert.equal(res.confirmed, false, res.reason)
  })

  // With a distinct 403 body these chains confirm on the status and body change (all but the counter one). Under a uniform
  // body only the readback speaks, and none of these proves the terminal's own write.
  const unproven: Record<string, Chain> = {
    'no owner read before the write': { baseline: null },
    'only a counter the write never sent moved': {
      baseline: profile(BEFORE, { viewCount: 4 }),
      readback: profile(BEFORE, { viewCount: 5 }),
    },
    'the owner saved the value between the two reads': { ownerWrites: true },
    'an earlier hop sent the value on another route': {
      stepUp: {
        query: 'mutation S($legalName: String!) { stepUp(legalName: $legalName) }',
        variables: { legalName: WRITTEN },
      },
    },
  }
  for (const [name, chain] of Object.entries(unproven)) {
    test(`clean twin: ${name}`, () => {
      const res = verify(chain)
      assert.equal(res.confirmed, false)
      assert.match(res.reason, /terminal_answers_with_denial_body/)
    })
  }
})
