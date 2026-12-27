// @kernel @fixes recall-2b1ea43404 kernel-r305-p1-recall-2b1ea4-bfd704cef03f-p0-155bff5bf4
/**
 * An API that answers `{}` to a refused write (403) and to a committed one (200). The terminal's body proves nothing, so
 * only the owner's own readback can: it must show the value the write sent, where the owner's two alike reads right before
 * it showed another, with no other write since the first of them.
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
  /** The owner's reads between the step-up and the write, in turn. */
  baselines?: readonly string[]
  /** The owner made those reads before the step-up instead. */
  readsBeforeStepUp?: boolean
  /** What the write sends. */
  sent?: Record<string, unknown>
  /** Another account's read of the profile between the owner's reads and the write. */
  otherRead?: string
  /** What that read answers. */
  otherAnswer?: string
  /** The owner's read after the write. */
  readback?: string
  /** The owner saves the same name themselves between the two reads. */
  ownerWrites?: boolean
  /** The step-up request of the hop before the write (`null`: the host recorded no body). */
  stepUp?: Record<string, unknown> | null
  /** The address of an earlier write by the member, before the owner's reads. */
  earlierWrite?: string
}

function verify({
  denial = '{}',
  baselines = [profile(BEFORE), profile(BEFORE)],
  readsBeforeStepUp = false,
  sent = { legalName: WRITTEN },
  otherRead,
  otherAnswer = '{"ok":true}',
  readback = profile(WRITTEN),
  ownerWrites = false,
  stepUp = { query: 'mutation { stepUp }' },
  earlierWrite,
}: Chain) {
  const write = {
    method: 'PATCH',
    requestJson: sent,
    requestBody: JSON.stringify(sent),
  }
  const entries = [
    ...baselines.map((body, i) =>
      entry(`pre${i}`, (readsBeforeStepUp ? 700 : 1_050) + i * 50, OWNER, {
        arm: 'control',
        body,
      }),
    ),
    ...(otherRead === undefined
      ? []
      : [entry('peek', 1_150, MEMBER, { pathAndQuery: otherRead, body: otherAnswer })]),
    ...(earlierWrite === undefined
      ? []
      : [
          entry('early', 1_020, MEMBER, { method: 'POST', pathAndQuery: earlierWrite, body: '{}' }),
        ]),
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

  test('TP twin: noise beside the write (another object is read, a clock runs on)', () => {
    const at = (s: number) => ({ servedAt: `2026-05-01T10:00:0${s}Z` })
    const res = verify({
      otherRead: '/api/v1/profiles/prf_1188',
      baselines: [profile(BEFORE, at(1)), profile(BEFORE, at(2))],
      readback: profile(WRITTEN, at(3)),
    })
    assert.equal(res.confirmed, true, res.reason)
  })

  test('TP twin: an earlier write that did not send the value, before the owner reads', () => {
    const res = verify({ earlierWrite: `${TERMINAL}/rename?to=Other` })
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
  const MARKED: Chain = {
    sent: { inbox: 'read' },
    baselines: [0, 1].map(() => profile(BEFORE, { inbox: 'unread' })),
    readback: profile(BEFORE, { inbox: 'read' }),
  }
  const unproven: Record<string, Chain> = {
    'an earlier write sent the value in its query': {
      earlierWrite: `${TERMINAL}/rename?to=${encodeURIComponent(WRITTEN)}`,
    },
    'an earlier write sent the value in its path': {
      earlierWrite: `${TERMINAL}/rename/${encodeURIComponent(WRITTEN)}`,
    },
    'no owner read before the write': { baselines: [] },
    'only a counter the write never sent moved': {
      baselines: [profile(BEFORE, { viewCount: 4 }), profile(BEFORE, { viewCount: 4 })],
      readback: profile(BEFORE, { viewCount: 5 }),
    },
    'the owner saved the value between the two reads': { ownerWrites: true },
    'an earlier hop sent the value on another route': {
      stepUp: {
        query: 'mutation S($legalName: String!) { stepUp(legalName: $legalName) }',
        variables: { legalName: WRITTEN },
      },
    },
    'an earlier hop sent the value as an inline argument': {
      stepUp: { query: `mutation { stepUp(legalName: "${WRITTEN}") }` },
    },
    'an earlier hop moved the member as its own effect after the owner reads': {
      readsBeforeStepUp: true,
    },
    'a member that a read moves, read once before': {
      sent: { inbox: 'read' },
      baselines: [profile(BEFORE, { inbox: 'unread' })],
      readback: profile(BEFORE, { inbox: 'read' }),
    },
    'a member that a counted number of reads moves': {
      sent: { inbox: 'read' },
      baselines: [2, 1].map(left => profile(BEFORE, { inbox: 'unread', left })),
      readback: profile(BEFORE, { inbox: 'read', left: 0 }),
    },
    'another request read the profile after the owner reads': { otherRead: `${TERMINAL}/preview` },
    'a list that marks each record it serves as read': {
      ...MARKED,
      otherRead: '/api/v1/orgs/org_4412/profiles',
      otherAnswer: `[${profile(BEFORE, { inbox: 'unread' })}]`,
    },
    'an inbox read that names no object': { ...MARKED, otherRead: '/api/v1/inbox' },
    'the profile was not ready at the owner reads': {
      baselines: ['pending', 'pending'].map(state => JSON.stringify({ id: 'prf_7731', state })),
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
