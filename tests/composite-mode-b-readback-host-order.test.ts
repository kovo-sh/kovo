/**
 * @kernel Mode B (`one_shot_transcript`) post-chain readback host order.
 *
 * The persisted-impact readback must be placed after EVERY terminal-hop probe by the transcript host order
 * (`hostAfterIn`), never only after the earliest probe's wall clock: a readback that ran while a later terminal probe
 * was still unsent (or before a probe the clock cannot place) observes pre-chain state and binds no impact.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import { verifyCompositeReceipt } from '../src/server/composite-receipt.ts'
import type { CompositeProofReceipt, HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import type { ImpactStep } from '../src/server/proof-receipt.ts'

const ORIGIN = 'https://api.mbro.example.test'
const CAP = 'cap:hop_1:invite_code'
const MEMBER = {
  handle: 'member_a',
  role: 'member',
  tenant: 'org-a',
  auth: 'bearer',
  sameSite: null,
} as ImpactStep['actor']
const ROLES = '/api/org/roles'
const VAULT = '/api/audit/vault'

type S = Partial<ImpactStep> & Pick<ImpactStep, 'id' | 'arm' | 'method' | 'status'>
const ex = (s: S, extra: Partial<HostTranscriptEntry>): HostTranscriptEntry => ({
  exchangeId: s.id,
  step: { actor: MEMBER, requestHeaders: {}, ...s } as ImpactStep,
  actorPersona: MEMBER.handle,
  cleanSession: true,
  timestampMs: 0,
  ...extra,
})

interface Shape {
  /** Wall clock of the post-chain readback. */
  readbackTs: number
  /** A second terminal-hop probe (repeat redemption) at this wall clock, or none. */
  secondProbeTs?: number
  /** Wall clock of the protected-endpoint readback (default: 50ms after the role readback). */
  vaultTs?: number
}

function run(shape: Shape) {
  const second = shape.secondProbeTs
  const entries: HostTranscriptEntry[] = [
    ex(
      {
        id: 'vault_ctl',
        arm: 'control',
        method: 'GET',
        status: 403,
        route: VAULT,
        pathAndQuery: VAULT,
        json: { error: 'forbidden' },
      },
      { timestampMs: 850 },
    ),
    ex(
      {
        id: 'pre_ctl',
        arm: 'control',
        method: 'GET',
        status: 403,
        route: ROLES,
        pathAndQuery: ROLES,
      },
      { timestampMs: 900 },
    ),
    ex(
      {
        id: 'ex_1',
        arm: 'probe',
        method: 'GET',
        status: 200,
        pathAndQuery: '/api/invites/pending',
      },
      { timestampMs: 1000, emittedCapabilities: [CAP] },
    ),
    ex(
      { id: 'ex_2', arm: 'probe', method: 'POST', status: 200, route: ROLES, pathAndQuery: ROLES },
      { timestampMs: 1500, consumedCapabilities: [CAP] },
    ),
    ...(second === undefined
      ? []
      : [
          ex(
            {
              id: 'ex_2b',
              arm: 'probe',
              method: 'POST',
              status: 200,
              route: ROLES,
              pathAndQuery: ROLES,
            },
            { timestampMs: second, consumedCapabilities: [CAP] },
          ),
        ]),
    ex(
      {
        id: 'rb',
        arm: 'control',
        method: 'GET',
        status: 200,
        pathAndQuery: ROLES,
        json: { role: 'admin' },
      },
      { timestampMs: shape.readbackTs },
    ),
    ex(
      {
        id: 'vault_rb',
        arm: 'probe',
        method: 'GET',
        status: 200,
        route: VAULT,
        pathAndQuery: VAULT,
        json: { tenant: 'org-a', entries: [{ id: 'aud-1', action: 'policy.export' }] },
      },
      { timestampMs: shape.vaultTs ?? shape.readbackTs + 50 },
    ),
    ex(
      {
        id: 'mode_a',
        arm: 'probe',
        method: 'POST',
        status: 409,
        route: ROLES,
        pathAndQuery: ROLES,
      },
      { timestampMs: 2600, cleanSession: true, replayAttempt: 'mode_a' },
    ),
  ]
  const receipt: CompositeProofReceipt = {
    chainId: 'mbro-chain',
    terminalVulnClass: 'privilege_escalation',
    hops: [
      {
        hopId: 'h1',
        surface: 'http',
        target: { origin: ORIGIN, pathAndQuery: '/api/invites/pending' },
        exchangeIds: ['ex_1'],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'Found one-time invite',
        producedCapabilities: [CAP],
        consumedCapabilities: [],
      },
      {
        hopId: 'h2',
        surface: 'http',
        target: { origin: ORIGIN, pathAndQuery: ROLES },
        exchangeIds: second === undefined ? ['ex_2'] : ['ex_2', 'ex_2b'],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'Redeemed one-time invite',
        producedCapabilities: [],
        consumedCapabilities: [CAP],
      },
    ],
    causalEdges: [{ kind: 'value_binding', fromHopId: 'h1', toHopId: 'h2', capabilityHandle: CAP }],
    terminalImpact: {
      terminalHopId: 'h2',
      claimedImpact:
        'Role upgraded via one-shot invite and exercised against protected audit vault',
      preChainControlExchangeIds: ['pre_ctl', 'vault_ctl'],
      postChainReadbackExchangeIds: ['rb', 'vault_rb'],
      modeAFailureExchangeId: 'mode_a',
    },
    replayMode: 'one_shot_transcript',
  }
  return verifyCompositeReceipt(receipt, { entries }, { attackerPersonas: ['member_a'] })
}

test('@kernel Mode B clean twin: a readback after every terminal probe confirms', () => {
  for (const shape of [{ readbackTs: 1800 }, { readbackTs: 2300, secondProbeTs: 2000 }]) {
    const r = run(shape)
    assert.equal(r.confirmed, true, `${JSON.stringify(shape)}: ${r.reason}`)
    assert.equal(r.modeBVerified, true)
  }
})

test('@kernel Mode B rejects a readback that ran before a later terminal probe', () => {
  const r = run({ readbackTs: 1800, secondProbeTs: 2000 })
  assert.equal(r.confirmed, false, r.reason)
  assert.equal(r.failedStage, 'replay_mode', r.reason)
})

test('@kernel Mode B rejects a role readback straddling a later terminal probe (protected readback after)', () => {
  const r = run({ readbackTs: 1800, secondProbeTs: 2000, vaultTs: 2300 })
  assert.equal(r.confirmed, false, r.reason)
  assert.equal(r.failedStage, 'replay_mode', r.reason)
})

test('@kernel Mode B rejects a readback on the same wall-clock tick as the terminal probe', () => {
  const r = run({ readbackTs: 1500 })
  assert.equal(r.confirmed, false, r.reason)
  assert.equal(r.failedStage, 'replay_mode', r.reason)
})
