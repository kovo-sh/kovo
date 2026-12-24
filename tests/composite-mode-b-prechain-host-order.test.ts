/**
 * @kernel Mode B (`one_shot_transcript`) pre-chain denied-control host order (QA 4c9322568 flush #3).
 *
 * The pre-chain 401/403 control must complete before EVERY terminal-hop probe starts, by the sealed transcript host
 * order (`hostAfterIn`), the same order the post-chain readback leg uses. A raw wall-clock compare against the
 * earliest probe let a control on the same ms tick, or one that was still in flight when the probe was sent (earlier
 * clock, later completion), stand in as the pre-chain denial: it may have observed post-chain state.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import { verifyCompositeReceipt } from '../src/server/composite-receipt.ts'
import type { CompositeProofReceipt, HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import type { ImpactStep } from '../src/server/proof-receipt.ts'

const ORIGIN = 'https://api.mbpc.example.test'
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
const ex = (s: S, ts: number, extra: Partial<HostTranscriptEntry> = {}): HostTranscriptEntry => ({
  exchangeId: s.id,
  step: { actor: MEMBER, requestHeaders: {}, ...s } as ImpactStep,
  actorPersona: MEMBER.handle,
  cleanSession: true,
  timestampMs: ts,
  ...extra,
})

interface Shape {
  /** Wall clock of the pre-chain denied control (the terminal probe runs at 1500). */
  preTs: number
  /** Completion order: stamp every exchange with `seq` and place the control after the terminal probe. */
  completesAfterProbe?: boolean
  /** Completion order: stamp every exchange with `seq`, control completing first (clean twin). */
  sequenced?: boolean
  /** Host clock spans (`startedAt` / `endedAt`) per exchange id for span-straddle and malformed-span tests. */
  spans?: Readonly<Record<string, { startedAt?: number; endedAt?: number }>>
}

function run(shape: Shape) {
  const spanOf = (id: string): Partial<HostTranscriptEntry> => {
    const s = shape.spans?.[id]
    return s
      ? {
          ...(s.startedAt !== undefined ? { startedAt: s.startedAt } : {}),
          ...(s.endedAt !== undefined ? { endedAt: s.endedAt } : {}),
        }
      : {}
  }
  const pre = ex(
    {
      id: 'pre_ctl',
      arm: 'control',
      method: 'GET',
      status: 403,
      route: ROLES,
      pathAndQuery: ROLES,
    },
    shape.preTs,
    spanOf('pre_ctl'),
  )
  const probe1 = ex(
    { id: 'ex_1', arm: 'probe', method: 'GET', status: 200, pathAndQuery: '/api/invites/pending' },
    1000,
    { emittedCapabilities: [CAP], ...spanOf('ex_1') },
  )
  const probe2 = ex(
    { id: 'ex_2', arm: 'probe', method: 'POST', status: 200, route: ROLES, pathAndQuery: ROLES },
    1500,
    { consumedCapabilities: [CAP], ...spanOf('ex_2') },
  )
  const vaultCtl = ex(
    {
      id: 'vault_ctl',
      arm: 'control',
      method: 'GET',
      status: 403,
      route: VAULT,
      pathAndQuery: VAULT,
      json: { error: 'forbidden' },
    },
    850,
    spanOf('vault_ctl'),
  )
  const rest = [
    ex(
      {
        id: 'rb',
        arm: 'control',
        method: 'GET',
        status: 200,
        pathAndQuery: ROLES,
        json: { role: 'admin' },
      },
      1800,
      spanOf('rb'),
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
      1850,
      spanOf('vault_rb'),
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
      2600,
      { replayAttempt: 'mode_a', ...spanOf('mode_a') },
    ),
  ]
  const ordered = shape.completesAfterProbe
    ? [vaultCtl, probe1, probe2, pre, ...rest]
    : [vaultCtl, pre, probe1, probe2, ...rest]
  const seqd = shape.completesAfterProbe || shape.sequenced
  const entries = seqd ? ordered.map((e, i) => ({ ...e, seq: i + 1 })) : ordered
  const receipt: CompositeProofReceipt = {
    chainId: 'mbpc-chain',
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
        exchangeIds: ['ex_2'],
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

test('@kernel Mode B clean twin: a pre-chain control completed before the terminal probe confirms', () => {
  for (const shape of [{ preTs: 900 }, { preTs: 900, sequenced: true }]) {
    const r = run(shape)
    assert.equal(r.confirmed, true, `${JSON.stringify(shape)}: ${r.reason}`)
    assert.equal(r.modeBVerified, true)
  }
})

test('@kernel Mode B rejects a pre-chain control on the same wall-clock tick as the terminal probe', () => {
  const r = run({ preTs: 1500 })
  assert.equal(r.confirmed, false, r.reason)
  assert.equal(r.failedStage, 'replay_mode', r.reason)
})

test('@kernel Mode B rejects a pre-chain control still in flight when the terminal probe was sent', () => {
  const r = run({ preTs: 900, completesAfterProbe: true })
  assert.equal(r.confirmed, false, r.reason)
  assert.equal(r.failedStage, 'replay_mode', r.reason)
})

const CLEAN_SPANS = {
  vault_ctl: { startedAt: 850, endedAt: 880 },
  pre_ctl: { startedAt: 900, endedAt: 950 },
  ex_1: { startedAt: 1000, endedAt: 1100 },
  ex_2: { startedAt: 1500, endedAt: 1600 },
  rb: { startedAt: 1800, endedAt: 1830 },
  vault_rb: { startedAt: 1850, endedAt: 1900 },
  mode_a: { startedAt: 2600, endedAt: 2650 },
} as const

test('@kernel Mode B clean twin with non-overlapping host clock spans confirms', () => {
  for (const sequenced of [false, true]) {
    const r = run({ preTs: 900, sequenced, spans: CLEAN_SPANS })
    assert.equal(r.confirmed, true, `sequenced=${sequenced}: ${r.reason}`)
    assert.equal(r.modeBVerified, true)
  }
})

test('@kernel Mode B rejects half-overlap, touching, unsequenced, malformed, and mixed span straddles (R3-05)', () => {
  const cases: Array<[string, Shape]> = [
    [
      'half-overlap pre-chain control (ctl completes before probe finishes, seq 2 < seq 4, yet ctl.done > probe.sent)',
      {
        preTs: 900,
        sequenced: true,
        spans: {
          ...CLEAN_SPANS,
          pre_ctl: { startedAt: 900, endedAt: 1550 },
          ex_2: { startedAt: 1500, endedAt: 1700 },
        },
      },
    ],
    [
      'touching pre-chain control endpoint (ctl.done === probe.sent)',
      {
        preTs: 900,
        sequenced: true,
        spans: { ...CLEAN_SPANS, pre_ctl: { startedAt: 900, endedAt: 1500 } },
      },
    ],
    [
      'unsequenced full straddle on host clock spans',
      {
        preTs: 900,
        sequenced: false,
        spans: { ...CLEAN_SPANS, pre_ctl: { startedAt: 900, endedAt: 1700 } },
      },
    ],
    [
      'malformed one-sided pre-chain control span',
      {
        preTs: 900,
        sequenced: true,
        spans: { ...CLEAN_SPANS, pre_ctl: { startedAt: 900 } },
      },
    ],
    [
      'mixed stamped control vs unstamped terminal probe',
      {
        preTs: 900,
        sequenced: true,
        spans: { pre_ctl: { startedAt: 900, endedAt: 950 } },
      },
    ],
    [
      'post-chain readback sent while terminal probe is still in flight',
      {
        preTs: 900,
        sequenced: true,
        spans: {
          ...CLEAN_SPANS,
          ex_2: { startedAt: 1500, endedAt: 1900 },
          rb: { startedAt: 1800, endedAt: 1950 },
          vault_rb: { startedAt: 1850, endedAt: 2000 },
        },
      },
    ],
    [
      'Mode-A replay failure sent while terminal probe is still in flight',
      {
        preTs: 900,
        sequenced: true,
        spans: {
          ...CLEAN_SPANS,
          ex_2: { startedAt: 1500, endedAt: 2620 },
          rb: { startedAt: 2700, endedAt: 2750 },
          vault_rb: { startedAt: 2800, endedAt: 2850 },
          mode_a: { startedAt: 2600, endedAt: 2650 },
        },
      },
    ],
  ]
  for (const [label, shape] of cases) {
    const r = run(shape)
    assert.equal(r.confirmed, false, `${label}: expected rejection, got ${r.reason}`)
    assert.equal(r.failedStage, 'replay_mode', `${label}: ${r.reason}`)
  }
})
