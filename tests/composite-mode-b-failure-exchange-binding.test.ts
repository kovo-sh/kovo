/**
 * @kernel BH54 — Mode B (`one_shot_transcript`) Mode-A failure exchange binding.
 *
 * The cited Mode-A failure must be BOTH a Mode-A replay AND a clean session, and must be a later replay of the
 * terminal probe's own origin, operation, exact target and principal. An unrelated 409 elsewhere, or a dirty-session
 * Mode-A replay, never stands in for the one-shot consumption witness.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import { verifyCompositeReceipt } from '../src/server/composite-receipt.ts'
import type { CompositeProofReceipt, HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import type { ImpactStep } from '../src/server/proof-receipt.ts'

const ORIGIN = 'https://api.mbfx.example.test'
const CAP = 'cap:hop_1:invite_code'
const MEMBER = {
  handle: 'member_a',
  role: 'member',
  tenant: 'org-a',
  auth: 'bearer',
  sameSite: null,
} as ImpactStep['actor']
const OTHER = {
  handle: 'member_b',
  role: 'member',
  tenant: 'org-a',
  auth: 'bearer',
  sameSite: null,
} as ImpactStep['actor']

type S = Partial<ImpactStep> & Pick<ImpactStep, 'id' | 'arm' | 'method' | 'status'>
const ex = (s: S, extra: Partial<HostTranscriptEntry>): HostTranscriptEntry => ({
  exchangeId: s.id,
  step: { actor: MEMBER, requestHeaders: {}, ...s } as ImpactStep,
  actorPersona: (s.actor ?? MEMBER).handle,
  cleanSession: true,
  timestampMs: 0,
  ...extra,
})

function run(
  modeA: { step?: Partial<S>; extra?: Partial<HostTranscriptEntry> },
  personaLessTerminal = false,
) {
  const entries: HostTranscriptEntry[] = [
    ex(
      {
        id: 'vault_ctl',
        arm: 'control',
        method: 'GET',
        status: 403,
        route: '/api/audit/vault',
        pathAndQuery: '/api/audit/vault',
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
        route: '/api/org/roles',
        pathAndQuery: '/api/org/roles',
      },
      // Route-keyed P1: a persona-less capability probe's pre-chain control is persona-less too.
      { timestampMs: 900, ...(personaLessTerminal ? { actorPersona: null } : {}) },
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
      {
        id: 'ex_2',
        arm: 'probe',
        method: 'POST',
        status: 200,
        route: '/api/org/roles',
        pathAndQuery: '/api/org/roles',
      },
      {
        timestampMs: 1500,
        consumedCapabilities: [CAP],
        ...(personaLessTerminal ? { actorPersona: null } : {}),
      },
    ),
    ex(
      {
        id: 'rb',
        arm: 'control',
        method: 'GET',
        status: 200,
        pathAndQuery: '/api/org/roles',
        json: { role: 'admin' },
      },
      { timestampMs: 1800 },
    ),
    ex(
      {
        id: 'vault_rb',
        arm: 'probe',
        method: 'GET',
        status: 200,
        route: '/api/audit/vault',
        pathAndQuery: '/api/audit/vault',
        json: { tenant: 'org-a', entries: [{ id: 'aud-1', action: 'policy.export' }] },
      },
      { timestampMs: 1850 },
    ),
    ex(
      {
        id: 'mode_a',
        arm: 'probe',
        method: 'POST',
        status: 409,
        route: '/api/org/roles',
        pathAndQuery: '/api/org/roles',
        ...modeA.step,
      },
      { timestampMs: 2200, cleanSession: true, replayAttempt: 'mode_a', ...modeA.extra },
    ),
  ]
  const receipt: CompositeProofReceipt = {
    chainId: 'mbfx-chain',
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
        target: { origin: ORIGIN, pathAndQuery: '/api/org/roles' },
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
  return verifyCompositeReceipt(
    receipt,
    { entries },
    { attackerPersonas: ['member_a', 'member_b'] },
  )
}

test('@kernel BH54 clean twin: a later clean-session Mode-A 409 replay of the terminal operation confirms', () => {
  const r = run({})
  assert.equal(r.confirmed, true, r.reason)
  assert.equal(r.modeBVerified, true)
})

const REJECTS: Record<string, { step?: Partial<S>; extra?: Partial<HostTranscriptEntry> }> = {
  'unrelated clean 409 on another route (no mode_a tag)': {
    step: { route: '/api/signup', pathAndQuery: '/api/signup' },
    extra: { replayAttempt: undefined },
  },
  'dirty-session mode_a 409 on the terminal route': { extra: { cleanSession: false } },
  'clean mode_a 409 on another route': {
    step: { route: '/api/teams/join', pathAndQuery: '/api/teams/join' },
  },
  'clean mode_a 409 with a different method': { step: { method: 'PUT' } },
  'clean mode_a 409 before the terminal probe': { extra: { timestampMs: 1400 } },
  'clean mode_a 409 on another origin': { extra: { origin: 'https://other.mbfx.example.test' } },
  'clean mode_a 409 by another principal': { step: { actor: OTHER } },
}
for (const [name, modeA] of Object.entries(REJECTS)) {
  test(`@kernel BH54 Mode B rejects a Mode-A failure that is not bound to the terminal: ${name}`, () => {
    const r = run(modeA)
    assert.equal(r.confirmed, false, `${name}: ${r.reason}`)
    assert.equal(r.failedStage, 'replay_mode', `${name}: ${r.reason}`)
  })
}

test('@kernel BH54 a persona-less capability-derived terminal binds its Mode-A replay by the consumed capability', () => {
  // The full confirming positive for this shape is the v8-seam3 Mode-B fixture; here only the replay_mode gate is pinned.
  const same = run({ extra: { actorPersona: null, consumedCapabilities: [CAP] } }, true)
  assert.notEqual(same.failedStage, 'replay_mode', same.reason)
  for (const extra of [
    { actorPersona: null, consumedCapabilities: ['cap:hop_1:other_code'] },
    { actorPersona: null },
    {},
  ]) {
    const r = run({ extra }, true)
    assert.equal(r.confirmed, false, `${JSON.stringify(extra)}: ${r.reason}`)
    assert.equal(r.failedStage, 'replay_mode', `${JSON.stringify(extra)}: ${r.reason}`)
  }
})
