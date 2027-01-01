/**
 * Rung-1 (<5s, $0, no network): what a prover is told of its own earlier chain write and of an accepted seed.
 *
 *   TP     the actor's own earlier write is the only suspected grant: the hint keeps the setup and still names the review;
 *   CLEAN  a grant to the actor, alone or beside that write, still reports pollution;
 *   plus   an accepted seed the host could not anchor is worded apart from a seed that was never minted, and a declared chain
 *          with no carried value is still refused before the kernel.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  formatSameActorChainHint,
  liveIntakeHintOf,
  liveIntakeOf,
  namesReviewStanding,
} from '../src/server/verify/coding-prove/projector/authz-core-lane.ts'
import { settleChainReceipt } from '../src/server/verify/coding-prove/prove-chain-settlement.ts'
import {
  chainScalarOf,
  hopIdOf,
  MAX_CHAIN_HOPS,
  swapHandles,
} from '../src/server/verify/coding-prove/prove-chain-types.ts'
import { declareRoundChain } from '../src/server/verify/coding-prove/prove-chain-ledger.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import {
  missingOwnerCanaryDiagnostic,
  READ_ONLY_SEEDED_PIVOT,
} from '../src/server/verify/coding-prove/prove-missing-owner-diagnostic.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  NO_RUN_AUTHORITY,
  statePollutionOf,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { rankedAbove } from './helpers/wire-dominance.ts'

const [ACTOR, ADMIN, PEER] = ['manager_b', 'admin_a', 'manager_c'] as const
const JSON_TYPE = { 'content-type': 'application/json' }
const RESET = 'POST /users/4/reset-password'

const fact = (
  exchangeId: string,
  at: number,
  who: string,
  target: string,
  body: unknown,
  over: Partial<KisFact> = {},
): KisFact => {
  const [method = '', path = ''] = target.split(' ')
  return {
    ...{ exchangeId, seq: at, origin: 'http://app-a.test', method, path, status: 200 },
    ...{ sentOrder: at * 10, doneOrder: at * 10 + 1, stateUniverse: { kind: 'canonical' } },
    ...{ actorPersona: who, actorTenant: 'team-a', actorRole: 'manager' },
    ...{ requestHeaders: JSON_TYPE, responseHeaders: JSON_TYPE, responseBody: '{"ok":true}' },
    requestBody: JSON.stringify(body),
    ...over,
  }
}

/** The actor resets a password a peer is refused, after the exchanges `before`. */
function round(before: readonly KisFact[]): KernelInputSnapshotV1 {
  const code = 'missing_role_restriction_premise'
  const probe = fact('p', 90, ACTOR, RESET, { notify: 'no' })
  const peer = fact('peer', 91, PEER, RESET, { notify: 'no' }, { status: 403 })
  const ranks = rankedAbove(peer, probe).map((f): KisFact => ({
    ...f,
    stateUniverse: { kind: 'canonical' },
  }))
  return {
    ...{ schemaVersion: 1, oracle: 'intra_tenant_rbac', opId: null, outcome: 'rejected' },
    ...{ reasonCode: code, failedStage: null, personas: [], canaries: [], policyPremise: null },
    facts: [...before, probe, peer, ...ranks],
    claims: {
      ...{ probe: 'p', anonControls: [], controls: [], priorRunGrants: [] },
      transcript: [...before.map(f => f.exchangeId), 'p', 'peer'],
    },
    runGrantCustody: { personaIdentities: [] },
    verdict: { confirmed: false, reasonCode: code, rejectedBy: code, reason: code },
  } as unknown as KernelInputSnapshotV1
}

const strip = fact('g', 10, ACTOR, 'POST /users/4/permission-edit', { level: 0 })
const grant = fact('g2', 11, ADMIN, 'POST /roles/grant', { member: ACTOR })
const intakeOf = (s: KernelInputSnapshotV1) => liveIntakeOf(() => s, 'run')
const DISCARD = /isolate setup and probe in a fresh round|NOT sealed|state change came from/

describe("the actor's own earlier chain write", () => {
  test('TP: it is told as shown to the reviewer, and the hint keeps the review standing', () => {
    const s = round([strip])
    const intake = intakeOf(s)
    assert.ok(intake.kind === 'chain_write_shown', JSON.stringify(intake))
    assert.deepEqual(intake.grantExchangeIds, ['g'])
    const hint = liveIntakeHintOf(intake)
    assert.ok(hint.startsWith(formatSameActorChainHint('g')), hint)
    assert.doesNotMatch(hint, DISCARD)
    // What the review reads off the round without that write is what the rest of the hint says.
    const without = intakeOf(round([]))
    assert.equal(intake.wire.kind, without.kind)
    assert.ok(hint.endsWith(liveIntakeHintOf(without)), hint)
    // The evaluator itself is not relaxed: read on its own, the capsule is as polluted as ever.
    assert.ok(statePollutionOf(s, NO_RUN_AUTHORITY))
  })

  test('the bare sentence keeps the words `prove-host-gap.ts` reads the standing by', () => {
    assert.equal(namesReviewStanding(formatSameActorChainHint('g')), true)
  })

  for (const [name, before] of [
    ['a grant to the actor beside it', [strip, grant]],
    ['a grant to the actor alone', [grant]],
  ] as const)
    test(`CLEAN: ${name} still reports pollution`, () => {
      const intake = intakeOf(round(before))
      assert.ok(intake.kind === 'refused', JSON.stringify(intake))
      assert.equal(intake.reason, 'intervening_state_pollution')
      const hint = liveIntakeHintOf(intake)
      assert.match(hint, DISCARD)
      assert.doesNotMatch(hint, /prober's own chain/)
    })
})

describe('missing_host_victim_canary tells an unanchored seed from a missing one', () => {
  const seed = [{ handle: 'h1', kind: 'victimCanary', plaintext: 'kovo_tc_1' }] as const
  const setup = (status: number): RecordedProveExchange =>
    ({
      ...{ exchangeId: 's', seq: 1, origin: 'http://o', method: 'POST', path: '/api/notes' },
      ...{ pathAndQuery: '/api/notes', query: {}, rawRequestUrl: '/api/notes', status },
      ...{ rawRequestHeaders: {}, requestHeaders: {}, responseHeaders: {}, responseBody: '' },
      ...{ actorPersona: 'org_a', actorTenant: 'tenant-a', actorRole: null },
      ...{ credentialFingerprint: 'fa', usedHandles: ['h1'], roleTag: 'victimSetup' },
    }) as unknown as RecordedProveExchange

  test('an accepted seed names its step and the readback; a 202 says the write was only queued', () => {
    for (const status of [201, 202]) {
      const out = missingOwnerCanaryDiagnostic(seed, [setup(status)])
      assert.equal(out.reasonCode, 'missing_host_victim_canary')
      assert.ok(out.hint.includes(`accepted the owner's canary at #1 [victimSetup] HTTP ${status}`))
      assert.match(out.hint, /have the same owner read the created object back/)
      assert.ok(!out.hint.includes(READ_ONLY_SEEDED_PIVOT), out.hint)
      assert.equal(out.hint.includes('A 202 only queues the write'), status === 202)
    }
  })

  test('no seed keeps the read-only advice; a rejected seed keeps its own code', () => {
    const none = missingOwnerCanaryDiagnostic([], [setup(201)])
    assert.equal(none.reasonCode, 'missing_host_victim_canary')
    assert.ok(none.hint.includes(READ_ONLY_SEEDED_PIVOT), none.hint)
    assert.doesNotMatch(none.hint, /could not anchor/)
    assert.equal(
      missingOwnerCanaryDiagnostic(seed, [setup(422)]).reasonCode,
      'setup_rejected_non2xx',
    )
  })
})

describe('shared chain helpers', () => {
  test('hop ids, scalars and the handle swap read the same everywhere', () => {
    assert.equal(MAX_CHAIN_HOPS, 8)
    assert.equal(hopIdOf(0), 'hop0')
    assert.deepEqual(['a', 7, Number.NaN, null, {}].map(chainScalarOf), ['a', '7', '', '', ''])
    const swaps = new Map([['x1', 'y1']])
    assert.equal(swapHandles('/a/x1?b=x1', swaps), '/a/y1?b=y1')
  })

  test('settlement: an undeclared chain is the single-hop result; a declared empty one is refused', () => {
    const counted: string[] = []
    const log = new HostFactLog({ runId: 'r', signingKey: 'k' })
    const recording = bindRecordedEvidence(log, () => assert.fail('no request is sent'))
    const core = buildProveHostCore({
      ...proveHostTestPorts(recording.evidence),
      ...{ runId: 'r', targetOrigin: 'http://127.0.0.1:4317', personas: [] },
      onCounter: name => counted.push(name),
      send: recording.send,
    })
    const input = { args: {} }
    const sets = [new Set<never>(), new Map<never, never>()] as const
    const { state } = openRoundSandbox(core, 1, 1, input, ...sets, [], PROOF_ROUND_IO, null)
    const single = { confirmed: false, reasonCode: 'x' } as const
    assert.equal(settleChainReceipt(core, state, single, 'bfla'), single)
    assert.deepEqual(counted, [])
    declareRoundChain(state, [], () => {})
    const empty = settleChainReceipt(core, state, single, 'bfla')
    assert.equal(empty.confirmed, false)
    assert.match(empty.hint ?? '', /chain_edges_empty/)
    assert.deepEqual(counted, ['coding_prove.chain_receipt_refused.chain_edges_empty'])
  })
})
