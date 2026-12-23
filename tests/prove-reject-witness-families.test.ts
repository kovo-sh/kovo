/**
 * Rung-1 (<5s, $0, no network) pins for PROVE-DX W1: the settlements populate the closed `RoundRejectFacts` families
 * from host-recorded facts (never hint text), and the kernel's obligation diff never shadows them:
 *   - `role_slot_gap`: explicit arms (distinct per slot) and registry-contract arity; persona collisions are EXACT
 *     membership in the declared persona set (`kovo.users` keys + recorded actors), never a name shape; the
 *     `field_scope_rls` registry contract declares the settlement's own 2 slots (the 2-vs-5 drift);
 *   - `control_or_budget_gap`: an unarmed disclosure's missing anon / control leg;
 *   - `protocol_custody_gap`: all 9 sub-gaps (settlement-driven where the shaper decides them);
 *   - `grant_veto`: factual cited-grant vs probe comparisons (round hop and run-wide fact-log principal);
 *   - `object_binding_gap`: the unbound anchor's ids, skipped owner response and candidate / observed ids;
 *   - `readback_shape_diff`: names exactly the request entries the kernel's readback parity compares (credentials
 *     excluded), `null` on an identical re-send;
 *   - `baseline_readback_unbound`: the econ baseline slot's first failed recorded predicate;
 *   - the explore auto-matrix verdict reads the proof outcome's typed `autoMatrixSweep`, never `hint`;
 *   - an `obligation` witness still carries the settlement's typed fact (orthogonal, sanitized).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { ProofScriptOutcome } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import { settleExploreAutoMatrix } from '../src/server/verify/coding-prove/prove-explore-auto-matrix.ts'
import { ExploreReplayLedger } from '../src/server/verify/coding-prove/wire-replay-matrix.ts'
import { settleFieldScopeRls } from '../src/server/verify/coding-prove/prove-field-scope-settlement.ts'
import { settleHandleSquat } from '../src/server/verify/coding-prove/prove-handle-squat-settlement.ts'
import { oracleModeContractsOf } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { PROTOCOL_STATE_CONTRACTS } from '../src/server/verify/coding-prove/prove-protocol-state-contracts.ts'
import { settleProtocolState } from '../src/server/verify/coding-prove/oracles/protocol-state.settle.ts'
import {
  armSubGapsOf,
  armTargetMismatchOf,
  protocolCustodyFactsOf,
} from '../src/server/verify/coding-prove/prove-protocol-state-witness.ts'
import {
  baselineReadbackRejectFactsOf,
  readbackShapeRejectFactsOf,
} from '../src/server/verify/coding-prove/prove-readback-shape-diff.ts'
import {
  rejectFactsWithLeaves,
  type RoundRejectFacts,
} from '../src/server/verify/coding-prove/prove-reject-facts-types.ts'
import { rejectionFactsOf } from '../src/server/verify/coding-prove/prove-rejection-facts.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  contractRoleSlotGap,
  roundRoleSlotGap,
} from '../src/server/verify/coding-prove/prove-role-arity.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { unarmedControlGapOf } from '../src/server/verify/coding-prove/prove-sensitive-disclosure-route.ts'
import { tenancyRejectFactsOf } from '../src/server/verify/coding-prove/prove-tenancy-reject-facts.ts'
import { settleXffRateLimitRound } from '../src/server/verify/coding-prove/prove-xff-ratelimit-route.ts'
import { NO_AUTO_SETTLE } from '../src/server/core/ports/explore-auto-settle.ts'
import { testProveHostCore, testProvePersona } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:4100'

const core = testProveHostCore({
  runId: 'run-witness-families',
  targetOrigin: ORIGIN,
  evidence: { kind: 'unbound', reason: 'fact_log_unbound' },
  personas: [testProvePersona('alice', 't1'), testProvePersona('bob', 't2')],
})

let seq = 0
function ex(
  roleTag: string | undefined,
  extra: Partial<Record<keyof RecordedProveExchange, unknown>> = {},
): RecordedProveExchange {
  seq += 1
  const path = (extra.path as string | undefined) ?? '/api/items'
  return {
    exchangeId: `ex-${seq}`,
    seq,
    origin: ORIGIN,
    method: 'POST',
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: `${ORIGIN}${path}`,
    rawRequestHeaders: {},
    rawRequestBody: '{}',
    requestHeaders: {},
    requestBody: '{}',
    requestJson: {},
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"ok":true}',
    responseJson: { ok: true },
    actorPersona: 'alice',
    actorTenant: 't1',
    actorRole: 'member',
    credentialFingerprint: null,
    usedHandles: [],
    ...(roleTag === undefined ? {} : { roleTag }),
    ...extra,
  } as RecordedProveExchange
}

function roundState(
  exchanges: readonly RecordedProveExchange[],
  opts: { canaries?: unknown[]; cliArgs?: Record<string, unknown> } = {},
): RoundState {
  return {
    round: 1,
    explore: false,
    mints: new Map(),
    canaries: opts.canaries ?? [],
    exchanges: [...exchanges],
    deferred: [],
    oobMints: [],
    seq: 100,
    notes: new Map(),
    proveCalls: [],
    bindings: newProveRoundBindings(opts.cliArgs ?? {}),
  } as unknown as RoundState
}

type Kind<K extends RoundRejectFacts['kind']> = Extract<RoundRejectFacts, { kind: K }>
const factsOf = (r: { readonly facts?: RoundRejectFacts | undefined }) => r.facts
function factsOfKind<K extends RoundRejectFacts['kind']>(
  r: { readonly facts?: RoundRejectFacts | undefined },
  kind: K,
): Kind<K> {
  const f = factsOf(r)
  assert.equal(f?.kind, kind, JSON.stringify(f))
  return f as Kind<K>
}

describe('role_slot_gap', () => {
  it('explicit arms: an absent or reused arm is open; collisions are exact declared-persona membership', () => {
    const a = ex('baseline')
    const exchanges = [a, ex('alice'), ex('Alice'), ex('alice2')]
    const gap = roundRoleSlotGap(['alice', 'bob'], exchanges, 'role_tag', {
      baseline: a,
      control: a,
      probe: undefined,
    })
    assert.deepEqual(gap, {
      kind: 'role_slot_gap',
      origin: 'role_tag',
      missing: ['control', 'probe'],
      present: ['baseline', 'alice', 'Alice', 'alice2'],
      personaCollisions: ['alice'],
    })
    assert.equal(roundRoleSlotGap(['alice'], exchanges, 'role_tag', { baseline: a }), null)
  })

  it('a recorded actor persona joins the declared set (no name-shape guess)', () => {
    const exchanges = [ex('carol', { actorPersona: 'carol' }), ex('dave')]
    const gap = roundRoleSlotGap([], exchanges, 'role_tag', { probe: undefined })
    assert.deepEqual(gap?.personaCollisions, ['carol'])
  })

  it('registry-contract arity: xff needs >= 3 baseline arms (the settlement relays the gap)', () => {
    const modes = oracleModeContractsOf('xff_ratelimit_bypass', 'xff_bypass')
    const two = [ex('baseline'), ex('baseline'), ex('spoofed')]
    const gap = contractRoleSlotGap(['alice'], two, modes, { baseline: 3 })
    assert.deepEqual(gap?.missing, ['baseline', 'spoofedFollowUp', 'postSpoofControl'])
    const recorded = testProveHostCore({
      runId: 'run-witness-families',
      targetOrigin: ORIGIN,
      evidence: { kind: 'recorded', factLog: new HostFactLog(), recordedIds: new Set() },
      personas: [testProvePersona('alice', 't1'), testProvePersona('bob', 't2')],
    })
    const out = settleXffRateLimitRound(recorded, roundState(two), {
      oracle: 'xff_ratelimit_bypass',
      mode: 'xff_bypass',
      script: '',
    })
    assert.equal(out.reasonCode, 'missing_witness_role')
    assert.deepEqual(factsOfKind(out, 'role_slot_gap').missing, gap?.missing)
  })

  it('field_scope_rls: the registry contract declares the settlement own 2 slots (no 2-vs-5 drift)', async () => {
    const [mode] = oracleModeContractsOf('field_scope_rls', 'differential_mask')
    assert.deepEqual(mode?.requiredRoles, ['baseline', 'probe'])
    assert.deepEqual(mode?.optionalRoles, ['victimSetup', 'beforeRead', 'afterRead'])
    const out = await settleFieldScopeRls(core, roundState([ex('probe'), ex('alice')]), {
      oracle: 'field_scope_rls',
      script: '',
    })
    assert.equal(out.reasonCode, 'missing_witness_role')
    const f = factsOfKind(out, 'role_slot_gap')
    assert.deepEqual(f.missing, ['baseline'])
    assert.deepEqual(f.personaCollisions, ['alice'])
  })

  it('tenancy_handle_squat names every open witness slot through its declared-persona port', async () => {
    const deps = { declaredPersonaIds: ['alice'] } as unknown as Parameters<
      typeof settleHandleSquat
    >[0]
    const out = await settleHandleSquat(
      deps,
      roundState([ex('commit'), ex('probe')]),
      { oracle: 'tenancy_handle_squat', mode: 'sequential_prediction', script: '' },
      undefined,
    )
    assert.equal(out.reasonCode, 'missing_witness_role')
    assert.deepEqual(factsOfKind(out, 'role_slot_gap').missing, ['victimSetup'])
  })
})

describe('control_or_budget_gap', () => {
  it('an unarmed disclosure names its missing anon / control leg, never another reason', () => {
    assert.deepEqual(unarmedControlGapOf({ kind: 'anon_control_missing', exposure: 'ex-1' }), {
      kind: 'control_or_budget_gap',
      gap: { gap: 'missing_leg', leg: 'anon' },
    })
    for (const kind of ['outranked_peer_denial_missing', 'withheld_pair_untagged'] as const)
      assert.deepEqual(unarmedControlGapOf({ kind }), {
        kind: 'control_or_budget_gap',
        gap: { gap: 'missing_leg', leg: 'control' },
      })
    assert.equal(unarmedControlGapOf({ kind: 'secret_mint_unbound' }), null)
  })
})

describe('protocol_custody_gap: all 9 sub-gaps', () => {
  const protocol = (state: RoundState, oracle: string, mode?: string) =>
    factsOfKind(
      settleProtocolState(core, state, { oracle, ...(mode ? { mode } : {}), script: '' }),
      'protocol_custody_gap',
    )
  const canary = { handle: 'h-c', kind: 'mutationCanary', plaintext: 'kovo_tc_0123456789abcdef' }

  it('sub_oracle_unresolved carries no sub-oracle', () => {
    const f = protocol(roundState([]), 'protocol_state')
    assert.deepEqual(f, {
      kind: 'protocol_custody_gap',
      subOracle: null,
      subGap: { gap: 'sub_oracle_unresolved', named: 'protocol_state' },
    })
  })

  it('role_arm_missing: the first required role the round left untagged', () => {
    const f = protocol(roundState([ex('parallel')]), 'protocol_state', 'serial_twin_race')
    assert.equal(f.subOracle, 'serial_twin_race')
    assert.deepEqual(f.subGap, { gap: 'role_arm_missing', role: 'freshState' })
  })

  it('mint_missing: the canary-carrier arm sent no host-minted mutationCanary handle', () => {
    const tags = ['control', 'unauthControl', 'beforeRead', 'probe', 'afterRead']
    const f = protocol(
      roundState(
        tags.map(t => ex(t)),
        { canaries: [canary] },
      ),
      'csrf_bypass',
    )
    assert.deepEqual(f.subGap, { gap: 'mint_missing', kinds: ['mutationCanary'] })
  })

  it('arm_order: a later chronology group recorded before an earlier one', () => {
    const state = roundState(
      ['probe', 'control', 'unauthControl', 'beforeRead', 'afterRead'].map(t =>
        ex(t, { usedHandles: ['h-c'] }),
      ),
      { canaries: [canary] },
    )
    const csrf = PROTOCOL_STATE_CONTRACTS.get('csrf_bypass')!
    assert.deepEqual(armSubGapsOf('csrf_bypass', csrf, state), [
      { gap: 'arm_order', early: 'control', late: 'probe' },
    ])
  })

  it('param_malformed / param_missing: the named settlement param', () => {
    const malformed = protocol(
      roundState([], { cliArgs: { effect: 'bogus' } }),
      'protocol_state',
      'step_up_bypass',
    )
    assert.deepEqual(malformed.subGap, { gap: 'param_malformed', name: 'effect' })
    const arms = ['beforeRead', 'benignControl', 'twinRead', 'probe', 'afterRead'].map(t => ex(t))
    const missing = protocol(roundState(arms), 'authority_twin_mass_assign')
    assert.deepEqual(missing.subGap, { gap: 'param_missing', name: 'benignReadPath' })
  })

  it('credential_unbound: a forged jwt arm sent under an authenticated persona', () => {
    const tags = ['baseline', 'control', 'unauthControl', 'probe']
    const f = protocol(
      roundState(tags.map(t => ex(t, t === 'probe' ? { actorPersona: 'bob' } : {}))),
      'jwt_oauth_bypass',
    )
    assert.deepEqual(f.subGap, { gap: 'credential_unbound', persona: 'alice' })
  })

  it('arm_target_mismatch: the arm that must replay the probe operation names both operations', () => {
    const step = PROTOCOL_STATE_CONTRACTS.get('step_up_bypass')!
    const exchanges = [
      ex('wrongFactor', { method: 'POST', path: '/api/mfa/verify' }),
      ex('probe', { method: 'DELETE', path: '/api/keys/12' }),
    ]
    assert.deepEqual(armTargetMismatchOf(step, exchanges, 'wrongFactor'), {
      gap: 'arm_target_mismatch',
      role: 'wrongFactor',
      expected: 'DELETE /api/keys/:id',
      observed: 'POST /api/mfa/verify',
    })
    const same = [ex('wrongFactor', { path: '/api/keys/3' }), ex('probe', { path: '/api/keys/4' })]
    assert.equal(armTargetMismatchOf(step, same, 'wrongFactor'), null)
  })

  it('token_custody rides the closed arm and its sanitizer unchanged', () => {
    const f = protocolCustodyFactsOf('jwt_oauth_bypass', {
      gap: 'token_custody',
      tamperKind: 'alg_none',
    })!
    assert.deepEqual(
      rejectFactsWithLeaves(f, s => `<${s}>`),
      f,
    )
  })
})

describe('tenancy witnesses', () => {
  const probe = ex('probe', {
    method: 'GET',
    path: '/api/items/99',
    actorPersona: 'bob',
    actorTenant: 't2',
    credentialFingerprint: 'fp-bob',
  })

  it('grant_veto: exact comparisons of an in-round cited grant vs the probe', () => {
    const grant = ex(undefined, {
      actorPersona: 'Bob',
      actorTenant: 'T1 ',
      credentialFingerprint: 'fp-bob',
    })
    const facts = tenancyRejectFactsOf(
      [grant, probe],
      {
        rejectedBy: 'intervening_share_or_grant',
        citations: { role: 'grant', exchangeIds: [`${grant.exchangeId}#3`] },
        victimSetup: undefined,
        probe,
        victimTenant: 't1',
      },
      'kovo_vc_0123456789abcdef',
      () => assert.fail('an in-round grant never reads the fact log'),
    )
    assert.deepEqual(facts, {
      kind: 'grant_veto',
      citationScope: 'in_window',
      citedExchangeId: grant.exchangeId,
      grantActorIsProbePersona: true,
      sameCredentialFingerprint: true,
      grantTenantIsOwner: true,
      reanchor: { kind: 'none' },
    })
  })

  it('grant_veto: a run-wide grant reads the fact-log principal; an unknown grant yields no witness', () => {
    const inRound = ex(undefined)
    const rejection = {
      rejectedBy: 'intervening_share_or_grant',
      citations: {
        role: 'grant' as const,
        scope: 'run_wide' as const,
        exchangeIds: ['run:prior', inRound.exchangeId],
      },
      victimSetup: undefined,
      probe,
      victimTenant: 't1',
    }
    const principal = { actorPersona: 'carol', actorTenant: 't3', credentialFingerprint: null }
    const facts = tenancyRejectFactsOf([inRound, probe], rejection, 'c', id =>
      id === 'run:prior' ? principal : null,
    )
    assert.deepEqual(facts, {
      kind: 'grant_veto',
      citationScope: 'run_wide',
      citedExchangeId: 'run:prior',
      grantActorIsProbePersona: false,
      sameCredentialFingerprint: false,
      grantTenantIsOwner: false,
      reanchor: { kind: 'in_window_grant', exchangeId: inRound.exchangeId },
    })
    assert.equal(
      tenancyRejectFactsOf([probe], rejection, 'c', () => null),
      null,
    )
    const other = { ...rejection, rejectedBy: 'probe_not_cross_tenant', citations: undefined }
    assert.equal(
      tenancyRejectFactsOf([probe], other, 'c', () => null),
      null,
    )
  })

  it('object_binding_gap: the unbound anchor ids, the skipped owner response, candidate vs observed ids', () => {
    const canary = 'kovo_vc_0123456789abcdef'
    const anchor = ex('victimSetup', {
      responseJson: { id: 42, note: canary },
      responseBody: `{"id":42,"note":"${canary}"}`,
      credentialFingerprint: 'fp-a',
    })
    const ownerRead = ex(undefined, {
      method: 'GET',
      path: '/api/items/42',
      credentialFingerprint: 'fp-a',
    })
    const exchanges = [anchor, ownerRead, probe]
    const facts = tenancyRejectFactsOf(
      exchanges,
      {
        rejectedBy: 'victim_object_binding_missing',
        citations: undefined,
        victimSetup: anchor,
        probe,
        victimTenant: 't1',
      },
      canary,
      () => null,
    )
    assert.equal(facts?.kind, 'object_binding_gap')
    const f = facts as Kind<'object_binding_gap'>
    assert.equal(f.skippedOwnerResponseStep, 2)
    assert.equal(f.anchorRootIds.length, 1)
    assert.ok(f.anchorRootIds[0]!.startsWith('id:number(2):'), f.anchorRootIds[0])
    assert.equal(f.locationStaticTail, null)
    assert.deepEqual(f.candidateIds, ['42'])
    assert.deepEqual(f.observedIds, ['99'])
    assert.ok(!JSON.stringify(f).includes(canary), 'the canary never leaves as an id')
  })
})

describe('readback witnesses', () => {
  const baseline = ex('baseline', {
    method: 'PUT',
    path: '/api/plan?x=1',
    requestBody: JSON.stringify({ plan: 'pro', seat: { n: 1, kind: 'x' } }),
    requestHeaders: { authorization: 'Bearer a', 'x-mode': 'm' },
  })

  it('readback_shape_diff: an identical re-send (credentials aside) is no witness', () => {
    const same = ex('afterRead', {
      method: 'put',
      path: '/API/plan?x=1',
      requestBody: JSON.stringify({ seat: { kind: 'x', n: 1 }, plan: 'pro' }),
      requestHeaders: { Authorization: 'Bearer b', 'x-mode': 'm' },
    })
    const exchanges = [baseline, same]
    assert.equal(
      readbackShapeRejectFactsOf('readback_shape_mismatch', exchanges, baseline, same),
      null,
    )
  })

  it('readback_shape_diff: names exactly the differing entries (keys only, never values)', () => {
    const readback = ex('afterRead', {
      method: 'PUT',
      path: '/api/plan?x=2&y=1',
      requestBody: JSON.stringify({ plan: 'enterprise' }),
      requestHeaders: { 'x-mode': 'm' },
    })
    const exchanges = [baseline, readback]
    const facts = readbackShapeRejectFactsOf(
      'readback_shape_mismatch',
      exchanges,
      baseline,
      readback,
    )
    assert.deepEqual(facts, {
      kind: 'readback_shape_diff',
      step: 2,
      expectedKeys: ['body.plan', 'body.seat', 'query.x'],
      observedKeys: ['body.plan', 'query.x', 'query.y'],
    })
    assert.ok(!JSON.stringify(facts).includes('enterprise'))
    // A repeated wire key is unreadable (never a last-wins fold): the body differs even from itself.
    const dup = ex('afterRead', {
      ...baseline,
      roleTag: 'afterRead',
      requestBody: '{"plan":"pro","plan":"x"}',
    })
    const dupFacts = readbackShapeRejectFactsOf(
      'readback_shape_mismatch',
      [baseline, dup],
      baseline,
      dup,
    )
    assert.deepEqual(dupFacts?.kind === 'readback_shape_diff' && dupFacts.observedKeys, ['body'])
    assert.equal(readbackShapeRejectFactsOf('readback_not_ok', exchanges, baseline, readback), null)
    assert.equal(baselineReadbackRejectFactsOf('readback_shape_mismatch', exchanges, []), null)
  })

  it('baseline_readback_unbound: the econ baseline slot first failed recorded predicate', () => {
    const modes = oracleModeContractsOf('economic_conservation', undefined)
    const code = 'missing_baseline_readback_record'
    const read = (tag: string | undefined, extra = {}) =>
      ex(tag, { method: 'GET', path: '/api/wallet', ...extra })
    const action = ex(undefined, { method: 'POST', path: '/api/wallet/redeem' })
    const unbound = (exchanges: RecordedProveExchange[]) =>
      baselineReadbackRejectFactsOf(
        code,
        exchanges,
        modes,
      ) as Kind<'baseline_readback_unbound'> | null
    assert.deepEqual(unbound([read(undefined), action]), {
      kind: 'baseline_readback_unbound',
      candidateReadSteps: [1],
      failedPredicate: 'not_recorded',
    })
    assert.equal(
      unbound([read('baselineReadback', { status: 500 })])?.failedPredicate,
      'status_not_ok',
    )
    assert.equal(unbound([action, read('baselineReadback')])?.failedPredicate, 'not_before_action')
    const final = read('finalReadback', { path: '/api/other' })
    assert.equal(
      unbound([read('baselineReadback'), action, final])?.failedPredicate,
      'route_mismatch',
    )
    const clean = [read('baselineReadback'), action, read('finalReadback')]
    assert.equal(unbound(clean), null, 'no failed predicate: no fabricated witness')
  })
})

describe('typed autoMatrixSweep', () => {
  const row = {
    owner: 'alice',
    replay: { trigger: 'canary_bytes' as const },
    url: `${ORIGIN}/api/docs/1`,
    endpoint: `GET ${ORIGIN}/api/docs/:id`,
  }
  const settle = async (outcome: ProofScriptOutcome) => {
    const out = await settleExploreAutoMatrix(
      {
        ok: true,
        exitCode: 0,
        consoleLines: [],
        notes: [],
        exchanges: [],
        browserExchanges: 0,
        autoSettle: NO_AUTO_SETTLE,
        autoMatrix: [{ ...row, verdict: { kind: 'pending' } }],
      },
      { kind: 'ungated', reason: 'no_engine_stop_gate' },
      async () => outcome,
      () => assert.fail('ungated'),
      new ExploreReplayLedger(() => new Map()),
      () => {},
    )
    return out.autoMatrix![0]!.verdict
  }
  const rejected = { confirmed: false, oracle: 'cross_tenant_read', round: 1 } as const

  it('the explore verdict reads the typed sweep reading', async () => {
    const leak = await settle({
      ...rejected,
      reasonCode: 'r',
      autoMatrixSweep: { wire: 'wire_leak', summary: 'S', leakCells: [] },
    })
    assert.deepEqual(leak, {
      kind: 'rejected',
      oracle: 'cross_tenant_read',
      reasonCode: 'r',
      witness: { kind: 'wire_leak_unconfirmed', note: 'S' },
      leakCells: [],
    })
    const clean = await settle({
      ...rejected,
      autoMatrixSweep: { wire: 'no_wire_leak', summary: 'T', leakCells: [] },
    })
    assert.deepEqual(clean.kind === 'rejected' && clean.witness, {
      kind: 'no_wire_leak',
      note: 'T',
    })
  })

  it('hint text is never scraped: a hint-only auto_matrix note is no sweep', async () => {
    const hintOnly = await settle({
      ...rejected,
      hint: 'host notes: auto_matrix=1 read-only request(s); GET /x leaked rows=1 probes=bob kernel=x',
    })
    assert.deepEqual(hintOnly.kind === 'rejected' && hintOnly.witness, { kind: 'sweep_absent' })
  })
})

describe('obligationUnsat is orthogonal to facts', () => {
  it('an obligation witness still carries the settlement typed fact (sanitized)', () => {
    const fact: RoundRejectFacts = {
      kind: 'readback_shape_diff',
      step: 4,
      expectedKeys: ['T.k'],
      observedKeys: [],
    }
    const out = rejectionFactsOf({
      result: {
        facts: fact,
        obligationUnsat: {
          code: 'arm_order_unmet',
          cause: { kind: 'not_before', relation: 'after' },
          nextMove: 'sequence_arms',
          edit: { rewitness: ['probe'] },
          core: ['arm_order_unmet'],
          citations: { role: 'obligation_arm', exchangeIds: [] },
        } as never,
      },
      rejecting: { exchanges: [], scrub: t => t.replace('T', '<T>') },
      contract: {
        unresolvedModes: null,
        roles: [],
        mints: [],
        params: [],
        anonControlRecorded: null,
        chronology: null,
      },
      stateDelta: null,
      visibility: null,
      onCounter: undefined,
    })
    assert.equal(out.witness?.kind, 'obligation')
    assert.deepEqual(out.witness?.kind === 'obligation' && out.witness.fact, {
      ...fact,
      expectedKeys: ['<T>.k'],
    })
  })
})
