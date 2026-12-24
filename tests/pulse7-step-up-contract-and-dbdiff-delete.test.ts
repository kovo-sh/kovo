/**
 * PULSE7-P0 Stream 2 (`<5s`, `$0`, zero LLM):
 *   1. `step_up_bypass` arm contract has one source (`oracle-spec-authz-rows.ts`), and a `session_elevation` round
 *      missing an arm / `params.identityPath` / the `kovo.jar()` transition gets a typed diagnostic naming each exact
 *      missing piece. A bound in-session arm with no sealed fact-log row is named, never collapsed. Nothing is
 *      ever a kernel request.
 *   2. A bracketed `DELETE` or write round whose script minted a `mutationCanary` the probe never carried still reaches
 *      the DB row-diff plane (`dbRowDiff()`); an unbracketed one names its missing causal arm, and a probe that carried
 *      the mint keeps the legacy exit. No branch confirms on its own (0 FP: the kernel's db_row_diff controls are untouched).
 *   3. `deleteSeedPairLine` never demands a mutationCanary for a bodiless DELETE.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { createKernel } from '../src/server/kernel/index.ts'
import {
  STEP_UP_IN_SESSION_ARMS,
  STEP_UP_SESSION_ELEVATION_CONTRACT,
} from '../src/server/verify/coding-prove/oracle-spec-authz-rows.ts'
import { settleProtocolState } from '../src/server/verify/coding-prove/projector/builders/protocol-state.ts'
import { variant as stepUpVariant } from '../src/server/verify/coding-prove/oracles/protocol-state/step-up-contract.variant.ts'
import { settleCanarylessCausalWrite } from '../src/server/verify/coding-prove/prove-canaryless-write-settlement.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { recordHostOrder } from '../src/server/verify/coding-prove/prove-host-order.ts'
import { contractOf } from '../src/server/verify/coding-prove/prove-protocol-state-contracts.ts'
import { STEP_UP_ROLES } from '../src/server/verify/coding-prove/prove-protocol-step-up-settlement.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { missingOwnerCanaryDiagnostic } from '../src/server/verify/coding-prove/prove-missing-owner-diagnostic.ts'
import { type ProveCanaryMint } from '../src/server/verify/coding-prove/support/prove-exchange-custody-leaves.ts'
import {
  boundKernelSnapshotTestPort,
  sealedRoundEvidence,
  testProveHostCore,
  testProvePersona,
} from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:4317'

interface Step {
  readonly role?: string
  readonly who: string
  readonly method: string
  readonly path: string
  readonly status: number
  readonly response?: unknown
  readonly usedHandles?: readonly string[]
}

function recorded(steps: readonly Step[]): RecordedProveExchange[] {
  return steps.map((s, i) => {
    const headers: Record<string, string> = s.who === 'anonymous' ? {} : { cookie: `sid=${s.who}` }
    const body = JSON.stringify(s.response ?? {})
    return {
      exchangeId: `p7-ex-${i + 1}`,
      seq: i + 1,
      origin: ORIGIN,
      method: s.method,
      path: s.path,
      pathAndQuery: s.path,
      query: {},
      rawRequestUrl: `${ORIGIN}${s.path}`,
      rawRequestHeaders: headers,
      requestHeaders: headers,
      status: s.status,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: body,
      responseJson: s.response ?? {},
      actorPersona: s.who,
      actorTenant: null,
      actorRole: null,
      credentialFingerprint: s.who === 'anonymous' ? null : `fp-${s.who}`,
      usedHandles: s.usedHandles ?? [],
      ...(s.role === undefined ? {} : { roleTag: s.role }),
    } as unknown as RecordedProveExchange
  })
}

/** A recorded fact log holding a sealed row for every exchange except `unsealed`. */
const stepUpCore = (exchanges: readonly RecordedProveExchange[], unsealed = ''): ProveHostCore =>
  testProveHostCore({
    targetOrigin: ORIGIN,
    evidence: sealedRoundEvidence(exchanges, new Set([unsealed])),
    personas: [testProvePersona('alice', 't-a', null)],
  })

const stepUpState = (
  exchanges: readonly RecordedProveExchange[],
  params: Record<string, unknown>,
) =>
  ({
    ...newRoundExecLedgers(),
    round: 1,
    exchanges,
    canaries: [],
    explore: false,
    bindings: { cliArgs: params, params: new Map(), adopted: [] },
  }) as unknown as RoundState

/** The 7 login-stage arms (all anonymous: no `kovo.jar()` was opened, so the transition never seals). */
const ELEVATION: readonly Step[] = [
  { role: 'enrollmentWitness', who: 'alice', method: 'GET', path: '/profile', status: 200 },
  { role: 'wrongFactor', who: 'anonymous', method: 'POST', path: '/login', status: 401 },
  { role: 'wrongFactorReadback', who: 'anonymous', method: 'GET', path: '/profile', status: 401 },
  { role: 'unauthControl', who: 'anonymous', method: 'POST', path: '/login', status: 401 },
  { role: 'beforeRead', who: 'anonymous', method: 'GET', path: '/profile', status: 401 },
  { role: 'probe', who: 'anonymous', method: 'POST', path: '/login', status: 200 },
  { role: 'afterRead', who: 'anonymous', method: 'GET', path: '/profile', status: 200 },
]

function shapeElevation(steps: readonly Step[], params: Record<string, unknown>) {
  const exchanges = recorded(steps)
  const state = stepUpState(exchanges, {
    effect: 'session_elevation',
    statePath: '/active',
    ...params,
  })
  const out = stepUpVariant.shape(stepUpCore(exchanges), state)
  assert.ok(
    out !== null && 'gap' in out,
    `a named gap, never a kernel request: ${JSON.stringify(out)}`,
  )
  return { out, exchanges, state }
}

describe('PULSE7 step_up_bypass: single-source contract and exact missing-arm diagnostics', () => {
  it('the registry contract is the shaper contract (5 in-session arms; 7 session_elevation arms)', () => {
    assert.deepEqual(
      [...contractOf('step_up_bypass').requiredRoles].sort(),
      [...STEP_UP_IN_SESSION_ARMS].sort(),
    )
    for (const role of STEP_UP_SESSION_ELEVATION_CONTRACT.arms)
      assert.ok(STEP_UP_ROLES.includes(role), role)
  })

  it('missing wrongFactorReadback and identityPath: both named, typed role_arm_missing', () => {
    const { out } = shapeElevation(
      ELEVATION.filter(s => s.role !== 'wrongFactorReadback'),
      {},
    )
    assert.equal(out.reasonCode, 'missing_protocol_state_custody')
    assert.deepEqual(out.subGap, { gap: 'role_arm_missing', role: 'wrongFactorReadback' })
    assert.match(out.gap, /missing arm\(s\) wrongFactorReadback \(/)
    assert.match(out.gap, /params\.identityPath/)
    assert.match(out.gap, /beforeRead -> probe -> afterRead on one kovo\.jar\(\)/)
  })

  it('several missing arms are each named, in contract order', () => {
    const kept = new Set(['wrongFactor', 'unauthControl', 'beforeRead', 'probe', 'afterRead'])
    const { out } = shapeElevation(
      ELEVATION.filter(s => kept.has(s.role ?? '')),
      { identityPath: '/uid' },
    )
    assert.deepEqual(out.subGap, { gap: 'role_arm_missing', role: 'enrollmentWitness' })
    assert.match(out.gap, /missing arm\(s\) enrollmentWitness, wrongFactorReadback \(/)
    assert.doesNotMatch(
      out.gap,
      /params\.identityPath/,
      'a bound identityPath is never reported missing',
    )
  })

  it('all 7 arms but no kovo.jar() transition and no identityPath: names both, typed param_missing', () => {
    const { out } = shapeElevation(ELEVATION, {})
    assert.deepEqual(out.subGap, { gap: 'param_missing', name: 'identityPath' })
    assert.match(out.gap, /no_auth_jar_opened/)
    assert.match(out.gap, /kovo\.jar\(\)/)
    assert.match(out.gap, /needs params\.identityPath/)
  })

  it('all 7 arms + identityPath but no kovo.jar() transition: the jar seal alone is named', () => {
    const { out } = shapeElevation(ELEVATION, { identityPath: '/uid' })
    assert.equal(out.subGap, null)
    assert.match(out.gap, /no_auth_jar_opened/)
    assert.doesNotMatch(out.gap, /params\.identityPath/)
  })

  it('settleProtocolState relays the typed sub-gap end to end (never a kernel verdict)', () => {
    const exchanges = recorded(ELEVATION.filter(s => s.role !== 'wrongFactorReadback'))
    const state = stepUpState(exchanges, { effect: 'session_elevation', statePath: '/active' })
    const out = settleProtocolState(stepUpCore(exchanges), state, {
      oracle: 'step_up_bypass',
      script: '',
    } as never)
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'missing_protocol_state_custody')
    assert.match(out.hint ?? '', /missing arm\(s\) wrongFactorReadback/)
    assert.match(out.hint ?? '', /params\.identityPath/)
  })

  it('in-session: a bound arm with no sealed fact-log row is named by exchange, never a bare null', () => {
    const steps: readonly Step[] = [
      { role: 'wrongFactor', who: 'alice', method: 'POST', path: '/payouts', status: 403 },
      { role: 'unauthControl', who: 'anonymous', method: 'POST', path: '/payouts', status: 401 },
      { role: 'beforeRead', who: 'alice', method: 'GET', path: '/payouts', status: 200 },
      { role: 'probe', who: 'alice', method: 'POST', path: '/payouts', status: 200 },
      { role: 'afterRead', who: 'alice', method: 'GET', path: '/payouts', status: 200 },
    ]
    const exchanges = recorded(steps)
    const state = stepUpState(exchanges, { effect: 'resource_deletion', statePath: '/count' })
    const out = stepUpVariant.shape(stepUpCore(exchanges, 'p7-ex-3'), state)
    assert.ok(out !== null && 'gap' in out, JSON.stringify(out))
    assert.equal(out.reasonCode, 'missing_protocol_state_custody')
    assert.match(out.gap, /round exchange p7-ex-3 has no sealed host fact-log row/)
  })
})

// ---------------------------------------------------------------- 2. bracketed DELETE with an unused mutationCanary

const ITEM = '/api/records/5e0b7c21-d9a4-4b6e-8c3f-1a2b3c4d5e6f'
const DELETE_ROUND: readonly Step[] = [
  {
    role: 'victimSetup',
    who: 'owner',
    method: 'POST',
    path: '/api/records',
    status: 201,
    usedHandles: ['h-mut'],
  },
  { role: 'anon', who: 'anonymous', method: 'DELETE', path: ITEM, status: 401 },
  { role: 'probe', who: 'attacker', method: 'DELETE', path: ITEM, status: 200 },
]

/** One opened bracket: s0 / s1 read spans, with the probe stamped inside or before `s1`. */
async function settleDelete(opts: {
  readonly mode: 'write' | 'delete'
  readonly bracket: boolean
  readonly probeCarriesMint?: boolean
}) {
  const steps = DELETE_ROUND.map(s =>
    s.role === 'probe' && opts.probeCarriesMint === true ? { ...s, usedHandles: ['h-mut'] } : s,
  )
  const exchanges = recorded(steps)
  const canaries: ProveCanaryMint[] = [
    {
      handle: 'h-mut',
      kind: 'mutationCanary',
      plaintext: 'kovo_tc_0f4a9c2e7b1d6a3f8e5c0b9d2a7f4e16',
    },
  ]
  const state = {
    ...newRoundExecLedgers(),
    exchanges,
    canaries,
    mints: new Map(),
  } as unknown as RoundState
  if (opts.bracket) {
    const span = (startOrder: number, endOrder: number) => ({
      fact: { span: { startOrder, endOrder } },
    })
    state.dbRowSnapshots.scope = {} as never
    state.dbRowSnapshots.snapshots.push(
      { phase: 's0PreControl', ...span(1, 2) } as never,
      { phase: 's1PreProbe', ...span(5, 9) } as never,
    )
    // The probe was sent before s1 closed: `armDbRowDiffRequest` names the unbracketed probe (fail closed).
    recordHostOrder(state, 'p7-ex-3', 7, 8)
  }
  const counters: string[] = []
  const evaluated: unknown[] = []
  const core = testProveHostCore({
    targetOrigin: ORIGIN,
    kernel: createKernel(),
    kernelSnapshots: boundKernelSnapshotTestPort({
      onCausalProofEvaluated: r => void evaluated.push(r),
    }),
    onCounter: name => void counters.push(name),
  })
  const probe = exchanges.find(e => e.roleTag === 'probe')!
  const call = { oracle: 'cross_tenant_write', mode: opts.mode } as const
  const settled = await settleCanarylessCausalWrite(core, state, call, probe, ITEM, opts.mode)
  return { settled, counters, evaluated }
}

describe('PULSE7 bracketed DELETE: an unused mutationCanary never pre-empts dbRowDiff()', () => {
  it('a bracketed delete reaches the DB row-diff plane (fail-closed bracket verdict, 0 FP)', async () => {
    const { settled, counters, evaluated } = await settleDelete({ mode: 'delete', bracket: true })
    assert.equal(settled.kind, 'settled', 'never the not_applicable early exit')
    assert.ok(settled.kind === 'settled')
    assert.equal(settled.result.confirmed, false)
    assert.equal(settled.result.reasonCode, 'causal_write_unarmed')
    assert.ok(
      counters.includes('coding_prove.causal_write.unarmed.db_bracket_probe_unbracketed'),
      String(counters),
    )
    assert.equal(evaluated.length, 0, 'an unbracketed probe never reaches a kernel credit')
  })

  it('no bracket: the causal settlement names its own missing arm, never a confirm', async () => {
    const { settled, evaluated } = await settleDelete({ mode: 'delete', bracket: false })
    assert.ok(settled.kind === 'settled', settled.kind)
    assert.equal(settled.result.confirmed, false)
    assert.equal(settled.result.reasonCode, 'causal_write_unarmed')
    assert.equal(evaluated.length, 0)
  })

  it('a delete probe that carried the mutationCanary keeps the canary-write lane', async () => {
    const { settled } = await settleDelete({
      mode: 'delete',
      bracket: true,
      probeCarriesMint: true,
    })
    assert.equal(settled.kind, 'not_applicable')
  })

  it('a write round settles exactly as a delete: unsent mint reaches the bracket, a carried one never does', async () => {
    const unsent = await settleDelete({ mode: 'write', bracket: true })
    assert.ok(unsent.settled.kind === 'settled', unsent.settled.kind)
    assert.equal(unsent.settled.result.confirmed, false)
    assert.ok(
      unsent.counters.includes('coding_prove.causal_write.unarmed.db_bracket_probe_unbracketed'),
      String(unsent.counters),
    )
    const carried = await settleDelete({ mode: 'write', bracket: true, probeCarriesMint: true })
    assert.equal(carried.settled.kind, 'not_applicable')
  })
})

describe('PULSE7 deleteSeedPairLine: a bodiless DELETE is never asked for a mutationCanary', () => {
  it('a mutation-only mint is directed to the canary-less collection_removal / DB row-diff claim', () => {
    const mints: ProveCanaryMint[] = [
      { handle: 'h-mut', kind: 'mutationCanary', plaintext: 'kovo_tc_x' },
    ]
    const out = missingOwnerCanaryDiagnostic(mints, recorded(DELETE_ROUND), 'delete')
    assert.doesNotMatch(out.hint, /requires BOTH|\(sent in the probe\)/)
    assert.match(out.hint, /collection_removal/)
    assert.match(out.hint, /DB row-diff bracket/)
    assert.match(out.hint, /a bodiless DELETE needs no mutationCanary/)
  })
})
