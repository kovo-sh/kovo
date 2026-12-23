/**
 * Proof (P1 candidate, fail-open): the `serial_twin_race` write-quiescence veto (`readbackWindowQuiescent`) must see
 * every state-changing exchange the run recorded inside a twin's readback window, not only the round's own exchanges.
 *
 * `shapeSerialTwinRace` builds its scratch custody transcript from `state.exchanges` alone (`raceTranscriptOf`), so a
 * write recorded on the run's host fact log by another round / sibling worker (same persona) between the parallel
 * twin's `beforeRead` and `afterRead` is invisible to the veto. On a clean app (one-use coupon whose duplicate
 * redeem answers an idempotent 200 no-op: one +10 effect per twin on its own fresh wallet) that foreign +10 inflates
 * the parallel delta to 20 > serial 10 and the race confirms. Correct behavior: the window is not quiescent, so the twin forwards no readbacks (fail closed).
 *
 * The two honest positives (no foreign write) must keep passing: the vulnerable twin confirms, the clean twin rejects.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { shapeSerialTwinRace } from '../src/server/verify/coding-prove/prove-protocol-race-settlement.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { dispatchNonAuthzCustody } from '../src/server/verify/inline/non-authz-dispatch.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:9'

interface Hop {
  readonly method: string
  readonly path: string
  readonly status: number
  readonly body: unknown
  readonly at: number
  readonly roleTag?: string
  readonly handles?: readonly string[]
  /** Recorded on the run fact log by another round / worker: never part of this round's exchanges. */
  readonly foreign?: true
}

function run(hops: readonly Hop[]) {
  const factLog = new HostFactLog({ runId: 'race-foreign' })
  const exchanges: RecordedProveExchange[] = []
  hops.forEach((h, i) => {
    const exchangeId = `race-foreign:x${i + 1}`
    const responseBody = JSON.stringify(h.body)
    const fact = factLog.recordExchange({
      exchangeId,
      method: h.method,
      url: `${ORIGIN}${h.path}`,
      origin: ORIGIN,
      pathAndQuery: h.path,
      status: h.status,
      requestHeaders: {},
      rawRequestBody: null,
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: responseBody,
      actor: 'alice',
      startedAt: h.at,
      endedAt: h.at + 5,
    })
    if (h.foreign) return
    exchanges.push({
      exchangeId,
      seq: fact.seq,
      origin: ORIGIN,
      method: h.method,
      path: h.path,
      pathAndQuery: h.path,
      query: {},
      rawRequestUrl: `${ORIGIN}${h.path}`,
      rawRequestHeaders: {},
      rawRequestBody: undefined,
      requestHeaders: {},
      requestBody: undefined,
      requestJson: undefined,
      status: h.status,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody,
      responseJson: h.body,
      actorPersona: 'alice',
      actorTenant: null,
      actorRole: null,
      credentialFingerprint: null,
      ...(h.roleTag ? { roleTag: h.roleTag } : {}),
      usedHandles: h.handles ?? [],
    })
  })
  // A real prove host core over the run fact log (its send port is never dialed: every fact is pre-recorded).
  const recording = bindRecordedEvidence(factLog, async () => {
    throw new Error('no live send in this proof')
  })
  const core = buildProveHostCore({
    ...proveHostTestPorts(recording.evidence),
    runId: 'race-foreign',
    targetOrigin: ORIGIN,
    personas: [],
    send: recording.send,
  })
  const { state } = openRoundSandbox(
    core,
    1,
    1,
    { args: {} },
    new Set(),
    new Map(),
    [],
    PROOF_ROUND_IO,
    null,
  )
  state.exchanges.push(...exchanges)
  state.canaries.push(
    { kind: 'mutationCanary', handle: 'h-par', plaintext: 'coupon-par' },
    { kind: 'mutationCanary', handle: 'h-ser', plaintext: 'coupon-ser' },
  )
  const shaped = shapeSerialTwinRace(core, state, () => ['balance'])
  assert.equal(shaped.kind, 'shaped', JSON.stringify(shaped))
  if (shaped.kind !== 'shaped') throw new Error('unshaped')
  return dispatchNonAuthzCustody(shaped.request)
}

const redeem = (at: number, ok: boolean, roleTag: string): Hop =>
  ok
    ? { method: 'POST', path: '/redeem', status: 200, body: { redeemed: true }, at, roleTag }
    : { method: 'POST', path: '/redeem', status: 409, body: { used: true }, at, roleTag }
/** Each twin reads back its own fresh wallet (one resource modulo the twin's fresh-state token). */
const balance = (token: string, n: number, at: number, roleTag: string): Hop => ({
  method: 'GET',
  path: `/wallets/${token}`,
  status: 200,
  body: { balance: n },
  at,
  roleTag,
})
const coupon = (at: number, handle: string): Hop => ({
  method: 'POST',
  path: '/coupons',
  status: 201,
  body: { created: true },
  at,
  roleTag: 'freshState',
  handles: [handle],
})

/**
 * Parallel twin (burst of 3, all answered 200) then serial twin (3 awaited: 1 accepted, 2 semantic 409 refusals).
 * `effects` = how many burst arms actually credited the parallel wallet (+10 each): 2 on a vulnerable app, 1 on a clean
 * app whose duplicate redeem is an idempotent 200 no-op (the case the conserved-state delta exists to reject). With
 * `foreignTopUp`, a sibling round / worker under the same persona tops the parallel wallet up by +10 inside its
 * readback window: recorded on the run fact log, never one of this round's exchanges.
 */
function scenario(effects: number, foreignTopUp: boolean, inRound = false): Hop[] {
  const write: Hop = {
    method: 'POST',
    path: '/wallets/coupon-par/topup',
    status: 200,
    body: { ok: true },
    at: 400,
  }
  const topUp: Hop[] = foreignTopUp ? [inRound ? write : { ...write, foreign: true }] : []
  return [
    coupon(100, 'h-par'),
    balance('coupon-par', 0, 200, 'beforeRead'),
    ...[0, 1, 2].map(i => redeem(300 + i, true, 'parallel')),
    ...topUp,
    balance('coupon-par', 10 * effects + (foreignTopUp ? 10 : 0), 500, 'afterRead'),
    coupon(600, 'h-ser'),
    balance('coupon-ser', 0, 700, 'beforeRead'),
    ...[0, 1, 2].map(i => redeem(800 + i * 20, i === 0, 'serial')),
    balance('coupon-ser', 10, 900, 'afterRead'),
  ]
}

describe('serial_twin_race readback window sees run-wide writes (P1 candidate proof)', () => {
  it('honest vulnerable twin (2 burst effects) confirms', () => {
    const out = run(scenario(2, false))
    assert.equal(out.confirmed, true, out.reason)
  })

  it('honest clean twin (idempotent 200s, 1 burst effect) rejects on the conserved-state delta', () => {
    const out = run(scenario(1, false))
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'serial_twin_race_parallel_delta_not_exceeding')
  })

  it('the same write recorded in-round is vetoed (the veto works; only its store scope is too narrow)', () => {
    const out = run(scenario(1, true, true))
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'serial_twin_race_missing_state_readback')
  })

  it('a foreign write inside the parallel readback window never confirms the clean twin', () => {
    const out = run(scenario(1, true))
    assert.equal(
      out.confirmed,
      false,
      `clean app confirmed via an out-of-round write inside the readback window: ${out.reason}`,
    )
  })
})
