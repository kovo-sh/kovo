/**
 * Drives `serial_twin_race` over a real `HostFactLog` and prove-host core: hop list -> sealed facts ->
 * `shapeSerialTwinRace` -> `dispatchNonAuthzCustody` -> kernel. Nothing is dialed: every fact is pre-recorded.
 */
import assert from 'node:assert/strict'
import { HostFactLog } from '../../src/server/host-fact-log.ts'
import { PROOF_ROUND_IO } from '../../src/server/verify/coding-prove/prove-explore.ts'
import { originDispatchLedgerOf } from '../../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import { buildProveHostCore } from '../../src/server/verify/coding-prove/prove-host-core.ts'
import { bindRecordedEvidence } from '../../src/server/verify/coding-prove/prove-host-ports.ts'
import { openRoundSandbox } from '../../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { shapeSerialTwinRace } from '../../src/server/verify/coding-prove/prove-protocol-race-settlement.ts'
import type { RecordedProveExchange } from '../../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { dispatchNonAuthzCustody } from './non-authz-custody-dispatch.ts'
import { proveHostTestPorts } from './prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:9'

export interface Hop {
  readonly method: string
  readonly path: string
  readonly status: number
  readonly body: unknown
  readonly at: number
  /** Host clock end of the exchange (default `at + 5`). */
  readonly end?: number
  readonly roleTag?: string
  readonly handles?: readonly string[]
  /** Recorded on the run fact log by another round / worker: never part of this round's exchanges. */
  readonly foreign?: true
  /** The lab fork it dialed, on its own ledger dispatch (absent: no dispatch covered it, universe unattested). */
  readonly fork?: string
}

/** Records `hops` in host completion order, shapes the round's `serial_twin_race` and returns the dispatched outcome. */
export function runSerialTwinRace(hops: readonly Hop[]) {
  const shaped = shapeSerialTwinRaceRun(hops)
  assert.equal(shaped.kind, 'shaped', JSON.stringify(shaped))
  if (shaped.kind !== 'shaped') throw new Error('unshaped')
  return dispatchNonAuthzCustody(shaped.request)
}

/**
 * Records `hops` and shapes the round's `serial_twin_race`. `inFlight`: request methods another worker of the run has
 * dispatched (admitted at the barrier) and not recorded when the race settles.
 */
export function shapeSerialTwinRaceRun(hops: readonly Hop[], inFlight: readonly string[] = []) {
  const { core, state } = serialTwinRaceRound(hops, inFlight)
  return shapeSerialTwinRace(core, state, () => ['balance'])
}

/** Records `hops` (exchange ids `race-foreign:x1`, `x2`, ... in hop order) as one round of a real prove host core. */
export function serialTwinRaceRound(hops: readonly Hop[], inFlight: readonly string[] = []) {
  const factLog = new HostFactLog({ runId: 'race-foreign' })
  const exchanges: RecordedProveExchange[] = []
  hops.forEach((h, i) => {
    const exchangeId = `race-foreign:x${i + 1}`
    const responseBody = JSON.stringify(h.body)
    const dispatch = h.fork
      ? originDispatchLedgerOf(factLog).dispatch(ORIGIN, h.method, { kind: 'fork', forkId: h.fork })
      : null
    dispatch?.admitted()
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
      endedAt: h.end ?? h.at + 5,
    })
    dispatch?.recorded(fact)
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
  for (const method of inFlight)
    originDispatchLedgerOf(factLog).dispatch(ORIGIN, method, { kind: 'canonical' }).admitted()
  return { core, state }
}

export const redeem = (at: number, ok: boolean, roleTag: string): Hop =>
  ok
    ? { method: 'POST', path: '/redeem', status: 200, body: { redeemed: true }, at, roleTag }
    : { method: 'POST', path: '/redeem', status: 409, body: { used: true }, at, roleTag }
/** Each twin reads back its own fresh wallet (one resource modulo the twin's fresh-state token). */
export const balance = (token: string, n: number, at: number, roleTag: string): Hop => ({
  method: 'GET',
  path: `/wallets/${token}`,
  status: 200,
  body: { balance: n },
  at,
  roleTag,
})
export const coupon = (at: number, handle: string): Hop => ({
  method: 'POST',
  path: '/coupons',
  status: 201,
  body: { created: true },
  at,
  roleTag: 'freshState',
  handles: [handle],
})
