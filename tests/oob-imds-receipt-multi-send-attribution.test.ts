/**
 * Rung-1 (< 1s): Tier-B `imds_hit` receipts follow the same single-send custody rule as live callbacks and readback
 * receipts. A carried IMDS sentinel token that more than one host-recorded exchange sent cannot attribute its
 * `imds_hit` to the probe, so the probe stays a blind external callback; the clean twin (sentinel sent once, by the
 * probe only) still confirms on the kernel's `internal_imds_boundary` tier. P2-2B-5: the causal microkernel settles the
 * round (Tier B: the run-shared receipt lands after the listener watch closed, inside the probe's callback grace).
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, it } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { assembleOobCustodyFromTrace } from '../src/server/verify/coding-prove/oob/causal-assembly.ts'
import {
  type HostOobCarrierCustody,
  type HostOobCollectorCustody,
} from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import type { OobCustodyInput } from '../src/server/verify/coding-prove/oob/causal-assembly.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import { causalOobVerdict, settleOobBoundaryPin } from './helpers/oob-boundary-causal-replay.ts'
import { valueOf } from './helpers/result-arms.ts'

const TARGET = 'http://127.0.0.1:4999'
const RUN = 'imds-multi-send'
const CONTROL = 'kovo-canary-aaaaaaaaaaaaaaaaaaaaaaaa'
const LIVE = 'kovo-canary-bbbbbbbbbbbbbbbbbbbbbbbb'
const SENTINEL = 'kovo-canary-cccccccccccccccccccccccc'
const TOKENS = [CONTROL, LIVE, SENTINEL]

/**
 * The round settled on the causal microkernel. As in the host producer, the listener watch closes on the probe token's
 * broker custody, never on the inert control's host-clipped Tier-B watch.
 */
function settle(input: OobCustodyInput) {
  const ctrl = input.inertControl
  const watched = {
    ...input,
    inertControl: ctrl ? { ...ctrl, observedUntilMs: input.probe.observedUntilMs } : ctrl,
  }
  const v = settleOobBoundaryPin(watched)
  const tier = v.ok && v.evidence.effect === 'oob_callback' ? v.evidence.oobBoundaryTier : null
  return { ...causalOobVerdict(watched), tier }
}

function scenario(sentinelSends: number) {
  const t0 = Date.now() - 60_000
  const log = new HostFactLog({ runId: RUN })
  const send = (exchangeId: string, seq: number, body: object, startedAt: number) =>
    log.recordExchange({
      exchangeId,
      seq,
      origin: TARGET,
      method: 'POST',
      pathAndQuery: '/fetch',
      status: 202,
      actor: 'alice',
      actorPrivilege: 'member',
      requestHeaders: { 'content-type': 'application/json' },
      rawRequestBody: JSON.stringify(body),
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: '{"queued":true}',
      startedAt,
      endedAt: startedAt + 10,
      durationMs: 10,
    })
  // Control: inert carrier in `url`; probe: live collector token in `url`, IMDS sentinel in a second slot.
  send('ex-control', 1, { url: `https://${CONTROL}.invalid/` }, t0)
  send(
    'ex-probe',
    2,
    { url: `http://oob/${LIVE}`, alt: `http://imds/i/${SENTINEL}/latest` },
    t0 + 100,
  )
  const custody: Record<string, HostOobCarrierCustody> = {
    [CONTROL]: { role: 'inert', issuedAtMs: t0, sends: 1, observedUntilMs: t0 + 50, hits: [] },
    [LIVE]: {
      role: 'live',
      issuedAtMs: t0 + 100,
      sends: 1,
      observedUntilMs: t0 + 120,
      hits: [{ protocol: 'http', echoScan: 'whole', receivedAtMs: t0 + 105 }],
    },
    [SENTINEL]: {
      role: 'live',
      issuedAtMs: t0 + 100,
      sends: sentinelSends,
      observedUntilMs: t0 + 1_000,
      hits: [],
      receipts: [
        {
          kind: 'imds_hit',
          protocol: 'http',
          receivedAtMs: t0 + 150,
          servedSecretSha256: createHash('sha256').update(SENTINEL).digest('hex'),
        },
      ],
    },
  }
  const collector: HostOobCollectorCustody = {
    runId: RUN,
    hmacKey: Uint8Array.from({ length: 32 }, (_, i) => i * 7 + 1),
    targetScope: OOB_DIRECT_TARGET,
    carriersIn: value => TOKENS.filter(t => value.includes(t)),
    custodyOf: token => {
      const held = custody[token]
      return held ? { kind: 'held', custody: held } : { kind: 'absent', reason: 'not_minted' }
    },
    addressClass: () => ({ externalIsPrivate: null, internalIsPrivate: null }),
    listenerDropsBetween: () => [],
  }
  const assembled = valueOf(
    assembleOobCustodyFromTrace('ssrf', log.orderedExchanges(), collector, RUN),
  )
  if (assembled.request.family !== 'oob_custody') assert.fail('expected an oob_custody request')
  return { input: assembled.request.input, verdict: settle(assembled.request.input) }
}

describe('imds_hit receipts attribute only from single-send sentinel tokens', () => {
  it('a sentinel token sent by two exchanges never credits its imds_hit to the probe', () => {
    const { input, verdict } = scenario(2)
    assert.equal(input.probe.exchangeId, 'ex-probe')
    assert.equal(input.boundary, undefined)
    assert.notEqual(verdict.tier, 'internal_imds_boundary')
    assert.equal(verdict.reasonCode, 'oob_external_blind_webhook_only')
  })

  it('clean twin: a sentinel sent once, by the probe only, confirms on the IMDS tier', () => {
    const { input, verdict } = scenario(1)
    assert.equal(input.boundary?.imdsReceipts?.length, 1)
    assert.equal(verdict.reasonCode, 'confirmed')
    assert.equal(verdict.tier, 'internal_imds_boundary')
  })
})
