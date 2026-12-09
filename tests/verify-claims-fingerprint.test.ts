/**
 * SL2-04 SL2-05: `causalFingerprints` must be built solely from host-derived fields.
 *
 * Worker-supplied `impact` claim `oracleEvents` used to be folded into the fingerprint expectation, so two
 * attempts that observed the exact same host transcript drifted apart (and doubleReplay fingerprint
 * comparisons failed) whenever the worker re-labelled its oracle events.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  causalFingerprints,
  TranscriptStore,
  type VerifyClaim,
  type VerifyClaimCheck,
} from '../src/server/verify-claims.ts'

const ORIGIN = 'http://127.0.0.1:9'
const NONCE = 'n-fp-1'

function recordProbe(store: TranscriptStore, status: number): string {
  return store.record({
    op: 'http',
    startedAt: 1,
    durationMs: 5,
    request: {
      origin: ORIGIN,
      method: 'PATCH',
      pathAndQuery: '/api/items/7',
      headers: {},
      bodyBytes: 0,
      bodySha256: '',
      nonce: NONCE,
    },
    response: {
      status,
      mediaType: 'application/json',
      headers: {},
      bodyBytes: 2,
      bodySha256: 'abc',
    },
    body: '{}',
  }).exchangeId
}

function impactCheck(
  probeExchangeId: string,
  oracleEvents: string[] | undefined,
): VerifyClaimCheck {
  const claim: VerifyClaim = {
    kind: 'impact',
    impactClass: 'authorization',
    probeExchangeId,
    ...(oracleEvents ? { oracleEvents } : {}),
  }
  return {
    claim,
    passed: true,
    detail: 'ok',
    observed: { changedFields: ['owner'], hasPersistedDelta: true },
  }
}

test('SL2-05: impact fingerprint ignores worker-supplied oracleEvents', () => {
  const store = new TranscriptStore()
  const probeId = recordProbe(store, 200)
  const [bare] = causalFingerprints(store, [impactCheck(probeId, undefined)], NONCE)
  const [labelled] = causalFingerprints(
    store,
    [impactCheck(probeId, ['worker_label_a', 'worker_label_b'])],
    NONCE,
  )
  const [relabelled] = causalFingerprints(store, [impactCheck(probeId, ['worker_label_c'])], NONCE)
  assert.deepEqual(labelled, bare)
  assert.deepEqual(relabelled, bare)
  assert.equal(Object.hasOwn(bare!.expectation as object, 'oracleEvents'), false)
  assert.deepEqual(bare!.expectation, { impactClass: 'authorization' })
})

test('SL2-05: impact fingerprint still tracks host-observed transcript drift', () => {
  const okStore = new TranscriptStore()
  const deniedStore = new TranscriptStore()
  const [ok] = causalFingerprints(
    okStore,
    [impactCheck(recordProbe(okStore, 200), ['worker_label_a'])],
    NONCE,
  )
  const [denied] = causalFingerprints(
    deniedStore,
    [impactCheck(recordProbe(deniedStore, 403), ['worker_label_a'])],
    NONCE,
  )
  assert.equal(ok!.status, 200)
  assert.equal(denied!.status, 403)
  assert.notDeepEqual(ok, denied)
})
