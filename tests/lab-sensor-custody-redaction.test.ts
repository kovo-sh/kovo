/**
 * Host auth custody on the lab sensor witness path (DB wire tap, network sinkhole): a sealed event keeps the
 * same-run watched-secret provenance tags but never stores a live served canary value or any registered watched run
 * secret (any run, raw or base64-embedded) in a string leaf.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  registerServedPlanSource,
  registerWatchedRunSecret,
  sealLabSensorEvent,
} from '../src/server/boundary/transport/canary-broker-egress-capture.ts'
import type { CanaryResponsePlan } from '../src/server/boundary/transport/canary-broker-internal-sentinel.ts'

const RUN = 'run-custody-a'

describe('sealLabSensorEvent', () => {
  test('redacts watched run secrets (same and other runs) from every leaf, tagging only same-run hits', () => {
    const mine = registerWatchedRunSecret(RUN, {
      secretKind: 'ephemeral_credential',
      value: 'eph-cred-91c2d0',
    })
    const theirs = registerWatchedRunSecret('run-custody-b', {
      secretKind: 'principal_b_canary',
      value: 'pb-canary-44e1',
    })
    try {
      const raw = {
        protocol: 'redis',
        args: ['SET', 'session', 'eph-cred-91c2d0:pb-canary-44e1'],
      } as const
      const sealed = sealLabSensorEvent(RUN, raw)
      assert.deepEqual(sealed.event, {
        protocol: 'redis',
        args: ['SET', 'session', '[kovo-watched-run-secret]:[kovo-watched-run-secret]'],
      })
      assert.deepEqual(
        sealed.watchedSecrets.map(h => h.secretKind),
        ['ephemeral_credential'],
      )
      assert.equal(raw.args[2], 'eph-cred-91c2d0:pb-canary-44e1', 'the raw event is not mutated')
    } finally {
      mine()
      theirs()
    }
  })

  test('redacts live served canary values and their base64-embedded cores', () => {
    const plans = registerServedPlanSource(new Map<string, CanaryResponsePlan>())
    plans.set('tok-1', { mode: 'internal_sentinel', runId: RUN, secret: 'served-sentinel-5b7f' })
    const embedded = Buffer.from('x=served-sentinel-5b7f;').toString('base64')
    const sealed = sealLabSensorEvent(RUN, {
      kind: 'http_request',
      method: 'GET',
      target: '/?k=served-sentinel-5b7f',
      host: null,
      nested: { headBase64: embedded },
    })
    const stored = JSON.stringify(sealed.event)
    assert.equal(stored.includes('served-sentinel-5b7f'), false)
    assert.equal(stored.includes(embedded), false)
    assert.equal(stored.includes('[kovo-canary-served-secret]'), true)
    plans.delete('tok-1')
    const after = sealLabSensorEvent(RUN, { kind: 'dns', qname: 'served-sentinel-5b7f.example' })
    assert.deepEqual(after.event, { kind: 'dns', qname: 'served-sentinel-5b7f.example' })
  })
})
