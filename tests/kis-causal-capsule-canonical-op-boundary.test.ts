/**
 * P1 candidate 15 proof: a `sensitive_disclosure` capsule whose cross-tenant control is the live producer's
 * `canonical_op_denied` (prove-causal-disclosure-producer.ts) must read back through `readKernelInputSnapshot`,
 * exactly as its `peer_denied` clean twin does. Rung-1 (<1s, zero LLM): real kernel facade, real capture, real reader.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  captureCausalProofSnapshot,
  readKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { isKisCausalCapsule } from '../src/server/verify/replay/kis-causal-capsule.ts'
import { KIS_INLINE_ONLY } from '../src/server/verify/replay/kis-v3-store-codec.ts'

type Control =
  | { kind: 'peer_denied'; ctrl: string; tenancy: 'cross_tenant' }
  | { kind: 'canonical_op_denied'; ctrl: string; peerOwn: string; tenancy: 'cross_tenant' }

const key = (k: string) => [{ kind: 'key', key: k }]

/** The producer's `crossTenantBoundaryOf` output shape, the projection-differential disclosure arm. */
function request(control: Control) {
  const target = (i: number) => ({
    privileged: `ex-priv-${i}`,
    lowBefore: `ex-low-${i}`,
    exposure: `ex-probe-${i}`,
    anonControl: `ex-anon-${i}`,
  })
  return {
    family: 'sensitive_disclosure',
    ledger: [],
    premises: [],
    boundary: {
      dimension: 'cross_tenant',
      probe: 'ex-probe-0',
      control,
      entitlement: { kind: 'victim_tenancy', victim: 'ex-priv-0', tenancy: 'cross_tenant' },
    },
    disclosure: {
      kind: 'projection_differential',
      privilegedSite: { entityPath: key('id'), fieldPath: key('code') },
      exposureSite: { entityPath: key('id'), fieldPath: key('code') },
      targets: [target(0), target(1)],
      otherWrites: [],
    },
  } as never
}

function roundTrip(control: Control) {
  const req = request(control)
  const result = createKernel().evaluateCausalProof(req)
  const snapshot = captureCausalProofSnapshot(req, result)
  return { req, read: readKernelInputSnapshot(JSON.stringify(snapshot), KIS_INLINE_ONLY) }
}

describe('KIS causal capsule gate: cross_tenant sensitive_disclosure boundary controls', () => {
  test('clean twin: a `peer_denied` control capsule reads back', () => {
    const { req, read } = roundTrip({
      kind: 'peer_denied',
      ctrl: 'ex-peer',
      tenancy: 'cross_tenant',
    })
    assert.equal(isKisCausalCapsule(req), true)
    assert.equal(read.ok, true, JSON.stringify(read))
  })

  test('a producer-emitted `canonical_op_denied` control capsule reads back (not invalid_capsule)', () => {
    const control: Control = {
      kind: 'canonical_op_denied',
      ctrl: 'ex-peer',
      peerOwn: 'ex-peer-own',
      tenancy: 'cross_tenant',
    }
    const { req, read } = roundTrip(control)
    assert.equal(read.ok, true, JSON.stringify(read))
    assert.equal(isKisCausalCapsule(req), true, 'the capsule gate admits canonical_op_denied')
  })
})
