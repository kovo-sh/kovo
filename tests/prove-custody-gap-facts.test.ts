/**
 * Canary-less custody witness facts (<1s, $0): the typed `causal_transition_gap` / `private_read_custody_gap` facts
 * `prove-custody-gap-facts.ts` builds over a recorded round (1-based steps, owner arms only, never the prober's).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  causalTransitionGapOf,
  privateReadCustodyGapOf,
} from '../src/server/verify/coding-prove/prove-custody-gap-facts.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'

type Hop = Pick<RecordedProveExchange, 'actorPersona' | 'actorTenant' | 'status'> & {
  readonly roleTag?: string
}

function round(hops: readonly Hop[]): RecordedProveExchange[] {
  return hops.map(
    (h, i) =>
      ({
        exchangeId: `gap:x${i + 1}`,
        seq: i + 1,
        origin: 'https://app-a.example',
        method: h.roleTag === 'probe' ? 'PATCH' : 'GET',
        pathAndQuery: '/api/items/1',
        requestHeaders: {},
        responseHeaders: {},
        responseBody: '{}',
        responseJson: {},
        actorRole: 'member',
        usedHandles: [],
        ...h,
        // A host-credentialed persona carries its broker credential fingerprint; anonymous carries none.
        credentialFingerprint: h.actorPersona === 'anonymous' ? null : `fp-${h.actorPersona}`,
      }) as unknown as RecordedProveExchange,
  )
}

const OWNER = { actorPersona: 'bob', actorTenant: 'tenant_b' } as const
const PROBER = { actorPersona: 'alice', actorTenant: 'tenant_a' } as const
const ANON = { actorPersona: 'anonymous', actorTenant: null } as const

describe('prove-custody-gap-facts', () => {
  test('causalTransitionGapOf: the probe step and the owner before / after read steps, never the prober', () => {
    const xs = round([
      { ...OWNER, status: 201, roleTag: 'victimSetup' },
      { ...OWNER, status: 200, roleTag: 'beforeRead' },
      { ...ANON, status: 401, roleTag: 'anon' },
      { ...PROBER, status: 200, roleTag: 'probe' },
      { ...PROBER, status: 200, roleTag: 'afterRead' },
      { ...OWNER, status: 200, roleTag: 'afterRead' },
    ])
    assert.deepEqual(causalTransitionGapOf(xs, xs[3]!, 'owner_readback_missing'), {
      kind: 'causal_transition_gap',
      reason: 'owner_readback_missing',
      probeStep: 4,
      ownerReadSteps: [2, 6],
    })
  })

  test('causalTransitionGapOf: no owner read is an empty step list (the gap still names the probe)', () => {
    const xs = round([{ ...PROBER, status: 200, roleTag: 'probe' }])
    assert.deepEqual(causalTransitionGapOf(xs, xs[0]!, 'victim_setup_unauthenticated'), {
      kind: 'causal_transition_gap',
      reason: 'victim_setup_unauthenticated',
      probeStep: 1,
      ownerReadSteps: [],
    })
  })

  test('privateReadCustodyGapOf: served tenant-attributed non-probe responses of a persona other than the prober', () => {
    const xs = round([
      { ...OWNER, status: 200 },
      { ...OWNER, status: 404 },
      { ...ANON, status: 200 },
      { ...PROBER, status: 200 },
      { ...PROBER, status: 200, roleTag: 'probe' },
      { actorPersona: 'carol', actorTenant: 'tenant_c', status: 204 },
    ])
    assert.deepEqual(privateReadCustodyGapOf(xs, xs[4]!, 2), {
      kind: 'private_read_custody_gap',
      ownerResponseSteps: [1, 6],
      probeStep: 5,
      adoptedValues: 2,
    })
  })

  test('privateReadCustodyGapOf: with no tagged probe every served tenant-attributed non-probe response counts', () => {
    const xs = round([
      { ...OWNER, status: 200 },
      { ...PROBER, status: 200 },
      { ...PROBER, status: 403, roleTag: 'probe' },
    ])
    assert.deepEqual(privateReadCustodyGapOf(xs, null, 0), {
      kind: 'private_read_custody_gap',
      ownerResponseSteps: [1, 2],
      probeStep: null,
      adoptedValues: 0,
    })
  })
})
