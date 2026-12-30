/**
 * An absent canary refutes sibling attempts only when its owner was served it by the very same request (Rung 1, `$0`, no
 * internal mocks). A create or update echo, or a sub-resource, may show a field the probed read never returns: that
 * absence is a defect of the one attempt and vetoes no sibling.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { refutationOf } from '../src/server/verify/leads/lead-refutation.ts'
import { classifyKernelRejectCode } from '../src/server/verify/leads/reject-lattice.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { CANARY_ABSENT, publicObject, vetoesOf } from './helpers/wire-veto-intake.ts'

const CANARY = 'kovo-owner-canary-19be44c0'
const ITEM = '/api/v1/projects/42'

/** SYNTHETIC: a member's `GET` of the project without the canary field, after `owner` was served the canary. */
function round(owner: Partial<KisFact>, opId: string | null = null): KernelInputSnapshotV1 {
  const base = publicObject(ITEM)
  const [probe] = base.facts
  assert.ok(probe)
  const { responseJson: _, ...request } = probe
  const echo: KisFact = {
    ...{ ...request, exchangeId: 'owner', seq: 1, actorPersona: 'owner_b', actorTenant: 'team-b' },
    responseBody: JSON.stringify({ id: 42, note: CANARY }),
    ...owner,
  }
  return {
    ...{ ...base, opId, oracle: 'tenancy_canary', reasonCode: CANARY_ABSENT },
    facts: [echo, { ...probe, seq: 5 }],
    claims: { ...base.claims, transcript: ['p'], victimCanary: CANARY },
  }
}

const refutes = (s: KernelInputSnapshotV1) =>
  refutationOf(s, classifyKernelRejectCode(CANARY_ABSENT), CANARY_ABSENT, 'none')

describe('an absent canary its owner was served', () => {
  for (const [why, owner] of [
    ['by the create', { method: 'POST', path: '/api/v1/projects', status: 201 }],
    ['by an update of the same path', { method: 'PUT' }],
    ['by a sub-resource read', { path: `${ITEM}/details` }],
    ['by the collection read', { path: '/api/v1/projects' }],
    ['by an update under an escaped path', { method: 'PUT', path: '/api/v1/%70rojects/42' }],
    ['by a read of another object under an escaped path', { path: '/api/v1/%70rojects/43' }],
    ['by a read whose escaped slash is no separator', { path: '/api/v1/projects%2F42' }],
    ['by a read that asked for more', { path: '/api/v1/%70rojects/42?view=full' }],
  ] as const) {
    it(`${why} refutes no sibling attempt`, () => {
      // The capsule's own operation id stands in for a REST fact's, so it must not merge two methods either.
      for (const opId of [null, `GET ${ITEM}`]) {
        const snapshot = round(owner, opId)
        assert.deepEqual(refutes(snapshot), { reach: 'none', alone: false })
        assert.deepEqual(vetoesOf(snapshot), [])
      }
    })
  }

  it('by the same request shows the target safe, however the method is spelled', () => {
    for (const method of ['GET', 'get']) {
      const snapshot = round({ method })
      assert.deepEqual(refutes(snapshot), { reach: 'own_oracle', alone: true }, method)
      assert.equal(vetoesOf(snapshot).length, 1, method)
    }
  })

  it('by the same request under an escaped path shows the target safe', () => {
    const snapshot = round({ path: '/api/v1/%70rojects/42' })
    assert.deepEqual(refutes(snapshot), { reach: 'own_oracle', alone: true })
    assert.equal(vetoesOf(snapshot).length, 1)
  })
})
