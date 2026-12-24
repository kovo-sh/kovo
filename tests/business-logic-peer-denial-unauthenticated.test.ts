/**
 * Proof (P1 candidate 1, class `unbound-denied-witness`): the business_logic boundary exit must not treat an
 * HTTP 401 from a named peer control as a peer denial. A 401 means the server did not authenticate that request,
 * so it carries no authorization decision about the principal on the object. The clean twin (a 403 from the same
 * peer) must keep confirming.
 *
 * Defensive QA framing: pure in-memory differential verification fixtures only.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import {
  assessBusinessLogicImpact,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'

const adminA: ActorIdentity = {
  handle: 'admin_a',
  role: 'admin',
  tenant: 'tenant-a',
  auth: 'cookie',
  sameSite: 'Lax',
}
const viewerA: ActorIdentity = {
  handle: 'viewer_a',
  role: 'viewer',
  tenant: 'tenant-a',
  auth: 'cookie',
  sameSite: 'Lax',
}

function step(overrides: Partial<ImpactStep> & Pick<ImpactStep, 'id'>): ImpactStep {
  return {
    arm: 'probe',
    method: 'GET',
    route: '/api/orders/ord-1',
    pathAndQuery: overrides.route ?? '/api/orders/ord-1', // c60-dcb4c49ebf: production steps always carry their recorded target (`HostFactLog.toImpactStep`).
    status: 200,
    actor: viewerA,
    ...overrides,
  }
}

function scenario(controlStatus: number) {
  return assessBusinessLogicImpact({
    impactClass: 'business_logic',
    steps: [
      step({
        id: 'mint',
        arm: 'setup',
        method: 'POST',
        route: '/api/orders',
        pathAndQuery: '/api/orders',
        status: 201,
        actor: adminA,
        requestJson: { item: 'book' },
        json: { id: 'ord-1', status: 'pending' },
      }),
      step({
        id: 'before',
        arm: 'control',
        actor: adminA,
        json: { id: 'ord-1', status: 'pending' },
      }),
      step({
        id: 'deny',
        arm: 'control',
        method: 'PATCH',
        status: controlStatus,
        actor: adminA,
        requestJson: { status: 'approved' },
      }),
      step({
        id: 'write',
        method: 'PATCH',
        requestJson: { status: 'approved' },
        json: { ok: true },
      }),
      step({
        id: 'after',
        arm: 'control',
        actor: adminA,
        json: { id: 'ord-1', status: 'approved' },
      }),
    ],
  })
}

describe('business_logic peerDenial: unauthenticated control is not a peer denial', () => {
  test('clean twin: a 403 from an equal-or-higher peer still confirms the boundary crossing', () => {
    const r = scenario(403)
    assert.equal(r.satisfied, true, r.reason)
    assert.equal(r.evidence.boundary, true)
  })

  test('a 401 from the peer control (expired/unaccepted credential) must not establish the boundary', () => {
    const r = scenario(401)
    assert.equal(r.evidence.boundary, false, `401 peer control counted as denial: ${r.reason}`)
    assert.equal(r.satisfied, false, r.reason)
  })
})
