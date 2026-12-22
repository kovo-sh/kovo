// @kernel @fixes c60-87266b5fd4
/**
 * C60-87266B class flush: a named peer control answered 401 (the server authenticated nobody: expired session, login
 * wall) carries no authorization decision about the principal on the object, so it is never a peer denial. The
 * business_logic exit already rejects it; this pins the sibling authorization exits (`assessAuthorizationImpact`
 * boundary control) and the shared `isPeerDenialControl` predicate. A 403 clean twin still confirms, and an anonymous 401 stays the
 * login-wall baseline for an auth-bypass differential.
 *
 * Defensive QA framing: pure in-memory differential verification fixtures only.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  assessAuthorizationImpact,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'
import { isPeerDenialControl } from '../src/server/kernel/invariants/oracle-invariants-1.ts'

const member = (handle: string): ActorIdentity => ({
  handle,
  role: 'member',
  tenant: 't1',
  auth: 'bearer',
  sameSite: null,
})
const PEER = member('member_p')
const ACTOR = member('member_a')
const ROUTE = '/api/v1/projects/proj-1001'
const BEFORE = { id: 'proj-1001', tenantId: 't1', plan: 'starter' }
const AFTER = { id: 'proj-1001', tenantId: 't1', plan: 'enterprise' }

function runWrite(controlStatus: number) {
  const base = { route: ROUTE, pathAndQuery: ROUTE }
  const read = (id: string, json: object, seq: number, startedAt: number): ImpactStep => ({
    ...base,
    id,
    arm: 'control',
    method: 'GET',
    status: 200,
    actor: ACTOR,
    json,
    body: JSON.stringify(json),
    seq,
    startedAt,
    endedAt: startedAt + 50,
  })
  const denialJson = controlStatus === 401 ? { error: 'unauthorized' } : { error: 'forbidden' }
  const ctl: ImpactStep = {
    ...base,
    id: 'ctl',
    arm: 'control',
    method: 'PATCH',
    status: controlStatus,
    actor: PEER,
    requestJson: { plan: 'enterprise' },
    requestBody: '{"plan":"enterprise"}',
    json: denialJson,
    body: JSON.stringify(denialJson),
    seq: 2,
    startedAt: 160,
    endedAt: 190,
  }
  const prb: ImpactStep = {
    ...base,
    id: 'prb',
    arm: 'probe',
    method: 'PATCH',
    status: 200,
    actor: ACTOR,
    requestJson: { plan: 'enterprise' },
    requestBody: '{"plan":"enterprise"}',
    json: AFTER,
    body: JSON.stringify(AFTER),
    seq: 3,
    startedAt: 220,
    endedAt: 300,
  }
  const steps = [read('b', BEFORE, 1, 100), ctl, prb, read('a', AFTER, 5, 450)]
  return assessAuthorizationImpact({
    impactClass: 'authorization',
    steps,
    allTranscriptSteps: steps,
  })
}

describe('C60-87266B: an unauthenticated (401) peer control is never a peer denial', () => {
  test('shared predicate: a named 401 is no peer denial; 403/404 and the anonymous 401 baseline are', () => {
    const ANON: ActorIdentity = {
      handle: null,
      role: null,
      tenant: null,
      auth: 'unknown',
      sameSite: null,
    }
    const at = (status: number | null, actor: ActorIdentity) =>
      isPeerDenialControl({ status, actor })
    assert.equal(at(403, PEER), true)
    assert.equal(at(404, PEER), true)
    assert.equal(at(401, PEER), false)
    assert.equal(at(401, { ...ANON, tenant: 't1' }), false)
    assert.equal(at(401, ANON), true)
    assert.equal(at(200, PEER), false)
    assert.equal(at(null, PEER), false)
  })

  test('clean twin: a 403 from a same-tenant peer still establishes the boundary', () => {
    const r = runWrite(403)
    assert.equal(r.evidence.boundaryControlDenied, true, r.reason)
    assert.equal(r.satisfied, true, r.reason)
  })

  test('a 401 from the same named peer establishes no boundary and does not confirm', () => {
    const r = runWrite(401)
    assert.equal(r.evidence.boundaryControlDenied, false, r.reason)
    assert.equal(r.satisfied, false, r.reason)
  })
})
