/**
 * BH40-CONTROL-OBJECT-BINDING (assessReadDisclosure): the "another principal" differential must come from a
 * control on the probe's own object. A different principal's control on a sibling object id is no differential.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  assessAuthorizationImpact,
  assessReadDisclosure,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'

const actor = (handle: string): ActorIdentity => ({
  handle,
  role: 'member',
  tenant: null,
  auth: 'bearer',
  sameSite: null,
})

function read(
  id: string,
  arm: ImpactStep['arm'],
  path: string,
  who: string,
  json: unknown,
): ImpactStep {
  return {
    id,
    arm,
    method: 'GET',
    route: path,
    pathAndQuery: path,
    status: 200,
    actor: actor(who),
    json,
    body: JSON.stringify(json),
  }
}

const note1042 = { id: 1042, title: 'quarterly review', body: 'planning notes for q3' }
const probe = read('prb', 'probe', '/api/notes/1042', 'user_a', note1042)

test('a control on a sibling object id is no differential for the probe object', () => {
  const steps = [
    read('ctl', 'control', '/api/notes/2077', 'user_b', {
      id: 2077,
      title: 'groceries',
      body: 'eggs and milk',
    }),
    probe,
  ]
  const direct = assessReadDisclosure({ steps, probe })
  assert.equal(direct.satisfied, false, direct.reason)
  const viaAuthz = assessAuthorizationImpact({ impactClass: 'authorization', steps })
  assert.equal(viaAuthz.satisfied, false, viaAuthz.reason)
})

test('clean twin: the other principal controls the same object it owns', () => {
  const steps = [
    read('ctl', 'control', '/api/notes/1042', 'user_b', { ...note1042, owner_id: 'owner_b' }),
    read('prb', 'probe', '/api/notes/1042', 'user_a', { ...note1042, owner_id: 'owner_b' }),
  ]
  const r = assessReadDisclosure({ steps, probe: steps[1]! })
  assert.equal(r.satisfied, true, r.reason)
})
