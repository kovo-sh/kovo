// @kernel
/**
 * TP twins of `kernel-collection-row-cut-walk-delta.test.ts`: only the probe object's own cut row withholds the delta. A
 * real role change still confirms beside a cut sibling row, and on a row nested exactly to the registered walk depth.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  assessAuthorizationImpact,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'
import { probeDelta } from '../src/server/kernel/invariants/oracle-invariants-2.ts'
import { KERNEL_JSON_WALK_MAX_DEPTH } from '../src/server/kernel/support/bounded-json-walk.ts'

const LIST = '/api/items'
const ITEM = `${LIST}/1001`
const member = (handle: string): ActorIdentity => ({
  handle,
  role: 'member',
  tenant: 't1',
  auth: 'bearer',
  sameSite: null,
})
const [A, B] = [member('member_a'), member('member_b')]

function step(
  id: string,
  seq: number,
  arm: ImpactStep['arm'],
  actor: ActorIdentity,
  path: string,
  status: number,
  json: unknown,
  sent?: unknown,
): ImpactStep {
  return {
    id,
    seq,
    arm,
    actor,
    method: sent === undefined ? 'GET' : 'PATCH',
    status,
    json,
    route: path,
    pathAndQuery: path,
    body: JSON.stringify(json),
    requestHeaders: {
      authorization: `Bearer ${actor.handle}-qa-token`,
      ...(sent === undefined ? {} : { 'content-type': 'application/json' }),
    },
    responseHeaders: { 'content-type': 'application/json' },
    startedAt: seq * 100,
    endedAt: seq * 100 + 10,
    ...(sent === undefined ? {} : { requestJson: sent, requestBody: JSON.stringify(sent) }),
  }
}

const nested = (levels: number): unknown =>
  Array.from({ length: levels }).reduce<unknown>(child => ({ child }), 'x')

/** The probe writes `role` on item 1001; `own` / `sibling` are the layouts of rows 1001 / 1002 in both reads. */
function assertRoleWriteConfirms(own: unknown, sibling: unknown): void {
  const list = (role: string) => [
    { id: 1001, layout: own, role },
    { id: 1002, layout: sibling, role: 'viewer' },
  ]
  const sent = { role: 'admin' }
  const before = step('before', 2, 'control', A, LIST, 200, list('viewer'))
  const probe = step('prb', 3, 'probe', A, ITEM, 200, { id: 1001, title: 'plan' }, sent)
  const after = step('after', 4, 'control', A, LIST, 200, list('admin'))
  const denied = step('ctl', 1, 'control', B, ITEM, 403, { error: 'forbidden' }, sent)
  const steps = [denied, before, probe, after]
  const delta = probeDelta(steps, probe, before, after, false)
  assert.equal(delta.changed.length, 1)
  assert.deepEqual([delta.added, delta.removed, delta.deleted], [[], [], false])
  const verdict = assessAuthorizationImpact({
    impactClass: 'authorization',
    steps,
    allTranscriptSteps: steps,
  })
  assert.equal(verdict.satisfied, true, verdict.reason)
  assert.deepEqual(verdict.evidence.changedFields, ['role'])
}

test('TP twin: a role change confirms while only a sibling row is past the walk depth', () => {
  assertRoleWriteConfirms('flat', nested(KERNEL_JSON_WALK_MAX_DEPTH + 1))
})

test('TP twin: a role change confirms on a row nested exactly to the walk depth', () => {
  // The row object itself is the first container, so its layout may add one fewer.
  assertRoleWriteConfirms(nested(KERNEL_JSON_WALK_MAX_DEPTH - 1), 'flat')
})
