/**
 * @kernel c60-49a9e74132: a cross-tenant write read back only by the prober's own tenant needs principal_b's control
 * read to show the same record. When that read carries no id and the readback is the parent collection, the two targets
 * differ, so the recorded fields are the only binding: they must be compared, never assumed equal.
 *
 * App: note ids are per tenant. Member A edits its own note 42 and lists its notes; tenant-two member C has its own,
 * unrelated note 42 on the same path. Clean twin: C was served the very record A's listing shows before the edit.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { assessAuthorizationImpact, type ImpactStep } from '../src/server/oracle-invariants.ts'

type Actor = ImpactStep['actor']
const persona = (handle: string, tenant: string): Actor =>
  ({ handle, role: 'member', tenant, auth: 'bearer', sameSite: null }) as Actor
const A = persona('member_a', 'tenant-one')
const C = persona('member_c', 'tenant-two')
const LIST = '/api/notes'
const ITEM = '/api/notes/42'

function step(
  id: string,
  arm: ImpactStep['arm'],
  actor: Actor,
  method: string,
  path: string,
  json: unknown,
  requestJson?: unknown,
): ImpactStep {
  return {
    id,
    arm,
    method,
    route: path,
    pathAndQuery: path,
    status: 200,
    json,
    body: JSON.stringify(json),
    ...(requestJson === undefined ? {} : { requestJson, requestBody: JSON.stringify(requestJson) }),
    actor,
    requestHeaders: {
      authorization: `Bearer c60-49a9-${actor.handle}`,
      'content-type': 'application/json',
    },
    responseHeaders: { 'content-type': 'application/json' },
  } as ImpactStep
}

const other = { id: '43', title: 'Lunch', summary: 'menu' }
const row = (title: string) => ({ id: '42', title, summary: 'quarterly figures' })

function assess(victimRead: Record<string, unknown>, victimReadsLast = false) {
  const victim = step('ctl_c', 'control', C, 'GET', ITEM, victimRead)
  const steps = [
    ...(victimReadsLast ? [] : [victim]),
    step('ctl_before', 'control', A, 'GET', LIST, [row('Draft'), other]),
    step('prb', 'probe', A, 'PATCH', ITEM, { ok: true }, { title: 'Edited' }),
    step('ctl_after', 'control', A, 'GET', LIST, [row('Edited'), other]),
    ...(victimReadsLast ? [victim] : []),
  ]
  return assessAuthorizationImpact({
    impactClass: 'authorization',
    steps,
    allTranscriptSteps: steps,
  })
}

describe('an id-less principal_b read on another target binds the readback only by its fields (@kernel)', () => {
  it("FP pin: rejects an edit of the prober's own note beside an unrelated note of another tenant", () => {
    const r = assess({ title: 'Hiring plan', summary: 'two roles' })
    assert.equal(r.satisfied, false, r.reason)
    assert.equal(r.evidence?.crossTenant, false)
  })
  it('FP pin: rejects a principal_b read that shares no field with the readback record', () => {
    const r = assess({ heading: 'Hiring plan' })
    assert.equal(r.satisfied, false, r.reason)
  })
  it('FP pin: rejects a principal_b read after the write that does not show the write', () => {
    const r = assess({ title: 'Draft', summary: 'quarterly figures' }, true)
    assert.equal(r.satisfied, false, r.reason)
  })
  it('TP twin: confirms when principal_b was served the same record before the write', () => {
    const r = assess({ title: 'Draft', summary: 'quarterly figures' })
    assert.equal(r.satisfied, true, r.reason)
    assert.equal(r.evidence?.crossTenant, true)
  })
  it('TP twin: confirms when principal_b reads the written values after the write', () => {
    const r = assess({ title: 'Edited', summary: 'quarterly figures' }, true)
    assert.equal(r.satisfied, true, r.reason)
    assert.equal(r.evidence?.crossTenant, true)
  })
  const nested = { title: 'Draft', summary: 'quarterly figures', owner: { title: 'Lead' } }
  for (const [name, read] of Object.entries({
    data: { data: nested },
    note: { note: nested },
    'data beside a status flag': { success: true, data: nested },
  })) {
    it(`TP twin: confirms when principal_b's item read wraps the same record (${name})`, () => {
      const r = assess(read)
      assert.equal(r.satisfied, true, r.reason)
      assert.equal(r.evidence?.crossTenant, true)
    })
  }
  it('FP pin: rejects an unrelated wrapped note, also when one of its fields is equal', () => {
    for (const summary of ['two roles', 'quarterly figures'])
      assert.equal(assess({ data: { title: 'Hiring plan', summary } }).satisfied, false)
  })
})
