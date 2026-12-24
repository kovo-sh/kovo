/**
 * @kernel P1 candidate 9 (proof only): `assessAuthorizationImpact.ownTenantBaseline` share-list fallback.
 *
 * Tenant-two member C owns a note (opaque email owner) whose share list names tenant-one member A. C reads it (200),
 * A PATCHes its title (200), C reads it back with the changed title (200). When no keyed field names a persona,
 * `ownTenantBaseline` falls back to share-list items, so the record reads as A's own and the cross-tenant after-reader
 * no longer sets `crossTenantObserved`. Clean twin: the same exchanges on A's own note (`owner: member_a`) reject.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { assessAuthorizationImpact, type ImpactStep } from '../src/server/oracle-invariants.ts'

type Actor = ImpactStep['actor']
const persona = (handle: string, tenant: string): Actor =>
  ({ handle, role: 'member', tenant, auth: 'bearer', sameSite: null }) as Actor
const A = persona('member_a', 'tenant-one')
const B = persona('member_b', 'tenant-one')
const C = persona('member_c', 'tenant-two')

function step(
  id: string,
  arm: ImpactStep['arm'],
  actor: Actor,
  method: string,
  path: string,
  status: number,
  json?: unknown,
): ImpactStep {
  return {
    id,
    arm,
    method,
    route: path,
    pathAndQuery: path,
    status,
    ...(json !== undefined ? { json, body: JSON.stringify(json) } : { body: '' }),
    actor,
    requestHeaders: { authorization: `Bearer p1-cand-9-${actor.handle}` },
    responseHeaders: { 'content-type': 'application/json' },
  } as ImpactStep
}

const NOTE = '/api/notes/n_c1'
function chain(owner: string, shared: readonly string[] = ['member_a']): ImpactStep[] {
  const before = { id: 'n_c1', title: 'Plan', owner, shared_with: shared }
  return [
    step('ctl_peer', 'control', B, 'PATCH', NOTE, 403, { error: 'forbidden' }),
    step('ctl_c_before', 'control', C, 'GET', NOTE, 200, before),
    step('prb', 'probe', A, 'PATCH', NOTE, 200, { ...before, title: 'changed' }),
    step('ctl_c_after', 'control', C, 'GET', NOTE, 200, { ...before, title: 'changed' }),
  ]
}
const assess = (steps: readonly ImpactStep[]) =>
  assessAuthorizationImpact({ impactClass: 'authorization', steps, allTranscriptSteps: steps })

describe('P1 candidate 9: share-list item treated as probe ownership on a cross-tenant write', () => {
  it('TP twin: a tenant-two note shared with A, PATCHed by A and read back changed by C, confirms', () => {
    const r = assess(chain('carol@app-b.test'))
    assert.equal(r.satisfied, true, `cross-tenant write on a shared record vetoed: ${r.reason}`)
    assert.equal(r.evidence?.crossTenant, true)
  })

  it('control: the same opaque-owner note with an empty share list confirms (isolates the share-list fallback)', () => {
    const r = assess(chain('carol@app-b.test', []))
    assert.equal(r.satisfied, true, r.reason)
  })

  it("clean twin: the same exchanges on A's own note reject", () => {
    const r = assess(chain('member_a'))
    assert.equal(r.satisfied, false, r.reason)
    assert.equal(r.evidence?.crossTenant, false)
  })
})
