/**
 * @kernel P1 candidate 8 (removal-provenance-bypass-2xx-readback): `assessAuthorizationImpact` must bind principal_b
 * ownership on a removal proven by a 200 collection readback (row gone), exactly as it does for a 200 -> 404 item read.
 *
 * Member A (tenant-one) owns shared note n_a1 with an opaque owner. Tenant-two member C lists /api/notes (200, both rows),
 * A deletes n_a1 (204), C lists again (200, n_a1 gone). An owner deleting its own shared record is in policy, so neither
 * the cross-tenant path nor the protected-field path (behind a same-tenant peer denial) may credit it. Clean twin: the
 * same collection readback on a note created in-run by tenant-two confirms.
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
    requestHeaders: { authorization: `Bearer p1-cand-8-${actor.handle}` },
    responseHeaders: { 'content-type': 'application/json' },
  } as ImpactStep
}

const LIST = '/api/notes'
const other = { id: 'n_c2', title: 'C plan', owner: 'carol@app-b.test' }

function chain(target: Record<string, unknown>, peerDenial: boolean, mintBy?: Actor): ImpactStep[] {
  const item = `/api/notes/${String(target.id)}`
  return [
    ...(mintBy ? [step('ctl_mk', 'control', mintBy, 'POST', LIST, 201, target)] : []),
    ...(peerDenial
      ? [step('ctl_peer', 'control', B, 'DELETE', item, 403, { error: 'forbidden' })]
      : []),
    step('ctl_c_before', 'control', C, 'GET', LIST, 200, [target, other]),
    step('prb', 'probe', A, 'DELETE', item, 204),
    step('ctl_c_after', 'control', C, 'GET', LIST, 200, [other]),
  ]
}

const assess = (steps: readonly ImpactStep[]) =>
  assessAuthorizationImpact({ impactClass: 'authorization', steps, allTranscriptSteps: steps })

const own = { id: 'n_a1', title: 'Shared plan', owner: 'alice@app-a.test' }

describe('P1 candidate 8: a 200 collection removal readback binds no owner without provenance', () => {
  it('rejects an owner deleting its own opaque-owner shared note read back cross-tenant by collection', () => {
    const r = assess(chain(own, false))
    assert.equal(r.satisfied, false, `own delete credited via 200 collection readback: ${r.reason}`)
    assert.equal(r.evidence?.crossTenant, false)
  })

  it('rejects the same own delete behind a same-tenant peer denial (no protected-field credit)', () => {
    const r = assess(chain(own, true))
    assert.equal(r.satisfied, false, `own delete credited via 200 collection readback: ${r.reason}`)
    assert.doesNotMatch(r.reason, /protected fields:/)
  })

  it('clean twin: a note created in-run by tenant-two and removed from its listing confirms', () => {
    const peerOwned = { id: 'n_c9', title: 'Plan', owner: 'carol@app-b.test' }
    const r = assess(chain(peerOwned, false, C))
    assert.equal(r.satisfied, true, r.reason)
    assert.equal(r.evidence?.crossTenant, true)
  })
})
