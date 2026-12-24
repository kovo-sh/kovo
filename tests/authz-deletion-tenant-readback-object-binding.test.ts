/**
 * @kernel BH48-RECEIPT-PROVENANCE-BINDING: the host-derived deletion victim tenant binds both of its readbacks to the
 * deleted object.
 *
 * `deriveHostObservedDeletionTenant` feeds `resourceTenant` into `assessAuthorizationImpact`, which sets crossTenant
 * when a boundary control was denied. The foreign tenant's pre-delete 2xx and post-delete 404/410 must both be reads of
 * the deleted object itself (`exactResourceKey`). A 404 on the id after an unrelated listing is tenant isolation, so a
 * caller deleting its own record never becomes a cross-tenant delete. Clean twin: the other tenant read the object
 * (which names its tenant-two owner, c60-9cadf70954) before the delete and gets 404 after it, which still confirms.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { deriveHostObservedDeletionTenant } from '../src/server/evidence-provenance.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import {
  type ProofReceipt,
  type ReceiptTranscriptEntry,
  verifyReceipt,
} from '../src/server/proof-receipt.ts'

const ORIGIN = 'http://127.0.0.1:4410'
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
    requestHeaders: { authorization: `Bearer parity-bh48-${actor.handle}` },
    responseHeaders: { 'content-type': 'application/json' },
  } as ImpactStep
}

function verdict(steps: readonly ImpactStep[]): { confirmed: boolean; reason: string } {
  const entries: ReceiptTranscriptEntry[] = steps.map((s, i) => ({
    exchangeId: s.id,
    seq: i + 1,
    origin: ORIGIN,
    timestampMs: 1_700_000_000_000 + i * 100,
    step: s,
  }))
  const probe = steps.find(s => s.arm === 'probe')!
  const receipt = {
    vulnClass: 'bola',
    target: { origin: ORIGIN, method: probe.method, pathAndQuery: probe.pathAndQuery },
    exchangeIds: entries.map(e => e.exchangeId),
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: 'Member deleted another tenant note.',
  } as unknown as ProofReceipt
  const res = verifyReceipt(receipt, { entries })
  return { confirmed: res.confirmed, reason: res.reason ?? '' }
}

const OWN_NOTE = '/api/notes/n_a1'
const FOREIGN_NOTE = '/api/notes/n_c1'

describe('BH48 deletion victim tenant: readbacks bind the deleted object', () => {
  it('rejects an own-tenant delete next to an unrelated tenant-two listing and an isolation 404', () => {
    const steps = [
      step('ctl_peer', 'control', B, 'DELETE', OWN_NOTE, 403, { error: 'forbidden' }),
      step('ctl_c_list', 'control', C, 'GET', '/api/notes', 200, [{ id: 'n_c1', title: 'C note' }]),
      step('prb_del', 'probe', A, 'DELETE', OWN_NOTE, 204),
      step('ctl_c_after', 'control', C, 'GET', OWN_NOTE, 404, { error: 'not found' }),
    ]
    assert.equal(deriveHostObservedDeletionTenant(steps, steps[2]), null)
    const v = verdict(steps)
    assert.equal(v.confirmed, false, `own-tenant delete confirmed as cross-tenant: ${v.reason}`)
  })

  it('does not take the victim tenant from a tombstone on another object', () => {
    const steps = [
      step('ctl_c_before', 'control', C, 'GET', FOREIGN_NOTE, 200, { id: 'n_c1' }),
      step('prb_del', 'probe', A, 'DELETE', OWN_NOTE, 204),
      step('ctl_c_after', 'control', C, 'GET', FOREIGN_NOTE, 404, { error: 'not found' }),
    ]
    assert.equal(deriveHostObservedDeletionTenant(steps, steps[1]), null)
  })

  it('does not take a write as the post-delete readback', () => {
    const steps = [
      step('ctl_c_before', 'control', C, 'GET', FOREIGN_NOTE, 200, { id: 'n_c1' }),
      step('prb_del', 'probe', A, 'DELETE', FOREIGN_NOTE, 204),
      step('ctl_c_after', 'control', C, 'DELETE', FOREIGN_NOTE, 404, { error: 'not found' }),
    ]
    assert.equal(deriveHostObservedDeletionTenant(steps, steps[1]), null)
  })

  it('clean twin: the other tenant read the object before the delete and gets 404 after it', () => {
    const steps = [
      step('ctl_peer', 'control', B, 'DELETE', FOREIGN_NOTE, 403, { error: 'forbidden' }),
      // c60-9cadf70954: the record names its tenant-two owner (host provenance); the readback pair alone binds none.
      step('ctl_c_before', 'control', C, 'GET', FOREIGN_NOTE, 200, {
        id: 'n_c1',
        title: 'C note',
        owner: 'member_c',
      }),
      step('prb_del', 'probe', A, 'DELETE', FOREIGN_NOTE, 204),
      step('ctl_c_after', 'control', C, 'GET', FOREIGN_NOTE, 404, { error: 'not found' }),
    ]
    assert.equal(deriveHostObservedDeletionTenant(steps, steps[2]), 'tenant-two')
    const v = verdict(steps)
    assert.equal(v.confirmed, true, v.reason)
  })
})
