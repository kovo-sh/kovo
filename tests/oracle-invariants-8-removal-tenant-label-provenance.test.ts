/**
 * Proof (P1 candidate 10, over-veto): a same-tenant removal readback on a record a same-tenant peer created in-run
 * must still confirm when the record also carries the shared tenant label (`tenant_id` equal to the persona tenant).
 *
 * Member B creates a note (201) carrying `tenant_id: 'tenant-one'`; peer D's same-route DELETE gets 403, B reads the
 * note (200), member A deletes it (204), and B then reads 404. The common tenant label names every same-tenant
 * persona, so it is not the probe's ownership. Clean twins: A as the creator, and the uncreated record that names B
 * only by a scalar share field, must reject.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { assessAuthorizationImpact, type ImpactStep } from '../src/server/oracle-invariants.ts'
import {
  type ProofReceipt,
  type ReceiptTranscriptEntry,
  verifyReceipt,
} from '../src/server/proof-receipt.ts'

const ORIGIN = 'http://127.0.0.1:4413'
type Actor = ImpactStep['actor']
const persona = (handle: string): Actor =>
  ({ handle, role: 'member', tenant: 'tenant-one', auth: 'bearer', sameSite: null }) as Actor
const [A, B, D] = [persona('member_a'), persona('member_b'), persona('member_d')]
const NOTE = '/api/notes/n_b1'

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
    requestHeaders: { authorization: `Bearer parity-p1-c10-${actor.handle}` },
    responseHeaders: { 'content-type': 'application/json' },
  } as ImpactStep
}

const chain = (record: unknown, mintedBy: Actor | null): ImpactStep[] => [
  ...(mintedBy ? [step('ctl_mk', 'control', mintedBy, 'POST', '/api/notes', 201, record)] : []),
  step('ctl_peer', 'control', D, 'DELETE', NOTE, 403, { error: 'forbidden' }),
  step('ctl_b_before', 'control', B, 'GET', NOTE, 200, record),
  step('prb', 'probe', A, 'DELETE', NOTE, 204),
  step('ctl_b_after', 'control', B, 'GET', NOTE, 404, { error: 'not found' }),
]

const assess = (steps: ImpactStep[]) =>
  assessAuthorizationImpact({ impactClass: 'authorization', steps, allTranscriptSteps: steps })

function confirmed(steps: readonly ImpactStep[]): boolean {
  const entries: ReceiptTranscriptEntry[] = steps.map((s, i) => ({
    exchangeId: s.id,
    seq: i + 1,
    origin: ORIGIN,
    timestampMs: 1_700_000_000_000 + i * 100,
    step: s,
  }))
  const receipt = {
    vulnClass: 'bola',
    target: { origin: ORIGIN, method: 'DELETE', pathAndQuery: NOTE },
    exchangeIds: entries.map(e => e.exchangeId),
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: 'A member deleted a same-tenant peer note.',
  } as unknown as ProofReceipt
  return verifyReceipt(receipt, { entries }).confirmed
}

describe('P1 candidate 10: the shared tenant label does not veto a peer-created same-tenant removal', () => {
  const record = (extra: Record<string, unknown>) => ({
    id: 'n_b1',
    title: 'B plan',
    tenant_id: 'tenant-one',
    ...extra,
  })

  it('TP twin: member B created the tenant-labelled note in-run; A deleting it confirms', () => {
    const steps = chain(record({ owner: 'member_b' }), B)
    const r = assess(steps)
    assert.equal(r.satisfied, true, r.reason)
    assert.equal(confirmed(steps), true)
  })

  it('clean twin: the probe itself created the note in-run rejects', () => {
    const steps = chain(record({ owner: 'member_a' }), A)
    assert.equal(assess(steps).satisfied, false)
    assert.equal(confirmed(steps), false)
  })

  it('clean twin: the note names the probe as owner (no peer creation) rejects', () => {
    const steps = chain(record({ owner: 'member_a' }), null)
    assert.equal(assess(steps).satisfied, false)
    assert.equal(confirmed(steps), false)
  })

  it('clean twin: an uncreated note naming B only by a scalar share field rejects', () => {
    const steps = chain(record({ shared_with: 'member_b' }), null)
    assert.equal(assess(steps).satisfied, false)
    assert.equal(confirmed(steps), false)
  })
})
