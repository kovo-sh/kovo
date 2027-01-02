/**
 * @kernel
 * QA-5F6F7F95E n8 (`kernel/support/hydrate-5.ts`): `selectStateTransitionPair` orders `from` before `to` on host spans
 * (causal host order), never raw send time: a `from` read still in flight when `to` was sent is no transition.
 * A rejecting FP pin (admitted before the fix) sits beside its clean positive twin.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { selectStateTransitionPair, type HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'

const SIG = 'host-sig-0123456789abcdef'
const T0 = 1_796_000_000_000
const actor = {
  handle: 'member_a',
  role: 'member',
  tenant: 'org_a',
  auth: 'bearer',
  sameSite: null,
}

const entry = (
  id: string,
  arm: 'control' | 'probe',
  method: string,
  pq: string,
  json: unknown,
  sent: number,
  done: number,
): HydratableEntry =>
  ({
    exchangeId: id,
    timestampMs: T0 + sent,
    startedAt: T0 + sent,
    endedAt: T0 + done,
    actorPersona: 'member_a',
    hostSignature: SIG,
    step: {
      id,
      arm,
      method,
      pathAndQuery: pq,
      route: pq.split('?')[0],
      status: method === 'GET' ? 200 : 201,
      json,
      actor,
      requestHeaders: {},
    },
  }) as HydratableEntry

describe('selectStateTransitionPair orders from -> to on host spans', () => {
  const helpers = {
    actorOf: (e: HydratableEntry) => e.actorPersona ?? null,
    probeTenantOf: () => null,
    entryMatchesEntity: () => true,
    anonActorRe: /^anonymous$/,
  }
  const pair = (from: [number, number], to: [number, number]) =>
    selectStateTransitionPair(
      'state:order_1',
      [entry('from', 'probe', 'GET', '/api/orders/1', { s: 'a' }, ...from)],
      [entry('to', 'probe', 'GET', '/api/orders/1', { s: 'b' }, ...to)],
      new Set(),
      helpers,
    )
  it('clean twin: from completed before to was sent', () => {
    assert.equal(pair([100, 140], [200, 240]).ok, true)
  })
  it('rejects a from read still in flight when to was sent (straddle FP)', () => {
    const r = pair([100, 300], [200, 400])
    assert.equal(r.ok, false)
    if (!r.ok) assert.equal(r.reason, 'non_monotonic')
  })
})
