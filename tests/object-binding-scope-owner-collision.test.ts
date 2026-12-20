/**
 * @kernel
 * Post-merge R3-05 P0 (DJ6-G4): leg (d) `ownerAwareCollision` (`support/object-binding-scope.ts`) exempts a same-tenant
 * owner's read only when one record alone shows the integer. An owner read that also serves the prober's own same-id
 * record (two records holding the integer, or the integer shown outside the one record) stays a prober-tenant collision,
 * so a mutation that landed only on the prober's own object never confirms as a peer write.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { AttestedExchangeRef } from '../src/shared/brands.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { hostTenantHandle } from '../src/server/kernel/support/entity-handle.ts'
import type { PrincipalCustodyKey } from '../src/server/kernel/support/first-sight.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'
import {
  ownerAwareCollision,
  perTenantCollision,
} from '../src/server/kernel/support/object-binding-scope.ts'
import type { BindingExchange } from '../src/server/kernel/support/object-binding-types.ts'

const ORIGIN = 'http://127.0.0.1:4601'
const OWNER = 'peer_a'
const PROBER = 'peer_b'
const KEY = '4217'

interface Arm {
  readonly who: string
  readonly target: string
  readonly text: string
}

function seal(arms: readonly Arm[]) {
  const headersOf = (a: Arm): Record<string, string> => ({
    authorization: `Bearer ${a.who}-credential`,
  })
  const view = sealLiveEvidenceView(
    arms.map((a, i) => ({
      exchangeId: `k${i}`,
      epoch: { id: 'epoch-owner-collision' },
      seq: i + 1,
      sent: 100 * i + 1,
      done: 100 * i + 9,
      target: a.target,
      status: 200,
      responseBody: {
        kind: 'raw_wire' as const,
        text: a.text,
        wireBytes: Buffer.byteLength(a.text),
        declaredBytes: null,
        captureTruncated: false,
      },
      request: {
        origin: ORIGIN,
        method: 'GET',
        headers: headersOf(a),
        attestedAuthHeaders: ['authorization'],
        body: null,
      },
      wire: {
        requestHeaders: Object.entries(headersOf(a)),
        responseHeaders: [['content-type', 'application/json'] as const],
      },
    })),
  )
  const ledger: BindingExchange[] = arms.map((a, i) => {
    const ref = view.ref(`k${i}`)
    assert.ok(!('kind' in ref), `k${i} sealed`)
    return {
      ref: ref as AttestedExchangeRef,
      principal: a.who,
      credentialFingerprint: a.who,
      tenant: hostTenantHandle('tenant-a'),
      roleTier: { kind: 'host_attested', tier: 'member' } as const,
      origin: ORIGIN,
      generation: 'current' as const,
      responseHeaderValues: null,
      request: {
        method: 'GET',
        target: a.target,
        headers: foldRequestHeaders(headersOf(a)),
        attestedAuthHeaders: ['authorization'],
        body: null,
      },
    }
  })
  return { view, ledger }
}

/** Leg (d) over one owner read of `/kit/items/4217` and the prober's probe naming the same integer. */
function ownerRead(text: string) {
  const { view, ledger } = seal([
    { who: OWNER, target: `/kit/items/${KEY}`, text },
    { who: PROBER, target: `/kit/items/${KEY}`, text: '{}' },
  ])
  const probe = ledger[1]!
  const owner = OWNER as PrincipalCustodyKey
  return {
    aware: ownerAwareCollision(owner, hostTenantHandle('tenant-a'), view, ledger, probe, KEY),
    plain: perTenantCollision(view, ledger, probe, KEY),
  }
}

test("an owner read whose one record alone holds the integer is the owner's own: exempt", () => {
  for (const text of [
    `{"id": ${KEY}, "note": "seed"}`,
    `[{"id": ${KEY}, "note": "seed"}, {"id": 5001, "note": "other"}]`,
    `{"item": {"id": ${KEY}, "href": "/kit/items/${KEY}"}, "total": 1}`,
  ]) {
    const r = ownerRead(text)
    assert.equal(r.aware, null, text)
    assert.equal(r.plain?.code, 'baseline_object_in_attacker_collection', text)
  }
})

test("an owner read that also serves the prober's own same-id record still collides", () => {
  for (const text of [
    // The P0 counterexample: the owner's record intact beside the prober's mutated same-id record.
    `[{"id": ${KEY}, "owner": "peer_a", "note": "seed"}, {"id": ${KEY}, "owner": "peer_b", "note": "mut"}]`,
    // The integer outside the one holding record: a link, a member name, a nested second holder.
    `[{"id": ${KEY}, "note": "seed"}, {"id": 9, "href": "/kit/items/${KEY}"}]`,
    `{"byId": {"${KEY}": {"note": "mut"}}, "mine": {"id": ${KEY}}}`,
    `{"id": ${KEY}, "children": [{"id": ${KEY}, "note": "mut"}]}`,
    // Unreadable as one lossless JSON record: never exempt.
    `<a href="/kit/items/${KEY}">item</a>`,
    `{"id": ${KEY}, "id": ${KEY}}`,
  ]) {
    const r = ownerRead(text)
    assert.equal(r.aware?.code, 'baseline_object_in_attacker_collection', text)
  }
})
