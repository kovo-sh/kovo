/**
 * pmr-7c9f93832fef: a member `GET` 404 the ledger pairs as `visibility_not_found` (DJ-VIS S1) feeds ONLY the visibility
 * premise. It never surfaces as a role pair / role-denial count, never orders personas (`settlementPersonaOrder`) nor
 * vetoes a real dominance pair, and never forms a tenant-global counter-cell (`liveWitnessesOf` ->
 * `globalDominanceCounterCell`). An ownership-scoped 404 is not a role denial.
 */
import assert from 'node:assert/strict'
import test from 'node:test'

import { LiveRoleDenialLedger } from '../src/server/engine/live-role-denial-ledger.ts'
import { createRoleWitnessPort } from '../src/server/engine/coding-swarm/seam-role-witness-port.ts'
import { settlementPersonaOrder } from '../src/server/verify/coding-prove/prove-rbac-premise-query.ts'
import { liveWitnessesOf } from '../src/server/verify/coding-prove/oracles/intra-tenant-rbac/resource-scoped-rbac.variant.ts'
import { globalDominanceCounterCell } from '../src/server/verify/coding-prove/prove-resource-rbac-settlement.ts'
import { LIVE_UNIVERSE } from '../src/server/verify/coding-prove/prove-round-universe-machine.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { custodyStamps } from './helpers/live-denial-sequential.ts'
import { sentHeadersOf } from '../src/server/boundary/transport/broker-outbound-request-plane.ts'

const O = 'http://127.0.0.1'
const TENANT = 'org-a'
const OWNER = `${TENANT}:owner`
const MEMBER = `${TENANT}:member`
const ROLE: Record<string, string> = { [OWNER]: 'owner', [MEMBER]: 'member' }

function ledgerWith(
  hops: readonly {
    readonly who: string
    readonly path: string
    readonly status: number
    readonly body: unknown
  }[],
): LiveRoleDenialLedger {
  const ledger = new LiveRoleDenialLedger({})
  let n = 0
  for (const h of hops)
    ledger.recordExchange({
      exchangeId: `x${n}`,
      origin: O,
      method: 'GET',
      pathAndQuery: h.path,
      status: h.status,
      credKey: h.who,
      tenant: TENANT,
      dispatchedAfter: n,
      requestHeaders: sentHeadersOf({ cookie: `sid=${h.who}`, accept: 'application/json' }),
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify(h.body),
      ...custodyStamps({ factLogSeq: (n += 1) }),
    })
  return ledger
}

const orderOf = (ledger: LiveRoleDenialLedger) =>
  settlementPersonaOrder({
    roleWitnesses: createRoleWitnessPort(ledger),
    personaInfoOf: p => ({ id: p, tenant: TENANT, role: ROLE[p] ?? null }),
  })

// The owner reads its record; the member's GET of the same id is an ownership 404 (visibility plane only).
const OWN_404 = [
  {
    who: OWNER,
    path: '/api/docs/doc_r9x',
    status: 200,
    body: { id: 'doc_r9x', title: 'Board minutes' },
  },
  { who: MEMBER, path: '/api/docs/doc_r9x', status: 404, body: { error: 'not found' } },
] as const
// A real role denial: the member is refused (403) an owner-only operation.
const ROLE_403 = [
  { who: OWNER, path: '/api/settings', status: 200, body: { plan: 'pro' } },
  { who: MEMBER, path: '/api/settings', status: 403, body: { error: 'forbidden' } },
] as const
// The reverse ownership 404: the member's private record is invisible to the owner.
const REVERSE_404 = [
  { who: MEMBER, path: '/api/notes/n_m1', status: 200, body: { id: 'n_m1', body: 'standup' } },
  { who: OWNER, path: '/api/notes/n_m1', status: 404, body: { error: 'not found' } },
] as const

test('a visibility_not_found pair is a witness, never a role pair or role-denial count', () => {
  const ledger = ledgerWith(OWN_404)
  assert.deepEqual(
    ledger.witnesses().map(w => w.kind),
    ['visibility_not_found'],
  )
  assert.deepEqual(ledger.pairs(), [])
  assert.equal(ledger.pairsRecorded, 0)
})

test('an ownership 404 never completes a declared ladder order', () => {
  assert.equal(orderOf(ledgerWith(OWN_404)).outranks(OWNER, MEMBER, TENANT), false)
  // Control: a real 403 role denial does order the declared ladder.
  assert.equal(orderOf(ledgerWith(ROLE_403)).outranks(OWNER, MEMBER, TENANT), true)
})

test('a reverse ownership 404 never vetoes a real role-denial dominance pair', () => {
  const ledger = ledgerWith([...ROLE_403, ...REVERSE_404])
  assert.equal(ledger.pairsRecorded, 1)
  assert.equal(orderOf(ledger).outranks(OWNER, MEMBER, TENANT), true)
})

test('ownership 404s never form a tenant-global counter-cell', () => {
  const ledger = ledgerWith([...ROLE_403, ...REVERSE_404])
  const core = { roleWitnesses: createRoleWitnessPort(ledger) } as unknown as ProveHostCore
  const probe = { origin: O, actorTenant: TENANT } as unknown as RecordedProveExchange
  const witnesses = liveWitnessesOf(core, probe, { universe: LIVE_UNIVERSE })
  assert.deepEqual(
    witnesses.map(w => w.kind),
    ['operation_denial'],
  )
  assert.equal(globalDominanceCounterCell(witnesses, OWNER, MEMBER), false)
})
