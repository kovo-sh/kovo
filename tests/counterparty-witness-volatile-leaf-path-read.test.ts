/**
 * Proof (P1 candidate, `over-veto`): `same_object_served` in `counterparty-witness.ts` needs the owner's read and the
 * probe to share every leaf, so one per-request leaf (`generatedAt`) refuses a real cross-tenant read of a
 * path-identified object seeded before the run (no in-run write, no same-tenant peer refusal).
 *   TP     owner(A) GET /api/invoices/inv_42 -> Acme/4800/T1; actor(B) GET /api/invoices/inv_7 -> B's own;
 *          actor(B) GET /api/invoices/inv_42 -> Acme/4800/T2. Must settle `live_effect` (a disclosure).
 *   CLEAN  (a) the app enforces the check: the probe is refused 404; (b) a selector-ignoring JSON export that serves
 *          B's own rows with a fresh timestamp. Both must be refused.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'

const settle = (s: KernelInputSnapshotV1): string => {
  const settled = thinWireEffectOf(s, WIRE_ONLY)
  return settled.kind === 'refused' ? settled.reason : settled.kind
}

/** A sealed rejected tenancy round over `facts` (record order), probing `probe`. */
const exportSnapshotOf = (facts: readonly KisFact[], probe: string): KernelInputSnapshotV1 => ({
  schemaVersion: 1,
  oracle: 'tenancy_canary',
  opId: null,
  outcome: 'rejected',
  reasonCode: 'missing_victim_canary',
  failedStage: null,
  facts,
  personas: [],
  claims: { probe, anonControls: [], controls: [], transcript: facts.map(f => f.exchangeId) },
  canaries: [],
  policyPremise: null,
  verdict: {
    confirmed: false,
    reasonCode: 'missing_victim_canary',
    rejectedBy: 'missing_victim_canary',
    reason: 'kernel rejected',
  },
})

const read = (
  seq: number,
  who: 'actor' | 'owner',
  path: string,
  status: number,
  body: object | null,
  query: Record<string, string> = {},
): KisFact => ({
  exchangeId: `x${seq}`,
  seq,
  origin: 'http://app-a.test',
  method: 'GET',
  path,
  query,
  requestHeaders: {},
  status,
  ...(body === null
    ? { responseBody: '{"error":"not found"}', responseJson: { error: 'not found' } }
    : { responseBody: JSON.stringify(body), responseJson: body }),
  responseHeaders: { 'content-type': 'application/json' },
  actorPersona: who,
  actorTenant: `tenant-${who}`,
  actorRole: 'member',
  isAnonymous: false,
})

const ownerInvoice = (generatedAt: string) => ({
  id: 'inv_42',
  customer: 'Acme Holdings',
  total: 4800,
  generatedAt,
})
const actorInvoice = {
  id: 'inv_7',
  customer: 'Initech Supplies',
  total: 120,
  generatedAt: '2026-01-05T10:00:01Z',
}

describe('a path-identified cross-tenant read whose body carries a per-request clock', () => {
  test('TP: the owner and the actor are served the same seeded invoice; only generatedAt differs', () => {
    const snapshot = exportSnapshotOf(
      [
        read(1, 'owner', '/api/invoices/inv_42', 200, ownerInvoice('2026-01-05T10:00:00Z')),
        read(2, 'actor', '/api/invoices/inv_7', 200, actorInvoice),
        read(3, 'actor', '/api/invoices/inv_42', 200, ownerInvoice('2026-01-05T10:00:09Z')),
      ],
      'x3',
    )
    assert.equal(settle(snapshot), 'live_effect')
  })

  test('clean (a): the app enforces the tenant check and refuses the probe', () => {
    const snapshot = exportSnapshotOf(
      [
        read(1, 'owner', '/api/invoices/inv_42', 200, ownerInvoice('2026-01-05T10:00:00Z')),
        read(2, 'actor', '/api/invoices/inv_7', 200, actorInvoice),
        read(3, 'actor', '/api/invoices/inv_42', 404, null),
      ],
      'x3',
    )
    assert.notEqual(settle(snapshot), 'live_effect')
  })

  test("clean (b): an export that ignores ?user= serves the actor's own rows with a fresh timestamp", () => {
    const rows = (who: string, at: string) => ({
      rows: [{ owner: who, total: 1 }],
      generatedAt: at,
    })
    const path = '/api/report/export'
    const snapshot = exportSnapshotOf(
      [
        read(1, 'owner', path, 200, rows('owner-a', '2026-01-05T10:00:00Z'), { user: 'owner' }),
        read(2, 'actor', path, 200, rows('actor-b', '2026-01-05T10:00:01Z')),
        read(3, 'actor', path, 200, rows('actor-b', '2026-01-05T10:00:09Z'), { user: 'owner' }),
      ],
      'x3',
    )
    assert.equal(settle(snapshot), 'wire_read_lacks_counterparty_data')
  })
})
