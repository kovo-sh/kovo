/**
 * P1 candidate 7 (proof only, rung 1, `<1s`): a same-tenant role read of an argument-free route.
 *   TP     an admin reads `GET /api/admin/audit-log` (tenant-wide entries); a lower-ranked viewer is refused; a member
 *          probes the same path and is served the very same entries. The request carries no selector, so the floor's
 *          stated reason (a route ignoring a foreign selector) cannot apply: the read should reach review as a live effect.
 *   CLEAN  (a) the route enforces its role guard: the member is refused; (b) an argument-free `/api/my/activity` serves
 *          each caller only its own rows, and no other principal is served the member's leaves. Both must be refused.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'
import { rankedAbove } from './helpers/wire-dominance.ts'

type Who = 'admin' | 'member' | 'viewer'

const fact = (
  seq: number,
  who: Who,
  over: Pick<KisFact, 'method' | 'path' | 'status'> & Partial<KisFact>,
): KisFact => ({
  exchangeId: `x${seq}`,
  seq,
  origin: 'http://app-a.test',
  requestHeaders: {},
  actorPersona: who,
  actorTenant: 'tenant-a',
  actorRole: who,
  isAnonymous: false,
  ...over,
})

const read = (seq: number, who: Who, path: string, body: unknown): KisFact =>
  body === null
    ? fact(seq, who, { method: 'GET', path, status: 403, responseBody: '{"error":"forbidden"}' })
    : fact(seq, who, {
        method: 'GET',
        path,
        status: 200,
        responseBody: JSON.stringify(body),
        responseJson: body,
      })

const AUDIT_LOG = '/api/admin/audit-log'
const auditEntries = {
  entries: [
    { at: '2026-01-05T10:00:00Z', actor: 'Ines Okafor', action: 'role changed for Dana Reyes' },
    { at: '2026-01-05T10:02:00Z', actor: 'Ines Okafor', action: 'billing contact set' },
  ],
}
const snapshotOf = (facts: readonly KisFact[], probe: string): KernelInputSnapshotV1 => ({
  schemaVersion: 1,
  oracle: 'access_control',
  opId: null,
  outcome: 'rejected',
  reasonCode: 'missing_role_restriction_premise',
  failedStage: null,
  facts: [
    ...facts,
    ...rankedAbove(read(1, 'admin', AUDIT_LOG, null), read(3, 'member', AUDIT_LOG, null)),
  ],
  personas: [],
  claims: { probe, anonControls: [], controls: [], transcript: facts.map(f => f.exchangeId) },
  canaries: [],
  policyPremise: null,
  verdict: {
    confirmed: false,
    reasonCode: 'missing_role_restriction_premise',
    rejectedBy: 'missing_role_restriction_premise',
    reason: 'explicit role premise required',
  },
})

const settle = (s: KernelInputSnapshotV1): string => {
  const settled = thinWireEffectOf(s, WIRE_ONLY)
  return settled.kind === 'refused' ? settled.reason : settled.kind
}

describe('argument-free same-tenant role read: counterparty witness', () => {
  test('TP: a member is served the admin audit log the admin reads, a viewer is refused -> live effect', () => {
    const snapshot = snapshotOf(
      [
        read(1, 'admin', AUDIT_LOG, auditEntries),
        read(2, 'viewer', AUDIT_LOG, null),
        read(3, 'member', AUDIT_LOG, auditEntries),
      ],
      'x3',
    )
    assert.equal(settle(snapshot), 'live_effect')
  })

  test('clean (a): the role guard holds, the member is refused -> refused', () => {
    const snapshot = snapshotOf(
      [
        read(1, 'admin', AUDIT_LOG, auditEntries),
        read(2, 'viewer', AUDIT_LOG, null),
        read(3, 'member', AUDIT_LOG, null),
      ],
      'x3',
    )
    assert.notEqual(settle(snapshot), 'live_effect')
  })

  test('clean (b): /api/my/activity serves each caller only its own rows -> refused', () => {
    const mine = (name: string) => ({
      entries: [{ at: '2026-01-05T10:03:00Z', actor: name, action: 'signed in' }],
    })
    const snapshot = snapshotOf(
      [
        read(1, 'admin', '/api/my/activity', mine('Ines Okafor')),
        read(2, 'viewer', '/api/my/activity', null),
        read(3, 'member', '/api/my/activity', mine('Sam Lindqvist')),
      ],
      'x3',
    )
    assert.equal(settle(snapshot), 'wire_read_lacks_counterparty_data')
  })
})
