/**
 * Rung-1 (`$0`, no network): lead intake reads every status of a sealed round through the canonical wire fold.
 *   TP     a write bounced to its created object stays a live probe; an anonymous login bounce proves an anchor private;
 *   CLEAN  a login sink, a canonical path move or another origin commits nothing and admits no lead.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { selectWireLeads, type SealedKisRow } from '../src/server/verify/leads/lead-admission.ts'

const ORIGIN = 'http://127.0.0.1:4432'

describe('sealed capsules', () => {
  const sealed = (
    probe: { status: number; location?: string },
    anon: { status: number; location?: string },
    over: { oracle?: string; reasonCode?: string } = {},
  ): SealedKisRow => {
    const reasonCode = over.reasonCode ?? 'missing_role_restriction_premise'
    const fact = (
      exchangeId: string,
      f: { status: number; location?: string },
      actorPersona: string | null,
    ) => ({
      exchangeId,
      seq: null,
      origin: ORIGIN,
      method: 'POST',
      path: '/items',
      status: f.status,
      actorPersona,
      actorTenant: null,
      isAnonymous: actorPersona === null,
      ...(f.location === undefined ? {} : { responseHeaders: { location: f.location } }),
    })
    return {
      id: 'kis-1',
      snapshot: {
        schemaVersion: 1,
        oracle: over.oracle ?? 'intra_tenant_rbac',
        opId: null,
        outcome: 'rejected',
        reasonCode,
        failedStage: null,
        facts: [fact('p', probe, 'member_a'), fact('n', anon, null)],
        personas: [],
        claims: { probe: 'p', anonControls: ['n'], controls: [], transcript: null },
        canaries: [],
        policyPremise: null,
        verdict: { confirmed: false, reasonCode, rejectedBy: reasonCode, reason: 'x' },
      },
    }
  }
  const leadsOf = (row: SealedKisRow) => selectWireLeads({ rows: [row], confirmed: [] }).leads

  test('TP: a write bounced to its created object, or back to its own page, stays a live probe', () => {
    for (const location of ['/items/9', '/items', '/items?saved=1'])
      assert.equal(leadsOf(sealed({ status: 303, location }, { status: 401 })).length, 1, location)
  })
  test('CLEAN: a login sink, a canonical path move or another origin commits nothing', () => {
    for (const location of ['/login', '/items/', '/en/items', 'http://127.0.0.1:9999/items/9'])
      assert.equal(leadsOf(sealed({ status: 302, location }, { status: 401 })).length, 0, location)
  })
  test('an anonymous login bounce proves the anchor is not public; any other redirect does not', () => {
    const anchored = (location: string) =>
      leadsOf(
        sealed(
          { status: 200 },
          { status: 302, location },
          {
            oracle: 'tenancy_canary',
            reasonCode: 'victim_anchor_public_or_shared',
          },
        ),
      ).map(l => l.admitClass)
    assert.deepEqual(anchored('/login?next=/items'), ['unseedable_custody'])
    assert.deepEqual(anchored('/items/public'), [])
  })
})
