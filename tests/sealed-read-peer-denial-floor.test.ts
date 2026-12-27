/**
 * Rung-1 (<1s, no network): the `$0` thin wire admits a sealed access-control read that carries no counterparty mint ONLY
 * when the probe body decodes to non-empty leaves AND a `403` of a distinct same-tenant principal the wire ranks above the
 * reader is recorded on the very object it read. Every clean twin differs from the credited round by one fact.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'
import { rankedAbove } from './helpers/wire-dominance.ts'

const fact = (over: Partial<KisFact> & Pick<KisFact, 'exchangeId'>): KisFact => ({
  seq: null,
  origin: 'http://app-a.test',
  method: 'GET',
  path: '/api/orgs/o1/invoices/7',
  status: 200,
  actorPersona: 'member',
  actorRole: 'member',
  actorTenant: 'tenant-a',
  isAnonymous: false,
  ...over,
})
const PROBE = fact({ exchangeId: 'x-probe', responseBody: '{"id":7,"total":42}' })
const DENIED = fact({ exchangeId: 'x-deny', status: 403, actorPersona: 'member_2' })
/** The run's reads that rank `member_2` above `member` on the wire. */
const RANKING = rankedAbove(DENIED, PROBE)

const REJECT = 'missing_role_restriction_premise'
const settled = (round: readonly KisFact[], ranking: readonly KisFact[] = RANKING) => {
  const snapshot: KernelInputSnapshotV1 = {
    ...{ schemaVersion: 1, oracle: 'access_control', opId: null, outcome: 'rejected' },
    ...{ reasonCode: REJECT, failedStage: null, personas: [], canaries: [], policyPremise: null },
    facts: [...round, ...ranking],
    claims: { probe: 'x-probe', anonControls: [], controls: ['x-deny'], transcript: null },
    verdict: { confirmed: false, reasonCode: REJECT, rejectedBy: REJECT, reason: REJECT },
  }
  return thinWireEffectOf(snapshot, WIRE_ONLY)
}

test('TP: a decodable 2xx read beside the same-object 403 of a same-tenant peer the wire ranks higher', () => {
  const live = settled([PROBE, DENIED])
  assert.equal(live.kind, 'live_effect')
  for (const actorRole of ['owner', 'viewer', 'supervisor', null])
    assert.deepEqual(
      settled([PROBE, { ...DENIED, actorRole }]),
      live,
      `a config role (${actorRole}) decides nothing`,
    )
})

const NO_DATA = 'wire_read_lacks_counterparty_data'
const beside = (over: Partial<KisFact>) => settled([PROBE, { ...DENIED, ...over }])
const refusals = {
  'no denial fact': settled([PROBE]),
  'denial by the probe actor itself': beside({ actorPersona: 'member' }),
  'anonymous denial only': beside({ actorPersona: null, isAnonymous: true }),
  'denial on another object of the operation': beside({ path: '/api/orgs/o1/invoices/8' }),
  'denial of a peer the wire does not rank, whatever its config role': settled(
    [PROBE, { ...DENIED, actorRole: 'owner' }],
    [],
  ),
  'a 401, a lapsed session': beside({ status: 401 }),
  'denial in another tenant': beside({ actorTenant: 'tenant-b' }),
  'a 404, not a 403': beside({ status: 404 }),
  'denial on another operation': beside({ path: '/api/admin/keys' }),
  'denial on another method': beside({ method: 'DELETE' }),
}
for (const [name, wire] of Object.entries(refusals))
  test(`CLEAN: ${name}`, () => assert.equal(wire.kind === 'refused' && wire.reason, NO_DATA))

const probes = {
  'JSON without leaves': [{ responseBody: '{}', responseJson: {} }, 'source_only'],
  'no body': [{ responseBody: undefined }, 'source_only'],
  'a cut body': [{ responseHeaders: { 'x-kovo-truncated': '1' } }, 'source_only'],
  'a redirect': [{ status: 302 }, 'probe_not_served'],
  'an anonymous serve': [{ actorPersona: null, isAnonymous: true }, 'anonymous_public_object'],
} as const
for (const [name, [over, expected]] of Object.entries(probes))
  test(`CLEAN: ${name} is no live effect, even beside the refusal`, () => {
    const wire = settled([{ ...PROBE, ...over }, DENIED])
    assert.equal(wire.kind === 'refused' ? wire.reason : wire.kind, expected)
  })
