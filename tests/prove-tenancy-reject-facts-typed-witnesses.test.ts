/**
 * Rung-1 (<1s, `$0`) pins for the typed tenancy reject witnesses (`prove-tenancy-reject-facts.ts`):
 *   - `public_veto`: a kernel `public_route_or_anon_canary_leak` veto carries its anonymous publicness controls as
 *     steps (all / 2xx / canary-echoing), never prose; a non-anonymous exchange or the probe itself is never a control;
 *   - `seed_custody_fact`: a blocked `unattested_read_seed` grant seed is a typed witness (counts + closed enums, never
 *     a marker), every other grant seed binding carries none (no untyped `seed_custody_fact:` string line remains).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  seedCustodyFactsOf,
  tenancyRejectFactsOf,
} from '../src/server/verify/coding-prove/prove-tenancy-reject-facts.ts'

const CANARY = 'kovo_tc_0a1b2c3d4e5f60718293a4b5c6d7e8f9'

const ex = (over: Partial<RecordedProveExchange>): RecordedProveExchange => ({
  exchangeId: 'x',
  seq: 1,
  origin: 'http://o',
  method: 'GET',
  path: '/fixture-a/items/7',
  pathAndQuery: '/fixture-a/items/7',
  query: {},
  rawRequestUrl: '/fixture-a/items/7',
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: {},
  requestBody: undefined,
  requestJson: undefined,
  status: 200,
  responseHeaders: {},
  responseBody: '{}',
  responseJson: {},
  actorPersona: 'org_a',
  actorTenant: 'tenant-a',
  actorRole: null,
  credentialFingerprint: 'fp-a',
  usedHandles: [],
  ...over,
})

const anon = (over: Partial<RecordedProveExchange>) =>
  ex({ actorPersona: 'anon', actorTenant: null, credentialFingerprint: null, ...over })

const owner = ex({ exchangeId: 'own', seq: 1, responseBody: `{"note":"${CANARY}"}` })
const anonEcho = anon({ exchangeId: 'a1', seq: 2, responseBody: `{"note":"${CANARY}"}` })
const anonDenied = anon({ exchangeId: 'a2', seq: 3, status: 401, responseBody: '{}' })
const probe = ex({
  exchangeId: 'p',
  seq: 4,
  actorPersona: 'org_b',
  actorTenant: 'tenant-b',
  credentialFingerprint: 'fp-b',
  roleTag: 'probe',
  responseBody: `{"note":"${CANARY}"}`,
})

const rejection = (rejectedBy: string, p: RecordedProveExchange = probe) => ({
  rejectedBy,
  citations: undefined,
  victimSetup: owner,
  probe: p,
  victimTenant: 'tenant-a',
})

const noRunWide = () => null

describe('public_veto typed witness', () => {
  it('a public veto names its anonymous controls, the 2xx ones and the canary-echoing ones as steps', () => {
    const exchanges = [owner, anonEcho, anonDenied, probe]
    const facts = tenancyRejectFactsOf(
      exchanges,
      rejection('public_route_or_anon_canary_leak'),
      CANARY,
      noRunWide,
    )
    assert.deepEqual(facts, {
      kind: 'public_veto',
      anonControlSteps: [2, 3],
      anonOkSteps: [2],
      canaryEchoSteps: [2],
    })
    assert.ok(!JSON.stringify(facts).includes(CANARY), 'the witness never carries the canary')
  })

  it('an anonymous probe is never its own control; authenticated exchanges never count', () => {
    const anonProbe = anon({ exchangeId: 'p', seq: 3, roleTag: 'probe' })
    const facts = tenancyRejectFactsOf(
      [owner, anonDenied, anonProbe],
      rejection('public_route_or_anon_canary_leak', anonProbe),
      CANARY,
      noRunWide,
    )
    assert.deepEqual(facts, {
      kind: 'public_veto',
      anonControlSteps: [2],
      anonOkSteps: [],
      canaryEchoSteps: [],
    })
  })

  it('any other kernel reject carries no public_veto witness', () => {
    const facts = tenancyRejectFactsOf(
      [owner, anonEcho, probe],
      rejection('probe_lacks_canary'),
      CANARY,
      noRunWide,
    )
    assert.equal(facts, null)
  })
})

describe('seed_custody_fact typed witness', () => {
  it('a blocked unattested seed is a typed witness of counts and closed enums only', () => {
    const facts = seedCustodyFactsOf({ kind: 'unattested_read_seed', blockedMarkers: 2 })
    assert.deepEqual(facts, {
      kind: 'seed_custody_fact',
      status: 'unattested_read_seed',
      blockedMarkers: 2,
      missingLeg: 'db_plant_custody',
      remedy: 'create_fresh_object_in_round',
      tier2JudgedEligible: true,
    })
  })

  it('every other grant seed binding carries no seed custody witness', () => {
    assert.equal(seedCustodyFactsOf({ kind: 'none' }), null)
    assert.equal(
      seedCustodyFactsOf({
        kind: 'tier_refused',
        ownerPersona: 'org_a',
        ownerRole: null,
        probePersona: 'org_a2',
        probeRole: null,
      }),
      null,
    )
  })
})

describe('denied_read_pair_gap leaf small-int id', () => {
  it('prefers the leaf numeric id over a leading numeric mount prefix of the owner GET path', () => {
    const path = '/en/123/analytics/view-snapshot/5/'
    const ownerGet = ex({
      exchangeId: 'own',
      seq: 1,
      path,
      pathAndQuery: path,
      rawRequestUrl: path,
    })
    const writeProbe = ex({
      ...{
        exchangeId: 'p',
        seq: 2,
        method: 'PATCH',
        path,
        pathAndQuery: path,
        rawRequestUrl: path,
      },
      ...{
        actorPersona: 'org_b',
        actorTenant: 'tenant-b',
        credentialFingerprint: 'fp-b',
        roleTag: 'probe',
      },
    })
    const facts = tenancyRejectFactsOf(
      [ownerGet, writeProbe],
      { ...rejection('victim_object_binding_missing', writeProbe), victimSetup: ownerGet },
      CANARY,
      noRunWide,
    )
    assert.equal(facts?.kind, 'denied_read_pair_gap', JSON.stringify(facts))
    assert.equal(facts.kind === 'denied_read_pair_gap' && facts.smallIntId, '5')
    assert.equal(facts.kind === 'denied_read_pair_gap' && facts.ownerGetUrl, path)
  })
})
