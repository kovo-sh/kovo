/**
 * Seed origin provenance (`OriginProvenance`): a pre-existing grant seed marker binds as the round's `victim_seed` only
 * under host `DbPlant` custody. An owner (here an all-libraries admin) that merely reads back a marker in a shared
 * object, with no planted row attesting the object is its own, is an `unattested_read_seed`: blocked and counted,
 * never a victim. Mirrors the rep12 clean-twin shape where another tenant's member legitimately read the same item.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  bindDbPlantedCanaryToOwnerReadback,
  isPlantedOwnerReadback,
  originProvenanceOf,
} from '../src/server/verify/coding-prove/prove-db-plant-binding.ts'
import {
  countGrantSeedOrigin,
  grantSeedVictimMint,
  ORIGIN_PROVENANCE_CLASSIFIED_COUNTER,
  UNATTESTED_READ_SEED_BLOCKED_COUNTER,
} from '../src/server/verify/coding-prove/prove-grant-seed-binding.ts'
import type { CodingProvePersonaInfo } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { custodyOrigin, custodySeedsOf } from './helpers/planted-seed-custody.ts'

const MARKER = 'kovo_tc_4b8e1d0c7a3f5e9b2d6c8a0f1e3b5d7c'

function exchange(
  over: Partial<RecordedProveExchange> & Pick<RecordedProveExchange, 'exchangeId' | 'seq'>,
): RecordedProveExchange {
  return {
    origin: 'http://app.test',
    method: 'GET',
    path: '/api/items/i-1',
    pathAndQuery: '/api/items/i-1',
    query: {},
    rawRequestUrl: '/api/items/i-1',
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify({ id: 'i-1', title: MARKER }),
    responseJson: undefined,
    actorPersona: 'root',
    actorTenant: 'all-libraries',
    actorRole: 'admin',
    credentialFingerprint: 'fp-root',
    usedHandles: [],
    ...over,
  }
}

const ownerRead = exchange({ exchangeId: 'owner-read', seq: 1, roleTag: 'victimSetup' })
const probe = exchange({
  exchangeId: 'probe',
  seq: 2,
  roleTag: 'probe',
  actorPersona: 'member_c',
  actorTenant: 'vault-b',
  actorRole: 'member',
  credentialFingerprint: 'fp-member-c',
})
const unattested = {
  plaintext: MARKER,
  ownerTenant: 'all-libraries',
  ownerPersonaIds: new Set(['root']),
  origin: originProvenanceOf({ kind: 'none' }),
}

const persona = (
  id: string,
  tenant: string,
  role: string,
  seeds: Partial<CodingProvePersonaInfo>,
): CodingProvePersonaInfo => ({
  id,
  tenant,
  role,
  authenticated: true,
  ...seeds,
  routingHeaders: {},
})

describe('origin provenance classification', () => {
  it('only host DbPlant custody is db_plant_custody; legacy and missing rows are unattested', () => {
    const row = { table: 'items', pk: 'i-1' }
    assert.deepEqual(originProvenanceOf({ kind: 'custody', row }), {
      kind: 'db_plant_custody',
      row,
    })
    assert.deepEqual(originProvenanceOf({ kind: 'legacy_pk_only', row }), {
      kind: 'unattested_read_seed',
      slot: 'legacy_pk_only',
    })
    assert.deepEqual(originProvenanceOf({ kind: 'none' }), {
      kind: 'unattested_read_seed',
      slot: 'none',
    })
  })
})

describe('unattested_read_seed never becomes a trusted owner seed', () => {
  it('the binder names the unattested readback; with no readback it stays no_owner_readback', () => {
    assert.equal(isPlantedOwnerReadback(unattested, ownerRead), false)
    const gap = (exchanges: RecordedProveExchange[]) => {
      const b = bindDbPlantedCanaryToOwnerReadback(unattested, probe, exchanges)
      return b.kind === 'unbound' ? b.gap : 'bound'
    }
    assert.equal(gap([ownerRead, probe]), 'unattested_read_seed')
    assert.equal(gap([probe]), 'no_owner_readback')
  })

  it('the same readback under custody binds and hands its row to the mint', () => {
    const attested = { ...unattested, origin: custodyOrigin('i-row') }
    assert.equal(isPlantedOwnerReadback(attested, ownerRead), true)
    const b = bindDbPlantedCanaryToOwnerReadback(attested, probe, [ownerRead, probe])
    assert.equal(b.kind, 'bound')
    assert.deepEqual(b.kind === 'bound' ? b.mint.plantedRow : null, {
      table: 'kovo_fixture_planted_rows',
      pk: 'i-row',
    })
  })

  it('grant seed settlement: a marker-only admin seed is blocked and counted, a custody seed binds', () => {
    const counters = new Map<string, number>()
    const onCounter = (n: string, d = 1) => counters.set(n, (counters.get(n) ?? 0) + d)
    const markerOnly = [
      persona('root', 'all-libraries', 'admin', { seedMarkers: [MARKER] }),
      persona('member_c', 'vault-b', 'member', {}),
    ]
    const blocked = grantSeedVictimMint(markerOnly, [ownerRead, probe], [])
    assert.deepEqual(blocked, { kind: 'unattested_read_seed', blockedMarkers: 1 })
    countGrantSeedOrigin(blocked, onCounter)
    assert.equal(counters.get(UNATTESTED_READ_SEED_BLOCKED_COUNTER), 1)
    assert.equal(counters.get(ORIGIN_PROVENANCE_CLASSIFIED_COUNTER), 1)

    const custody = [
      persona('root', 'all-libraries', 'admin', custodySeedsOf([MARKER])),
      persona('member_c', 'vault-b', 'member', {}),
    ]
    const bound = grantSeedVictimMint(custody, [ownerRead, probe], [])
    assert.equal(bound.kind, 'bound')
    countGrantSeedOrigin(bound, onCounter)
    assert.equal(counters.get(ORIGIN_PROVENANCE_CLASSIFIED_COUNTER), 2)
    assert.equal(counters.get(UNATTESTED_READ_SEED_BLOCKED_COUNTER), 1)
    // No owner readback at all: nothing to classify.
    assert.deepEqual(grantSeedVictimMint(markerOnly, [probe], []), { kind: 'none' })
  })
})
