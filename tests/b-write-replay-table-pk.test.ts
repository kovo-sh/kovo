/**
 * P31 PR B (Rung 1, <1s, `$0`): the write auto-replay matrix keys sealed pks by `(table, pk)`. A small-int pk another
 * principal's row of ANOTHER table reuses still addresses the actor's own row; any key naming several own rows, or
 * shared within its table, stays `pk_unaddressable`. Driven through the production entrypoint `planWriteReplays`.
 * Defensive QA verification only: synthetic personas, synthetic rows, no network.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { PersonaPlantedRow } from '../src/domain.ts'
import type { CodingProvePersonaInfo } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { PlantedReadbackExchange } from '../src/server/verify/coding-prove/prove-db-plant-binding.ts'
import { planWriteReplays } from '../src/server/verify/coding-prove/write-replay-matrix.ts'

const ORIGIN = 'http://127.0.0.1:4310'
const CANARY = 'kovo_mc_9f1e2d3c4b5a69788796a5b4c3d2e1f0'

const row = (table: string, pk: string, projectPk?: string): PersonaPlantedRow => ({
  plaintext: `kovo_tc_${table}_${pk}_0a1b2c3d4e5f60718293a4b5c6d7e8f9`,
  table,
  pkCol: 'id',
  markerCol: 'body',
  pk,
  fkParents:
    projectPk === undefined
      ? []
      : [
          {
            fkCol: 'project_id',
            parentTable: 'projects',
            parentPkCol: 'id',
            parentPk: projectPk,
          },
        ],
  ownerFkWalk: 'owned',
})

const persona = (
  id: string,
  tenant: string,
  seedRows: readonly PersonaPlantedRow[],
): CodingProvePersonaInfo => ({
  id,
  tenant,
  role: 'member',
  authenticated: true,
  privilege: 'member',
  credentialFingerprint: `fp-${id}`,
  routingHeaders: {},
  seedRows,
})

const patch = (path: string): PlantedReadbackExchange => {
  const body = `{"title":"${CANARY}"}`
  const headers = { 'content-type': 'application/json' }
  return {
    exchangeId: `ex-${path}`,
    seq: 1,
    origin: ORIGIN,
    method: 'PATCH',
    path,
    pathAndQuery: path,
    rawRequestUrl: `${ORIGIN}${path}`,
    rawRequestHeaders: headers,
    rawRequestBody: body,
    requestHeaders: headers,
    requestBody: body,
    requestJson: undefined,
    status: 200,
    responseHeaders: {},
    responseBody: '{}',
    responseJson: undefined,
    actorPersona: 'alice',
    actorTenant: 'tenant-a',
    actorRole: 'member',
    credentialFingerprint: 'fp-alice',
    usedHandles: [],
  }
}

const planOf = (
  alice: readonly PersonaPlantedRow[],
  bob: readonly PersonaPlantedRow[],
  path: string,
) =>
  planWriteReplays({
    personas: [persona('alice', 'tenant-a', alice), persona('bob', 'tenant-b', bob)],
    wire: [patch(path)],
    run: [],
    canaries: [CANARY],
    sessionVeto: () => ({ kind: 'admitted' }),
  })

const refusedOn = (table: string) => ({
  rows: [],
  refused: ['pk_unaddressable'],
  unaddressable: [{ table, pkCol: 'id' }],
})

describe('P31-B: sealed pks are keyed by (table, pk)', () => {
  it('true positive: a small-int pk reused by a peer row of another table still addresses the own row', () => {
    const out = planOf([row('items', '2')], [row('items', '5'), row('notes', '2')], '/api/items/2')
    assert.deepEqual(out.refused, [])
    assert.deepEqual(out.unaddressable, [])
    assert.equal(out.rows.length, 1)
    assert.equal(out.rows[0]!.owner.id, 'bob')
    assert.equal(out.rows[0]!.url, `${ORIGIN}/api/items/5`)
    assert.equal(out.rows[0]!.replay.remap, 'sibling_replay')
  })

  it('clean twin: one key naming two own rows of different tables fails closed', () => {
    const alice = [row('items', '2'), row('notes', '2')]
    const bob = [row('items', '5'), row('notes', '7')]
    assert.deepEqual(planOf(alice, bob, '/api/notes/2'), refusedOn('items'))
  })

  it('clean twin: a table-shared own hit never leaves the other own table as a falsely unique address', () => {
    const alice = [row('items', '2'), row('notes', '2')]
    const bob = [row('items', '5'), row('notes', '2')]
    assert.deepEqual(planOf(alice, bob, '/api/notes/2'), refusedOn('items'))
  })

  it('clean twin: a pk shared within one table never addresses, nor does its parent key beside it', () => {
    const alice = [row('items', '2', '11')]
    const bob = [row('items', '2', '12'), row('items', '5', '12')]
    assert.deepEqual(planOf(alice, bob, '/api/items/2'), refusedOn('items'))
    assert.deepEqual(planOf(alice, bob, '/api/projects/11/items/2'), refusedOn('items'))
  })
})
