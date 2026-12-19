/**
 * Planted-row custody closure (OB W0-B, `OBJ-BIND-SCOPE: a`): a seed marker binds as the round's `victim_seed` only when
 * EVERY owner persona carries exactly one SEALED custody row for it (`sealPlantedRow`: table, pk, pk / marker columns,
 * FK edges) and all of them attest the identical host row. A legacy `{ plaintext, table, pk }` handle (no column
 * custody) keeps its pk for read parity (`legacy_pk_only`) but is an `unattested_read_seed` that never binds; a
 * missing, duplicate, foreign or disagreeing handle is `none`. Adoption hands each owner one handle per marker.
 *
 * OB-W1B: every custody row seals the host owner-FK walk outcome (`ownerFkWalk`). An `owner_fk_foreign` row is never
 * sealed custody (it cannot masquerade as same-tenant ownership), and a persona file / sidecar custody row without the
 * sealed walk is unattested and refused (never downgraded to a legacy handle).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import {
  sameSealedCustody,
  sealedPlantedRowOf,
  sealPlantedRow,
  type PersonaPlantedRow,
} from '../src/domain.ts'
import {
  parsePersonaPlantedRows,
  PERSONA_PLANTED_ROWS_SUFFIX,
  readPersonaPlantedRowsFile,
} from '../src/server/boundary/custody/persona-planted-rows.ts'
import {
  bindDbPlantedCanaryToOwnerReadback,
  originProvenanceOf,
  plantedRowSlotOf,
  type PlantedSeedMarker,
} from '../src/server/verify/coding-prove/prove-db-plant-binding.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { runSqliteAdopt } from './helpers/db-plant-adopt-sqlite-harness.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const MARKER = 'kovo_tc_7c2e9a4f1b8d3e6a0c5f9b2d4e7a1c3f'
const OTHER_MARKER = 'kovo_tc_2b4d6f8a0c1e3a5c7e9b1d3f5a7c9e0b'
const EDGE = { fkCol: 'user_id', parentTable: 'users', parentPkCol: 'id', parentPk: '5101' }
const CUSTODY = {
  table: 'notes',
  pkCol: 'id',
  markerCol: 'body',
  pk: '7301',
  fkParents: [EDGE],
  ownerFkWalk: 'owned' as const,
}
const SEALED = sealPlantedRow(MARKER, CUSTODY)
const LEGACY: PersonaPlantedRow = { plaintext: MARKER, table: 'notes', pk: '7301' }
/** The same host row whose sealed owner-FK walk reached another tenant's anchor. */
const FOREIGN: PersonaPlantedRow = {
  plaintext: MARKER,
  ...CUSTODY,
  ownerFkWalk: 'owner_fk_foreign',
}
/** A custody-tagged row stripped of its sealed walk outcome (a hand-written / pre-OB-W1B persona-file row). */
const { ownerFkWalk: _walk, ...UNATTESTED } = SEALED

const root = mkdtempSync(join(tmpdir(), 'kovo-custody-closure-'))
after(() => rmSync(root, { recursive: true, force: true }))

function exchange(
  over: Partial<RecordedProveExchange> & Pick<RecordedProveExchange, 'exchangeId' | 'seq'>,
): RecordedProveExchange {
  return {
    origin: 'http://app.test',
    method: 'GET',
    path: '/api/notes/7301',
    pathAndQuery: '/api/notes/7301',
    query: {},
    rawRequestUrl: '/api/notes/7301',
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify({ id: 7301, body: MARKER }),
    responseJson: undefined,
    actorPersona: 'alice',
    actorTenant: 'tenant-a',
    actorRole: 'member',
    credentialFingerprint: 'fp-alice',
    usedHandles: [],
    ...over,
  }
}

const ownerRead = exchange({ exchangeId: 'owner-read', seq: 1, roleTag: 'victimSetup' })
const probe = exchange({
  exchangeId: 'probe',
  seq: 2,
  roleTag: 'probe',
  actorPersona: 'bob',
  actorTenant: 'tenant-b',
  credentialFingerprint: 'fp-bob',
})

/** The planted marker `owners` attest (one tenant), classified through the ONE custody-closure path. */
function markerOf(
  owners: readonly { readonly id: string; readonly seedRows?: readonly PersonaPlantedRow[] }[],
): PlantedSeedMarker {
  return {
    plaintext: MARKER,
    ownerTenant: 'tenant-a',
    ownerPersonaIds: new Set(owners.map(o => o.id)),
    origin: originProvenanceOf(plantedRowSlotOf(owners, MARKER)),
  }
}

const bind = (marker: PlantedSeedMarker) =>
  bindDbPlantedCanaryToOwnerReadback(marker, probe, [ownerRead, probe])

describe('sealed planted-row handles', () => {
  test('sealPlantedRow is a deep-frozen lossless copy; legacy handles never classify as sealed', () => {
    assert.deepEqual(SEALED, { plaintext: MARKER, ...CUSTODY })
    assert.ok(Object.isFrozen(SEALED) && Object.isFrozen(SEALED.fkParents))
    assert.ok(SEALED.fkParents.every(e => Object.isFrozen(e)))
    assert.notEqual(SEALED.fkParents, CUSTODY.fkParents, 'the caller array never aliases custody')
    assert.equal(sealedPlantedRowOf(SEALED), SEALED)
    assert.equal(sealedPlantedRowOf(LEGACY), null)
  })

  test('sameSealedCustody compares every custody column, FK edges order-insensitively', () => {
    const second = { ...EDGE, fkCol: 'org_id', parentTable: 'orgs', parentPk: '9' }
    const a = { ...CUSTODY, fkParents: [EDGE, second] }
    assert.ok(sameSealedCustody(a, { ...CUSTODY, fkParents: [second, EDGE] }))
    for (const drift of [
      { markerCol: 'title' },
      { pkCol: 'uuid' },
      { pk: '7302' },
      { table: 'docs' },
      { fkParents: [EDGE] },
      { fkParents: [EDGE, { ...second, parentPk: '10' }] },
      { ownerFkWalk: 'owner_fk_foreign' as const },
    ])
      assert.equal(sameSealedCustody(a, { ...a, ...drift }), false, JSON.stringify(drift))
  })
})

describe('custody closure: only a sealed, agreeing closure binds a victim_seed', () => {
  test('valid closure: co-owners attesting the identical sealed row bind with the host pk', () => {
    const owners = [
      { id: 'alice', seedRows: [SEALED] },
      { id: 'carol', seedRows: [sealPlantedRow(MARKER, CUSTODY)] },
    ]
    assert.deepEqual(plantedRowSlotOf(owners, MARKER), {
      kind: 'custody',
      row: { table: 'notes', pk: '7301' },
    })
    const out = bind(markerOf([owners[0]!]))
    assert.ok(out.kind === 'bound', JSON.stringify(out))
    assert.deepEqual(out.mint.plantedRow, { table: 'notes', pk: '7301' })
    assert.equal(out.mint.mintedInExchangeId, 'owner-read')
  })

  test('missing non-entitlement: a legacy pk-only handle is an unattested read seed, never bound', () => {
    const owners = [{ id: 'alice', seedRows: [LEGACY] }]
    assert.deepEqual(plantedRowSlotOf(owners, MARKER), {
      kind: 'legacy_pk_only',
      row: { table: 'notes', pk: '7301' },
    })
    const out = bind(markerOf(owners))
    assert.deepEqual(out, {
      kind: 'unbound',
      code: 'victim_mint_unbound',
      gap: 'unattested_read_seed',
    })
    // One legacy co-owner breaks the closure even when the other owner's row is sealed.
    const mixed = [owners[0]!, { id: 'carol', seedRows: [SEALED] }]
    assert.equal(plantedRowSlotOf(mixed, MARKER).kind, 'legacy_pk_only')
    assert.equal(bind(markerOf(mixed)).kind, 'unbound')
  })

  test('missing non-entitlement: no row, a duplicate handle, or disagreeing sealed columns fail closed', () => {
    const cases: readonly (readonly { id: string; seedRows?: readonly PersonaPlantedRow[] }[])[] = [
      [{ id: 'alice' }],
      [{ id: 'alice', seedRows: [SEALED, SEALED] }],
      [
        { id: 'alice', seedRows: [SEALED] },
        { id: 'carol', seedRows: [sealPlantedRow(MARKER, { ...CUSTODY, markerCol: 'title' })] },
      ],
      [
        { id: 'alice', seedRows: [SEALED] },
        { id: 'carol', seedRows: [sealPlantedRow(MARKER, { ...CUSTODY, fkParents: [] })] },
      ],
    ]
    for (const owners of cases) {
      assert.deepEqual(plantedRowSlotOf(owners, MARKER), { kind: 'none' }, JSON.stringify(owners))
      const out = bind(markerOf(owners))
      assert.ok(out.kind === 'unbound' && out.gap === 'unattested_read_seed', JSON.stringify(out))
    }
  })
})

describe('multi-persona isolation', () => {
  test("one persona's sealed row never attests another persona's marker", () => {
    const alice = { id: 'alice', seedRows: [SEALED] }
    const bob = { id: 'bob', seedRows: [sealPlantedRow(OTHER_MARKER, { ...CUSTODY, pk: '7302' })] }
    assert.equal(plantedRowSlotOf([alice], MARKER).kind, 'custody')
    assert.deepEqual(plantedRowSlotOf([bob], MARKER), { kind: 'none' })
    assert.deepEqual(plantedRowSlotOf([alice, bob], MARKER), { kind: 'none' })
    assert.deepEqual(plantedRowSlotOf([alice], OTHER_MARKER), { kind: 'none' })
  })

  test("a persona file / vault sidecar never carries a row naming another persona's marker", () => {
    assert.deepEqual(parsePersonaPlantedRows([SEALED], [MARKER]), [SEALED])
    assert.throws(() => parsePersonaPlantedRows([SEALED], [OTHER_MARKER]), /distinct canaryMarkers/)
    assert.throws(
      () => parsePersonaPlantedRows([SEALED, LEGACY], [MARKER]),
      /distinct canaryMarkers/,
    )
    const cred = join(root, 'cred-v1')
    const v1 = JSON.stringify({ v: 1, rows: [SEALED] })
    writeFileSync(cred + PERSONA_PLANTED_ROWS_SUFFIX, v1, { mode: 0o600 })
    assert.throws(() => readPersonaPlantedRowsFile(cred, [MARKER]), /malformed/)
  })

  test('seed adoption hands each owner ONE sealed handle per marker, never a foreign row (real process)', async t => {
    const seed = `
      CREATE TABLE users (id INTEGER PRIMARY KEY, email VARCHAR(255) NOT NULL UNIQUE);
      CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL, user_id INTEGER NOT NULL REFERENCES users(id));
      INSERT INTO users VALUES (5101, 'alice@lab.test'), (5102, 'bob@lab.test');
      INSERT INTO notes VALUES (7301, '${MARKER}', 5101), (7302, '${OTHER_MARKER}', 5102);
    `
    const { res, entries } = await runSqliteAdopt(t, root, seed, [
      { persona: 'alice', plaintext: MARKER },
      { persona: 'alice', plaintext: MARKER },
      { persona: 'bob', plaintext: OTHER_MARKER },
    ])
    assert.equal(res.status, 0, res.stderr)
    const alice = entries.find(e => e.handle === 'alice')!
    const bob = entries.find(e => e.handle === 'bob')!
    assert.deepEqual(alice.plantedRows, [{ plaintext: MARKER, ...CUSTODY }])
    const bobEdge = { ...EDGE, parentPk: '5102' }
    assert.deepEqual(bob.plantedRows, [
      { plaintext: OTHER_MARKER, ...CUSTODY, pk: '7302', fkParents: [bobEdge] },
    ])
    assert.equal(plantedRowSlotOf([{ seedRows: alice.plantedRows }], MARKER).kind, 'custody')
    assert.deepEqual(plantedRowSlotOf([{ seedRows: alice.plantedRows }], OTHER_MARKER), {
      kind: 'none',
    })
  })
})

describe('sealed owner-FK walk (owner_fk_foreign never masquerades as same-tenant custody)', () => {
  test('an owner_fk_foreign row is never sealed custody: the slot keeps the pk only and never binds', () => {
    assert.equal(sealedPlantedRowOf(FOREIGN), null)
    assert.deepEqual(plantedRowSlotOf([{ seedRows: [FOREIGN] }], MARKER), {
      kind: 'legacy_pk_only',
      row: { table: 'notes', pk: '7301' },
    })
    const owners = [{ id: 'alice', seedRows: [FOREIGN] }]
    assert.deepEqual(bind(markerOf(owners)), {
      kind: 'unbound',
      code: 'victim_mint_unbound',
      gap: 'unattested_read_seed',
    })
    // A foreign co-owner handle breaks the closure even beside an owned sealed row of the identical host row.
    const mixed = [
      { id: 'alice', seedRows: [SEALED] },
      { id: 'carol', seedRows: [FOREIGN] },
    ]
    assert.equal(plantedRowSlotOf(mixed, MARKER).kind, 'legacy_pk_only')
    assert.equal(bind(markerOf(mixed)).kind, 'unbound')
  })

  test('persona files refuse custody rows without the sealed walk, and owner_fk_foreign rows', () => {
    assert.throws(
      () => parsePersonaPlantedRows([UNATTESTED], [MARKER]),
      /lack host-attested custody metadata \(ownerFkWalk\) at 0/,
    )
    assert.throws(
      () =>
        parsePersonaPlantedRows(
          [LEGACY, { ...UNATTESTED, plaintext: OTHER_MARKER }],
          [MARKER, OTHER_MARKER],
        ),
      /lack host-attested custody metadata \(ownerFkWalk\) at 1/,
    )
    assert.throws(() => parsePersonaPlantedRows([FOREIGN], [MARKER]), /not owner-attested/)
    assert.throws(
      () => parsePersonaPlantedRows([{ ...SEALED, ownerFkWalk: 'adopted' }], [MARKER]),
      /plantedRows is invalid/,
    )
    // A legacy handle (no column custody) still parses: read-mode pk compat, never custody.
    assert.deepEqual(parsePersonaPlantedRows([LEGACY], [MARKER]), [LEGACY])
  })

  test('vault sidecars: an unattested custody row is malformed; a foreign row never reads back as custody', () => {
    const unattested = join(root, 'cred-unattested')
    writeFileSync(
      unattested + PERSONA_PLANTED_ROWS_SUFFIX,
      JSON.stringify({ v: 2, rows: [UNATTESTED] }),
      { mode: 0o600 },
    )
    assert.throws(() => readPersonaPlantedRowsFile(unattested, [MARKER]), /malformed/)
    const v1Foreign = join(root, 'cred-v1-foreign')
    writeFileSync(
      v1Foreign + PERSONA_PLANTED_ROWS_SUFFIX,
      JSON.stringify({ v: 1, rows: [FOREIGN] }),
      { mode: 0o600 },
    )
    assert.throws(() => readPersonaPlantedRowsFile(v1Foreign, [MARKER]), /malformed/)
    const foreign = join(root, 'cred-foreign')
    writeFileSync(
      foreign + PERSONA_PLANTED_ROWS_SUFFIX,
      JSON.stringify({ v: 2, rows: [FOREIGN] }),
      { mode: 0o600 },
    )
    const rows = readPersonaPlantedRowsFile(foreign, [MARKER])
    assert.deepEqual(rows, [FOREIGN])
    assert.equal(plantedRowSlotOf([{ seedRows: rows }], MARKER).kind, 'legacy_pk_only')
  })
})
