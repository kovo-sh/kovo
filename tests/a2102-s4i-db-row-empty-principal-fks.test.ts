/**
 * The deletion of a row whose owner reference was empty, on a table that also declares a reference to something that is
 * no principal (a file and its storage bucket). Only the references to a principal have to be empty:
 *   - a file with no owner, in a bucket, is credited as a deleted row nobody held;
 *   - a file that names a principal, directly or through the folder it sits in, is not;
 *   - neither is one whose set reference leads to a row the bracket never read, nor one with no declared owner reference.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type {
  DbLinkCatalogTable,
  DbRowObservation,
  RowOwnerCustody,
} from '../src/server/host-db-snapshot-log.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  dbRowDeletionOf,
  dbRowEffectOf,
} from '../src/server/verify/policy-corroboration/db-row-effect.ts'
import {
  inlineKernelInputSnapshot,
  readKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { captureCausalProofSnapshot } from '../src/server/verify/replay/kis-extended-capsules.ts'
import { KIS_INLINE_ONLY } from '../src/server/verify/replay/kis-v3-store-codec.ts'
import {
  ACTOR,
  OWNER,
  bracketScenario,
  owned,
  row,
  type BracketScenario,
  type Cells,
} from './helpers/dj-dbop-bracket.ts'

const UNPROVEN: RowOwnerCustody = { kind: 'owner_fk_unproven', reason: 'U6' }

/** A table keyed by `id`, each `[column, refTable]` a declared foreign key to that table's `id`. */
const table = (
  name: string,
  ...fks: readonly (readonly [string, string])[]
): DbLinkCatalogTable => ({
  table: name,
  primaryKey: ['id'],
  pkEngineFilled: false,
  foreignKeys: fks.map(([column, refTable]) => ({
    columns: [column],
    refTable,
    refColumns: ['id'],
  })),
  fractionalOrFloatColumns: [],
})
const FILES = table(
  'files',
  ['user_id', 'users'],
  ['bucket_id', 'buckets'],
  ['folder_id', 'folders'],
)
const CATALOG = [
  FILES,
  table('users'),
  table('buckets'),
  table('folders', ['user_id', 'users'], ['parent_id', 'folders']),
]

const user = (id: string, who: typeof OWNER): DbRowObservation =>
  row('users', id, owned(who), { id: ['text', id] })
const folder = (id: string, userId: string | null, parentId: string | null): DbRowObservation =>
  row('folders', id, UNPROVEN, {
    id: ['text', id],
    user_id: ['text', userId],
    parent_id: ['text', parentId],
  })
const FRONTIER = [
  user('u-owner', OWNER),
  user('u-actor', ACTOR),
  row('buckets', '1', UNPROVEN, { id: ['signed_int', '1'], label: ['text', 'local disk'] }),
]

const file = (over: Cells = {}): Cells => ({
  user_id: ['text', ''],
  bucket_id: ['signed_int', '1'],
  folder_id: ['text', null],
  title: ['text', 'Shared draft'],
  ...over,
})

/** The sealed bracket of a member's deletion of `cells`, read back as the reviewer reads it. */
function deletionOf(cells: Cells, over: BracketScenario = {}) {
  const { req } = bracketScenario({
    mode: 'write',
    planted: false,
    table: 'files',
    extraTables: ['buckets', 'folders'],
    owner: UNPROVEN,
    linkCatalog: { tables: CATALOG },
    frontier: FRONTIER,
    target: { s0: cells, s1: cells, s2: 'absent', s3: 'absent' },
    ...over,
  })
  const sealed = captureCausalProofSnapshot(req, createKernel().evaluateCausalProof(req))
  const read = readKernelInputSnapshot(
    JSON.stringify(inlineKernelInputSnapshot(sealed)),
    KIS_INLINE_ONLY,
  )
  assert.ok(read.ok)
  return read.snapshot
}

describe('deletion of an unowned row that references a row that is no principal', () => {
  for (const [name, userId] of [
    ['an empty', ''],
    ['a null', null],
  ] as const)
    test(`${name} owner beside a set bucket is credited`, () => {
      const snapshot = deletionOf(file({ user_id: ['text', userId] }))
      const effect = dbRowEffectOf(snapshot)
      assert.ok(effect?.kind === 'db_row_mutation')
      assert.equal(effect.table, 'files')
      assert.deepEqual(dbRowDeletionOf(snapshot), effect)
    })

  test('a folder nobody holds, nested in another, is credited', () => {
    const frontier = [...FRONTIER, folder('f-1', null, 'f-2'), folder('f-2', null, null)]
    const effect = dbRowEffectOf(deletionOf(file({ folder_id: ['text', 'f-1'] }), { frontier }))
    assert.equal(effect?.kind, 'db_row_mutation')
  })
})

describe('clean twins: no effect is credited', () => {
  const none = (cells: Cells, over?: BracketScenario): void =>
    assert.equal(dbRowEffectOf(deletionOf(cells, over)), null)

  test('the actor deletes their own row', () => {
    none(file({ user_id: ['text', 'u-actor'] }), { owner: owned(ACTOR) })
    none(file({ user_id: ['text', 'u-actor'] }))
  })

  test('a second principal reference is set', () => {
    const twoOwners = table('files', ['user_id', 'users'], ['editor_id', 'users'])
    none(file({ editor_id: ['text', 'u-actor'] }), {
      linkCatalog: { tables: [twoOwners, ...CATALOG.slice(1)] },
    })
  })

  test('the row sits in a folder of the actor, at any depth', () => {
    const inFolder = file({ folder_id: ['text', 'f-1'] })
    none(inFolder, { frontier: [...FRONTIER, folder('f-1', 'u-actor', null)] })
    none(inFolder, {
      frontier: [...FRONTIER, folder('f-1', null, 'f-2'), folder('f-2', 'u-actor', null)],
    })
  })

  test('a set reference leads to a row or a table the bracket did not read', () => {
    none(file({ folder_id: ['text', 'f-unread'] }))
    none(file(), { linkCatalog: { tables: CATALOG.filter(t => t.table !== 'buckets') } })
  })

  test('the table declares no reference to a principal, whatever its other rows hold', () => {
    const noOwner = table('files', ['bucket_id', 'buckets'])
    none(file(), { linkCatalog: { tables: [noOwner, ...CATALOG.slice(1)] } })
    none(file(), { linkCatalog: { tables: [table('files'), ...CATALOG.slice(1)] } })
  })

  test('an update of the unowned row', () => {
    const [before, after] = [file(), file({ title: ['text', 'Edited draft'] })]
    none(before, { target: { s0: before, s1: before, s2: after, s3: after } })
  })
})
