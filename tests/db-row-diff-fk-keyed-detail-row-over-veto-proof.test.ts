// @kernel
/**
 * QA dd82c213e (recall-302ac05f6f): a cross-tenant write to a row with a 1:1 detail row keyed by its foreign key was
 * refused as `db_row_diff_target_ambiguous` although no actor link exists. The detail row is part of the judged row's
 * entity, not a second object. Every shape that may grant the actor, or that is not declared to extend the row, rejects.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type {
  DbLinkCatalogFact,
  DbLinkCatalogTable,
  DbRowObservation,
  RowOwnerCustody,
} from '../src/server/host-db-snapshot-log.ts'
import {
  ACTOR,
  ACTOR_PK,
  assertConfirmed,
  FRONTIER,
  owned,
  OWNER,
  PEER,
  PK,
  reasonOf,
  row,
  settle,
  type BracketScenario,
  type Cells,
} from './helpers/dj-dbop-bracket.ts'

const AMBIGUOUS = 'db_row_diff_target_ambiguous'
const LINKED = 'db_row_diff_actor_linked'
type Fk = DbLinkCatalogTable['foreignKeys'][number]
const fk = (column: string, refTable: string): Fk => ({
  columns: [column],
  refTable,
  refColumns: ['id'],
})
const table = (name: string, key: string, ...foreignKeys: readonly Fk[]): DbLinkCatalogTable => ({
  table: name,
  primaryKey: [key],
  pkEngineFilled: false,
  foreignKeys,
  fractionalOrFloatColumns: [],
})
const TO_RECORD = fk('record_id', 'records')
const DETAILS = table('record_details', 'record_id', TO_RECORD, fk('editor_id', 'users'))
const catalog = (details: DbLinkCatalogTable): DbLinkCatalogFact => ({
  tables: [
    table('records', 'id', fk('project_id', 'projects')),
    table('projects', 'id'),
    table('project_members', 'id', fk('project_id', 'projects')),
    table('users', 'id'),
    table('tasks', 'id'),
    details,
  ],
})
const UNPROVEN: RowOwnerCustody = { kind: 'owner_fk_unproven', reason: 'U6' }
const detail = (owner: RowOwnerCustody = UNPROVEN, more: Cells = {}): DbRowObservation =>
  row('record_details', PK, owner, {
    record_id: ['uuid', PK],
    summary: ['text', 'long form'],
    ...more,
  })
const ACTOR_USER = row('users', ACTOR_PK, owned(ACTOR), { id: ['uuid', ACTOR_PK] })
const written = (
  links: readonly DbRowObservation[],
  linkCatalog: DbLinkCatalogFact = catalog(DETAILS),
): BracketScenario => ({
  mode: 'write',
  linkCatalog,
  frontier: [...FRONTIER, ACTOR_USER, ...links],
})

describe('a write to a row with a 1:1 detail row keyed by its foreign key', () => {
  test('TP: the write confirms with or without the detail row, unclassified or held by the owner', () => {
    assertConfirmed(written([]))
    assertConfirmed(written([detail()]))
    assertConfirmed(written([detail({ kind: 'no_owner_fk' })]))
    assertConfirmed(written([detail(owned(OWNER))]))
  })

  test('clean twin: the row names the actor, or the actor holds it', () => {
    const granting = detail(UNPROVEN, { editor_id: ['uuid', ACTOR_PK] })
    assert.equal(reasonOf(settle(written([granting]))), LINKED)
    assert.equal(reasonOf(settle(written([detail(owned(ACTOR))]))), LINKED)
  })

  test('clean twin: another holder has the row', () => {
    assert.equal(reasonOf(settle(written([detail(owned(PEER))]))), AMBIGUOUS)
  })

  test('clean twin: the key is not declared to name the judged row alone', () => {
    const others = [
      table('record_details', 'record_id'),
      table('record_details', 'record_id', fk('record_id', 'tasks')),
      table('record_details', 'record_id', TO_RECORD, fk('record_id', 'tasks')),
    ]
    for (const t of others)
      assert.equal(reasonOf(settle(written([detail()], catalog(t)))), AMBIGUOUS)
  })

  test('clean twin: no sound catalog vouches for the foreign key', () => {
    const unsound = { ...catalog(DETAILS), sqliteFkCheckPassed: false }
    assert.equal(reasonOf(settle(written([detail()], unsound))), AMBIGUOUS)
    const { linkCatalog: _, ...recorded } = written([detail()])
    assert.equal(reasonOf(settle(recorded)), AMBIGUOUS)
  })
})
