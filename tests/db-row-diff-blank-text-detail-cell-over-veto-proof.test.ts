// @kernel
/**
 * Proof (P1 candidate 6): a cross-tenant write to a row whose declared 1:1 detail row holds prose beside a blank text
 * column (`subtitle = ''`, the usual default of an optional text column) is refused as `db_row_diff_target_ambiguous`,
 * though the same row with `subtitle = NULL` confirms. A blank cell states no flag, level, code or reference.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { DbLinkCatalogFact } from '../src/server/host-db-snapshot-log.ts'
import {
  ACTOR,
  ACTOR_PK,
  assertConfirmed,
  FRONTIER,
  owned,
  PK,
  reasonOf,
  recordCells,
  row,
  settle,
  wire,
  type BracketScenario,
  type Cells,
} from './helpers/dj-dbop-bracket.ts'

const AMBIGUOUS = 'db_row_diff_target_ambiguous'
const linkCatalog: DbLinkCatalogFact = {
  tables: ['records', 'projects', 'project_members', 'users', 'record_details'].map(table => ({
    table,
    primaryKey: [table === 'record_details' ? 'record_id' : 'id'],
    pkEngineFilled: false,
    foreignKeys:
      table === 'record_details'
        ? [{ columns: ['record_id'], refTable: 'records', refColumns: ['id'] }]
        : [],
    fractionalOrFloatColumns: [],
  })),
}
/** The actor's served write to the owner's record, which holds a detail row of `cells`. */
const beside = (cells: Cells): BracketScenario => ({
  mode: 'write',
  linkCatalog,
  frontier: [
    ...FRONTIER,
    row('users', ACTOR_PK, owned(ACTOR), { id: ['uuid', ACTOR_PK], role: ['text', 'partner'] }),
    row(
      'record_details',
      PK,
      { kind: 'owner_fk_unproven', reason: 'U6' },
      { record_id: ['uuid', PK], ...cells },
    ),
  ],
})
const PROSE: Cells = { summary: ['text', 'a long form of the plan'] }
const BLANK: Cells = { ...PROSE, subtitle: ['text', ''] }

describe('a cross-tenant write to a row whose 1:1 detail row holds a blank text column', () => {
  test('control: the write confirms when the optional column is NULL', () => {
    assertConfirmed(beside({ ...PROSE, subtitle: ['text', null] }))
  })

  test('TP twin: the same write confirms when the optional column is blank', () => {
    assertConfirmed(beside(BLANK))
  })

  test('clean twin: the app refuses the actor and the record never moves', () => {
    const refused: BracketScenario = {
      ...beside(BLANK),
      probe: wire(ACTOR, 'PATCH', `/api/records/${PK}`, 403, undefined, { exported: true }),
      target: { s2: recordCells(), s3: recordCells() },
    }
    assert.equal(reasonOf(settle(refused)), 'db_row_diff_probe_not_served')
  })

  const POLICY: Readonly<Record<string, Cells>> = {
    'a tier beside prose and a blank': { ...BLANK, minimum_tier: ['text', 'silver'] },
    'a flag beside prose and a blank': { ...BLANK, partners_may_edit: ['boolean', 'true'] },
    'blank cells alone': { summary: ['text', ''], subtitle: ['text', ''] },
    'blank and unset cells alone': { summary: ['text', null], subtitle: ['text', ''] },
  }
  for (const [name, cells] of Object.entries(POLICY))
    test(`clean twin: the detail row may state a grant (${name})`, () => {
      assert.equal(reasonOf(settle(beside(cells))), AMBIGUOUS)
    })
})
