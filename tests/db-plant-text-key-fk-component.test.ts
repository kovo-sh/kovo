/**
 * `db-plant-text-key.ts` peer-grammar inheritance for EMPTY text-keyed tables. Rung 1, hermetic, `$0`, < 1s (a hand-built
 * schema graph + an in-memory key-bounds read).
 *
 * Priority: the table's own rows; then the one structured grammar of populated same-key-name tables in its FK-connected
 * component; then the one structured grammar >= 2 populated same-key-name tables share database-wide. Unstructured keys
 * (an isolated key / value settings table) never veto; conflicting structured grammars or a lone table: no inheritance.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { KeyBounds, KeyBoundsRead } from '../src/server/runtime/lab/db-plant-reads.ts'
import type {
  DbColumnSchema,
  DbForeignKey,
  DbSchemaGraph,
  DbTableSchema,
} from '../src/server/runtime/lab/db-plant.ts'
import { textKeyShapesOf } from '../src/server/runtime/lab/db-plant-text-key.ts'

const signal = new AbortController().signal
const XID_A = '9m4e2mr0ui3e8a215n4g'
const XID_B = 'cv9g6n2te1kb4q7e0lr0'
const UUID_A = '3f1c2b4a-9d8e-4f7a-b6c5-1e2d3c4b5a69'
const UUID_B = '4f1c2b4a-9d8e-4f7a-b6c5-1e2d3c4b5a69'

const TEXT: DbColumnSchema = {
  declaredType: 'TEXT',
  valueClass: 'text',
  maxLength: null,
  fill: 'required',
}

interface Spec {
  readonly pk?: string
  readonly fks?: readonly DbForeignKey[]
  readonly keys: readonly string[]
}

/** A schema graph of single-text-key tables plus the key-bounds read over their `keys`. */
function world(specs: Readonly<Record<string, Spec>>): {
  graph: DbSchemaGraph
  keyBounds: KeyBoundsRead
  reads: string[][]
} {
  const tables = new Map<string, DbTableSchema>()
  for (const [name, s] of Object.entries(specs)) {
    const pk = s.pk ?? 'id'
    const columns = new Map<string, DbColumnSchema>([[pk, TEXT]])
    for (const fk of s.fks ?? []) columns.set(fk.column, TEXT)
    tables.set(name, {
      columns,
      primaryKey: [pk],
      foreignKeys: s.fks ?? [],
      compositeForeignKeys: 0,
      uniqueKeys: [],
    })
  }
  const reads: string[][] = []
  const keyBounds: KeyBoundsRead = async specsRead => {
    reads.push(specsRead.map(r => r.table))
    return specsRead.map(({ table }): KeyBounds => {
      const keys = [...specs[table]!.keys].sort()
      return { lo: keys[0] ?? null, hi: keys.at(-1) ?? null }
    })
  }
  return { graph: { engine: 'sqlite', tables, rowPolicies: [] }, keyBounds, reads }
}

const fk = (column: string, refTable: string): DbForeignKey => ({
  column,
  refTable,
  refColumn: 'id',
})

async function shapeOf(specs: Readonly<Record<string, Spec>>, table: string): Promise<string> {
  const { graph, keyBounds } = world(specs)
  const name = specs[table]!.pk ?? 'id'
  const shapes = await textKeyShapesOf(
    graph,
    new Map([[table, { ...TEXT, name }]]),
    keyBounds,
    signal,
  )
  return shapes.get(table)!
}

describe('an empty text-keyed table inherits its FK component grammar', () => {
  test('xid entity graph + isolated unstructured settings row: the empty FK-linked table inherits xid20', async () => {
    const specs = {
      accounts: { keys: [XID_A, XID_B] },
      sessions: { fks: [fk('account_id', 'accounts')], keys: [XID_B] },
      settings: { keys: ['app_system'] },
      oauth_approvals: { fks: [fk('account_id', 'accounts')], keys: [] },
    }
    assert.equal(await shapeOf(specs, 'oauth_approvals'), 'xid20')
  })

  test('an unstructured FK peer never vetoes its structured FK peers', async () => {
    const specs = {
      accounts: { keys: [XID_A] },
      tags: { fks: [fk('account_id', 'accounts')], keys: ['tag-1', 'tag-2'] },
      oauth_approvals: { fks: [fk('account_id', 'accounts')], keys: [] },
    }
    assert.equal(await shapeOf(specs, 'oauth_approvals'), 'xid20')
  })

  test('conflicting structured FK peers (xid20 vs uuid36): no inheritance, even with DB-wide agreement', async () => {
    const specs = {
      accounts: { keys: [XID_A] },
      invoices: { fks: [fk('account_id', 'accounts')], keys: [UUID_A] },
      oauth_approvals: { fks: [fk('account_id', 'accounts')], keys: [] },
      audit: { keys: [XID_B] },
      events: { keys: [XID_A] },
    }
    assert.equal(await shapeOf(specs, 'oauth_approvals'), 'prefixed')
  })

  test('the FK component wins over a different database-wide majority', async () => {
    const specs = {
      accounts: { keys: [XID_A] },
      oauth_approvals: { fks: [fk('account_id', 'accounts')], keys: [] },
      audit: { keys: [UUID_A] },
      events: { keys: [UUID_B] },
    }
    assert.equal(await shapeOf(specs, 'oauth_approvals'), 'xid20')
  })

  test('FK peers keyed by a differently named column do not count', async () => {
    const specs = {
      accounts: { pk: 'account_key', keys: [XID_A] },
      oauth_approvals: { fks: [fk('account_id', 'accounts')], keys: [] },
    }
    assert.equal(await shapeOf(specs, 'oauth_approvals'), 'prefixed')
  })
})

describe('an isolated empty text-keyed table falls back to the database-wide grammar', () => {
  test('>= 2 agreeing structured tables, unstructured settings ignored: inherits', async () => {
    const specs = {
      audit: { keys: [UUID_A] },
      events: { keys: [UUID_A, UUID_B] },
      settings: { keys: ['app_system'] },
      drafts: { keys: [] },
    }
    assert.equal(await shapeOf(specs, 'drafts'), 'uuid36')
  })

  test('a single structured table: no inheritance', async () => {
    const specs = {
      audit: { keys: [XID_A] },
      settings: { keys: ['app_system'] },
      drafts: { keys: [] },
    }
    assert.equal(await shapeOf(specs, 'drafts'), 'prefixed')
  })

  test('conflicting structured grammars database-wide: no inheritance', async () => {
    const specs = {
      audit: { keys: [XID_A] },
      events: { keys: [XID_B] },
      notes: { keys: [UUID_A] },
      drafts: { keys: [] },
    }
    assert.equal(await shapeOf(specs, 'drafts'), 'prefixed')
  })
})

describe("a populated table's own keys always win", () => {
  test('its own unstructured slug keys keep the prefixed shape despite xid FK peers', async () => {
    const specs = {
      accounts: { keys: [XID_A, XID_B] },
      tags: { fks: [fk('account_id', 'accounts')], keys: ['tag-1', 'tag-2'] },
    }
    assert.equal(await shapeOf(specs, 'tags'), 'prefixed')
  })

  test('a populated table needs no peer read', async () => {
    const { graph, keyBounds, reads } = world({
      accounts: { keys: [XID_A] },
      tags: { keys: ['tag-1'] },
    })
    await textKeyShapesOf(graph, new Map([['tags', { ...TEXT, name: 'id' }]]), keyBounds, signal)
    assert.deepEqual(reads, [['tags']])
  })
})
