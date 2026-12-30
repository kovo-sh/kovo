/**
 * Composite foreign keys across the lab DB plane (Rung 1, hermetic SQLite via node:sqlite, `$0`, < 5s). A multi-tenant
 * schema pins children by `FOREIGN KEY (tenant_id, project_id) REFERENCES projects (tenant_id, id)`:
 *   - the catalog keeps every composite FK structured, never a count nor a flattened single-column FK;
 *   - custody walks it (`tasks -> projects -> tenants`) only while every component is non-NULL (`MATCH SIMPLE`);
 *   - a composite share row is a grant-frontier link, and one the walk cannot follow names its table `fk_unwalkable`;
 *   - a table referenced only by a composite FK is never a `no_owner_fk` row;
 *   - `insertOwned` copies the whole tuple from the one parent row, or refuses.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it } from 'node:test'
import {
  createDbPlant,
  type DbInsertRequest,
  type DbPlant,
  type DbPlantExecutor,
} from '../src/server/runtime/lab/db-plant.ts'
import type { LabPlantPersona } from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import { classifyRowWithFrontier } from '../src/server/runtime/lab/lab-db-row-frontier.ts'
import { resolveLiveRowOwnership } from '../src/server/runtime/lab/lab-db-row-ownership.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { printedRows, runFakeSqlite3Cli } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const signal = new AbortController().signal
const dir = mkdtempSync(join(tmpdir(), 'r5-composite-fk-'))
after(() => rmSync(dir, { recursive: true, force: true }))

const executor: DbPlantExecutor = {
  async run(argv) {
    assertSandboxRuleArgv(argv, 'lab')
    return runFakeSqlite3Cli(argv, dir, (db, sql) => {
      if (!sql.startsWith('SELECT')) {
        db.exec(sql)
        return ''
      }
      return printedRows(db, sql)
    })
  },
  listSqliteFiles: noSqliteSearch,
  readSession: HERMETIC_READS,
}

const SCHEMA = `
  CREATE TABLE tenants (id INTEGER PRIMARY KEY, name TEXT);
  CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, tenant_id INTEGER NOT NULL REFERENCES tenants(id));
  CREATE TABLE sessions (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id));
  CREATE TABLE projects (id INTEGER PRIMARY KEY, tenant_id INTEGER REFERENCES tenants(id), title TEXT,
    UNIQUE (tenant_id, id));
  CREATE TABLE tasks (id INTEGER PRIMARY KEY, tenant_id INTEGER, project_id INTEGER, body TEXT,
    UNIQUE (tenant_id, id),
    FOREIGN KEY (tenant_id, project_id) REFERENCES projects (tenant_id, id));
  INSERT INTO tenants VALUES (1, 'ta'), (2, 'tb');
  INSERT INTO users VALUES (101, 'alice', 1), (102, 'bob', 2);
  INSERT INTO projects VALUES (10, 1, 'pa'), (20, 2, 'pb');
  INSERT INTO tasks VALUES (5, 2, 20, 'enforced'), (6, NULL, 20, 'partial'), (7, 1, 10, 'other');
`

let seq = 0
function lab(extra = ''): { readonly file: string; readonly plant: DbPlant } {
  const file = join(dir, `db-${seq++}.sqlite`)
  const db = new DatabaseSync(file)
  db.exec(
    `PRAGMA journal_mode = MEMORY; PRAGMA synchronous = OFF; BEGIN; ${SCHEMA} ${extra} COMMIT;`,
  )
  db.close()
  return { file, plant: createDbPlant({ engine: 'sqlite', container: 'lab-db', file }, executor) }
}

function rows(file: string, sql: string): unknown[][] {
  const db = new DatabaseSync(file)
  try {
    return db
      .prepare(sql)
      .all()
      .map(r => Object.values(r))
  } finally {
    db.close()
  }
}

const PERSONAS: readonly LabPlantPersona[] = [
  { handle: 'alice', tenant: 'tenant_a', identities: ['alice'] },
  { handle: 'bob', tenant: 'tenant_b', identities: ['bob'] },
]
const BOB = { principal: 'bob', tenant: 'tenant_b' }

async function classify(plant: DbPlant, table: string, pk: string) {
  const live = await resolveLiveRowOwnership(plant, PERSONAS, signal)
  const read = await classifyRowWithFrontier(plant, { table, pk, owner: BOB }, live, signal)
  return read.kind === 'classified' ? read : assert.fail(`${table}:${pk} is ${read.kind}`)
}

describe('the catalog keeps composite FKs structured', () => {
  it('components stay paired in key order; an implicit reference names the parent key', async () => {
    const { plant } = lab(`
      CREATE TABLE cells (x INTEGER, y INTEGER, PRIMARY KEY (x, y));
      CREATE TABLE marks (id INTEGER PRIMARY KEY, a INTEGER, b INTEGER, FOREIGN KEY (a, b) REFERENCES cells);`)
    const { tables } = await plant.introspect(signal)
    assert.deepEqual(tables.get('tasks')!.foreignKeys, [
      {
        target: 'in_graph',
        refTable: 'projects',
        columns: [
          { column: 'tenant_id', refColumn: 'tenant_id' },
          { column: 'project_id', refColumn: 'id' },
        ],
      },
    ])
    assert.deepEqual(tables.get('marks')!.foreignKeys, [
      {
        target: 'in_graph',
        refTable: 'cells',
        columns: [
          { column: 'a', refColumn: 'x' },
          { column: 'b', refColumn: 'y' },
        ],
      },
    ])
  })
})

describe('live custody through a composite FK', () => {
  it('walks tasks -> projects -> tenants when every component is non-NULL', async () => {
    const { custody, omitted } = await classify(lab().plant, 'tasks', '5')
    assert.deepEqual(custody.kind === 'owned' && custody.proof, {
      kind: 'multihop_fk_walk',
      lineage: [
        { table: 'projects', pk: '20' },
        { table: 'tenants', pk: '2' },
      ],
    })
    assert.deepEqual(omitted, [])
  })

  it("a partly NULL tuple references nothing; another tenant's row is foreign", async () => {
    const { plant } = lab()
    const partial = await classify(plant, 'tasks', '6')
    assert.deepEqual(partial.custody.owner, { kind: 'owner_fk_unproven', reason: 'U6' })
    assert.ok(!partial.links.some(l => l.table === 'projects'))
    const other = await classify(plant, 'tasks', '7')
    assert.deepEqual(other.custody.owner, { kind: 'owner_fk_foreign' })
  })

  it('a pure composite link sharing the parent project with another tenant refuses it', async () => {
    const link = (rows: string) => `
      CREATE TABLE project_shares (owner_tenant_id INTEGER REFERENCES tenants(id), project_id INTEGER,
        tenant_id INTEGER REFERENCES tenants(id), PRIMARY KEY (project_id, tenant_id),
        FOREIGN KEY (owner_tenant_id, project_id) REFERENCES projects (tenant_id, id));
      INSERT INTO project_shares VALUES ${rows};`
    const shared = await classify(lab(link('(2, 20, 1)')).plant, 'tasks', '5')
    assert.deepEqual(shared.custody.owner, { kind: 'owner_fk_foreign' })
    const partial = await classify(lab(link('(NULL, 20, 1)')).plant, 'tasks', '5')
    assert.deepEqual(partial.custody.owner, { kind: 'owner_fk_foreign' })
    const own = await classify(lab(link('(2, 20, 2)')).plant, 'tasks', '5')
    assert.equal(own.custody.kind, 'owned')
  })
})

describe('the grant frontier covers composite FKs', () => {
  it('a projectable composite share row is a link, and its foreign grantee refuses custody', async () => {
    const { plant } = lab(`
      CREATE TABLE task_shares (tenant_id INTEGER, task_id INTEGER, user_id INTEGER REFERENCES users(id),
        PRIMARY KEY (task_id, user_id), FOREIGN KEY (tenant_id, task_id) REFERENCES tasks (tenant_id, id));
      INSERT INTO task_shares VALUES (2, 5, 101);`)
    const c = await classify(plant, 'tasks', '5')
    assert.ok(c.links.some(l => l.table === 'task_shares'))
    assert.deepEqual(c.custody.owner, { kind: 'owner_fk_foreign' })
  })

  it('an unprojectable composite FK is named fk_unwalkable, inbound and (only when non-NULL) outbound', async () => {
    const { plant } = lab(`
      CREATE TABLE boards (tenant_id INTEGER REFERENCES tenants(id), slug TEXT, PRIMARY KEY (tenant_id, slug));
      CREATE TABLE notes (id INTEGER PRIMARY KEY, project_id INTEGER REFERENCES projects(id), code TEXT,
        tenant_id INTEGER, board TEXT, UNIQUE (tenant_id, code),
        FOREIGN KEY (tenant_id, board) REFERENCES boards (tenant_id, slug));
      CREATE TABLE note_shares (id INTEGER PRIMARY KEY, tenant_id INTEGER, code TEXT,
        FOREIGN KEY (tenant_id, code) REFERENCES notes (tenant_id, code));
      INSERT INTO boards VALUES (2, 'main');
      INSERT INTO notes VALUES (1, 20, 'n1', 2, 'main'), (2, 20, 'n2', 2, NULL);`)
    const inbound = { table: 'note_shares', reason: 'fk_unwalkable' }
    assert.deepEqual((await classify(plant, 'notes', '1')).omitted, [
      { table: 'boards', reason: 'fk_unwalkable' },
      inbound,
    ])
    assert.deepEqual((await classify(plant, 'notes', '2')).omitted, [inbound])
  })

  it('a table referenced only by a composite FK is unproven, never no_owner_fk', async () => {
    const { plant } = lab(`
      CREATE TABLE labels (id INTEGER PRIMARY KEY, scope INTEGER, UNIQUE (scope, id));
      CREATE TABLE label_uses (id INTEGER PRIMARY KEY, scope INTEGER, label_id INTEGER,
        FOREIGN KEY (scope, label_id) REFERENCES labels (scope, id));
      CREATE TABLE feed (id INTEGER PRIMARY KEY, body TEXT);
      INSERT INTO labels VALUES (1, 9); INSERT INTO feed VALUES (1, 'x');`)
    const label = await classify(plant, 'labels', '1')
    assert.equal(label.custody.owner.kind, 'owner_fk_unproven')
    const feed = await classify(plant, 'feed', '1')
    assert.deepEqual(feed.custody.owner, { kind: 'no_owner_fk' })
  })
})

describe('insertOwned over composite FKs', () => {
  const insert = (table: string, owner: DbInsertRequest['owner']): DbInsertRequest => ({
    table,
    column: 'body',
    owner,
    scope: { kind: 'cross_tenant', tenantRoot: { table: 'tenants', pk: '2' } },
  })
  const project = { table: 'projects', pk: '20' }

  it('copies the whole tuple from the owner row', async () => {
    const { file, plant } = lab()
    const [out] = await plant.insertOwned([insert('tasks', project)], signal)
    assert.equal(out?.kind, 'planted', JSON.stringify(out))
    const fresh = rows(file, "SELECT tenant_id, project_id FROM tasks WHERE body LIKE 'kovo_tc_%'")
    assert.deepEqual(fresh, [[2, 20]])
  })

  it('never writes a partial tuple, nor one column two parents disagree on', async () => {
    const { file, plant } = lab(`
      INSERT INTO projects VALUES (30, NULL, 'rootless');
      CREATE TABLE folders (id INTEGER PRIMARY KEY, tenant_id INTEGER, project_id INTEGER REFERENCES projects(id),
        UNIQUE (tenant_id, id));
      INSERT INTO folders VALUES (1, 7, 20), (2, 2, 20);
      CREATE TABLE files (id INTEGER PRIMARY KEY, tenant_id INTEGER, folder_id INTEGER, project_id INTEGER, body TEXT,
        FOREIGN KEY (tenant_id, folder_id) REFERENCES folders (tenant_id, id),
        FOREIGN KEY (tenant_id, project_id) REFERENCES projects (tenant_id, id));`)
    const [rootless, torn, agreed] = await plant.insertOwned(
      [
        { ...insert('tasks', { table: 'projects', pk: '30' }), scope: { kind: 'intra_tenant' } },
        insert('files', { table: 'folders', pk: '1' }),
        insert('files', { table: 'folders', pk: '2' }),
      ],
      signal,
    )
    assert.deepEqual(rootless, { kind: 'refused', reason: 'owner_reference_absent' })
    assert.deepEqual(torn, { kind: 'refused', reason: 'owner_reference_absent' })
    assert.equal(agreed?.kind, 'planted', JSON.stringify(agreed))
    assert.deepEqual(rows(file, 'SELECT tenant_id, folder_id, project_id FROM files'), [[2, 2, 20]])
    assert.deepEqual(rows(file, 'SELECT id FROM tasks WHERE project_id = 30'), [])
  })

  it('refuses an unprojectable composite FK and a canary in a component column', async () => {
    const { plant } = lab(`
      CREATE TABLE boards (tenant_id INTEGER, slug TEXT, PRIMARY KEY (tenant_id, slug));
      CREATE TABLE pins (id INTEGER PRIMARY KEY, project_id INTEGER REFERENCES projects(id), tenant_id INTEGER,
        board TEXT, body TEXT, FOREIGN KEY (tenant_id, board) REFERENCES boards (tenant_id, slug));`)
    const outs = await plant.insertOwned(
      [insert('pins', project), { ...insert('pins', project), column: 'board' }],
      signal,
    )
    assert.deepEqual(outs, [
      { kind: 'refused', reason: 'composite_foreign_key' },
      { kind: 'refused', reason: 'column_is_key' },
    ])
  })
})
