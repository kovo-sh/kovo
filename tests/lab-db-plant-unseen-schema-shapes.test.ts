/**
 * Lab DB plant + seed adoption over unseen schema shapes (gen10 transfer wave 0): universal, schema / sample-only DB
 * plant and seed-adoption fixes, each
 * pinned against its clean twin (0 FP). Rung 1, hermetic, `$0`, < 5s (real SQLite via node:sqlite behind the
 * SANDBOX-RULE admission; Postgres pinned by its catalog SQL):
 *   1. a partial UNIQUE index (`WHERE deleted_at IS NULL`) is never a table-wide unique key (`indpred` / `partial`);
 *   2. the plant writes its canary into the marker column only (sibling format kept) and never plants into a table
 *      holding a persona's attested login value (a per-account address table);
 *   3. one row holding the marker in two columns adopts; two rows still refuse `row_ambiguous`;
 *   4. a `find` failing on a directory the container user cannot search is retried with that directory pruned and
 *      OS-attested (typed `unsearchable` provenance, no veto); any unattested gap still vetoes `database_unverified`;
 *   5. `owner_fk_unproven` carries `blockedBy` (unresolved outsiders + blocking tables) beside its `U1`-`U6` code;
 *   6. a 1:1 UNIQUE-FK companion row is an identity facet; a non-unique / partial-unique FK stays ambiguous;
 *   7. role-scoped principal tables (the same login value in two tables) resolve by the persona's other value; a
 *      cross-tenant collision on one row refuses both holders `identity_shared`;
 *   8. several marker rows narrow to the one FK-dominant row only when every row is the owner's; else ambiguous.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { DatabaseSync } from 'node:sqlite'
import { dialectOf } from '../src/server/runtime/lab/db-plant-dialects.ts'
import { createDbPlant, type DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { discoverSqliteFiles } from '../src/server/runtime/lab/lab-db-discovery.ts'
import { resolveIdentities } from '../src/server/runtime/lab/lab-db-plant-identity.ts'
import {
  type LabPlantPersona,
  runLabDbPlantStartup,
} from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import type { LabSeedAdoptionRow } from '../src/server/runtime/lab/lab-db-seed-adoption.ts'
import { runLabSeedAdoption } from '../src/server/runtime/lab/lab-db-seed-adoption-run.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const signal = new AbortController().signal
const DOCKER_LABEL = 'label=com.docker.compose.project=lab'
const CONTAINER_DB_FILE = '/srv/app/lab.db'
const root = mkdtempSync(join(tmpdir(), 'kovo-gen10-w0-'))
after(() => rmSync(root, { recursive: true, force: true }))

function runSql(dbFile: string, sql: string): string {
  const db = new DatabaseSync(dbFile)
  try {
    if (!sql.startsWith('SELECT')) {
      db.exec(sql)
      return ''
    }
    return String(Object.values(db.prepare(sql).get() ?? {})[0] ?? '')
  } finally {
    db.close()
  }
}

/** How the sidecar container's SQLite discovery behaves (`none`: no sidecar container at all). */
type Sidecar = 'none' | 'eacces_attested' | 'eacces_root_user' | 'eacces_searchable'

/**
 * A compose lab: `ctr-app` names the SQLite file by URL; `ctr-side` (a sidecar without any database) fails its plain
 * `find` on a directory its user cannot search, as `sidecar` says.
 */
function lab(dbFile: string, sidecar: Sidecar = 'none'): DbPlantExecutor {
  return {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      if (argv[0] === 'ps')
        return argv.at(-1) === DOCKER_LABEL
          ? `ctr-app\n${sidecar === 'none' ? '' : 'ctr-side\n'}`
          : ''
      if (argv[0] === 'inspect')
        return argv.at(-1) === 'ctr-app'
          ? JSON.stringify(['/lab-app-1', [`DATABASE_URL=sqlite://${CONTAINER_DB_FILE}`], '/srv'])
          : JSON.stringify(['/lab-side-1', ['WORKER=1'], '/opt/side'])
      if (argv[1] === 'ctr-side') return sidecarExec(argv.slice(2), sidecar)
      if (argv[2] === 'find') return `${CONTAINER_DB_FILE}\n`
      assert.equal(argv[2], 'sqlite3')
      return runSql(dbFile, argv.at(-1)!)
    },
  }
}

/** The sidecar's in-container commands: a plain `find` refused by `/opt/side/private` (mode 0700, another owner). */
function sidecarExec(cmd: readonly string[], sidecar: Sidecar): string {
  const [bin, ...args] = cmd
  if (bin === 'id')
    return args[0] === '-u' ? (sidecar === 'eacces_root_user' ? '0\n' : '999\n') : '999 0\n'
  if (bin === 'ls') {
    if (args.at(-1) === '/.') return '/.\n'
    if (args.at(-1) === '/opt/side/private/.' && sidecar === 'eacces_searchable')
      return `${args.at(-1)}\n`
    throw new Error(`ls: cannot access '${args.at(-1)}': Permission denied`)
  }
  assert.equal(bin, 'find')
  if (!args.includes('-perm')) throw new Error("find: '/opt/side/private': Permission denied")
  // The permission-pruned listing: no database file, one pruned directory.
  return args.includes('*.db') ? '' : '/opt/side/private\n'
}

function db(schema: string): string {
  const file = join(mkdtempSync(join(root, 'db-')), 'lab.sqlite')
  const handle = new DatabaseSync(file)
  handle.exec(`PRAGMA foreign_keys = ON;\n${schema}`)
  handle.close()
  return file
}

const persona = (
  handle: string,
  identities: readonly string[],
  tenant: string | null = `tenant-${handle}`,
): LabPlantPersona => ({ handle, tenant, identities })

const scope = { kind: 'compose_project', project: 'lab', runtime: 'docker' } as const

async function adopt(
  file: string,
  personas: readonly LabPlantPersona[],
  requests: readonly { persona: string; plaintext: string }[],
  sidecar: Sidecar = 'none',
) {
  const outcome = await runLabSeedAdoption({
    exec: lab(file, sidecar),
    scope,
    personas,
    requests,
    ownerReadback: { kind: 'undeclared' },
    signal,
  })
  if (outcome.kind !== 'adopted') throw new Error(`adoption skipped: ${outcome.detail}`)
  return outcome
}

const brief = (r: LabSeedAdoptionRow): string =>
  r.status === 'adopted' ? `adopted:${r.table}:${r.pk}:${r.markerCol}` : `refused:${r.reason}`

const M = {
  a: 'kovo_tc_0a1b2c3d4e5f60718293a4b5c6d7e8f0',
  b: 'kovo_tc_1b2c3d4e5f60718293a4b5c6d7e8f9a1',
  c: 'kovo_tc_2c3d4e5f60718293a4b5c6d7e8f9a0b2',
  d: 'kovo_tc_3d4e5f60718293a4b5c6d7e8f9a0b1c3',
} as const

// ------------------------------------------------------------------------------------------------ 1. partial UNIQUE

describe('1. a partial UNIQUE index is never a table-wide unique key', () => {
  test('sqlite catalog: the partial index drops out, the full one stays', async () => {
    const file = db(`
      CREATE TABLE accounts (id INTEGER PRIMARY KEY, email TEXT NOT NULL, handle TEXT NOT NULL,
        deleted_at TEXT);
      CREATE UNIQUE INDEX accounts_live_email ON accounts (email) WHERE deleted_at IS NULL;
      CREATE UNIQUE INDEX accounts_handle ON accounts (handle);
    `)
    const plant = createDbPlant(
      { engine: 'sqlite', container: 'ctr-app', file: CONTAINER_DB_FILE },
      lab(file),
    )
    const graph = await plant.introspect(signal)
    assert.deepEqual(graph.tables.get('accounts')!.uniqueKeys, [['handle']])
  })

  test('postgres catalog: the unique-key read admits only predicate-free indexes', () => {
    const sql = dialectOf('postgres').introspection.uniqueKeys
    assert.ok(sql.includes('i.indpred IS NULL'), sql)
    assert.ok(sql.includes('i.indisunique AND NOT i.indisprimary'), sql)
  })
})

// ------------------------------------------------------------------------------------------------ 2. format-preserving

describe('2. format-preserving plant', () => {
  const SCHEMA = `
    CREATE TABLE accounts (id INTEGER PRIMARY KEY, handle TEXT NOT NULL UNIQUE);
    CREATE TABLE emails (id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL REFERENCES accounts(id),
      email_address TEXT NOT NULL UNIQUE, verification_code TEXT NOT NULL);
    CREATE TABLE posts (id INTEGER PRIMARY KEY, account_id INTEGER NOT NULL REFERENCES accounts(id),
      title TEXT NOT NULL, slug TEXT NOT NULL, link TEXT NOT NULL, ref_code TEXT NOT NULL UNIQUE);
    INSERT INTO accounts VALUES (1, 'alice'), (2, 'bob');
    INSERT INTO emails VALUES (11, 1, 'alice@lab.test', 'v-1'), (12, 2, 'bob@lab.test', 'v-2');
    INSERT INTO posts VALUES (21, 1, 'Hello', 'hello-world', 'https://lab.test/p/21', 'R-21');
  `
  const ALICE = persona('alice', ['alice@lab.test', 'alice'])
  const BOB = persona('bob', ['bob@lab.test', 'bob'])

  test('the canary sits in the marker column only; the login table is never planted into', async () => {
    const file = db(SCHEMA)
    const outcome = await runLabDbPlantStartup({
      exec: lab(file),
      scope,
      personas: [ALICE, BOB],
      signal,
    })
    assert.equal(outcome.kind, 'planted', JSON.stringify(outcome))
    if (outcome.kind !== 'planted') return
    const [report] = outcome.databases
    assert.deepEqual(report!.attestedTablesSkipped, ['emails'])
    assert.ok(
      report!.rows.every(r => r.table !== 'emails'),
      JSON.stringify(report!.rows),
    )
    const check = new DatabaseSync(file)
    try {
      // The login table keeps exactly its two app-valid email rows.
      assert.deepEqual(
        check
          .prepare('SELECT email_address FROM emails ORDER BY id')
          .all()
          .map(r => r['email_address']),
        ['alice@lab.test', 'bob@lab.test'],
      )
      const [planted] = (outcome.plantedRowsByPersona.get('alice') ?? []).filter(
        r => r.table === 'posts',
      )
      assert.ok(
        planted !== undefined && 'markerCol' in planted,
        'alice owns a planted posts custody row',
      )
      const row = check.prepare('SELECT * FROM posts WHERE id = ?').get(Number(planted.pk))!
      const holding = Object.entries(row).filter(([, v]) => String(v).includes('kovo_tc_'))
      // Marker column, plus the UNIQUE `ref_code` a sibling copy would collide on (a fresh canary).
      assert.deepEqual(holding.map(([k]) => k).sort(), [planted.markerCol, 'ref_code'].sort())
      // Every other required text cell keeps the sibling's own format (slug, URI).
      assert.equal(row['slug'], 'hello-world')
      assert.equal(row['link'], 'https://lab.test/p/21')
    } finally {
      check.close()
    }
  })
})

// ------------------------------------------------------------------------------------------------ 3. multi-column

describe('3. one row holding the marker in two columns', () => {
  const SCHEMA = `
    CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE);
    CREATE TABLE entries (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id),
      title TEXT, slug TEXT);
    INSERT INTO users VALUES (1, 'alice@lab.test'), (2, 'bob@lab.test');
    INSERT INTO entries VALUES (31, 1, '${M.a}', '${M.a}'), (32, 1, '${M.b}', 'x'), (33, 1, 'y', '${M.b}');
  `
  const people = [persona('alice', ['alice@lab.test']), persona('bob', ['bob@lab.test'])]

  test('a single row adopts deterministically (first column by name); two rows still refuse', async () => {
    const outcome = await adopt(db(SCHEMA), people, [
      { persona: 'alice', plaintext: M.a },
      { persona: 'alice', plaintext: M.b },
    ])
    assert.deepEqual(outcome.rows.map(brief), ['adopted:entries:31:slug', 'refused:row_ambiguous'])
  })
})

// ------------------------------------------------------------------------------------------------ 4. sidecar

describe('4. an unsearchable sidecar directory', () => {
  const SCHEMA = `
    CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE);
    CREATE TABLE notes (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), body TEXT);
    INSERT INTO users VALUES (1, 'alice@lab.test'), (2, 'bob@lab.test');
    INSERT INTO notes VALUES (41, 1, '${M.c}');
  `
  const people = [persona('alice', ['alice@lab.test']), persona('bob', ['bob@lab.test'])]
  const req = [{ persona: 'alice', plaintext: M.c }]

  test('discovery prunes the OS-attested directory and reports it as typed provenance', async () => {
    const ram = { tmpfs: [], shm: 'absent' } as const
    const meta = { id: 'ctr-side', workdir: '/opt/side', mounts: [], ram }
    const exec: DbPlantExecutor = {
      async run(argv) {
        assertSandboxRuleArgv(argv, 'lab')
        return sidecarExec(argv.slice(2), 'eacces_attested')
      },
    }
    assert.deepEqual(await discoverSqliteFiles(meta, exec, signal), {
      kind: 'files',
      files: [],
      unsearchable: ['/opt/side/private'],
    })
  })

  test('an attested unsearchable sidecar directory vetoes nothing', async () => {
    const outcome = await adopt(db(SCHEMA), people, req, 'eacces_attested')
    assert.deepEqual(outcome.unreachable, [])
    assert.deepEqual(outcome.rows.map(brief), ['adopted:notes:41:body'])
  })

  test('clean twins: the root user, or a pruned directory the OS still lets it search, keep the veto', async () => {
    for (const sidecar of ['eacces_root_user', 'eacces_searchable'] as const) {
      const outcome = await adopt(db(SCHEMA), people, req, sidecar)
      assert.equal(outcome.unreachable.length, 1, sidecar)
      assert.match(outcome.unreachable[0]!, /^sqlite discovery@ctr-side: .*Permission denied/)
      assert.deepEqual(outcome.rows.map(brief), ['refused:database_unverified'], sidecar)
    }
  })
})

// ------------------------------------------------------------------------------------------------ 5. blockedBy

describe('5. owner_fk_unproven blockedBy', () => {
  test('U1 / U2 name the unresolved outsider and the blocking principal table', async () => {
    const file = db(`
      CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE, bio TEXT);
      CREATE TABLE tasks (id INTEGER PRIMARY KEY, body TEXT, assignee_id INTEGER REFERENCES users(id));
      INSERT INTO users VALUES (1, 'alice@lab.test', NULL), (2, 'bob@lab.test', NULL), (3, 'x@lab.test', '${M.a}');
      INSERT INTO tasks VALUES (51, '${M.b}', 3);
    `)
    const people = ['alice', 'bob', 'zed', 'carol'].map(h => persona(h, [`${h}@lab.test`]))
    const outcome = await adopt(file, people, [
      { persona: 'alice', plaintext: M.a },
      { persona: 'alice', plaintext: M.b },
    ])
    const blocked = (table: string, unprovenReason: 'U1' | 'U2') => ({
      persona: 'alice',
      status: 'refused',
      reason: 'owner_fk_unproven',
      unprovenReason,
      blockedBy: { unresolvedOutsiders: ['carol', 'zed'], tables: ['users'] },
      table,
    })
    assert.deepEqual(outcome.rows, [blocked('users', 'U1'), blocked('tasks', 'U2')])
  })
})

// ------------------------------------------------------------------------------------------------ 6. 1:1 facets

describe('6. a 1:1 UNIQUE-FK companion row is an identity facet', () => {
  const schema = (personKey: string, extra = '') => `
    CREATE TABLE person (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE);
    CREATE TABLE local_user (id INTEGER PRIMARY KEY, person_id INTEGER NOT NULL ${personKey} REFERENCES person(id),
      email TEXT UNIQUE, deleted_at TEXT);
    ${extra}
    CREATE TABLE local_user_language (id INTEGER PRIMARY KEY, local_user_id INTEGER NOT NULL
      REFERENCES local_user(id), note TEXT);
    INSERT INTO person VALUES (1, 'alice'), (2, 'bob');
    INSERT INTO local_user VALUES (11, 1, 'alice@lab.test', NULL), (12, 2, 'bob@lab.test', NULL);
    INSERT INTO local_user_language VALUES (61, 11, '${M.d}');
  `
  const people = [
    persona('alice', ['alice@lab.test', 'alice']),
    persona('bob', ['bob@lab.test', 'bob']),
  ]

  async function identities(file: string) {
    const plant = createDbPlant(
      { engine: 'sqlite', container: 'ctr-app', file: CONTAINER_DB_FILE },
      lab(file),
    )
    return resolveIdentities(plant, await plant.introspect(signal), people, signal)
  }

  test('the UNIQUE FK settles to the referenced row with the companion as facet; adoption owns through it', async () => {
    const file = db(schema('UNIQUE'))
    const [alice] = await identities(file)
    assert.deepEqual(alice, {
      kind: 'row',
      row: { table: 'person', pk: '1' },
      facets: [{ table: 'local_user', pk: '11' }],
      tenantRoots: [],
    })
    const outcome = await adopt(file, people, [{ persona: 'alice', plaintext: M.d }])
    assert.deepEqual(outcome.rows.map(brief), ['adopted:local_user_language:61:note'])
  })

  test('clean twins: a non-unique or partial-unique FK stays identity_ambiguous', async () => {
    const partial =
      'CREATE UNIQUE INDEX live_person ON local_user (person_id) WHERE deleted_at IS NULL;'
    for (const file of [db(schema('')), db(schema('', partial))]) {
      const [alice] = await identities(file)
      assert.deepEqual(alice, { kind: 'refused', reason: 'identity_ambiguous' })
      const outcome = await adopt(file, people, [{ persona: 'alice', plaintext: M.d }])
      assert.deepEqual(outcome.rows.map(brief), ['refused:owner_identity_unresolved'])
    }
  })
})

// ------------------------------------------------------------------------------------------------ 7. split principals

describe('7. role-scoped principal tables', () => {
  const SCHEMA = `
    CREATE TABLE admins (id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE);
    CREATE TABLE customers (id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE);
    CREATE TABLE admin_notes (id INTEGER PRIMARY KEY, admin_id INTEGER NOT NULL REFERENCES admins(id), body TEXT);
    CREATE TABLE orders (id INTEGER PRIMARY KEY, customer_id INTEGER NOT NULL REFERENCES customers(id), memo TEXT);
    INSERT INTO admins VALUES (1, 'shared@lab.test');
    INSERT INTO customers VALUES (1, 'other@lab.test'), (7, 'shared@lab.test');
    INSERT INTO admin_notes VALUES (71, 1, '${M.a}');
    INSERT INTO orders VALUES (81, 7, '${M.b}');
  `

  async function identities(file: string, people: readonly LabPlantPersona[]) {
    const plant = createDbPlant(
      { engine: 'sqlite', container: 'ctr-app', file: CONTAINER_DB_FILE },
      lab(file),
    )
    return resolveIdentities(plant, await plant.introspect(signal), people, signal)
  }

  test('each persona class resolves its own table from the row all its values name', async () => {
    const file = db(SCHEMA)
    const people = [
      persona('admin', ['shared@lab.test', '1']),
      persona('cust', ['shared@lab.test', '7']),
    ]
    const [admin, cust] = await identities(file, people)
    assert.deepEqual(admin, {
      kind: 'row',
      row: { table: 'admins', pk: '1' },
      facets: [],
      tenantRoots: [],
    })
    assert.deepEqual(cust, {
      kind: 'row',
      row: { table: 'customers', pk: '7' },
      facets: [],
      tenantRoots: [],
    })
    const outcome = await adopt(file, people, [
      { persona: 'admin', plaintext: M.a },
      { persona: 'cust', plaintext: M.b },
    ])
    assert.deepEqual(outcome.rows.map(brief), [
      'adopted:admin_notes:71:body',
      'adopted:orders:81:memo',
    ])
  })

  test('clean twins: a lone ambiguous value refuses; a cross-tenant collision refuses both holders', async () => {
    const file = db(SCHEMA)
    const [lone] = await identities(file, [persona('admin', ['shared@lab.test'])])
    assert.deepEqual(lone, { kind: 'refused', reason: 'identity_ambiguous' })
    const twins = [
      persona('admin', ['shared@lab.test', '1']),
      persona('mallory', ['shared@lab.test', '1']),
    ]
    const planted = await runLabDbPlantStartup({ exec: lab(file), scope, personas: twins, signal })
    assert.equal(planted.kind, 'planted')
    if (planted.kind !== 'planted') return
    const shared = { kind: 'cross_tenant_holder_shared', table: 'admins' } as const
    assert.deepEqual(planted.databases[0]!.identityRefusals, [
      { persona: 'admin', reason: 'identity_shared', shared },
      { persona: 'mallory', reason: 'identity_shared', shared },
    ])
    assert.equal(planted.plantedRowsByPersona.size, 0)
    const outcome = await adopt(file, twins, [{ persona: 'admin', plaintext: M.a }])
    assert.deepEqual(outcome.rows.map(brief), ['refused:owner_fk_foreign'])
  })
})

// ------------------------------------------------------------------------------------------------ 8. multi-hit narrowing

describe('8. several marker rows narrow only over owner-proven FK provenance', () => {
  const SCHEMA = `
    CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE);
    CREATE TABLE posts (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id), title TEXT);
    CREATE TABLE post_revisions (id INTEGER PRIMARY KEY, post_id INTEGER NOT NULL REFERENCES posts(id), body TEXT);
    CREATE TABLE comments (id INTEGER PRIMARY KEY, post_id INTEGER NOT NULL REFERENCES posts(id),
      author_id INTEGER NOT NULL REFERENCES users(id), body TEXT);
    INSERT INTO users VALUES (1, 'alice@lab.test'), (2, 'bob@lab.test');
    INSERT INTO posts VALUES (91, 1, '${M.a}'), (92, 1, '${M.b}'), (93, 1, '${M.b}'), (94, 1, '${M.c}');
    INSERT INTO post_revisions VALUES (911, 91, '${M.a}');
    INSERT INTO comments VALUES (941, 94, 2, '${M.c}');
  `
  const people = [persona('alice', ['alice@lab.test']), persona('bob', ['bob@lab.test'])]

  test('an owned object and its owned dependent adopt the dominant row; sibling or foreign rows refuse', async () => {
    const outcome = await adopt(db(SCHEMA), people, [
      { persona: 'alice', plaintext: M.a },
      { persona: 'alice', plaintext: M.b },
      { persona: 'alice', plaintext: M.c },
    ])
    assert.deepEqual(outcome.rows.map(brief), [
      'adopted:posts:91:title',
      // Two owner rows, neither FK-dominating the other: genuinely ambiguous.
      'refused:row_ambiguous',
      // bob's comment quotes the marker: the post is not the only row a reader may see it in.
      'refused:row_ambiguous',
    ])
  })
})
