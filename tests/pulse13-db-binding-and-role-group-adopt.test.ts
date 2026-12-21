/**
 * PULSE13 S3 (Rung 1, hermetic, `$0`, < 5s; real SQLite via node:sqlite behind the SANDBOX-RULE admission):
 *   - per-database `database_unverified` scoping: one unintrospectable auxiliary database never blanks out the verified
 *     app database that holds the read (capture and locate both answer); zero verified databases, or a capture no
 *     verified database holds while an unverified one stands, still refuse `database_unverified` (a locate keeps
 *     the verified databases' `row_absent`);
 *   - a shared non-partitioning role group (one `groups` row held by personas of >= 2 tenants, no persona's root)
 *     beside each persona's mutually exclusive tenant group is ignored: every persona anchors its exclusive group and
 *     adopts the rows planted under it; genuinely shared principals (no exclusive group, two exclusive groups, or a
 *     role row that is another tenant's root) stay fail closed `identity_shared`;
 *   - a persona holding ONLY the shared role row never promotes it to a tenant root, so it never vetoes the
 *     multi-row tenants' exclusive-group anchors (their 0- and 2-exclusive-group twins stay `identity_shared`).
 * Synthetic names only (`users`, `groups`, `user_groups`, `items`, `orgs`).
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, test } from 'node:test'
import {
  createDbPlant,
  type DbConnection,
  type DbPlantExecutor,
} from '../src/server/runtime/lab/db-plant.ts'
import { resolveIdentities } from '../src/server/runtime/lab/lab-db-plant-identity.ts'
import {
  type LabPlantPersona,
  runLabDbPlantStartup,
} from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const signal = new AbortController().signal
const root = mkdtempSync(join(tmpdir(), 'kovo-pulse13-s3-'))
after(() => rmSync(root, { recursive: true, force: true }))
let seq = 0

function seeded(schema: string): string {
  const file = join(root, `lab-${++seq}.sqlite`)
  const db = new DatabaseSync(file)
  db.exec(`PRAGMA foreign_keys = ON;\n${schema}`)
  db.close()
  return file
}

describe('per-database database_unverified scoping', () => {
  const marker = `kovo_tc_${randomBytes(17).toString('hex')}`
  const PERSONAS: readonly LabPlantPersona[] = [
    { handle: 'alice', tenant: 'tenant_a', identities: ['alice'] },
    { handle: 'bob', tenant: 'tenant_b', identities: ['bob'] },
  ]
  const BOB = { principal: 'bob', tenant: 'tenant_b' }
  const ctx = { personas: PERSONAS }
  const appDb = (): string =>
    seeded(`
      CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT NOT NULL);
      CREATE TABLE items (id INTEGER PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id), title TEXT NOT NULL);
      INSERT INTO users VALUES (1, 'alice'), (2, 'bob');
      INSERT INTO items VALUES (1, 2, '${marker}'), (2, 1, 'other');
    `)
  const junk = (): string => {
    const file = join(root, `aux-${++seq}.sqlite`)
    writeFileSync(file, 'not a database')
    return file
  }
  const exec: DbPlantExecutor = {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      const db = new DatabaseSync(argv.at(-2)!, { readOnly: argv.includes('-readonly') })
      try {
        const row = db.prepare(argv.at(-1)!).get() as Record<string, unknown> | undefined
        return row === undefined ? '' : String(Object.values(row)[0] ?? '')
      } finally {
        db.close()
      }
    },
  }
  const conn = (file: string, container: string): DbConnection => ({
    engine: 'sqlite',
    container,
    file,
  })
  const port = (conns: readonly DbConnection[]) => {
    const p = bindLabDbSnapshotPort({ exec, connections: async () => conns })
    assert.equal(p.kind, 'bound')
    return p
  }

  test('one verified app DB + one skipped auxiliary DB: capture and locate answer from the app DB', async () => {
    const p = port([conn(appDb(), 'lab-app'), conn(junk(), 'lab-aux')])
    const cap = await p.capture([{ table: 'items', pk: '1', owner: BOB }], ctx, signal)
    assert.equal(cap.capture.kind, 'complete', JSON.stringify(cap.capture))
    assert.deepEqual(await p.locate([{ owner: 'bob', plaintext: marker }], ctx, signal), [
      { kind: 'row', table: 'items', pk: '1' },
    ])
  })

  test('a capture no verified DB holds refuses database_unverified; a locate keeps the verified row_absent', async () => {
    const p = port([conn(appDb(), 'lab-app'), conn(junk(), 'lab-aux')])
    const cap = await p.capture([{ table: 'invoices', pk: '1', owner: BOB }], ctx, signal)
    assert.equal(cap.capture.kind, 'refused')
    assert.match(JSON.stringify(cap.capture), /database_unverified/)
    const absent = `kovo_tc_${randomBytes(17).toString('hex')}`
    assert.deepEqual(await p.locate([{ owner: 'bob', plaintext: absent }], ctx, signal), [
      { kind: 'refused', reason: 'row_absent' },
    ])
  })

  test('zero verified DBs (every candidate skipped) fail closed database_unverified', async () => {
    const p = port([conn(junk(), 'lab-aux'), conn(junk(), 'lab-aux-2')])
    const cap = await p.capture([{ table: 'items', pk: '1', owner: BOB }], ctx, signal)
    assert.equal(cap.capture.kind, 'refused')
    assert.match(JSON.stringify(cap.capture), /database_unverified/)
    const [loc, ...rest] = await p.locate([{ owner: 'bob', plaintext: marker }], ctx, signal)
    assert.equal(rest.length, 0)
    assert.equal(loc?.kind === 'refused' ? loc.reason : loc?.kind, 'database_unverified')
  })
})

const DOCKER_LABEL = 'label=com.docker.compose.project=lab'

function engine(dbFile: string): DbPlantExecutor {
  return {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      if (argv[0] === 'ps') return argv.at(-1) === DOCKER_LABEL ? 'ctr-app\n' : ''
      if (argv[0] === 'inspect')
        return JSON.stringify(['/lab-app-1', ['DATABASE_URL=sqlite:///srv/app/lab.db'], '/srv'])
      assert.equal(argv[2], 'sqlite3')
      const db = new DatabaseSync(dbFile)
      try {
        const sql = argv.at(-1)!
        if (!sql.startsWith('SELECT')) {
          db.exec(sql)
          return ''
        }
        return String(Object.values(db.prepare(sql).get() ?? {})[0] ?? '')
      } finally {
        db.close()
      }
    },
  }
}

const USERS = ['alice', 'bob', 'carla', 'dora'] as const
const persona = (name: string, tenant: string): LabPlantPersona => ({
  handle: name,
  tenant,
  identities: [`${name}@x.test`],
})
const PERSONAS = USERS.map((u, i) => persona(u, `tenant-${'abcd'[i]}`))
const SHARED = {
  reason: 'identity_shared',
  shared: { kind: 'multi_tenant_root_shared', rootTable: 'groups' },
} as const

/** `[user id, group id]` memberships; groups 1-4 are each user's tenant group, 10 / 11 role groups. */
function groupsDb(members: readonly (readonly [number, number])[]): string {
  return `
    CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL);
    CREATE TABLE groups (id INTEGER PRIMARY KEY, label TEXT);
    CREATE TABLE user_groups (
      id INTEGER PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id),
      group_id INTEGER NOT NULL REFERENCES groups(id)
    );
    CREATE TABLE items (id INTEGER PRIMARY KEY, group_id INTEGER NOT NULL REFERENCES groups(id), body TEXT);
    INSERT INTO users VALUES ${USERS.map((u, i) => `(${i + 1}, '${u}@x.test')`).join(', ')};
    INSERT INTO groups VALUES (1, 'g1'), (2, 'g2'), (3, 'g3'), (4, 'g4'), (10, 'role'), (11, 'role-2');
    ${members.map(([u, g], i) => `INSERT INTO user_groups VALUES (${i + 1}, ${u}, ${g});`).join('\n')}
  `
}

async function walked(schema: string) {
  const conn = { engine: 'sqlite', container: 'ctr-app', file: '/srv/app/lab.db' } as const
  const dbPlant = createDbPlant(conn, engine(seeded(schema)))
  const graph = await dbPlant.introspect(signal)
  const resolved = await resolveIdentities(dbPlant, graph, PERSONAS, signal)
  return resolved.map(o =>
    o.kind === 'row'
      ? o.tenantRoots
      : o.reason === 'identity_shared'
        ? { reason: o.reason, shared: o.shared }
        : o.reason,
  )
}

const TENANT_GROUPS = [
  [1, 1],
  [2, 2],
  [3, 3],
  [4, 4],
] as const
const ROLE = [
  [1, 10],
  [2, 10],
] as const

describe('shared non-partitioning role group beside exclusive tenant groups', () => {
  test('principals sharing a role group anchor their exclusive tenant group', async () => {
    assert.deepEqual(await walked(groupsDb([...TENANT_GROUPS, ...ROLE])), [
      [{ table: 'groups', pk: '1' }],
      [{ table: 'groups', pk: '2' }],
      [{ table: 'groups', pk: '3' }],
      [{ table: 'groups', pk: '4' }],
    ])
  })

  test('principals sharing a role group adopt the rows planted under their own tenant group only', async () => {
    const file = seeded(groupsDb([...TENANT_GROUPS, ...ROLE]))
    const outcome = await runLabDbPlantStartup({
      exec: engine(file),
      scope: { kind: 'compose_project', project: 'lab', runtime: 'docker' },
      personas: PERSONAS,
      signal,
    })
    assert.equal(outcome.kind, 'planted')
    if (outcome.kind !== 'planted') throw new Error('unreachable')
    assert.deepEqual(outcome.databases[0]!.identityRefusals, [])
    const db = new DatabaseSync(file)
    const items = (() => {
      try {
        return db.prepare('SELECT group_id, body FROM items ORDER BY group_id').all()
      } finally {
        db.close()
      }
    })()
    // Nothing is ever planted under the shared role group.
    assert.deepEqual(
      items.map(r => r['group_id']),
      [1, 2, 3, 4],
    )
    for (const [i, name] of USERS.entries()) {
      const own = String(items.find(r => r['group_id'] === i + 1)!['body'])
      assert.ok(
        outcome.plantedRowsByPersona.get(name)!.some(r => r.plaintext === own),
        name,
      )
    }
  })
})

/** Carla holds ONLY the shared role group 10; alice and bob each hold their exclusive group beside it. */
const LONE_ROLE_HOLDER = [
  [1, 1],
  [1, 10],
  [2, 2],
  [2, 10],
  [3, 10],
  [4, 4],
] as const

describe('a single-row holder of a shared role group never promotes it to a tenant root', () => {
  test('multi-row tenants anchor their exclusive group, never the shared role group', async () => {
    assert.deepEqual(await walked(groupsDb(LONE_ROLE_HOLDER)), [
      [{ table: 'groups', pk: '1' }],
      [{ table: 'groups', pk: '2' }],
      [],
      [{ table: 'groups', pk: '4' }],
    ])
  })

  test('beside a deployment-wide org parent the multi-row tenants still anchor their exclusive group', async () => {
    assert.deepEqual(await walked(orgGroupsDb(LONE_ROLE_HOLDER)), [
      [{ table: 'groups', pk: '1' }],
      [{ table: 'groups', pk: '2' }],
      [],
      [{ table: 'groups', pk: '4' }],
    ])
  })

  test('clean twin: no exclusive group beside the lone role holder stays fail closed', async () => {
    const out = await walked(
      groupsDb([
        [1, 10],
        [1, 11],
        [2, 10],
        [2, 11],
        [3, 10],
        [4, 4],
      ]),
    )
    assert.deepEqual(out.slice(0, 2), [SHARED, SHARED])
  })

  test('clean twin: two exclusive groups beside the lone role holder stay fail closed', async () => {
    const out = await walked(groupsDb([...LONE_ROLE_HOLDER, [1, 3]]))
    assert.deepEqual(out[0], SHARED)
    assert.deepEqual(out[1], [{ table: 'groups', pk: '2' }])
  })
})

describe('genuinely shared principals stay fail closed identity_shared', () => {
  test('no exclusive tenant group: only shared groups', async () => {
    const out = await walked(
      groupsDb([
        [1, 10],
        [1, 11],
        [2, 10],
        [2, 11],
        [3, 3],
        [4, 4],
      ]),
    )
    assert.deepEqual(out.slice(0, 2), [SHARED, SHARED])
  })

  test('two exclusive groups beside the role group', async () => {
    const out = await walked(groupsDb([...TENANT_GROUPS, ...ROLE, [1, 11]]))
    assert.deepEqual(out[0], SHARED)
    assert.deepEqual(out[1], [{ table: 'groups', pk: '2' }])
  })

  test("a row another tenant's persona holds as its root is never a role group", async () => {
    const out = await walked(groupsDb([...TENANT_GROUPS, [1, 3]]))
    assert.deepEqual(out, [
      SHARED,
      [{ table: 'groups', pk: '2' }],
      [{ table: 'groups', pk: '3' }],
      [{ table: 'groups', pk: '4' }],
    ])
  })
})

/**
 * `[user id, group id]` memberships over a schema with direct per-user FK rows (`notes.owner_id`, depth 1 onto the
 * unique `users` row) beside group-scoped rows (`items.group_id`), whose groups (tenant groups 1-4 and RBAC role groups
 * 10 / 11 alike) all nest under ONE deployment-wide `orgs` row every tenant reaches; group 20 is held by no one.
 */
function orgGroupsDb(members: readonly (readonly [number, number])[], roleParent = 'NULL'): string {
  return `
    CREATE TABLE orgs (id INTEGER PRIMARY KEY, name TEXT);
    CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT NOT NULL);
    CREATE TABLE groups (
      id INTEGER PRIMARY KEY,
      org_id INTEGER REFERENCES orgs(id),
      parent_id INTEGER REFERENCES groups(id),
      label TEXT
    );
    CREATE TABLE user_groups (
      id INTEGER PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id),
      group_id INTEGER NOT NULL REFERENCES groups(id)
    );
    CREATE TABLE items (
      id INTEGER PRIMARY KEY,
      group_id INTEGER NOT NULL REFERENCES groups(id),
      body TEXT
    );
    CREATE TABLE notes (id INTEGER PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id), body TEXT);
    INSERT INTO orgs VALUES (1, 'org');
    INSERT INTO users VALUES ${USERS.map((u, i) => `(${i + 1}, '${u}@x.test')`).join(', ')};
    INSERT INTO groups VALUES (1, 1, NULL, 'g1'), (2, 1, NULL, 'g2'), (3, 1, NULL, 'g3'), (4, 1, NULL, 'g4'),
      (20, NULL, NULL, 'unheld'), (10, 1, ${roleParent}, 'role'), (11, 1, ${roleParent}, 'role-2');
    ${members.map(([u, g], i) => `INSERT INTO user_groups VALUES (${i + 1}, ${u}, ${g});`).join('\n')}
  `
}

describe('direct per-user FK rows beside a shared RBAC role group nested under a deployment-wide parent', () => {
  test('each principal anchors its exclusive group: the shared org parent nests the role group under no tenant', async () => {
    assert.deepEqual(await walked(orgGroupsDb([...TENANT_GROUPS, ...ROLE, [1, 11], [2, 11]])), [
      [{ table: 'groups', pk: '1' }],
      [{ table: 'groups', pk: '2' }],
      [{ table: 'groups', pk: '3' }],
      [{ table: 'groups', pk: '4' }],
    ])
  })

  test('the lab plant adopts each principal`s rows under its own exclusive group, never the role group', async () => {
    const file = seeded(orgGroupsDb([...TENANT_GROUPS, ...ROLE]))
    const outcome = await runLabDbPlantStartup({
      exec: engine(file),
      scope: { kind: 'compose_project', project: 'lab', runtime: 'docker' },
      personas: PERSONAS,
      signal,
    })
    assert.equal(outcome.kind, 'planted')
    if (outcome.kind !== 'planted') throw new Error('unreachable')
    assert.deepEqual(outcome.databases[0]!.identityRefusals, [])
    const db = new DatabaseSync(file)
    const [items, notes] = (() => {
      try {
        return [
          db.prepare('SELECT group_id AS fk, body FROM items ORDER BY group_id').all(),
          db.prepare('SELECT owner_id AS fk, body FROM notes ORDER BY owner_id').all(),
        ]
      } finally {
        db.close()
      }
    })()
    // Nothing is ever planted under a shared role group.
    assert.deepEqual(
      items.map(r => r['fk']),
      [1, 2, 3, 4],
    )
    for (const [i, name] of USERS.entries()) {
      const planted: readonly string[] = outcome.plantedRowsByPersona
        .get(name)!
        .map(r => r.plaintext)
      for (const rows of [items, notes]) {
        const own = rows.filter(r => r['fk'] === i + 1).map(r => String(r['body']))
        assert.equal(own.length, 1, name)
        assert.ok(planted.includes(own[0]!), name)
      }
    }
  })

  test('fail closed: no exclusive group (only shared role groups)', async () => {
    const out = await walked(
      orgGroupsDb([
        [1, 10],
        [1, 11],
        [2, 10],
        [2, 11],
        [3, 3],
        [4, 4],
      ]),
    )
    assert.deepEqual(out.slice(0, 2), [SHARED, SHARED])
  })

  test('fail closed: two exclusive groups beside the role group', async () => {
    const out = await walked(orgGroupsDb([...TENANT_GROUPS, ...ROLE, [1, 20]]))
    assert.deepEqual(out[0], SHARED)
    assert.deepEqual(out[1], [{ table: 'groups', pk: '2' }])
  })

  test("fail closed: a row another tenant's persona holds as its root is never a role group", async () => {
    const out = await walked(orgGroupsDb([...TENANT_GROUPS, [1, 3]]))
    assert.deepEqual(out, [
      SHARED,
      [{ table: 'groups', pk: '2' }],
      [{ table: 'groups', pk: '3' }],
      [{ table: 'groups', pk: '4' }],
    ])
  })

  test('fail closed: a role group nested under a parent no tenant reaches is no deployment-wide row', async () => {
    const out = await walked(orgGroupsDb([...TENANT_GROUPS, ...ROLE], '20'))
    assert.deepEqual(out.slice(0, 2), [SHARED, SHARED])
  })

  test('fail closed: a role group nested under another tenant`s root group', async () => {
    const out = await walked(orgGroupsDb([...TENANT_GROUPS, ...ROLE], '3'))
    assert.deepEqual(out.slice(0, 2), [SHARED, SHARED])
  })
})
