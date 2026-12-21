/**
 * Lab-startup DB plant: unique tenant-exclusive root intersection for multi-workspace schemas. Rung 1, hermetic, `$0`,
 * < 5s (real SQLite via node:sqlite behind the SANDBOX-RULE admission). Synthetic schema `konten` (workspaces) reached
 * through the membership table `mitgliedschaften`; every team persona of tenant A holds a personal workspace plus the
 * one shared team workspace, outsiders of tenants B and C hold one personal workspace each:
 *   - the team personas resolve to the shared team workspace and adopt the rows planted under it;
 *   - clean-twin traps fail closed `multi_tenant_root_shared`: a team row also held by an outsider tenant, two shared
 *     team rows, no shared row at all, and a lone persona holding two rows.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import { DatabaseSync } from 'node:sqlite'
import { createDbPlant, type DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { resolveIdentities } from '../src/server/runtime/lab/lab-db-plant-identity.ts'
import {
  type LabPlantPersona,
  runLabDbPlantStartup,
} from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const signal = new AbortController().signal
const DOCKER_LABEL = 'label=com.docker.compose.project=lab'
const root = mkdtempSync(join(tmpdir(), 'kovo-pulse9-multi-workspace-'))
after(() => rmSync(root, { recursive: true, force: true }))

const USERS = ['anna', 'bernd', 'carla', 'dora', 'emil'] as const

/** `[user id, konto id]` memberships; users 1-3 are team A, 4 is tenant B, 5 is tenant C. */
function workspaceDb(members: readonly (readonly [number, number])[]): string {
  return `
    CREATE TABLE benutzer (id INTEGER PRIMARY KEY, anmeldung TEXT NOT NULL);
    CREATE TABLE konten (id INTEGER PRIMARY KEY, bezeichnung TEXT);
    CREATE TABLE mitgliedschaften (
      id INTEGER PRIMARY KEY,
      benutzer_id INTEGER NOT NULL REFERENCES benutzer(id),
      konto_id INTEGER NOT NULL REFERENCES konten(id)
    );
    CREATE TABLE eintraege (id INTEGER PRIMARY KEY, konto_id INTEGER NOT NULL REFERENCES konten(id), inhalt TEXT);
    INSERT INTO benutzer VALUES ${USERS.map((u, i) => `(${i + 1}, '${u}@x.test')`).join(', ')};
    INSERT INTO konten VALUES (1, 'k1'), (2, 'k2'), (3, 'k3'), (4, 'k4'), (5, 'k5'), (6, 'k6'), (7, 'k7'),
      (10, 'team'), (11, 'team-2');
    ${members.map(([u, k], i) => `INSERT INTO mitgliedschaften VALUES (${i + 1}, ${u}, ${k});`).join('\n')}
  `
}

function sqliteEngine(dbFile: string): DbPlantExecutor {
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

function seeded(schema: string): string {
  const file = join(mkdtempSync(join(root, 'db-')), 'lab.sqlite')
  const db = new DatabaseSync(file)
  db.exec(`PRAGMA foreign_keys = ON;\n${schema}`)
  db.close()
  return file
}

const persona = (name: string, tenant: string): LabPlantPersona => ({
  handle: name,
  tenant,
  identities: [`${name}@x.test`],
})
const PERSONAS = [
  persona('anna', 'tenant-a'),
  persona('bernd', 'tenant-a'),
  persona('carla', 'tenant-a'),
  persona('dora', 'tenant-b'),
  persona('emil', 'tenant-c'),
] as const
const OUTSIDERS = [
  [4, 4],
  [5, 5],
] as const
const SHARED = {
  reason: 'identity_shared',
  shared: { kind: 'multi_tenant_root_shared', rootTable: 'konten' },
} as const

async function walked(schema: string, personas: readonly LabPlantPersona[] = PERSONAS) {
  const file = seeded(schema)
  const conn = { engine: 'sqlite', container: 'ctr-app', file: '/srv/app/lab.db' } as const
  const dbPlant = createDbPlant(conn, sqliteEngine(file))
  const graph = await dbPlant.introspect(signal)
  const resolved = await resolveIdentities(dbPlant, graph, personas, signal)
  return resolved.map(o =>
    o.kind === 'row'
      ? o.tenantRoots
      : o.reason === 'identity_shared'
        ? { reason: o.reason, shared: o.shared }
        : o.reason,
  )
}

describe('multi-workspace tenant root: the unique team intersection resolves', () => {
  const members = [[1, 1], [1, 10], [2, 2], [2, 10], [3, 3], [3, 10], ...OUTSIDERS] as const

  test('team personas resolve to the shared team workspace, outsiders to their own', async () => {
    assert.deepEqual(await walked(workspaceDb(members)), [
      [{ table: 'konten', pk: '10' }],
      [{ table: 'konten', pk: '10' }],
      [{ table: 'konten', pk: '10' }],
      [{ table: 'konten', pk: '4' }],
      [{ table: 'konten', pk: '5' }],
    ])
  })

  test('team personas adopt the rows planted under the team workspace', async () => {
    const file = seeded(workspaceDb(members))
    const outcome = await runLabDbPlantStartup({
      exec: sqliteEngine(file),
      scope: { kind: 'compose_project', project: 'lab', runtime: 'docker' },
      personas: PERSONAS,
      signal,
    })
    assert.equal(outcome.kind, 'planted')
    if (outcome.kind !== 'planted') throw new Error('unreachable')
    assert.deepEqual(outcome.databases[0]!.identityRefusals, [])
    const db = new DatabaseSync(file)
    const entries = (() => {
      try {
        return db.prepare('SELECT konto_id, inhalt FROM eintraege ORDER BY konto_id').all()
      } finally {
        db.close()
      }
    })()
    assert.deepEqual(
      entries.map(r => r['konto_id']),
      [4, 5, 10],
    )
    const team = String(entries.find(r => r['konto_id'] === 10)!['inhalt'])
    for (const name of ['anna', 'bernd', 'carla'])
      assert.ok(
        outcome.plantedRowsByPersona.get(name)!.some(r => r.plaintext === team),
        name,
      )
    for (const name of ['dora', 'emil'])
      assert.ok(!outcome.plantedRowsByPersona.get(name)!.some(r => r.plaintext === team), name)
  })
})

describe('clean-twin traps fail closed: multi_tenant_root_shared', () => {
  test('trap 1: a team persona also holds an outsider tenant workspace', async () => {
    const out = await walked(
      workspaceDb([[1, 1], [1, 10], [1, 4], [2, 2], [2, 10], [3, 3], [3, 10], ...OUTSIDERS]),
    )
    assert.deepEqual(out, [
      SHARED,
      SHARED,
      SHARED,
      [{ table: 'konten', pk: '4' }],
      [{ table: 'konten', pk: '5' }],
    ])
  })

  test('trap 2: the team shares two distinct workspaces', async () => {
    const team = [1, 2, 3].flatMap(
      u =>
        [
          [u, 10],
          [u, 11],
        ] as const,
    )
    const out = await walked(workspaceDb([...team, ...OUTSIDERS]))
    assert.deepEqual(out.slice(0, 3), [SHARED, SHARED, SHARED])
  })

  test('trap 3: two private workspaces each, no shared row', async () => {
    const out = await walked(
      workspaceDb([[1, 1], [1, 6], [2, 2], [2, 7], [3, 3], [3, 11], ...OUTSIDERS]),
    )
    assert.deepEqual(out.slice(0, 3), [SHARED, SHARED, SHARED])
  })

  test('a lone tenant persona holding two workspaces never resolves', async () => {
    const out = await walked(workspaceDb([[1, 1], [1, 10], ...OUTSIDERS]), [
      PERSONAS[0],
      PERSONAS[3],
      PERSONAS[4],
    ])
    assert.deepEqual(out, [SHARED, [{ table: 'konten', pk: '4' }], [{ table: 'konten', pk: '5' }]])
  })
})
