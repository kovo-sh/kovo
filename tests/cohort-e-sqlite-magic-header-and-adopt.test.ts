/**
 * Cohort E: SQLite discovery by physical file format, zero-database fail-closed adoption, and the explicit adoption
 * denominator. Rung 1, hermetic, `$0`, < 5s.
 *   1. `findSqlite` keeps an extensionless file whose first 16 bytes are `SQLite format 3\0` (the engine's archive is one
 *      the host's real `tar` makes of a temp tree), never a non-SQLite file, and never a SQLite file inside a pruned
 *      tree (`.git`, `node_modules`);
 *   2. `runLabSeedAdoption` with zero inspected databases refuses `database_unverified`, never `row_absent`;
 *   3. `kovo-db-plant --adopt-markers --adopt-bundle-markers` (real process) reports explicit adopted / requested and
 *      bundle adopted / requested on separate scopes (`adopted <= requested` each), matching `adoptionExitOf`.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, test } from 'node:test'
import { DatabaseSync } from 'node:sqlite'
import { ADOPTION_PARTIAL_EXIT_CODE } from '../scripts/lib/db-plant-adopt.mts'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { findSqlite } from '../src/server/runtime/lab/lab-db-discovery.ts'
import { runLabSeedAdoption } from '../src/server/runtime/lab/lab-db-seed-adoption-run.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { runSqliteAuto } from './helpers/db-plant-adopt-sqlite-harness.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import { sqliteFiles, treeFiles, treeProgram } from './helpers/sqlite-archives.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const root = mkdtempSync(join(tmpdir(), 'kovo-cohort-e-'))
after(() => rmSync(root, { recursive: true, force: true }))
const signal = new AbortController().signal

const sqliteAt = (file: string): void => {
  mkdirSync(dirname(file), { recursive: true })
  const db = new DatabaseSync(file)
  db.exec('CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)')
  db.close()
}
const writeAt = (file: string, data: Buffer | string): void => {
  mkdirSync(dirname(file), { recursive: true })
  writeFileSync(file, data)
}

describe('1. magic-header SQLite discovery', () => {
  test('an extensionless SQLite file is discovered; non-SQLite files and pruned trees are not', async () => {
    const app = mkdtempSync(join(root, 'ctr-'))
    const live = join(app, 'data', 'app_db')
    sqliteAt(live)
    sqliteAt(join(app, '.git', 'objects', 'cache'))
    sqliteAt(join(app, 'node_modules', 'pkg', 'fixture'))
    writeAt(join(app, 'data', 'notes.txt'), 'SQLite format 3 is mentioned here, not a header\n')
    writeAt(
      join(app, 'data', 'blob'),
      Buffer.concat([Buffer.from('** another store **'), Buffer.alloc(64)]),
    )
    writeAt(join(app, 'data', 'tiny'), 'SQLite')
    const exec: DbPlantExecutor = {
      async run(argv) {
        assertSandboxRuleArgv(argv, 'lab')
        return (await treeProgram(argv, path => path)) ?? assert.fail(argv.join(' '))
      },
      listSqliteFiles: treeFiles(path => path),
      readSession: HERMETIC_READS,
    }
    const places = { workdir: app, mounts: [], ram: { tmpfs: [], shm: 'absent' } } as const
    const found = await findSqlite({ id: 'ctr-app', env: new Map(), ...places }, exec, signal)
    assert.deepEqual(found, { files: [live], unread: [], awaited: [], notes: [] })
  })
})

describe('2. zero inspected databases fail closed', () => {
  const MARKER = 'kovo_tc_a1b2c3d4e5f60718293a4b5c6d7e8f90'
  const persona = { handle: 'alice', tenant: 'tenant-alice', identities: ['alice@lab.test'] }

  test('no database discovered refuses database_unverified, never row_absent', async () => {
    const exec: DbPlantExecutor = {
      async run(argv) {
        assertSandboxRuleArgv(argv, 'lab')
        if (argv[0] === 'ps') return 'ctr-app\n'
        if (argv[0] === 'inspect') return JSON.stringify(['/lab-app-1', [], '/srv'])
        throw new Error(`unexpected ${argv.join(' ')}`)
      },
      listSqliteFiles: sqliteFiles([]),
      readSession: HERMETIC_READS,
    }
    const outcome = await runLabSeedAdoption({
      exec,
      scope: { kind: 'compose_project', project: 'lab', runtime: 'docker' },
      personas: [persona],
      requests: [{ persona: 'alice', plaintext: MARKER }],
      ownerReadback: { kind: 'undeclared' },
      signal,
    })
    assert.equal(outcome.kind, 'adopted')
    if (outcome.kind !== 'adopted') return
    assert.deepEqual(outcome.rows, [
      { persona: 'alice', status: 'refused', reason: 'database_unverified', table: null },
    ])
  })
})

describe('3. explicit adoption denominator (real process)', () => {
  const EXPLICIT_OWN = 'kovo_tc_b1a2c3d4e5f60718293a4b5c6d7e8f90'
  const EXPLICIT_FOREIGN = 'kovo_tc_c2b3d4e5f60718293a4b5c6d7e8f90a1'
  const BUNDLE_A = 'kovo_tc_d3c4e5f60718293a4b5c6d7e8f90a1b2'
  const BUNDLE_B = 'kovo_tc_e4d5f60718293a4b5c6d7e8f90a1b2c3'
  const SEED_SQL = `
    CREATE TABLE users (id INTEGER PRIMARY KEY, email VARCHAR(255) NOT NULL UNIQUE);
    CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL, user_id INTEGER NOT NULL REFERENCES users(id));
    INSERT INTO users VALUES (5101, 'alice@lab.test'), (5102, 'bob@lab.test');
    INSERT INTO notes VALUES (7301, '${EXPLICIT_OWN}', 5101), (7302, '${EXPLICIT_FOREIGN}', 5102),
      (7303, '${BUNDLE_A}', 5101), (7304, '${BUNDLE_B}', 5101);
  `

  test('bundle-adopted rows never inflate the explicit adopted / requested scope', async t => {
    const { res, report } = await runSqliteAuto(t, root, SEED_SQL, {
      markers: [
        { persona: 'alice', plaintext: EXPLICIT_OWN },
        { persona: 'alice', plaintext: EXPLICIT_FOREIGN },
      ],
      bundleMarkers: { alice: [BUNDLE_A, BUNDLE_B] },
      adoptBundle: true,
      handles: ['alice', 'bob'],
    })
    assert.equal(res.status, ADOPTION_PARTIAL_EXIT_CODE, res.stdout)
    assert.equal(report.adoption['rowsAdopted'], 3, res.stdout)
    assert.deepEqual(report.adoption['explicit'], { adopted: 1, requested: 2 })
    assert.deepEqual(report.adoption['bundle'], { adopted: 2, requested: 2 })
    assert.match(res.stderr, /--adopt-markers: not every marker .* \(partial: 1 adopted, 1 not\)/u)
  })
})
