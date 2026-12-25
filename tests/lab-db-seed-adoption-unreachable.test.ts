/**
 * `scripts/kovo-db-plant.mts --auto --adopt-markers` fails closed when a candidate lab database was never checked.
 * Rung 1, hermetic, `$0`, < 5s, real process (PATH `docker` shim -> `node:sqlite`).
 *
 * The lab has two DB containers; the second one's engine CLI fails, so its database is `unreachable`. The marker sits in
 * exactly one row of the readable database, but uniqueness across the lab is unproven (the unchecked database may hold
 * it too): the request refuses `database_unverified`, the report names the unreachable database, nothing is emitted,
 * and the CLI exits 1. With every database readable the same marker is adopted (exit 0).
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { after, describe, test, type TestContext } from 'node:test'
import { DatabaseSync } from 'node:sqlite'
import { loadPersonaBundleFile } from '../src/server/runtime/lab/persona-bundle.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORIGIN = 'http://127.0.0.1:4313'
const CONTAINER_DB_FILE = '/srv/app/data/app.db'
const ALICE_MARKER = 'kovo_tc_7e1d3c5a9b2f4e6d8c0a1b3d5f7e9c2a'

const root = mkdtempSync(join(tmpdir(), 'kovo-db-adopt-unreach-'))
after(() => rmSync(root, { recursive: true, force: true }))

function seedLabDb(file: string): void {
  const db = new DatabaseSync(file)
  db.exec(`
    CREATE TABLE users (id INTEGER PRIMARY KEY, email VARCHAR(255) NOT NULL UNIQUE);
    CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT NOT NULL, user_id INTEGER NOT NULL REFERENCES users(id));
    INSERT INTO users VALUES (5101, 'alice@lab.test'), (5102, 'bob@lab.test');
    INSERT INTO notes VALUES (7301, '${ALICE_MARKER}', 5101);
  `)
  db.close()
}

const bundleEntry = (handle: 'alice' | 'bob') => ({
  handle,
  roleLabel: 'member',
  tenantRef: `tenant-${handle}`,
  authKind: 'login',
  originAllowlist: [ORIGIN],
  secret: `pw-${handle}-5d2b8e41`,
  loginConfig: { adapter: 'json', email: `${handle}@lab.test`, loginUrl: `${ORIGIN}/login` },
})

/** PATH `docker` shim: `ps` lists the lab containers; `exec` on `ctr-dead` fails like a broken engine CLI. */
function installDockerShim(dir: string, dbFile: string, containers: readonly string[]): void {
  const shim = join(dir, 'docker')
  writeFileSync(
    shim,
    `#!/usr/bin/env node
const { DatabaseSync } = require('node:sqlite')
const argv = process.argv.slice(2)
if (argv[0] === 'ps') { process.stdout.write(${JSON.stringify(containers.join('\n') + '\n')}); process.exit(0) }
if (argv[0] === 'inspect') {
  process.stdout.write(JSON.stringify(['/lab-app-1', ['DATABASE_URL=sqlite://${CONTAINER_DB_FILE}'], '/srv/app']))
  process.exit(0)
}
if (argv[0] === 'exec' && argv[1] === 'ctr-dead') { process.stderr.write('engine CLI crashed\\n'); process.exit(9) }
if (argv[0] === 'exec' && argv[2] === 'find') { process.stdout.write(${JSON.stringify(CONTAINER_DB_FILE)} + '\\n'); process.exit(0) }
if (argv[0] !== 'exec' || argv[2] !== 'sqlite3' || argv.at(-2) !== ${JSON.stringify(CONTAINER_DB_FILE)}) process.exit(7)
const db = new DatabaseSync(${JSON.stringify(dbFile)})
const sql = argv.at(-1)
if (sql.startsWith('SELECT')) for (const row of db.prepare(sql).all()) console.log(Object.values(row)[0] ?? '')
else db.exec(sql)
db.close()
`,
  )
  chmodSync(shim, 0o755)
}

async function runAdopt(t: TestContext, containers: readonly string[]) {
  const dir = mkdtempSync(join(root, 'cli-'))
  const dbFile = join(dir, 'lab.sqlite')
  seedLabDb(dbFile)
  installDockerShim(dir, dbFile, containers)
  const input = join(dir, 'personas.json')
  const bundle = { version: 1, personas: [bundleEntry('alice'), bundleEntry('bob')] }
  writeFileSync(input, JSON.stringify(bundle), { mode: 0o600 })
  chmodSync(input, 0o600)
  const adopt = join(dir, 'adopt.json')
  writeFileSync(adopt, JSON.stringify({ markers: [{ persona: 'alice', plaintext: ALICE_MARKER }] }))
  const out = join(dir, 'personas.out.json')
  const args = ['--auto', '--personas', input, '--write-personas', out, '--adopt-markers', adopt]
  const res = await spawnAsync(
    t,
    process.execPath,
    ['scripts/kovo-db-plant.mts', ...args, '--compose-project', 'lab', '--json'],
    {
      cwd: process.cwd(),
      env: {
        ...process.env,
        NODE_TEST_CONTEXT: '',
        KOVO_ALLOW_LOCAL_LAB: '1',
        PATH: `${dir}${delimiter}${process.env.PATH ?? ''}`,
        DOCKER_HOST: `unix://${join(dir, 'docker.sock')}`,
      },
      signal: t.signal,
    },
  )
  const report = JSON.parse(res.stdout.trim()) as { adoption: Record<string, unknown> }
  return { res, report, entries: loadPersonaBundleFile(out) }
}

const adoptedMarker = (entries: ReturnType<typeof loadPersonaBundleFile>): boolean => {
  const alice = entries.find(e => e.handle === 'alice')!
  return (
    alice.canaryMarkers.includes(ALICE_MARKER) ||
    (alice.plantedRows ?? []).some(r => r.plaintext === ALICE_MARKER)
  )
}

describe('kovo-db-plant --adopt-markers refuses while a lab database is unchecked (real process)', () => {
  test('an unreachable candidate database refuses database_unverified, is reported, exits 1', async t => {
    const { res, report, entries } = await runAdopt(t, ['ctr-app', 'ctr-dead'])
    assert.equal(res.status, 1, res.stdout)
    assert.deepEqual(report.adoption['refusalsByReason'], { database_unverified: 1 }, res.stdout)
    assert.equal(report.adoption['rowsAdopted'], 0)
    const unreachable = report.adoption['unreachable'] as string[]
    assert.ok(unreachable.length > 0 && unreachable.some(u => u.includes('ctr-dead')), res.stdout)
    assert.ok(!adoptedMarker(entries), 'a marker on partial data never reaches the persona')
    assert.ok(!res.stdout.includes(ALICE_MARKER), 'the report never echoes a marker')
  })

  test('the same marker is adopted when every candidate database was checked (exit 0)', async t => {
    const { res, report, entries } = await runAdopt(t, ['ctr-app'])
    assert.equal(res.status, 0, res.stderr)
    assert.equal(report.adoption['rowsAdopted'], 1, res.stdout)
    assert.deepEqual(report.adoption['unreachable'], [])
    assert.ok(adoptedMarker(entries))
  })
})
