/**
 * F7: host-`2xx` owner readback narrowing of a seed-adoption `row_ambiguous` hit set (Rung 1, hermetic, `$0`, < 5s).
 *
 * Two rows of anna's both hold one marker and neither FK-dominates the other, so the DB alone names no custody row.
 *   - runtime (`runLabSeedAdoption`, real SQLite behind the SANDBOX-RULE admission, a recording owner-readback port):
 *     the ONE candidate the owner's `2xx` readback shows the marker on adopts when every other candidate was answered
 *     without it (denied or a `2xx` body without the marker); two shown, none shown, any unverifiable read, or no
 *     declared route stays `row_ambiguous`; a hit set holding a non-owned row never reaches the wire at all;
 *   - real process (`scripts/kovo-db-plant.mts --auto --adopt-markers`, PATH `docker` shim, 127.0.0.1 app): the
 *     marker's declared `ownerReadback` route is read with anna's own cookie per candidate and the shown row is
 *     written into her `plantedRows`; the marker and cookie never reach stdout / stderr.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import { after, describe, test, type TestContext } from 'node:test'
import { DatabaseSync } from 'node:sqlite'
import type { DbPlantExecutor, DbRowRef } from '../src/server/runtime/lab/db-plant.ts'
import type { LabPlantPersona } from '../src/server/runtime/lab/lab-db-plant-startup.ts'
import { runLabSeedAdoption } from '../src/server/runtime/lab/lab-db-seed-adoption-run.ts'
import type {
  OwnerReadbackPort,
  OwnerReadbackVerdict,
} from '../src/server/runtime/lab/lab-db-seed-adoption-owner-readback.ts'
import { loadPersonaBundleFile } from '../src/server/runtime/lab/persona-bundle.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { spawnAsync } from './helpers/spawn-async.ts'
import { printedRows } from './helpers/fake-sqlite3-cli.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import { shimListings, sqliteListing } from './helpers/sqlite-archives.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const signal = new AbortController().signal
const DOCKER_LABEL = 'label=com.docker.compose.project=lab'
const CONTAINER_DB_FILE = '/srv/app/lab.db'
const MARK = 'kovo_tc_0a1b2c3d4e5f60718293a4b5c6d7e8f9'
const root = mkdtempSync(join(tmpdir(), 'kovo-db-adopt-owner-readback-'))
after(() => rmSync(root, { recursive: true, force: true }))

/** anna (11) and bernd (12); notes 61 and 64 are both anna's and both hold `MARK`; 62 is bernd's. */
const SCHEMA = `
  CREATE TABLE konten (id INTEGER PRIMARY KEY, mail TEXT NOT NULL UNIQUE);
  CREATE TABLE notizen (id INTEGER PRIMARY KEY, konto_id INTEGER NOT NULL REFERENCES konten(id), text TEXT);
  INSERT INTO konten VALUES (11, 'anna@x.test'), (12, 'bernd@x.test');
  INSERT INTO notizen VALUES (61, 11, '${MARK}'), (62, 12, 'bernd note'), (64, 11, '${MARK}');
`

function seeded(schema: string): string {
  const file = join(mkdtempSync(join(root, 'db-')), 'lab.sqlite')
  const db = new DatabaseSync(file)
  db.exec(`PRAGMA foreign_keys = ON;\n${schema}`)
  db.close()
  return file
}

function sqliteEngine(dbFile: string): DbPlantExecutor {
  return {
    async run(argv) {
      assertSandboxRuleArgv(argv, 'lab')
      if (argv[0] === 'ps') return argv.at(-1) === DOCKER_LABEL ? 'ctr-app\n' : ''
      if (argv[0] === 'inspect')
        return JSON.stringify([
          '/lab-app-1',
          [`DATABASE_URL=sqlite://${CONTAINER_DB_FILE}`],
          '/srv',
        ])
      const listing = sqliteListing(argv, [CONTAINER_DB_FILE])
      if (listing !== null) return listing
      const db = new DatabaseSync(dbFile)
      try {
        const sql = argv.at(-1)!
        if (!sql.startsWith('SELECT')) {
          db.exec(sql)
          return ''
        }
        return printedRows(db, sql)
      } finally {
        db.close()
      }
    },
    readSession: HERMETIC_READS,
  }
}

const persona = (name: string): LabPlantPersona => ({
  handle: name,
  tenant: `tenant-${name}`,
  identities: [`${name}@x.test`],
})

/** A recording port answering each candidate pk from `answers` (missing: unverifiable). */
function port(answers: Record<string, OwnerReadbackVerdict>, reads: string[]): OwnerReadbackPort {
  return {
    kind: 'declared',
    read: async (req, row: DbRowRef) => {
      reads.push(`${req.persona}:${row.table}:${row.pk}`)
      return answers[row.pk] ?? { kind: 'unverifiable' }
    },
  }
}

async function adopt(ownerReadback: OwnerReadbackPort, schema = SCHEMA) {
  const outcome = await runLabSeedAdoption({
    exec: sqliteEngine(seeded(schema)),
    scope: { kind: 'compose_project', project: 'lab', runtime: 'docker' },
    personas: [persona('anna'), persona('bernd')],
    requests: [{ persona: 'anna', plaintext: MARK }],
    ownerReadback,
    signal,
  })
  if (outcome.kind !== 'adopted') throw new Error(`adoption skipped: ${outcome.reason}`)
  const [row] = outcome.rows
  return row?.status === 'adopted' ? `adopted:${row.table}:${row.pk}` : `refused:${row?.reason}`
}

const SHOWN = { kind: 'shown' } as const
const NOT_SHOWN = { kind: 'not_shown' } as const
const DENIED = { kind: 'denied', status: 404 } as const

describe('F7 runtime: host-2xx owner readback narrows row_ambiguous', () => {
  test('no declared route keeps the two owned rows ambiguous (baseline)', async () => {
    assert.equal(await adopt({ kind: 'undeclared' }), 'refused:row_ambiguous')
  })

  test('the ONE row shown to the owner adopts when the other is denied or not shown', async () => {
    const reads: string[] = []
    assert.equal(await adopt(port({ '61': DENIED, '64': SHOWN }, reads)), 'adopted:notizen:64')
    assert.deepEqual(reads.sort(), ['anna:notizen:61', 'anna:notizen:64'])
    assert.equal(await adopt(port({ '61': SHOWN, '64': NOT_SHOWN }, [])), 'adopted:notizen:61')
  })

  test('two shown, none shown, or an unverifiable read stays row_ambiguous', async () => {
    assert.equal(await adopt(port({ '61': SHOWN, '64': SHOWN }, [])), 'refused:row_ambiguous')
    assert.equal(await adopt(port({ '61': DENIED, '64': NOT_SHOWN }, [])), 'refused:row_ambiguous')
    assert.equal(await adopt(port({ '64': SHOWN }, [])), 'refused:row_ambiguous')
  })

  test('a hit set holding a non-owned row never reaches the wire', async () => {
    const reads: string[] = []
    const foreign = SCHEMA.replace("(62, 12, 'bernd note')", `(62, 12, '${MARK}')`)
    const verdict = await adopt(port({ '61': SHOWN, '62': DENIED, '64': DENIED }, reads), foreign)
    assert.equal(verdict, 'refused:row_ambiguous')
    assert.deepEqual(reads, [])
  })
})

/** PATH `docker` shim over `dbFile` (same engine grammar as the runtime engine above). */
function installDockerShim(dir: string, dbFile: string): void {
  const shim = join(dir, 'docker')
  writeFileSync(
    shim,
    `#!/usr/bin/env node
const { DatabaseSync } = require('node:sqlite')
const argv = process.argv.slice(2)
if (argv[0] === 'ps') { process.stdout.write('ctr-app\\n'); process.exit(0) }
if (argv[0] === 'inspect') {
  process.stdout.write(JSON.stringify(['/lab-app-1', ['DATABASE_URL=sqlite://${CONTAINER_DB_FILE}'], '/srv']))
  process.exit(0)
}
${shimListings([CONTAINER_DB_FILE])}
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

describe('F7 real process: kovo-db-plant --auto --adopt-markers with an ownerReadback route', () => {
  test('the candidate shown to the owner over the wire is adopted into her plantedRows', async (t: TestContext) => {
    const dir = mkdtempSync(join(root, 'cli-'))
    const dbFile = seeded(SCHEMA)
    installDockerShim(dir, dbFile)
    const seen: string[] = []
    const cookie = 'sid=anna-5e1f'
    const listener = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
      seen.push(`${req.url} ${req.headers.cookie ?? ''}`)
      // The app shows note 64 to anna; note 61 is an archived copy it no longer serves.
      if (req.headers.cookie === cookie && req.url === '/notes/64')
        res
          .writeHead(200, { 'content-type': 'application/json' })
          .end(JSON.stringify({ text: MARK }))
      else res.writeHead(404).end()
    })
    const input = join(dir, 'personas.json')
    const personas = ['anna', 'bernd'].map(handle => ({
      handle,
      roleLabel: 'member',
      tenantRef: `tenant-${handle}`,
      authKind: 'cookie',
      originAllowlist: [listener.origin],
      secret: handle === 'anna' ? cookie : 'sid=bernd-77aa',
      email: `${handle}@x.test`,
    }))
    writeFileSync(input, JSON.stringify({ version: 1, personas }), { mode: 0o600 })
    chmodSync(input, 0o600)
    const markers = join(dir, 'markers.json')
    writeFileSync(
      markers,
      JSON.stringify({
        markers: [{ persona: 'anna', plaintext: MARK, ownerReadback: '/notes/{pk}' }],
      }),
    )
    const out = join(dir, 'personas.out.json')
    const args = [
      '--auto',
      '--personas',
      input,
      '--write-personas',
      out,
      '--adopt-markers',
      markers,
    ]
    args.push('--compose-project', 'lab', '--json')
    const res = await spawnAsync(t, process.execPath, ['scripts/kovo-db-plant.mts', ...args], {
      cwd: process.cwd(),
      env: {
        ...process.env,
        NODE_TEST_CONTEXT: '',
        PATH: `${dir}${delimiter}${process.env.PATH ?? ''}`,
        DOCKER_HOST: `unix://${join(dir, 'docker.sock')}`,
      },
      signal: t.signal,
    })
    assert.equal(res.status, 0, `${res.stderr}${res.stdout}`)
    assert.deepEqual(seen.sort(), [`/notes/61 ${cookie}`, `/notes/64 ${cookie}`])
    const anna = loadPersonaBundleFile(out).find(e => e.handle === 'anna')!
    assert.deepEqual(
      anna.plantedRows.map(r => [r.table, r.pk]),
      [['notizen', '64']],
    )
    for (const needle of [MARK, cookie])
      assert.ok(!res.stdout.includes(needle) && !res.stderr.includes(needle))
  })
})
