/**
 * Real-process harness for `scripts/kovo-db-plant.mts --auto --adopt-markers` / `--adopt-bundle-markers` over a hermetic SQLite lab: a PATH
 * `docker` shim (`ps` lists the app container, `inspect` its SQLite URL, `exec find` names the DB file, `exec sqlite3`
 * runs `node:sqlite`) and a persona bundle (default `alice`, `bob`; each handle its own tenant and `<handle>@lab.test`
 * login email). Each run seeds a fresh DB through the caller's `seed`.
 */
import { chmodSync, mkdtempSync, writeFileSync } from 'node:fs'
import { delimiter, join } from 'node:path'
import type { TestContext } from 'node:test'
import { DatabaseSync } from 'node:sqlite'
import { loadPersonaBundleFile } from '../../src/server/runtime/lab/persona-bundle.ts'
import { spawnAsync } from './spawn-async.ts'

const ORIGIN = 'http://127.0.0.1:4312'
const CONTAINER_DB_FILE = '/srv/app/data/app.db'

const bundleEntry = (handle: string) => ({
  handle,
  roleLabel: 'member',
  tenantRef: `tenant-${handle}`,
  authKind: 'login',
  originAllowlist: [ORIGIN],
  secret: `pw-${handle}-3c9e1a77`,
  loginConfig: { adapter: 'json', email: `${handle}@lab.test`, loginUrl: `${ORIGIN}/login` },
})

function installDockerShim(dir: string, dbFile: string): void {
  const shim = join(dir, 'docker')
  writeFileSync(
    shim,
    `#!/usr/bin/env node
const { DatabaseSync } = require('node:sqlite')
const argv = process.argv.slice(2)
if (argv[0] === 'ps') { process.stdout.write('ctr-app\\n'); process.exit(0) }
if (argv[0] === 'inspect') {
  process.stdout.write(JSON.stringify(['/lab-app-1', ['DATABASE_URL=sqlite://${CONTAINER_DB_FILE}'], '/srv/app']))
  process.exit(0)
}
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

/** One `--auto` adoption run: the explicit `--adopt-markers` file (`null`: none) and each persona's bundle markers. */
export interface SqliteAutoRun {
  readonly markers: readonly { persona: string; plaintext: string; ownerReadback?: string }[] | null
  readonly bundleMarkers?: Readonly<Record<string, readonly string[]>>
  readonly adoptBundle: boolean
  readonly handles?: readonly string[]
  /** Per-handle `tenantRef` overrides (default: each handle its own `tenant-<handle>`). */
  readonly tenants?: Readonly<Record<string, string>>
}

/** Runs the real CLI once against a fresh lab DB seeded by `seedSql` (exec'd on an empty SQLite file). */
export async function runSqliteAuto(
  t: TestContext,
  root: string,
  seedSql: string,
  run: SqliteAutoRun,
) {
  const dir = mkdtempSync(join(root, 'cli-'))
  const dbFile = join(dir, 'lab.sqlite')
  const db = new DatabaseSync(dbFile)
  db.exec(seedSql)
  db.close()
  installDockerShim(dir, dbFile)
  const input = join(dir, 'personas.json')
  const personas = (run.handles ?? ['alice', 'bob']).map(h => ({
    ...bundleEntry(h),
    ...(run.tenants?.[h] === undefined ? {} : { tenantRef: run.tenants[h] }),
    ...(run.bundleMarkers?.[h] === undefined ? {} : { canaryMarkers: [...run.bundleMarkers[h]] }),
  }))
  writeFileSync(input, JSON.stringify({ version: 1, personas }), { mode: 0o600 })
  chmodSync(input, 0o600)
  const out = join(dir, 'personas.out.json')
  const args = ['--auto', '--personas', input, '--write-personas', out]
  if (run.markers !== null) {
    const adopt = join(dir, 'adopt.json')
    writeFileSync(adopt, JSON.stringify({ markers: run.markers }))
    args.push('--adopt-markers', adopt)
  }
  if (run.adoptBundle) args.push('--adopt-bundle-markers')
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
  return { res, report, entries: loadPersonaBundleFile(out), dbFile }
}

/** `runSqliteAuto` with an explicit `--adopt-markers` file only. */
export async function runSqliteAdopt(
  t: TestContext,
  root: string,
  seedSql: string,
  markers: readonly { persona: string; plaintext: string }[],
  handles: readonly string[] = ['alice', 'bob'],
) {
  return runSqliteAuto(t, root, seedSql, { markers, adoptBundle: false, handles })
}
