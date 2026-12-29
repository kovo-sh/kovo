/**
 * QA-4F35-B: fail-closed lab fork DB isolation (hermetic, < 1s, no Docker).
 *
 * libpq connects to the database named like the user whenever no non-empty `PGDATABASE` is set, so a `PGUSER` /
 * `POSTGRES_USER` equal to a discovered DB's name reaches that DB with no database component anywhere. The env is never
 * read to redirect a Postgres fork: every discovered Postgres DB is forked as one tuple, the env rides verbatim, and
 * the fork runs on its own bridge against a whole-server clone of each live server, which holds every live database
 * under its live name, so the user-named default lands on the clone's own copy too.
 * - Several discovered DBs (any servers): all are selected; each server's members map onto that server's clone.
 * - A SQLite DB among several stays ambiguous (a code-configured file is reachable without any env value).
 * - Server engines (Postgres, MySQL, MariaDB, mixed) select and fork as cloned servers; a pair whose two sides are
 *   not one server engine (a SQLite fork, a MySQL live forked as MariaDB) cannot be isolated: the rewrite refuses.
 * - Booted-lab discovery never drops a gap: a second live Postgres whose `_FILE` secret is refused (or a run container
 *   no inspect can read) is `db_discovery_incomplete`, before any sibling listing (the fork never starts).
 * - Crash recovery detaches every endpoint still on a run-owned fork bridge (an attached stack's compose sibling the
 *   run never owned) before `network rm`, so no sibling stays dual-homed and the bridge is not pinned.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor, writeLabRunRecord } from '../src/server/lab-runner.ts'
import type { DbConnection, DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { pgForkConnections } from '../src/server/runtime/lab/lab-fork-pg-route.ts'
import { discoverLabForkLiveDbs } from '../src/server/runtime/lab/lab-fork-universe-discovery.ts'
import {
  rewriteForkDbEnv,
  selectForkDbConnections,
} from '../src/server/runtime/lab/lab-fork-db-env.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'

const LIVE: DbConnection = {
  engine: 'postgres',
  container: 'b'.repeat(64),
  user: 'app',
  database: 'appdb',
  auth: { kind: 'container_local' },
}
const CANONICAL: DbConnection = { ...LIVE, container: 'e'.repeat(64), database: 'shared' }
const URL_ENV = { DATABASE_URL: 'postgres://app:pw@db:5432/appdb' }
const REFUSED = { kind: 'refused', reason: 'db_env_unrewritable' } as const
const PRIMARY = { name: 'kovo-lab-app-aabbccdd00', id: 'a'.repeat(64) }

/** Selection, then the env rewrite over synthetic forks (`live_i -> kovo_fork_i` on the live server). */
function forkOutcome(
  conns: readonly DbConnection[],
  env: Record<string, string>,
  extraEnv: Record<string, string>,
) {
  const selected = selectForkDbConnections(conns)
  if (selected.kind === 'unavailable') return selected
  const forkOf = (live: DbConnection, at: number): DbConnection =>
    live.engine === 'sqlite' ? live : { ...live, database: `kovo_fork_${at}` }
  if (selected.sql.kind === 'none') return selected
  const [head, ...rest] = selected.sql.connections
  return rewriteForkDbEnv({
    env,
    extraEnv,
    pairs: [
      { live: head, fork: forkOf(head, 0) },
      ...rest.map((live, at) => ({ live, fork: forkOf(live, at + 1) })),
    ],
    primaryData: { kind: 'none' },
    primaryContainer: PRIMARY,
  })
}

/** Both live servers' clones on one fork bridge. */
const ISOLATION = {
  network: 'kovo-lab-forknet-0011aabbccdd',
  subnet: '10.220.0.16/28',
  clones: [
    { live: { ...LIVE, engine: 'postgres' }, container: 'kovo-lab-forkpg-000000000001' },
    { live: { ...CANONICAL, engine: 'postgres' }, container: 'kovo-lab-forkpg-000000000002' },
  ],
  siblings: [],
  resolver: { kind: 'engine_internal', reason: 'sinkhole_not_bound' },
} as const

test('a second DB reached through the libpq user-named default is forked onto its own server clone', () => {
  for (const slot of ['PGUSER', 'POSTGRES_USER']) {
    for (const [env, extraEnv] of [
      [{ ...URL_ENV, [slot]: 'shared' }, {}],
      [URL_ENV, { [slot]: 'shared' }],
    ] as const) {
      const out = forkOutcome([LIVE, CANONICAL], { ...env }, { ...extraEnv })
      assert.deepEqual(out, { kind: 'cloned_server', env, extraEnv }, `${slot}: env rides verbatim`)
    }
  }
  // The libpq default (`user=shared`, no database) names `shared`: the canonical server's clone holds its copy.
  assert.deepEqual(pgForkConnections([LIVE, CANONICAL], ISOLATION), [
    { ...LIVE, container: 'kovo-lab-forkpg-000000000001' },
    { ...CANONICAL, container: 'kovo-lab-forkpg-000000000002' },
  ])
})

test('every discovered server DB is selected, whatever the env names; a lone DB is itself', () => {
  assert.deepEqual(selectForkDbConnections([CANONICAL, LIVE]), {
    kind: 'selected',
    sql: { kind: 'sql', connections: [CANONICAL, LIVE] },
  })
  assert.deepEqual(selectForkDbConnections([LIVE]), {
    kind: 'selected',
    sql: { kind: 'sql', connections: [LIVE] },
  })
  assert.deepEqual(selectForkDbConnections([]), { kind: 'selected', sql: { kind: 'none' } })
  const sqlite: DbConnection = { engine: 'sqlite', container: 'a'.repeat(64), file: '/data/app.db' }
  assert.deepEqual(selectForkDbConnections([LIVE, sqlite]), {
    kind: 'unavailable',
    reason: 'db_connections_ambiguous',
  })
  assert.deepEqual(selectForkDbConnections([LIVE, { ...LIVE }]), {
    kind: 'unavailable',
    reason: 'db_connections_ambiguous',
  })
  // MySQL / MariaDB servers select like Postgres ones (mixed engines too); SQLite among them stays ambiguous.
  const mysql: DbConnection = { ...LIVE, container: 'c'.repeat(64), engine: 'mysql' }
  const mysqlSibling: DbConnection = { ...mysql, database: 'app2' }
  const mariadb: DbConnection = { ...LIVE, container: 'd'.repeat(64), engine: 'mariadb' }
  for (const conns of [
    [mysql, mysqlSibling],
    [LIVE, mysql, mariadb],
  ])
    assert.deepEqual(selectForkDbConnections(conns), {
      kind: 'selected',
      sql: { kind: 'sql', connections: conns },
    })
  assert.deepEqual(selectForkDbConnections([mysql, sqlite]), {
    kind: 'unavailable',
    reason: 'db_connections_ambiguous',
  })
})

test('the live DB reached only through the user-named default is isolated with the env verbatim', () => {
  const shared: DbConnection = { ...LIVE, user: 'app', database: 'app' }
  for (const [env, extraEnv] of [
    [{ DATABASE_URL: 'postgres://app:pw@db/app', PGUSER: 'app' }, {}],
    [{ DATABASE_URL: 'postgres://app:pw@db/app' }, { POSTGRES_USER: 'app' }],
    [{ PGDATABASE: '', PGUSER: 'app', POSTGRES_DB: 'app' }, {}],
  ] as const) {
    const out = rewriteForkDbEnv({
      env: { ...env },
      extraEnv: { ...extraEnv },
      pairs: [{ live: shared, fork: { ...shared, database: 'kovo_fork_00112233aabbccdd' } }],
      primaryData: { kind: 'none' },
      primaryContainer: PRIMARY,
    })
    assert.deepEqual(out, { kind: 'cloned_server', env, extraEnv }, JSON.stringify(env))
  }
  // The fork's connection keeps the live database name: on the clone, `app` is the fork's own copy.
  assert.deepEqual(pgForkConnections([shared], ISOLATION), [
    { ...shared, container: 'kovo-lab-forkpg-000000000001' },
  ])
})

test('pairs a server clone cannot isolate fail closed; fork DB names are never read', () => {
  const rewrite = (
    pairs: readonly [
      { live: DbConnection; fork: DbConnection },
      ...{ live: DbConnection; fork: DbConnection }[],
    ],
  ) =>
    rewriteForkDbEnv({
      env: URL_ENV,
      extraEnv: {},
      pairs,
      primaryData: { kind: 'none' },
      primaryContainer: PRIMARY,
    })
  const sqlite: DbConnection = { engine: 'sqlite', container: PRIMARY.id, file: '/data/app.db' }
  // A Postgres member whose fork is SQLite, or a member whose fork answers as another engine: no server clone
  // isolates it.
  const mysql: DbConnection = { ...LIVE, engine: 'mysql' }
  const mariadb: DbConnection = { ...LIVE, container: 'c'.repeat(64), engine: 'mariadb' }
  assert.deepEqual(rewrite([{ live: LIVE, fork: sqlite }]), REFUSED)
  assert.deepEqual(rewrite([{ live: mysql, fork: { ...mysql, engine: 'mariadb' } }]), REFUSED)
  assert.deepEqual(
    rewrite([
      { live: LIVE, fork: { ...LIVE, database: 'kovo_fork_0' } },
      { live: mysql, fork: { ...mysql, engine: 'postgres' } },
    ]),
    REFUSED,
  )
  // MySQL, MariaDB and a mixed Postgres + MySQL universe: each server is cloned whole, the env rides verbatim.
  for (const pairs of [
    [{ live: mysql, fork: mysql }],
    [{ live: mariadb, fork: mariadb }],
    [
      { live: LIVE, fork: LIVE },
      { live: mysql, fork: mysql },
    ],
  ] as const)
    assert.deepEqual(rewrite(pairs), { kind: 'cloned_server', env: URL_ENV, extraEnv: {} })
  // The pool's fork database names (shared, live-named, off-server) are never what an isolated fork reaches.
  const other: DbConnection = { ...LIVE, database: 'other' }
  const isolated = rewrite([
    { live: LIVE, fork: { ...CANONICAL, database: 'other' } },
    { live: other, fork: { ...other, database: 'other' } },
  ])
  assert.equal(isolated.kind, 'cloned_server')
})

test('crash recovery detaches a foreign sibling still on a run fork bridge before removing the bridge', async t => {
  const stateDir = mkdtempSync(join(tmpdir(), 'k4fb-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const forkNet = 'kovo-lab-forknet-0011aabbccdd'
  const sibling = 'c'.repeat(64) // an attached stack's compose sibling: never the run's to remove
  const members = new Set([sibling])
  const calls: string[][] = []
  const docker: DockerRunner = async args => {
    calls.push([...args])
    const [verb, sub] = args
    if (verb === 'network' && sub === 'ls') return `${forkNet}\n`
    if (verb === 'network' && sub === 'inspect')
      return JSON.stringify(Object.fromEntries([...members].map(id => [id, {}])))
    if (verb === 'network' && sub === 'disconnect') {
      members.delete(args.at(-1) ?? '')
      return ''
    }
    if (verb === 'network' && sub === 'rm' && members.size > 0)
      throw new Error(`error: network ${forkNet} has active endpoints`)
    return ''
  }
  const supervisor = new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid })
  writeLabRunRecord(stateDir, {
    version: 1,
    runId: 'run-crash',
    networkName: '',
    containerNames: [],
    containerIds: [],
    volumes: [],
    startedAt: Date.now(),
    updatedAt: Date.now(),
    pid: 999_999_999, // a dead owner: recovery owns the run
  })
  const result = await supervisor.recover('run-crash')
  assert.equal(result.networksRemoved, 1, JSON.stringify(result))
  const at = (line: string) => calls.findIndex(a => a.join(' ') === line)
  const detach = `network disconnect --force ${forkNet} ${sibling}`
  assert.ok(at(detach) >= 0 && at(detach) < at(`network rm ${forkNet}`))
  assert.equal(members.size, 0, 'no endpoint is left on the bridge')
  for (const argv of calls) assertSandboxRuleArgv(argv, 'lab')
})

/** A booted lab (`kovo_lab`): `ps` lists the run's containers, `inspect` answers each one's env / workdir / mounts. */
function bootedLab(docs: Readonly<Record<string, readonly unknown[] | null>>) {
  const calls: string[][] = []
  const exec: DbPlantExecutor = {
    async run(argv) {
      calls.push([...argv])
      assertSandboxRuleArgv(argv, 'lab')
      if (argv[0] === 'ps') return `${Object.keys(docs).join('\n')}\n`
      if (argv[0] === 'inspect') return JSON.stringify(docs[argv.at(-1)!] ?? null)
      return assert.fail(`unexpected engine argv ${argv.join(' ')}`)
    },
    readSession: HERMETIC_READS,
  }
  return { exec, calls }
}

test('booted-lab discovery gaps fail closed: an undiscovered second Postgres never lets a fork start', async () => {
  const app = 'a'.repeat(64)
  const db2 = 'd'.repeat(64)
  // The second server's password is a `_FILE` secret outside any read-only `/run/` mount: refused, so undiscovered.
  const lab = bootedLab({
    [app]: ['/kovo-lab-app-1', ['NODE_ENV=production'], '/', [], {}],
    [db2]: ['/kovo-lab-db2-1', ['POSTGRES_PASSWORD_FILE=/etc/pw'], '/', [], {}],
  })
  const found = await discoverLabForkLiveDbs(
    lab.exec,
    { kind: 'kovo_lab', runId: 'run-gap' },
    AbortSignal.timeout(2_000),
  )
  assert.equal(found.kind, 'gaps')
  assert.equal(found.kind === 'gaps' ? found.reason : '', 'db_discovery_incomplete')
  assert.match(
    found.kind === 'gaps' ? found.gaps.join('\n') : '',
    /secret_file_refused: postgres@d{12}/,
  )
  assert.ok(!lab.calls.some(a => a[0] === 'exec'), 'no sibling listing over an incomplete DB set')

  // A run container no inspect can read is a gap too (it could be a live DB), never silently skipped.
  const unreadable = bootedLab({ [app]: ['/kovo-lab-app-1', [], '/', [], {}], [db2]: null })
  const gap = await discoverLabForkLiveDbs(
    unreadable.exec,
    { kind: 'kovo_lab', runId: 'run-gap' },
    AbortSignal.timeout(2_000),
  )
  assert.deepEqual(gap, {
    kind: 'gaps',
    reason: 'db_discovery_incomplete',
    gaps: [`db_unreachable: inspect@${'d'.repeat(12)}: no container document`],
  })

  // Zero gaps and zero DBs: discovery completes (the router then refuses `engine_unforkable`, never a fork on a guess).
  const clean = bootedLab({ [app]: ['/kovo-lab-app-1', ['NODE_ENV=production'], '/', [], {}] })
  assert.deepEqual(
    await discoverLabForkLiveDbs(
      clean.exec,
      { kind: 'kovo_lab', runId: 'run-ok' },
      AbortSignal.timeout(2_000),
    ),
    { kind: 'discovered', conns: [] },
  )
})
