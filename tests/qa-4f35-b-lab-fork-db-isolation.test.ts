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
 * - Beside a server DB, a SQLite file is left out only when fresh inspects prove its container shares no mount and no
 *   network namespace with the primary; a shared, joined or unreadable one stays ambiguous. One the primary may dial is
 *   left out as a standing gap (pmr-7bc3a8fd2a43: its grants would be missing from a read of the whole lab).
 * - Beside a server DB, the primary's own SQLite file is left out as a standing gap too, unless it or a journal of it is on
 *   a host bind the primary may write or on a mount the engine does not describe. Without a server DB it is the fork's DB.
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
import type { LabDbGap } from '../src/server/runtime/lab/lab-db-anchor.ts'
import { pgForkConnections } from '../src/server/runtime/lab/lab-fork-pg-route.ts'
import { discoverLabForkLiveDbs } from '../src/server/runtime/lab/lab-fork-universe-discovery.ts'
import {
  rewriteForkDbEnv,
  selectForkDbConnections,
} from '../src/server/runtime/lab/lab-fork-db-env.ts'
import { withoutPrivateSiblingSqlite } from '../src/server/runtime/lab/lab-fork-private-sqlite.ts'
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
  const selected = selectForkDbConnections({ conns, gaps: [] })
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
  assert.deepEqual(selectForkDbConnections({ conns: [CANONICAL, LIVE], gaps: [] }), {
    kind: 'selected',
    sql: { kind: 'sql', connections: [CANONICAL, LIVE], gaps: [] },
  })
  assert.deepEqual(selectForkDbConnections({ conns: [LIVE], gaps: [] }), {
    kind: 'selected',
    sql: { kind: 'sql', connections: [LIVE], gaps: [] },
  })
  assert.deepEqual(selectForkDbConnections({ conns: [], gaps: [] }), {
    kind: 'selected',
    sql: { kind: 'none' },
  })
  const sqlite: DbConnection = { engine: 'sqlite', container: 'a'.repeat(64), file: '/data/app.db' }
  assert.deepEqual(selectForkDbConnections({ conns: [LIVE, sqlite], gaps: [] }), {
    kind: 'unavailable',
    reason: 'db_connections_ambiguous',
  })
  assert.deepEqual(selectForkDbConnections({ conns: [LIVE, { ...LIVE }], gaps: [] }), {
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
    assert.deepEqual(selectForkDbConnections({ conns, gaps: [] }), {
      kind: 'selected',
      sql: { kind: 'sql', connections: conns, gaps: [] },
    })
  assert.deepEqual(selectForkDbConnections({ conns: [mysql, sqlite], gaps: [] }), {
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

const SIDECAR = { name: 'sidecar-a', id: '5'.repeat(64) }
const SIDECAR_DB: DbConnection = { engine: 'sqlite', container: SIDECAR.id, file: '/state/s.db' }
const AMBIGUOUS = { kind: 'unavailable', reason: 'db_connections_ambiguous' } as const
type Inspected = Readonly<Record<string, unknown>>

const volumeAt = (name: string) => ({
  ...{ Type: 'volume', Name: name, Destination: '/state', RW: true },
  Source: `/var/lib/docker/volumes/${name}/_data`,
})
const bindOf = (source: string) => ({ Type: 'bind', Source: source, Destination: '/state' })
/** On the network its mode names (a joined namespace has none of its own), unless `settings` says otherwise. */
const inspectedAs = (
  { id, name }: typeof PRIMARY,
  mode: unknown,
  mounts: unknown,
  settings: unknown = {
    Networks: /^(container|ns):/.test(String(mode)) ? {} : { [String(mode)]: {} },
    Ports: { '8080/tcp': null },
  },
): Inspected => ({
  ...{ Id: id, Name: `/${name}`, HostConfig: { NetworkMode: mode }, Mounts: mounts },
  NetworkSettings: settings,
})

/** The adapters' selection over an engine that inspects the primary and the sidecar as given (`null`: it faults). */
async function selectedBeside(
  conns: readonly DbConnection[],
  sidecar: Inspected | null,
  primary: Inspected | null = inspectedAs(PRIMARY, 'app-a_default', [volumeAt('app-data')]),
) {
  const calls: (readonly string[])[] = []
  const run: DbPlantExecutor['run'] = async argv => {
    calls.push(argv)
    assertSandboxRuleArgv(argv, 'lab')
    const doc = argv.at(-1) === PRIMARY.id ? primary : sidecar
    if (doc === null) throw new Error('engine: inspect failed')
    return `${JSON.stringify(doc)}\n`
  }
  const input = { primary: PRIMARY, conns, signal: AbortSignal.timeout(2_000) }
  const live = await withoutPrivateSiblingSqlite({ run }, input)
  return { selection: selectForkDbConnections(live), calls }
}

const selects = (...connections: [DbConnection, ...DbConnection[]]) => ({
  ...{ kind: 'selected', sql: { kind: 'sql', connections, gaps: [] as readonly LabDbGap[] } },
})
/** The standing gap of the sidecar's SQLite `file`, by its short id whatever names the connection. */
const unobserved = (file: string): LabDbGap => ({
  ...{ permanence: 'standing', reason: 'sibling_private_sqlite_unobserved' },
  detail: `sqlite@${'5'.repeat(12)}: ${file}`,
})

/** The standing gap of the primary's own SQLite `file`. */
const ownUnobserved = (file: string): LabDbGap => ({
  ...{ permanence: 'standing', reason: 'primary_sqlite_unobserved' },
  detail: `sqlite@${'a'.repeat(12)}: ${file}`,
})
const selectsWithout = (gaps: readonly LabDbGap[], server: DbConnection) => ({
  ...{ kind: 'selected', sql: { kind: 'sql', connections: [server], gaps } },
})

test('beside a server DB, SQLite private to an unrelated sidecar is no candidate of the fork', async () => {
  const mariadb: DbConnection = { ...LIVE, engine: 'mariadb' }
  const byName: DbConnection = { ...SIDECAR_DB, container: SIDECAR.name, file: '/state/t.db' }
  for (const server of [LIVE, mariadb])
    for (const [mode, mounts] of [
      ['app-b_default', [volumeAt('sidecar-data')]],
      ['none', []],
      ['none', null],
      ['bridge', [bindOf('/srv/sidecar')]],
    ] as const) {
      const sidecar = inspectedAs(SIDECAR, mode, mounts)
      const { selection } = await selectedBeside([SIDECAR_DB, server, byName], sidecar)
      assert.deepEqual(selection, selects(server), mode)
    }
  // A path that only starts with the same letters is another directory.
  const { selection } = await selectedBeside(
    [LIVE, SIDECAR_DB],
    inspectedAs(SIDECAR, 'app-b_default', [bindOf('/srv/app-b')]),
    inspectedAs(PRIMARY, 'bridge', [bindOf('/srv/app')]),
  )
  assert.deepEqual(selection, selects(LIVE))
  // Two containers without a network share none, though the engine lists `none` for both.
  const alone = [inspectedAs(SIDECAR, 'none', []), inspectedAs(PRIMARY, 'none', [])] as const
  assert.deepEqual((await selectedBeside([LIVE, SIDECAR_DB], ...alone)).selection, selects(LIVE))
})

test('beside a server DB, SQLite of a service the primary can dial is left out as a standing gap', async () => {
  const on = (...networks: string[]) => ({
    Networks: Object.fromEntries(networks.map(network => [network, {}])),
  })
  const published = { '8080/tcp': [{ HostIp: '0.0.0.0', HostPort: '18080' }] }
  const own = [volumeAt('sidecar-data')]
  const primary = inspectedAs(PRIMARY, 'app-a_default', [volumeAt('app-data')])
  const gaps = [unobserved('/state/s.db'), unobserved('/state/t.db')]
  const expected = { kind: 'selected', sql: { kind: 'sql', connections: [LIVE], gaps } } as const
  for (const [what, sidecar, app] of [
    ['one compose network', inspectedAs(SIDECAR, 'app-a_default', own), primary],
    [
      'a second network of both',
      inspectedAs(SIDECAR, 'app-b_default', own, on('app-b_default', 'authz')),
      inspectedAs(PRIMARY, 'app-a_default', [], on('app-a_default', 'authz')),
    ],
    ['the sidecar on the host', inspectedAs(SIDECAR, 'host', own), primary],
    [
      'the primary on the host',
      inspectedAs(SIDECAR, 'app-b_default', own),
      inspectedAs(PRIMARY, 'host', []),
    ],
    [
      'a published port',
      inspectedAs(SIDECAR, 'app-b_default', own, { ...on('app-b_default'), Ports: published }),
      primary,
    ],
    ['a network the engine does not name', inspectedAs(SIDECAR, 'pasta', own, on()), primary],
  ] as const) {
    const byName: DbConnection = { ...SIDECAR_DB, container: SIDECAR.name, file: '/state/t.db' }
    const { selection } = await selectedBeside([SIDECAR_DB, LIVE, byName], sidecar, app)
    assert.deepEqual(selection, expected, what)
    // The primary's own SQLite file beside them is a gap of its own.
    const ofApp: DbConnection = { ...SIDECAR_DB, container: PRIMARY.id }
    const mixed = await selectedBeside([LIVE, ofApp, SIDECAR_DB], sidecar, app)
    const both = [ownUnobserved('/state/s.db'), unobserved('/state/s.db')]
    assert.deepEqual(mixed.selection, selectsWithout(both, LIVE), what)
  }
  // A gap beside no database at all never reads as a stack without one.
  assert.deepEqual(selectForkDbConnections({ conns: [], gaps }), AMBIGUOUS)
})

test('beside a server DB, a tmpfs in both containers is no mount they share', async () => {
  const podman = { Type: 'tmpfs', Source: 'tmpfs', Destination: '/tmp', RW: true }
  const docker = { ...podman, Source: '' }
  const bare = { Type: 'tmpfs', Destination: '/tmp' }
  const mariadb: DbConnection = { ...LIVE, engine: 'mariadb' }
  const gaps = [unobserved('/state/s.db')]
  for (const server of [LIVE, mariadb])
    for (const ofPrimary of [podman, docker, bare])
      for (const ofSidecar of [podman, docker, bare]) {
        const { selection } = await selectedBeside(
          [server, SIDECAR_DB],
          inspectedAs(SIDECAR, 'app-a_default', [ofSidecar, volumeAt('sidecar-data')]),
          inspectedAs(PRIMARY, 'app-a_default', [volumeAt('app-data'), ofPrimary]),
        )
        const expected = { kind: 'selected', sql: { kind: 'sql', connections: [server], gaps } }
        assert.deepEqual(selection, expected, JSON.stringify([ofPrimary, ofSidecar]))
      }
  // Beside those tmpfs mounts, one mount both may have still keeps the file; only the type tells a tmpfs.
  const unknown = { Type: 'other', Source: '/srv/data', Destination: '/state' }
  const named = { ...unknown, Source: 'tmpfs' }
  for (const [ofPrimary, ofSidecar] of [
    [volumeAt('shared'), volumeAt('shared')],
    [bindOf('/srv/data'), bindOf('/srv/data')],
    [bindOf('/srv'), unknown],
    [unknown, unknown],
    [named, named],
  ]) {
    const { selection } = await selectedBeside(
      [LIVE, SIDECAR_DB],
      inspectedAs(SIDECAR, 'app-a_default', [podman, ofSidecar]),
      inspectedAs(PRIMARY, 'app-a_default', [podman, ofPrimary]),
    )
    assert.deepEqual(selection, AMBIGUOUS, JSON.stringify([ofPrimary, ofSidecar]))
  }
})

test('beside a server DB, sidecar SQLite on a mount of the primary stays ambiguous', async () => {
  for (const [ofPrimary, ofSidecar] of [
    [volumeAt('shared'), volumeAt('shared')],
    [bindOf('/srv/data'), bindOf('/srv/data')],
    [bindOf('/srv'), bindOf('/srv/data/')],
    [bindOf('/srv/data/sub'), bindOf('/srv/data')],
    [bindOf('/var/lib/docker/volumes/sidecar-data/_data'), volumeAt('sidecar-data')],
  ]) {
    const { selection } = await selectedBeside(
      [LIVE, SIDECAR_DB],
      inspectedAs(SIDECAR, 'none', [volumeAt('other'), ofSidecar]),
      inspectedAs(PRIMARY, 'bridge', [ofPrimary]),
    )
    assert.deepEqual(selection, AMBIGUOUS, JSON.stringify([ofPrimary, ofSidecar]))
  }
})

test('beside a server DB, SQLite of a container in the network namespace of the primary stays ambiguous', async () => {
  const joining = ({ id }: typeof PRIMARY) => `container:${id}`
  const third = `container:${'7'.repeat(64)}`
  for (const [ofPrimary, ofSidecar] of [
    ['app-a_default', joining(PRIMARY)],
    ['app-a_default', `container:${PRIMARY.name}`],
    [joining(SIDECAR), 'app-a_default'],
    [third, third],
    ['app-a_default', third],
    [third, 'app-a_default'],
    ['host', 'host'],
    ['app-a_default', 'ns:/run/netns/a'],
  ]) {
    const { selection } = await selectedBeside(
      [LIVE, SIDECAR_DB],
      inspectedAs(SIDECAR, ofSidecar, []),
      inspectedAs(PRIMARY, ofPrimary, []),
    )
    assert.deepEqual(selection, AMBIGUOUS, JSON.stringify([ofPrimary, ofSidecar]))
  }
})

test('beside a server DB, SQLite of a container the engine does not settle stays ambiguous', async t => {
  const warn = t.mock.method(console, 'warn', () => undefined)
  const apart = inspectedAs(SIDECAR, 'bridge', [])
  const unreadable: readonly (Inspected | null)[] = [
    null,
    { ...apart, HostConfig: {} },
    { ...apart, HostConfig: null },
    { ...apart, NetworkSettings: null },
    inspectedAs(SIDECAR, 'bridge', [], { Networks: null }),
    inspectedAs(SIDECAR, '', []),
    inspectedAs(SIDECAR, 7, []),
    inspectedAs(SIDECAR, 'bridge', 'none'),
    inspectedAs(SIDECAR, 'bridge', [{ Type: 'volume', Destination: '/state' }]),
    inspectedAs(SIDECAR, 'bridge', [{ Type: 'bind', Destination: '/state' }]),
    inspectedAs(SIDECAR, 'bridge', [{ Type: 'other', Destination: '/state' }]),
    inspectedAs(SIDECAR, 'bridge', [{ Source: 'tmpfs', Destination: '/tmp' }]),
    { ...apart, Id: '6'.repeat(64), Name: '/other' },
  ]
  for (const sidecar of unreadable) {
    const { selection } = await selectedBeside([LIVE, SIDECAR_DB], sidecar)
    assert.deepEqual(selection, AMBIGUOUS, JSON.stringify(sidecar))
  }
  assert.equal(warn.mock.callCount(), unreadable.length, 'each unread container is reported')
  for (const primary of [null, inspectedAs(PRIMARY, undefined, [])])
    assert.deepEqual(
      (await selectedBeside([LIVE, SIDECAR_DB], apart, primary)).selection,
      AMBIGUOUS,
    )
  const renamed = inspectedAs({ ...PRIMARY, name: 'replaced' }, 'bridge', [])
  assert.deepEqual((await selectedBeside([LIVE, SIDECAR_DB], apart, renamed)).selection, AMBIGUOUS)
})

const CAPTCHA = '/srv/app-a/libs/captcha.sq3'
const ownSqlite = (container: string, file = CAPTCHA): DbConnection => ({
  ...{ engine: 'sqlite', container, file },
})
const mountAt = (Type: string, Destination: string | undefined, RW?: boolean) => ({
  ...{ Type, Name: 'app-data', Source: '/srv/host', Destination, RW },
})
const selectedWithMounts = async (conns: readonly DbConnection[], mounts: unknown) =>
  (await selectedBeside(conns, null, inspectedAs(PRIMARY, 'app-a_default', mounts))).selection

test('beside a server DB, SQLite the primary alone holds is left out as a standing gap', async () => {
  const mariadb: DbConnection = { ...LIVE, engine: 'mariadb' }
  const left = [ownUnobserved(CAPTCHA)]
  for (const server of [LIVE, mariadb])
    for (const mounts of [
      null,
      [],
      // Mounts beside the file, and one whose path only starts with the same letters.
      [mountAt('bind', '/srv/app-a/lib', true), mountAt('bind', '/srv/app-a/libs/x', true)],
      [mountAt('bind', '/srv/app-a', false)],
      [mountAt('volume', '/srv/app-a/libs/', true)],
      [mountAt('tmpfs', '/srv/app-a/libs', true)],
      // The deepest mount holds the file, whichever the engine lists first.
      [mountAt('bind', '/srv', true), mountAt('volume', '/srv/app-a', true)],
      [mountAt('volume', '/srv/app-a', true), mountAt('bind', '/srv', true)],
    ]) {
      const conns = [ownSqlite(PRIMARY.id), server, ownSqlite(PRIMARY.name)]
      const selection = await selectedWithMounts(conns, mounts)
      assert.deepEqual(selection, selectsWithout(left, server), JSON.stringify(mounts))
    }
})

test('beside a server DB, SQLite of the primary the host may share stays ambiguous', async t => {
  t.mock.method(console, 'warn', () => undefined)
  for (const mounts of [
    [mountAt('bind', '/srv/app-a', true)],
    [mountAt('bind', '/srv/app-a')],
    [mountAt('bind', '/', true)],
    [mountAt('bind', CAPTCHA, true)],
    ...['-wal', '-shm', '-journal'].map(end => [mountAt('bind', `${CAPTCHA}${end}`, true)]),
    [mountAt('volume', '/srv', true), mountAt('bind', '/srv/app-a/libs', true)],
    [mountAt('other', '/srv/app-a', false)],
    // A mount that names no place in the container may hold the file.
    [mountAt('volume', undefined, true)],
    [mountAt('volume', 'srv/app-a', true)],
    [mountAt('volume', '', true)],
    'none',
  ]) {
    const selection = await selectedWithMounts([LIVE, ownSqlite(PRIMARY.id)], mounts)
    assert.deepEqual(selection, AMBIGUOUS, JSON.stringify(mounts))
  }
  for (const file of ['srv/captcha.sq3', '/srv/../data/captcha.sq3', '/srv//captcha.sq3'])
    assert.deepEqual(
      await selectedWithMounts([LIVE, ownSqlite(PRIMARY.id, file)], []),
      AMBIGUOUS,
      file,
    )
  const unread = await selectedBeside([LIVE, ownSqlite(PRIMARY.id)], null, null)
  assert.deepEqual(unread.selection, AMBIGUOUS)
})

test('without a server DB, SQLite of the primary is the DB of the fork, with no gap', async () => {
  for (const container of [PRIMARY.id, PRIMARY.name]) {
    const own = ownSqlite(container)
    const { selection, calls } = await selectedBeside([own], null)
    assert.deepEqual(selection, selects(own))
    assert.deepEqual(calls, [], 'nothing is inspected without a server DB')
  }
})

test('SQLite without a server DB, or in a container named by a short id, is a candidate as before', async () => {
  const joined = inspectedAs(SIDECAR, `container:${PRIMARY.id}`, [])
  const apart = inspectedAs(SIDECAR, 'bridge', [])
  for (const sidecar of [joined, apart]) {
    const sole = await selectedBeside([SIDECAR_DB], sidecar)
    assert.deepEqual(sole.selection, selects(SIDECAR_DB), 'a sole sibling SQLite DB is selected')
    assert.deepEqual(sole.calls, [], 'nothing is inspected without a server DB')
  }
  for (const container of [PRIMARY.id, PRIMARY.name]) {
    const own: DbConnection = { engine: 'sqlite', container, file: '/data/app.db' }
    const other: DbConnection = { ...own, file: '/data/b.db' }
    const ambiguous: readonly (readonly DbConnection[])[] = [
      [own, other],
      [own, SIDECAR_DB],
    ]
    for (const conns of ambiguous)
      assert.deepEqual((await selectedBeside(conns, apart)).selection, AMBIGUOUS)
  }
  // A short id is the primary once the engine says so.
  const short: DbConnection = { ...SIDECAR_DB, container: PRIMARY.id.slice(0, 12) }
  const asPrimary = inspectedAs(PRIMARY, 'bridge', [])
  assert.deepEqual((await selectedBeside([LIVE, short], asPrimary)).selection, AMBIGUOUS)
})
