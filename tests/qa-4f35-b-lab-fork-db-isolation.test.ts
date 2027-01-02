/**
 * QA-4F35-B: fail-closed lab fork DB isolation (hermetic, < 1s, no Docker).
 *
 * libpq connects to the database named like the user whenever no non-empty `PGDATABASE` is set, so a `PGUSER` /
 * `POSTGRES_USER` equal to a discovered DB's name reaches that DB with no database component anywhere. The env is never
 * read to redirect a fork: every discovered DB is forked as one tuple, the env rides verbatim, and the fork runs on its
 * own bridge against a whole-server clone of each live server, which holds every live database under its live name, so
 * the user-named default lands on the clone's own copy too.
 * - Several discovered DBs (any servers): each server's members map onto that server's clone (which databases of a stack a
 *   fork has, SQLite files beside a server included: `lab-fork-db-rebind.test.ts`).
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
import { labRunIds } from '../src/server/core/ids/lab-ids.ts'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor, writeLabRunRecord } from '../src/server/lab-runner.ts'
import type { DbConnection, DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import type { ClonedServerLive } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import { rebindForkSql } from '../src/server/runtime/lab/lab-fork-db-rebind.ts'
import type { LiveContainerId } from '../src/server/runtime/lab/lab-fork-stack-closure.ts'
import { discoverLabForkLiveDbs } from '../src/server/runtime/lab/lab-fork-universe-discovery.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'

const LIVE: ClonedServerLive = {
  engine: 'postgres',
  container: 'b'.repeat(64),
  user: 'app',
  database: 'appdb',
  auth: { kind: 'container_local' },
}
const CANONICAL: ClonedServerLive = { ...LIVE, container: 'e'.repeat(64), database: 'shared' }

/** Both live servers' clones on one fork bridge. */
const CLONES = new Map([
  [LIVE.container as LiveContainerId, 'kovo-lab-forkpg-000000000001'],
  [CANONICAL.container as LiveContainerId, 'kovo-lab-forkpg-000000000002'],
])
const forkSqlOf = (...live: readonly ClonedServerLive[]) =>
  rebindForkSql(
    live.map(conn => ({
      ...{ kind: 'server', live: conn, serverId: conn.container as LiveContainerId },
    })),
    CLONES,
  )

test('a second DB reached through the libpq user-named default is forked onto its own server clone', () => {
  // The libpq default (`user=shared`, no database) names `shared`: the canonical server's clone holds its copy.
  assert.deepEqual(forkSqlOf(LIVE, CANONICAL), {
    kind: 'sql',
    connections: [
      { ...LIVE, container: 'kovo-lab-forkpg-000000000001' },
      { ...CANONICAL, container: 'kovo-lab-forkpg-000000000002' },
    ],
    gaps: [],
  })
  // A database named like its user keeps that name: on the clone, `app` is the fork's own copy.
  const shared = { ...LIVE, user: 'app', database: 'app' }
  assert.deepEqual(forkSqlOf(shared), {
    ...{ kind: 'sql', gaps: [] },
    connections: [{ ...shared, container: 'kovo-lab-forkpg-000000000001' }],
  })
})

test('MySQL, MariaDB and mixed servers are one tuple too, each database on the clone of its own server', () => {
  const mysql: ClonedServerLive = { ...LIVE, engine: 'mysql' }
  const mariadb: ClonedServerLive = { ...CANONICAL, engine: 'mariadb' }
  const members = [mysql, { ...mysql, database: 'app2' }, mariadb]
  const sql = forkSqlOf(...members)
  assert.deepEqual(sql.kind === 'sql' && sql.connections, [
    { ...members[0], container: 'kovo-lab-forkpg-000000000001' },
    { ...members[1], container: 'kovo-lab-forkpg-000000000001' },
    { ...mariadb, container: 'kovo-lab-forkpg-000000000002' },
  ])
  assert.throws(() => forkSqlOf({ ...LIVE, container: 'f'.repeat(64) }), /no clone runs/)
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
      if (argv[0] === 'ps')
        return Object.keys(docs)
          .map((id, i) => `${id} service-${i} \n`)
          .join('')
      if (argv[0] === 'inspect') return JSON.stringify(docs[argv.at(-1)!] ?? null)
      return assert.fail(`unexpected engine argv ${argv.join(' ')}`)
    },
    listSqliteFiles: noSqliteSearch,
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
    { kind: 'kovo_lab', labRunId: labRunIds.of('run-gap') },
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
    { kind: 'kovo_lab', labRunId: labRunIds.of('run-gap') },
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
      { kind: 'kovo_lab', labRunId: labRunIds.of('run-ok') },
      AbortSignal.timeout(2_000),
    ),
    { kind: 'discovered', conns: [] },
  )
})
