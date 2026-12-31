/**
 * Real container-engine + database contracts (zero internal mocks, zero CLI string stubs): every argv runs against
 * each ready live engine — `docker` and rootless `podman` — and real `postgres:16-alpine`, `mariadb:11.4` and
 * `mysql:8.0` servers.
 *
 *   1. `pg_dumpall --roles-only` + a non-superuser's `pg_dump --create` restored through `psql` into a fresh server
 *      keeps the database's `datdba` owner, its database / table ACLs, the owner's SCRAM verifier and the rows.
 *   2. `CREATE DATABASE ... TEMPLATE` refuses a source with an active session (SQLSTATE `55006`), and the `pg_dump` ->
 *      `psql` fallback clones it while that session stays connected; the clone's writes never reach the source.
 *   3. Per DB image: `ContainerSupervisor.removeContainerOutcome` (`container stop --time 0`, then
 *      `rm --force --volumes`) tears down a `/bin/sh` PID 1 that ignores `SIGTERM` at once, with zero leaked
 *      containers or anonymous volumes.
 *   4. Per DB image: the server initialises a fresh named volume at the image's declared data `VOLUME` as its own
 *      non-root account (copy-up ownership), cannot write the overlayfs rootfs, and — under a user namespace
 *      (rootless podman) — owns its files on the host as a subordinate uid, never root or the invoking user.
 *   5. `--internal` networks: a peer resolves and reaches the DB by name; an external name and a container on another
 *      `--internal` network resolve nothing.
 *   6. `hasSharedPgMount` against real `volume inspect`: a mutually `readOnly` shared volume is not shared, while a
 *      writable side, a bind path overlapping a bind-backed volume's device (also through a symlink), a socket dir
 *      target, or an unattestable volume is; on the wire, a `:ro` view reads a writable live server's files (refused)
 *      and refuses writes, and the engine attests `RW` per mount. Another container's volume in memory alone is not
 *      shared either, and a volume the engine lost hides none of the others.
 *   7. `admitIsolatedFork` against real `ps` / `inspect`: an unlabelled-role live container with zero `POSTGRES_*` env on
 *      `--network none`, sharing a writable `/sockets` volume with the primary, refuses the fork (`fork_mounts_unattested`).
 *
 * Gate: an engine is ready when it answers `info` and holds `postgres:16-alpine`. When `KOVO_REQUIRE_DOCKER_TESTS=1`
 * (CI docker-smoke) zero ready engines FAILS every case; unset, the suite skips cleanly on hosts without one. An
 * installed engine that is not ready, and a `mariadb` / `mysql` image not cached on a ready engine, are reported as
 * named skips, never silent passes. Never pulls. Every container runs non-root, `--cap-drop ALL`,
 * `no-new-privileges`, on `--network none` or a labelled `--internal` network (SANDBOX-RULE), and every container,
 * volume and network carries the run label; `t.after` reaps them and asserts none is left.
 *
 * Defensive QA verification only: benign canary rows, private dirs under `~/.cache/kovo/tmp`.
 */
import assert from 'node:assert/strict'
import { chmodSync, mkdirSync, statSync, symlinkSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { type TestContext, test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { ContainerSupervisor } from '../src/server/lab-runner.ts'
import { LabForkMountCache } from '../src/server/runtime/lab/lab-fork-mount-cache.ts'
import type { AttachMount } from '../src/server/runtime/lab/lab-attach-fork-launch.ts'
import {
  hasSharedPgMount,
  otherContainerMounts,
} from '../src/server/runtime/lab/lab-fork-pg-mounts.ts'
import { bareRefusal } from './helpers/bare-refusal.ts'
import { attestedShare } from './helpers/live-mount-share.ts'
import { admitIsolatedFork } from '../src/server/runtime/lab/lab-fork-pg-route.ts'
import { readableMountsOfArgs } from '../src/server/runtime/lab/lab-fork-mount-argv.ts'
import { hostForkIo } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import {
  DB_IMAGES,
  type DbImage,
  type EngineHarness,
  type EngineProbe,
  engineRun,
  PG,
  probeEngines,
  requireReady,
  scratchDir,
} from './helpers/container-engines.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

const REQUIRE_DOCKER = process.env.KOVO_REQUIRE_DOCKER_TESTS === '1'
const probes = probeEngines()
const ready = probes.filter(p => p.kind === 'ready')
const notReady = probes.flatMap(p => (p.kind === 'unavailable' ? [p.reason] : [])).join('; ')
/** Skip only when Docker tests are optional; under `KOVO_REQUIRE_DOCKER_TESTS=1` every case runs and fails closed. */
const skip = ready.length === 0 && !REQUIRE_DOCKER ? notReady : false
/** Every ready engine; with none, one unusable target whose cases fail closed (or skip, when optional). */
const TARGETS: readonly EngineProbe[] =
  ready.length > 0 ? ready : [{ kind: 'unavailable', bin: 'engine', reason: notReady }]
for (const p of probes)
  if (ready.length > 0 && p.kind === 'unavailable')
    test(`[${p.bin}] container + DB engine contracts`, { skip: p.reason }, () => {})

/** A named skip for a DB image the engine does not hold (never pulled here); `false` runs it. */
const uncached = (engine: EngineProbe, db: DbImage): string | false =>
  engine.kind === 'ready' && !engine.images.has(db.image)
    ? `${db.image} not cached on ${engine.bin} (never pulled here)`
    : false

/** A database `appdb` owned by the non-superuser `app_owner`, with database and table grants to `app_reader`. */
async function seedOwnedDb(run: EngineHarness, container: string): Promise<void> {
  await run.query(
    container,
    { db: 'postgres' },
    "CREATE ROLE app_owner LOGIN PASSWORD 'owner_pw' NOSUPERUSER NOCREATEDB NOCREATEROLE",
    'CREATE ROLE app_reader NOLOGIN',
    'CREATE DATABASE appdb OWNER app_owner',
  )
  await run.query(
    container,
    { db: 'appdb', user: 'app_owner' },
    'CREATE TABLE note (id serial PRIMARY KEY, tenant text NOT NULL, body text NOT NULL)',
    "INSERT INTO note (tenant, body) SELECT 'tenant-' || (i % 2), 'canary-' || i FROM generate_series(1, 25) AS i",
    'GRANT SELECT ON note TO app_reader',
    'REVOKE ALL ON DATABASE appdb FROM PUBLIC',
    'GRANT CONNECT ON DATABASE appdb TO app_reader',
  )
}

const OWNERSHIP_SQL = [
  "SELECT pg_get_userbyid(datdba) || '|' || datacl::text FROM pg_database WHERE datname = 'appdb'",
  "SELECT rolsuper FROM pg_roles WHERE rolname = 'app_owner'",
  "SELECT tableowner FROM pg_tables WHERE tablename = 'note'",
  "SELECT relacl::text FROM pg_class WHERE relname = 'note'",
  "SELECT has_table_privilege('app_reader', 'note', 'SELECT'), has_table_privilege('app_reader', 'note', 'INSERT')",
  "SELECT md5(string_agg(id || ':' || tenant || ':' || body, ',' ORDER BY id)) FROM note",
]

/** Case 3 on one engine + image: a `SIGTERM`-ignoring PID 1 and its anonymous volume are reaped at once. */
async function sigtermTeardown(t: TestContext, engine: EngineProbe, db: DbImage): Promise<void> {
  const run = engineRun(t, engine)
  const name = await run.startShell(db, 'stubborn', {
    mounts: ['--mount', 'type=volume,target=/scratch'],
    script: 'trap "" TERM; while :; do sleep 1; done',
  })
  const mounts = JSON.parse(
    await run.must(['container', 'inspect', '--format', '{{json .Mounts}}', name]),
  ) as { readonly Type: string; readonly Name?: string }[]
  const anonymous = mounts.filter(m => m.Type === 'volume').map(m => m.Name ?? '')
  assert.ok(
    anonymous.length >= 1 && anonymous.every(Boolean),
    'the container holds anonymous volumes',
  )
  await run.must(['container', 'kill', '--signal', 'TERM', name])
  await delay(500)
  assert.equal(
    (await run.must(['container', 'inspect', '--format', '{{.State.Running}}', name])).trim(),
    'true',
    'PID 1 ignores SIGTERM',
  )

  const stateDir = scratchDir(t, 'kcdc-sup-')
  const supervisor = new ContainerSupervisor({
    docker: run.docker,
    stateDir,
    ownerPid: process.pid,
  })
  const before = run.calls.length
  const started = performance.now()
  const outcome = await supervisor.removeContainerOutcome(undefined, run.runId, name)
  checkPerfBudget({
    file: import.meta.filename,
    name: `sigterm-ignoring-teardown-${run.bin}-${db.image}`,
    ms: performance.now() - started,
    budgetMs: 2_000,
  })
  assert.equal(outcome, 'removed')
  assert.deepEqual(run.calls.slice(before, before + 2), [
    ['container', 'stop', '--time', '0', name],
    ['container', 'rm', '--force', '--volumes', name],
  ])
  assert.notEqual((await run.raw(['container', 'inspect', name])).code, 0, 'the container is gone')
  for (const volume of anonymous)
    assert.notEqual(
      (await run.raw(['volume', 'inspect', volume])).code,
      0,
      `anonymous volume ${volume} is gone`,
    )
}

/** The host id a container id maps to through `/proc/<pid>/uid_map` rows (`inside outside count`). */
function hostId(uidMap: string, id: number): number {
  for (const line of uidMap.split('\n')) {
    const [inside, outside, count] = line.trim().split(/\s+/).map(Number)
    if (inside === undefined || outside === undefined || count === undefined) continue
    if (id >= inside && id < inside + count) return outside + (id - inside)
  }
  return assert.fail(`container id ${id} is unmapped in ${JSON.stringify(uidMap)}`)
}

/** Case 4 on one engine + image: a non-root server initialises a fresh named volume across overlayfs and userns. */
async function nonRootDataVolume(t: TestContext, engine: EngineProbe, db: DbImage): Promise<void> {
  const run = engineRun(t, engine)
  const declared = Object.keys(
    JSON.parse(
      await run.must(['image', 'inspect', '--format', '{{json .Config.Volumes}}', db.image]),
    ) as Record<string, unknown>,
  )
  assert.equal(declared.length, 1, `${db.image} declares one data VOLUME: ${declared.join(', ')}`)
  const dataDir = declared[0] ?? ''
  const volume = `${run.runId}-data`
  await run.must(['volume', 'create', ...run.labels, volume])
  const server = await run.startDb(db, 'data', {
    mounts: ['--mount', `type=volume,source=${volume},target=${dataDir}`],
  })
  const inside = async (...argv: string[]): Promise<string> =>
    (await run.must(['exec', server, ...argv])).trim()
  assert.equal(`${await inside('id', '-u')}:${await inside('id', '-g')}`, db.user)
  assert.deepEqual(
    (await inside('stat', '-c', '%u:%g', dataDir, `${dataDir}/${db.marker}`)).split('\n'),
    [db.user, db.user],
    'copy-up handed the fresh volume to the DB account, which initialised it',
  )
  const overlay = await run.raw(['exec', server, 'touch', '/etc/kovo-overlay-probe'])
  assert.notEqual(
    overlay.code,
    0,
    'the non-root server cannot write the root-owned overlayfs rootfs',
  )
  assert.match(overlay.stderr, /Permission denied/)

  const uidMap = await inside('cat', '/proc/self/uid_map')
  const uid = Number(db.user.split(':')[0])
  const [hostRoot, hostDb] = [hostId(uidMap, 0), hostId(uidMap, uid)]
  assert.notEqual(hostDb, 0, 'the DB account never maps to host root')
  if (hostRoot === 0) {
    assert.equal(hostDb, uid, 'a rootful engine maps ids identically')
    return
  }
  if (hostRoot !== process.getuid?.()) {
    t.diagnostic(`${run.bin} remaps container root to host uid ${hostRoot} (daemon userns-remap)`)
    return
  }
  // Rootless: container root is the invoking user; the DB account is a subordinate uid, distinct from it.
  assert.notEqual(hostDb, hostRoot, 'the DB account is not the invoking host user')
  const mountpoint = (
    await run.must(['volume', 'inspect', '--format', '{{.Mountpoint}}', volume])
  ).trim()
  assert.equal(
    statSync(mountpoint).uid,
    hostDb,
    'the host sees the data dir owned by the mapped uid',
  )
}

/** One engine's mount as the engine attests it (`RW` per mount, never a launch-argv reading). */
async function attestedVolumeMount(
  run: EngineHarness,
  container: string,
  volume: string,
): Promise<AttachMount> {
  const mounts = JSON.parse(
    await run.must(['container', 'inspect', '--format', '{{json .Mounts}}', container]),
  ) as {
    readonly Type: string
    readonly Name?: string
    readonly Destination: string
    readonly RW: boolean
  }[]
  const mount = mounts.find(m => m.Type === 'volume' && m.Name === volume)
  assert.ok(mount, `${container} mounts ${volume}: ${JSON.stringify(mounts)}`)
  return { kind: 'volume', name: volume, target: mount.Destination, readOnly: mount.RW === false }
}

for (const engine of TARGETS) {
  test(
    `[${engine.bin}] pg_dump -> psql restore keeps datdba, grants and SCRAM verifier of a non-superuser owner`,
    { skip, timeout: 180_000 },
    async t => {
      const run = engineRun(t, engine)
      // The dump crosses from live to clone as a host file the clone mounts read-only.
      const dumpDir = scratchDir(t, 'kcdc-dump-')
      chmodSync(dumpDir, 0o755)
      const dumpMount = ['--mount', `type=bind,source=${dumpDir},target=/kovo-dump,readonly`]
      const [live, clone] = await Promise.all([
        run.startPg('live'),
        run.startPg('clone', dumpMount),
      ])
      await seedOwnedDb(run, live)
      const roles = await run.must([
        'exec',
        live,
        'pg_dumpall',
        '--username=postgres',
        '--roles-only',
      ])
      // The clone's initdb already made the bootstrap role; its ALTER ROLE still applies.
      const rolesSql = roles
        .split('\n')
        .filter(line => line !== 'CREATE ROLE postgres;')
        .join('\n')
      // The database dump is taken BY the non-superuser owner: no superuser custody is needed to clone its database.
      const dbSql = await run.must([
        'exec',
        live,
        'pg_dump',
        '--username=app_owner',
        '--create',
        '--dbname=appdb',
      ])
      writeFileSync(join(dumpDir, 's0.sql'), `${rolesSql}\n${dbSql}`)
      chmodSync(join(dumpDir, 's0.sql'), 0o644) // past the host umask: the clone reads it as uid 70
      const restore = await run.raw(
        [
          'exec',
          clone,
          'psql',
          '--no-psqlrc',
          '--quiet',
          '--set=ON_ERROR_STOP=1',
          '--username=postgres',
          '--dbname=postgres',
          '--file=/kovo-dump/s0.sql',
        ],
        AbortSignal.timeout(60_000),
      )
      assert.equal(restore.code, 0, `restore: ${restore.stderr.trim()}`)

      const facts = async (container: string) => {
        const out: string[] = []
        for (const sql of OWNERSHIP_SQL) out.push(await run.query(container, { db: 'appdb' }, sql))
        return out
      }
      const [liveFacts, cloneFacts] = [await facts(live), await facts(clone)]
      assert.deepEqual(cloneFacts, liveFacts)
      const [dbOwnerAcl, rolsuper, tableOwner, , tablePrivs] = cloneFacts
      assert.match(dbOwnerAcl ?? '', /^app_owner\|\{.*app_reader=c\/app_owner.*\}$/)
      assert.doesNotMatch(dbOwnerAcl ?? '', /[{,]=/, 'PUBLIC holds no database privilege')
      assert.equal(rolsuper, 'f')
      assert.equal(tableOwner, 'app_owner')
      assert.equal(tablePrivs, 't|f')
      // The owner's SCRAM verifier rode the roles dump (loopback TCP is `trust` in the image, so compare the verifier).
      const verifier = "SELECT rolpassword FROM pg_authid WHERE rolname = 'app_owner'"
      const liveVerifier = await run.query(live, { db: 'postgres' }, verifier)
      assert.match(liveVerifier, /^SCRAM-SHA-256\$/)
      assert.equal(await run.query(clone, { db: 'postgres' }, verifier), liveVerifier)
    },
  )

  test(
    `[${engine.bin}] 55006: a TEMPLATE clone of a database with an active session fails; pg_dump -> psql still clones it`,
    { skip, timeout: 180_000 },
    async t => {
      const run = engineRun(t, engine)
      const live = await run.startPg('live')
      await seedOwnedDb(run, live)
      await run.must([
        'exec',
        '-d',
        '--env',
        'PGAPPNAME=kovo-held-session',
        live,
        'psql',
        '--username=app_owner',
        '--dbname=appdb',
        '--command=SELECT pg_sleep(3600)',
      ])
      const held =
        "SELECT count(*) FROM pg_stat_activity WHERE datname = 'appdb' AND application_name = 'kovo-held-session'"
      const deadline = AbortSignal.timeout(30_000)
      while ((await run.query(live, { db: 'postgres' }, held)) !== '1') {
        assert.ok(!deadline.aborted, 'the held session never connected')
        await delay(100)
      }

      const template = await run.psql(
        live,
        { db: 'postgres' },
        'CREATE DATABASE forkdb TEMPLATE appdb',
      )
      assert.notEqual(template.code, 0)
      assert.match(
        template.stderr,
        /ERROR:\s+55006:/,
        'the TEMPLATE path refuses with object_in_use',
      )

      await run.query(live, { db: 'postgres' }, 'CREATE DATABASE forkdb OWNER app_owner')
      await run.must([
        'exec',
        live,
        'pg_dump',
        '--username=postgres',
        '--dbname=appdb',
        '--file=/tmp/appdb.sql',
      ])
      await run.must([
        'exec',
        live,
        'psql',
        '--no-psqlrc',
        '--quiet',
        '--set=ON_ERROR_STOP=1',
        '--username=postgres',
        '--dbname=forkdb',
        '--file=/tmp/appdb.sql',
      ])
      assert.equal(
        await run.query(live, { db: 'postgres' }, held),
        '1',
        'the active session stayed connected throughout',
      )
      const digest = OWNERSHIP_SQL.at(-1) ?? ''
      const sourceDigest = await run.query(live, { db: 'appdb' }, digest)
      assert.equal(
        await run.query(live, { db: 'forkdb' }, digest),
        sourceDigest,
        'the fallback clone holds every row',
      )
      assert.equal(
        await run.query(
          live,
          { db: 'forkdb' },
          "SELECT tableowner FROM pg_tables WHERE tablename = 'note'",
        ),
        'app_owner',
      )
      await run.query(
        live,
        { db: 'forkdb', user: 'app_owner' },
        "DELETE FROM note WHERE tenant = 'tenant-1'",
      )
      assert.equal(
        await run.query(live, { db: 'appdb' }, digest),
        sourceDigest,
        'a clone write never reaches the source',
      )
    },
  )

  test(
    `[${engine.bin}] hasSharedPgMount: mutually read-only shares pass; writable overlaps, socket dirs and unattested volumes refuse`,
    { skip, timeout: 120_000 },
    async t => {
      const run = engineRun(t, engine)
      const hostRoot = scratchDir(t, 'kcdc-mnt-')
      const device = join(hostRoot, 'pgdata')
      mkdirSync(join(device, 'sub'), { recursive: true })
      symlinkSync(device, join(hostRoot, 'alias'))
      const shared = `${run.runId}-shared`
      const other = `${run.runId}-other`
      const bound = `${run.runId}-bound`
      await run.must(['volume', 'create', ...run.labels, shared])
      await run.must(['volume', 'create', ...run.labels, other])
      await run.must([
        'volume',
        'create',
        ...run.labels,
        '--opt',
        'type=none',
        '--opt',
        'o=bind',
        '--opt',
        `device=${device}`,
        bound,
      ])

      const volume = (name: string, target: string, readOnly: boolean): AttachMount => ({
        kind: 'volume',
        name,
        target,
        readOnly,
      })
      const bind = (source: string, target: string, readOnly: boolean): AttachMount => ({
        kind: 'bind',
        source,
        target,
        readOnly,
      })
      const shares = (
        primary: AttachMount[],
        livePg: AttachMount[],
        unixSocketDirs: string[] = [],
      ) =>
        attestedShare(
          hasSharedPgMount(run.exec, {
            primaryMounts: primary,
            livePgMounts: livePg,
            otherMounts: [],
            mountCache: new LabForkMountCache(),
            unixSocketDirs,
            signal: AbortSignal.timeout(30_000),
          }),
        )

      assert.equal(
        await shares([volume(shared, '/secrets', true)], [volume(shared, '/secrets', true)]),
        false,
      )
      assert.equal(
        await shares([volume(shared, '/secrets', false)], [volume(shared, '/secrets', true)]),
        true,
      )
      assert.equal(
        await shares(
          [volume(shared, '/secrets', true)],
          [volume(shared, '/var/lib/postgresql/data', false)],
        ),
        true,
      )
      assert.equal(
        await shares(
          [volume(other, '/data', false)],
          [volume(shared, '/var/lib/postgresql/data', false)],
        ),
        false,
      )
      const liveBound = [volume(bound, '/var/lib/postgresql/data', false)]
      assert.equal(
        await shares([bind(device, '/data', false)], liveBound),
        true,
        'a bind of the device is the volume',
      )
      assert.equal(
        await shares([bind(join(device, 'sub'), '/data', true)], liveBound),
        true,
        'a ro view of a writable live dir',
      )
      assert.equal(
        await shares([bind(join(hostRoot, 'alias', 'sub'), '/data', false)], liveBound),
        true,
        'symlinks canonicalize',
      )
      assert.equal(
        await shares(
          [bind(device, '/data', true)],
          [volume(bound, '/var/lib/postgresql/data', true)],
        ),
        false,
        'mutually read-only',
      )
      assert.equal(
        await shares([bind(join(hostRoot, 'elsewhere'), '/data', false)], liveBound),
        false,
      )
      assert.equal(
        await shares([volume(other, '/var/run/postgresql', true)], []),
        true,
        'packaged socket dir',
      )
      assert.equal(
        await shares([volume(other, '/run', true)], []),
        true,
        'a mount above a socket dir',
      )
      assert.equal(
        await shares([bind(hostRoot, '/sockets/app', true)], [], ['/sockets']),
        true,
        'attested socket dir',
      )
      await assert.rejects(
        shares([volume(`${run.runId}-absent`, '/data', true)], liveBound),
        /fork_mounts_unattested/,
        'an uninspectable volume settles nothing',
      )

      // Another container's volume in memory is no way to the primary's data, unless an option binds its device after all.
      const tmpfsVolume = async (name: string, at: string, o: string) => {
        const options = ['type=tmpfs', `device=${at}`, `o=${o}`].flatMap(opt => ['--opt', opt])
        await run.must(['volume', 'create', ...run.labels, ...options, name])
        return { kind: 'volume', name, target: '/cache', readOnly: false } as const
      }
      const memory = await tmpfsVolume(`${run.runId}-memory`, 'tmpfs', 'size=1m,mode=1777')
      const cache = await run.startShell(PG, 'cache', {
        mounts: ['--mount', `type=volume,source=${run.runId}-memory,target=/cache`],
      })
      const id = (await run.must(['container', 'inspect', '--format', '{{.Id}}', cache])).trim()
      const signal = AbortSignal.timeout(30_000)
      const mountCache = new LabForkMountCache()
      const listed = await otherContainerMounts(run.exec, {
        ...{ runId: run.runId, primary: { name: 'absent', id: '0'.repeat(64) }, mountCache },
        ...{
          ownForkRoles: new Set<string>(),
          protectedIds: new Set<string>(),
          read: 'live',
          signal,
        },
      })
      assert.ok(listed.kind === 'attested', JSON.stringify(listed))
      const held = listed.mounts.filter(({ containerId }) => containerId === id)
      // The image declares a data volume of its own: a plain one, held beside the one in memory.
      const inMemory = held.filter(({ mount }) => mount.target === memory.target)
      assert.deepEqual(
        inMemory.map(({ containerName, mount }) => [containerName, mount]),
        [[cache, memory]],
      )
      const beside = (primary: AttachMount, others: typeof held) =>
        hasSharedPgMount(run.exec, {
          ...{ primaryMounts: [primary], livePgMounts: [], otherMounts: others, mountCache },
          ...{ unixSocketDirs: [], signal },
        })
      const data = volume(other, '/data', false)
      assert.deepEqual(await beside(data, held), { kind: 'unshared' })
      // The engine refuses a question that names a volume it lost; the others are still answered.
      const lost = { containerId: 'f'.repeat(64), containerName: 'gone', service: null } as const
      const goneMount = volume(`${run.runId}-gone`, '/gone', false)
      const vanished = { ...lost, owner: 'unprotected', mount: goneMount } as const
      assert.deepEqual(await beside(data, [...held, vanished]), { kind: 'unshared' })
      const at = (
        await run.must(['volume', 'inspect', '--format', '{{.Mountpoint}}', memory.name])
      ).trim()
      const reached = await beside(bind(at, '/data', false), held)
      assert.equal(reached.kind, 'shared', 'a bind of its mountpoint is the volume')
      const rbind = await tmpfsVolume(`${run.runId}-rbind`, device, 'rbind')
      const rebound = await beside(
        data,
        inMemory.map(from => ({ ...from, mount: rbind })),
      )
      assert.ok(rebound.kind === 'unattestable', JSON.stringify(rebound))
      assert.match(rebound.detail, new RegExp(`container ${cache} holds volume ${rbind.name} at`))
    },
  )

  test(
    `[${engine.bin}] admitIsolatedFork: a live container with no POSTGRES_* env on --network none sharing a writable /sockets volume refuses`,
    { skip, timeout: 120_000 },
    async t => {
      const run = engineRun(t, engine)
      const sockets = `${run.runId}-sockets`
      await run.must(['volume', 'create', ...run.labels, sockets])
      // A plain sidecar (this run's labels, no fork role): no POSTGRES_* env, on no network, writing into /sockets.
      const sidecar = await run.startShell(PG, 'sockrelay', {
        mounts: ['--mount', `type=volume,source=${sockets},target=/sockets`],
      })
      const fact = async (format: string): Promise<string> =>
        (await run.must(['container', 'inspect', '--format', format, sidecar])).trim()
      const env = JSON.parse(await fact('{{json .Config.Env}}')) as string[]
      assert.ok(!env.some(e => e.startsWith('POSTGRES_')), 'the sidecar carries no POSTGRES_* env')
      assert.equal(await fact('{{.HostConfig.NetworkMode}}'), 'none')
      const id = await fact('{{.Id}}')

      const primaryName = await run.startShell(PG, 'primary', {
        mounts: ['--mount', `type=volume,source=${sockets},target=/sockets`],
      })
      const primaryId = await run.must(['container', 'inspect', '--format', '{{.Id}}', primaryName])
      const primary = { name: primaryName, id: primaryId.trim() }
      const signal = AbortSignal.timeout(30_000)
      const others = await otherContainerMounts(run.exec, {
        runId: run.runId,
        primary,
        ownForkRoles: new Set<string>(),
        mountCache: new LabForkMountCache(),
        read: 'cached',
        protectedIds: new Set<string>(),
        signal,
      })
      // `ps` lists every running container on the host: an unrelated one that exits mid-call is unattested (refused).
      if (others.kind === 'attested')
        assert.ok(
          others.mounts.some(
            ({ mount: m }) =>
              m.kind === 'volume' && m.name === sockets && m.target === '/sockets' && !m.readOnly,
          ),
          `the sidecar ${id} mount is attested writable`,
        )
      else t.diagnostic(`engine churn left running containers unattested: ${others.detail}`)

      const stateDir = scratchDir(t, 'kcdc-admit-')
      const supervisor = new ContainerSupervisor({
        docker: run.docker,
        stateDir,
        ownerPid: process.pid,
      })
      const before = run.calls.length
      const admission = await admitIsolatedFork(
        hostForkIo({ docker: run.docker, exec: run.exec, supervisor }),
        {
          runId: run.runId,
          primary,
          primaryMounts: [{ kind: 'volume', name: sockets, target: '/sockets', readOnly: false }],
          servers: [],
          ...{ hostOwnedMounts: [] },
          siblings: new Set<string>(),
          externalBridgePeerIds: new Set<string>(),
          mountCache: new LabForkMountCache(),
          signal,
        },
      )
      // A plain `docker run` sidecar is no compose service of the target: refused, but never standing.
      assert.deepEqual(bareRefusal(admission), {
        kind: 'unavailable',
        reason: 'fork_mounts_unattested',
      })
      // The refusal is about the sidecar: the live primary itself is attested, whatever else runs on the host.
      assert.ok(admission.kind === 'unavailable')
      assert.ok(admission.detail.length > 0, 'the refusal carries the host detail')
      assert.doesNotMatch(admission.detail, /^primary /)
      const calls = run.calls.slice(before)
      const [asked] = calls.filter(([verb]) => verb !== 'info')
      assert.deepEqual(asked, ['ps', '--all', '--quiet', '--no-trunc'])
      assert.ok(
        calls.some(a => a[0] === 'inspect' && a.includes(id)),
        'the sidecar was inspected by its engine id',
      )
      assert.ok(!calls.some(a => a[0] === 'network'), 'refused before any live-network attestation')
    },
  )

  test(
    `[${engine.bin}] teardown: stop --time 0 + rm --force --volumes reaps a SIGTERM-ignoring PID 1 per DB image`,
    { skip, timeout: 180_000, concurrency: true },
    async t => {
      requireReady(engine)
      await Promise.all(
        DB_IMAGES.map(db =>
          t.test(db.image, { skip: uncached(engine, db) }, st => sigtermTeardown(st, engine, db)),
        ),
      )
    },
  )

  test(
    `[${engine.bin}] userns/overlayfs: each DB server initialises a fresh named volume as its non-root account`,
    { skip, timeout: 240_000, concurrency: true },
    async t => {
      requireReady(engine)
      await Promise.all(
        DB_IMAGES.map(db =>
          t.test(db.image, { skip: uncached(engine, db) }, st => nonRootDataVolume(st, engine, db)),
        ),
      )
    },
  )

  test(
    `[${engine.bin}] --internal network: a peer resolves and reaches the DB by name; external and cross-network names do not`,
    { skip, timeout: 180_000 },
    async t => {
      const run = engineRun(t, engine)
      const [netA, netB] = [`kovo-lab-${run.runId}-a`, `kovo-lab-${run.runId}-b`]
      for (const net of [netA, netB])
        await run.docker(['network', 'create', '--internal', ...run.labels, net])
      const [db, peer, outsider] = await Promise.all([
        run.startDb(PG, 'db', { network: netA }),
        run.startShell(PG, 'peer', { network: netA }),
        run.startShell(PG, 'outsider', { network: netB }),
      ])
      const inside = (container: string, ...argv: string[]) =>
        run.raw(['exec', container, ...argv], AbortSignal.timeout(30_000))
      const resolved = await inside(peer, 'getent', 'hosts', db)
      assert.equal(resolved.code, 0, `the peer resolves ${db}: ${resolved.stderr.trim()}`)
      const dbAddress = resolved.stdout.trim().split(/\s+/)[0] ?? ''
      const reached = await inside(peer, 'pg_isready', `--host=${db}`, '--timeout=10')
      assert.equal(reached.code, 0, `the DB answers its peer by name: ${reached.stdout.trim()}`)
      assert.notEqual(
        (await inside(peer, 'getent', 'hosts', 'example.com')).code,
        0,
        'the engine resolver never forwards an external name off an --internal network',
      )
      assert.notEqual(
        (await inside(outsider, 'getent', 'hosts', db)).code,
        0,
        'a container on another --internal network cannot resolve the DB',
      )
      assert.notEqual(
        (await inside(outsider, 'pg_isready', `--host=${dbAddress}`, '--timeout=3')).code,
        0,
        'nor reach it by address',
      )
    },
  )

  test(
    `[${engine.bin}] shared volume on the wire: a writable live mount reaches a :ro primary and refuses; mutually :ro admits`,
    { skip, timeout: 180_000 },
    async t => {
      const run = engineRun(t, engine)
      const volume = `${run.runId}-shared`
      await run.must(['volume', 'create', ...run.labels, volume])
      const roArgs = ['--mount', `type=volume,source=${volume},target=/shared,readonly`]
      const live = await run.startDb(PG, 'live', {
        mounts: ['--mount', `type=volume,source=${volume},target=/var/lib/postgresql/data`],
      })
      const [primary, liveRo] = await Promise.all([
        run.startShell(PG, 'primary', { mounts: roArgs }),
        run.startShell(PG, 'live-ro', { mounts: roArgs }),
      ])
      assert.equal(
        (await run.must(['exec', primary, 'cat', '/shared/PG_VERSION'])).trim(),
        (await run.must(['exec', live, 'cat', '/var/lib/postgresql/data/PG_VERSION'])).trim(),
        'the :ro primary reads what the writable live server wrote',
      )
      for (const container of [primary, liveRo]) {
        const write = await run.raw(['exec', container, 'touch', '/shared/kovo-probe'])
        assert.notEqual(write.code, 0, `${container} cannot write its :ro mount`)
        assert.match(write.stderr, /Read-only file system/)
      }
      const [liveMount, primaryMount, liveRoMount] = await Promise.all(
        [live, primary, liveRo].map(c => attestedVolumeMount(run, c, volume)),
      )
      assert.deepEqual(
        [liveMount.readOnly, primaryMount.readOnly, liveRoMount.readOnly],
        [false, true, true],
      )
      const primaryMounts = readableMountsOfArgs(roArgs)
      assert.deepEqual(primaryMounts, [primaryMount], 'the launch argv reads as the engine attests')
      const shares = (livePg: AttachMount) =>
        attestedShare(
          hasSharedPgMount(run.exec, {
            primaryMounts,
            livePgMounts: [livePg],
            otherMounts: [],
            mountCache: new LabForkMountCache(),
            unixSocketDirs: [],
            signal: AbortSignal.timeout(30_000),
          }),
        )
      assert.equal(await shares(liveMount), true, 'a writable live share refuses the fork')
      assert.equal(await shares(liveRoMount), false, 'a mutually :ro share admits it')
    },
  )
}
