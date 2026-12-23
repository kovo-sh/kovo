/**
 * Real container-engine + PostgreSQL contracts (zero internal mocks, zero CLI string stubs): every argv runs against a
 * live Docker / Podman daemon and a real `postgres:16-alpine` server.
 *
 *   1. `pg_dumpall --roles-only` + a non-superuser's `pg_dump --create` restored through `psql` into a fresh server
 *      keeps the database's `datdba` owner, its database / table ACLs, the owner's SCRAM verifier and the rows.
 *   2. `CREATE DATABASE ... TEMPLATE` refuses a source with an active session (SQLSTATE `55006`), and the `pg_dump` ->
 *      `psql` fallback clones it while that session stays connected; the clone's writes never reach the source.
 *   3. `ContainerSupervisor.removeContainerOutcome` (`container stop --time 0`, then `rm --force --volumes`) tears
 *      down a `/bin/sh` PID 1 that ignores `SIGTERM` at once, with zero leaked containers or anonymous volumes.
 *   4. `hasSharedPgMount` against real `volume inspect`: a mutually `readOnly` shared volume is not shared, while a
 *      writable side, a bind path overlapping a bind-backed volume's device (also through a symlink), a socket dir
 *      target, or an unattestable volume is.
 *   5. `admitPgFork` against real `ps` / `inspect`: an unlabelled-role live container with zero `POSTGRES_*` env on
 *      `--network none`, sharing a writable `/sockets` volume with the primary, refuses the fork (`db_env_unrewritable`).
 *
 * Gate: when `KOVO_REQUIRE_DOCKER_TESTS=1` (CI docker-smoke) a missing engine or image FAILS every case; unset, the
 * suite skips cleanly on hosts without them. Never pulls. Every container runs non-root, `--cap-drop ALL`,
 * `no-new-privileges`, `--network none` (SANDBOX-RULE), and every container / volume carries the run label; `t.after`
 * reaps them and asserts none is left.
 *
 * Defensive QA verification only: benign canary rows, private dirs under `~/.cache/kovo/tmp`.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { type TestContext, test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { ContainerSupervisor } from '../src/server/lab-runner.ts'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import type { AttachMount } from '../src/server/runtime/lab/lab-attach-fork-launch.ts'
import {
  hasSharedPgMount,
  otherContainerMounts,
} from '../src/server/runtime/lab/lab-fork-pg-mounts.ts'
import { admitPgFork } from '../src/server/runtime/lab/lab-fork-pg-route.ts'
import type { DockerRunner } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const PG_IMAGE = 'postgres:16-alpine'
/** The official Alpine image's `postgres` uid:gid. */
const PG_USER = '70:70'
const REQUIRE_DOCKER = process.env.KOVO_REQUIRE_DOCKER_TESTS === '1'
const HARDENED = [
  '--pull=never',
  '--network',
  'none',
  '--user',
  PG_USER,
  '--cap-drop',
  'ALL',
  '--security-opt',
  'no-new-privileges',
]

function scratchDir(t: TestContext, prefix: string): string {
  const root = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(root, { recursive: true })
  const dir = mkdtempSync(join(root, prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

type EngineRun = { readonly code: number | null; readonly stdout: string; readonly stderr: string }

/** A blocking engine call, for the module-level probe and the `t.after` reap (no test-scoped child handles). */
function engineSync(bin: string, args: readonly string[]): EngineRun {
  const out = spawnSync(bin, [...args], { encoding: 'utf8', timeout: 60_000 })
  return {
    code: out.error ? -1 : out.status,
    stdout: out.stdout ?? '',
    stderr: out.stderr || String(out.error ?? ''),
  }
}

type EngineProbe =
  | { readonly kind: 'ready'; readonly bin: string }
  | { readonly kind: 'unavailable'; readonly reason: string }

function probeEngine(): EngineProbe {
  const reasons: string[] = []
  for (const bin of ['docker', 'podman']) {
    const info = engineSync(bin, ['info', '--format', '{{json .}}'])
    if (info.code !== 0) {
      reasons.push(`${bin} info failed: ${info.stderr.trim().split('\n')[0] ?? ''}`)
      continue
    }
    const image = engineSync(bin, ['image', 'inspect', PG_IMAGE])
    if (image.code === 0) return { kind: 'ready', bin }
    reasons.push(`${bin}: image ${PG_IMAGE} absent locally (never pulled here)`)
  }
  return { kind: 'unavailable', reason: reasons.join('; ') }
}

const probe = probeEngine()
/** Skip only when Docker tests are optional; under `KOVO_REQUIRE_DOCKER_TESTS=1` every case runs and fails closed. */
const skip = probe.kind === 'unavailable' && !REQUIRE_DOCKER ? probe.reason : false

/** One labelled run on the live engine: argv helpers plus a `t.after` that reaps and asserts zero leaks. */
function engineRun(t: TestContext) {
  if (probe.kind !== 'ready')
    assert.fail(`KOVO_REQUIRE_DOCKER_TESTS=1 but no container engine is usable: ${probe.reason}`)
  const { bin } = probe
  const runId = `kcdc-${process.pid}-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 6)}`
  const runLabel = `dev.kovo.run=${runId}`
  const labels = ['--label', 'dev.kovo.lab=1', '--label', runLabel]
  const calls: string[][] = []
  /** Every in-case engine call: a process-group child the test's `t.after` reaps, bound to the test's signal. */
  const raw = async (args: readonly string[], signal?: AbortSignal): Promise<EngineRun> => {
    const out = await spawnAsync(t, bin, args, {
      cwd: process.cwd(),
      signal: signal ? AbortSignal.any([t.signal, signal]) : t.signal,
    })
    return { code: out.status, stdout: out.stdout, stderr: out.stderr }
  }
  const must = async (args: readonly string[]): Promise<string> => {
    const out = await raw(args, AbortSignal.timeout(60_000))
    if (out.code !== 0)
      throw new Error(`${bin} ${args.join(' ')} exited ${out.code}: ${out.stderr.trim()}`)
    return out.stdout
  }
  /** The production `DockerRunner` shape: every argv must pass SANDBOX-RULE (role `lab`). */
  const docker: DockerRunner = async (args, signal, role) => {
    assertSandboxRuleArgv(args, role ?? 'lab')
    calls.push([...args])
    const out = await raw(args, signal)
    if (out.code !== 0)
      throw new Error(`${bin} ${args.join(' ')} exited ${out.code}: ${out.stderr.trim()}`)
    return out.stdout
  }
  const exec: DbPlantExecutor = { run: (argv, signal) => docker([...argv], signal) }
  const labelled = (kind: 'container' | 'volume'): string[] => {
    const args = [
      kind,
      'ls',
      ...(kind === 'container' ? ['-a'] : []),
      '-q',
      '--filter',
      `label=${runLabel}`,
    ]
    const out = engineSync(bin, args)
    assert.equal(out.code, 0, `${bin} ${args.join(' ')}: ${out.stderr.trim()}`)
    return out.stdout.split('\n').filter(Boolean)
  }
  const reap = (args: readonly string[]): void => {
    const out = engineSync(bin, args)
    assert.equal(out.code, 0, `${bin} ${args.join(' ')}: ${out.stderr.trim()}`)
  }
  t.after(() => {
    const containers = labelled('container')
    if (containers.length > 0) reap(['container', 'rm', '--force', '--volumes', ...containers])
    const volumes = labelled('volume')
    if (volumes.length > 0) reap(['volume', 'rm', '--force', ...volumes])
    assert.deepEqual(labelled('container'), [], 'no container outlives the case')
    assert.deepEqual(labelled('volume'), [], 'no volume outlives the case')
  })

  /** A hardened, network-less PostgreSQL server; resolves once its final (TCP-listening) server is ready. */
  const startPg = async (name: string, mounts: readonly string[] = []): Promise<string> => {
    const container = `${runId}-${name}`
    await docker(
      [
        'run',
        '-d',
        '--name',
        container,
        ...HARDENED,
        ...labels,
        ...mounts,
        '--env',
        'POSTGRES_PASSWORD=su_pw',
        '--',
        PG_IMAGE,
      ],
      AbortSignal.timeout(30_000),
    )
    const deadline = AbortSignal.timeout(60_000)
    // The entrypoint's init server listens on the unix socket only; TCP answers once the final server is up.
    while (
      (await raw(['exec', container, 'pg_isready', '--quiet', '--host=127.0.0.1'])).code !== 0
    ) {
      if (deadline.aborted) {
        const logs = await raw(['logs', container])
        assert.fail(`${container} never became ready: ${logs.stderr.trim()}`)
      }
      await delay(200)
    }
    return container
  }
  /** `psql` over the container's local (trust) socket; one `--command` per statement, rows as `a|b` lines. */
  const psql = async (
    container: string,
    opts: { readonly db: string; readonly user?: string; readonly env?: readonly string[] },
    ...sql: string[]
  ): Promise<EngineRun> =>
    raw(
      [
        'exec',
        ...(opts.env ?? []).flatMap(e => ['--env', e]),
        container,
        'psql',
        '--no-psqlrc',
        '--no-align',
        '--tuples-only',
        '--set=ON_ERROR_STOP=1',
        '--set=VERBOSITY=verbose',
        `--username=${opts.user ?? 'postgres'}`,
        `--dbname=${opts.db}`,
        ...sql.map(s => `--command=${s}`),
      ],
      AbortSignal.timeout(60_000),
    )
  const query = async (
    container: string,
    opts: { readonly db: string; readonly user?: string; readonly env?: readonly string[] },
    ...sql: string[]
  ): Promise<string> => {
    const out = await psql(container, opts, ...sql)
    assert.equal(out.code, 0, `psql ${sql.join('; ')}: ${out.stderr.trim()}`)
    return out.stdout.trim()
  }
  return { bin, runId, labels, calls, raw, must, docker, exec, startPg, psql, query }
}

/** A database `appdb` owned by the non-superuser `app_owner`, with database and table grants to `app_reader`. */
async function seedOwnedDb(run: ReturnType<typeof engineRun>, container: string): Promise<void> {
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

test(
  'pg_dump -> psql restore keeps datdba, grants and SCRAM verifier of a non-superuser owner',
  { skip, timeout: 180_000 },
  async t => {
    const run = engineRun(t)
    // The dump crosses from live to clone as a host file the clone mounts read-only.
    const dumpDir = scratchDir(t, 'kcdc-dump-')
    chmodSync(dumpDir, 0o755)
    const dumpMount = ['--mount', `type=bind,source=${dumpDir},target=/kovo-dump,readonly`]
    const [live, clone] = await Promise.all([run.startPg('live'), run.startPg('clone', dumpMount)])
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
  '55006: a TEMPLATE clone of a database with an active session fails; pg_dump -> psql still clones it',
  { skip, timeout: 180_000 },
  async t => {
    const run = engineRun(t)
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
    assert.match(template.stderr, /ERROR:\s+55006:/, 'the TEMPLATE path refuses with object_in_use')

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
  'teardown: stop --time 0 + rm --force --volumes reaps a SIGTERM-ignoring PID 1 and its volumes at once',
  { skip, timeout: 120_000 },
  async t => {
    const run = engineRun(t)
    const name = `${run.runId}-stubborn`
    await run.docker(
      [
        'run',
        '-d',
        '--name',
        name,
        ...HARDENED,
        ...run.labels,
        '--mount',
        'type=volume,target=/scratch',
        '--entrypoint',
        '/bin/sh',
        '--',
        PG_IMAGE,
        '-c',
        'trap "" TERM; while :; do sleep 1; done',
      ],
      AbortSignal.timeout(30_000),
    )
    const mounts = JSON.parse(
      await run.must(['container', 'inspect', '--format', '{{json .Mounts}}', name]),
    ) as {
      readonly Type: string
      readonly Name?: string
    }[]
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
      name: 'sigterm-ignoring-teardown',
      ms: performance.now() - started,
      budgetMs: 2_000,
    })
    assert.equal(outcome, 'removed')
    assert.deepEqual(run.calls.slice(before, before + 2), [
      ['container', 'stop', '--time', '0', name],
      ['container', 'rm', '--force', '--volumes', name],
    ])
    assert.notEqual(
      (await run.raw(['container', 'inspect', name])).code,
      0,
      'the container is gone',
    )
    for (const volume of anonymous)
      assert.notEqual(
        (await run.raw(['volume', 'inspect', volume])).code,
        0,
        `anonymous volume ${volume} is gone`,
      )
  },
)

test(
  'hasSharedPgMount: mutually read-only shares pass; writable overlaps, socket dirs and unattested volumes refuse',
  { skip, timeout: 120_000 },
  async t => {
    const run = engineRun(t)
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
    const shares = (primary: AttachMount[], livePg: AttachMount[], unixSocketDirs: string[] = []) =>
      hasSharedPgMount(run.exec, {
        primaryMounts: primary,
        livePgMounts: livePg,
        unixSocketDirs,
        signal: AbortSignal.timeout(30_000),
      })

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
      /exited/,
      'unattestable fails closed',
    )
  },
)

test(
  'admitPgFork: a live container with no POSTGRES_* env on --network none sharing a writable /sockets volume refuses',
  { skip, timeout: 120_000 },
  async t => {
    const run = engineRun(t)
    const sockets = `${run.runId}-sockets`
    await run.must(['volume', 'create', ...run.labels, sockets])
    const sidecar = `${run.runId}-sockrelay`
    // A plain sidecar (this run's labels, no fork role): no POSTGRES_* env, on no network, writing into /sockets.
    await run.docker(
      [
        'run',
        '-d',
        '--name',
        sidecar,
        ...HARDENED,
        ...run.labels,
        '--mount',
        `type=volume,source=${sockets},target=/sockets`,
        '--entrypoint',
        '/bin/sh',
        '--',
        PG_IMAGE,
        '-c',
        'while :; do sleep 1; done',
      ],
      AbortSignal.timeout(30_000),
    )
    const fact = async (format: string): Promise<string> =>
      (await run.must(['container', 'inspect', '--format', format, sidecar])).trim()
    const env = JSON.parse(await fact('{{json .Config.Env}}')) as string[]
    assert.ok(!env.some(e => e.startsWith('POSTGRES_')), 'the sidecar carries no POSTGRES_* env')
    assert.equal(await fact('{{.HostConfig.NetworkMode}}'), 'none')
    const id = await fact('{{.Id}}')

    const primary = { name: `${run.runId}-primary`, id: '' }
    const signal = AbortSignal.timeout(30_000)
    const others = await otherContainerMounts(run.exec, { runId: run.runId, primary, signal })
    // `ps` lists every running container on the host: an unrelated one that exits mid-call is unattested (refused).
    if (others.kind === 'attested')
      assert.ok(
        others.mounts.some(
          m => m.kind === 'volume' && m.name === sockets && m.target === '/sockets' && !m.readOnly,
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
    const admission = await admitPgFork(
      { docker: run.docker, exec: run.exec, supervisor },
      {
        runId: run.runId,
        networkName: `${run.runId}-unused`,
        primary,
        primaryMounts: [{ kind: 'volume', name: sockets, target: '/sockets', readOnly: false }],
        servers: [],
        signal,
      },
    )
    assert.deepEqual(admission, { kind: 'unavailable', reason: 'db_env_unrewritable' })
    const calls = run.calls.slice(before)
    assert.deepEqual(calls[0], ['ps', '--quiet', '--no-trunc'])
    assert.ok(
      calls.some(a => a[0] === 'inspect' && a.includes(id)),
      'the sidecar was inspected by its engine id',
    )
    assert.ok(!calls.some(a => a[0] === 'network'), 'refused before any live-network attestation')
  },
)
