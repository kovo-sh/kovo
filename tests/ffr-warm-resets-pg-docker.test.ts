/**
 * Rung 1 (real engine) for the PostgreSQL warm reset (`lab-fork-pg-warm-reset.ts`): the REAL adapter clones a live server
 * with every database's replay staged offline, and the fork's REAL digest port judges every reset.
 *   - A drift over two databases (rows, a foreign key, a trigger, a serial key, a row-security table) resets to exactly
 *     the pre-round digest while a client that stays connected keeps its session and its prepared statement.
 *   - A sequence's first `nextval()`, a new policy, trigger, table or database each move the digest, and what the replay
 *     cannot undo still does after it.
 *   - A table an open transaction holds refuses the reset; `S_0` gains no role and no schema.
 *
 * Gate: runs only with `KOVO_REQUIRE_DOCKER_TESTS=1`, where a missing daemon or image FAILS it (never pulled). Every
 * container is non-root, `--cap-drop ALL`, `no-new-privileges`, on internal networks only (SANDBOX-RULE).
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { once } from 'node:events'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { promisify } from 'node:util'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor } from '../src/server/lab-runner.ts'
import { createLabDbExecutor } from '../src/server/runtime/lab/db-plant-read-session.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import {
  dropServerS0,
  freezeServerS0,
  inspectClonedServerSpec,
  startForkIsolation,
  stopForkIsolation,
} from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import type { ForkIo, ForkLedger } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import { PG_ADAPTER, type PgLiveConnection } from '../src/server/runtime/lab/lab-fork-pg-server.ts'
import { resetWarmPod } from '../src/server/runtime/lab/lab-fork-warm-pod.ts'
import { openForkWarmReset } from '../src/server/runtime/lab/lab-fork-warm-reset.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { spawnDisposable } from './helpers/disposable.ts'

const execFileAsync = promisify(execFile)
const REQUIRE_DOCKER = process.env.KOVO_REQUIRE_DOCKER_TESTS === '1'
const IMAGES = [
  { image: 'postgres:16-alpine', user: '70:70' },
  { image: 'postgres:12-alpine', user: '70:70' },
] as const

const raw = async (args: readonly string[], signal?: AbortSignal): Promise<string> =>
  (await execFileAsync('docker', [...args], { signal, maxBuffer: 64 * 1024 * 1024 })).stdout
const docker: DockerRunner = async (args, signal, role) => {
  assertSandboxRuleArgv(args, role ?? 'lab')
  return raw(args, signal)
}

const SEED = [
  'CREATE ROLE tenant_app LOGIN',
  'CREATE TABLE users (id serial PRIMARY KEY, name text)',
  "INSERT INTO users (name) VALUES ('a'), ('b')",
  'CREATE TABLE sessions (id serial PRIMARY KEY, user_id int NOT NULL REFERENCES users (id), payload bytea)',
  "INSERT INTO sessions (user_id, payload) VALUES (1, '\\x00ff')",
  'CREATE TABLE audit (n int)',
  'CREATE FUNCTION log_session() RETURNS trigger LANGUAGE plpgsql AS ' +
    "'BEGIN INSERT INTO audit VALUES (NEW.id); RETURN NEW; END'",
  'CREATE TRIGGER s_ai AFTER INSERT ON sessions FOR EACH ROW EXECUTE FUNCTION log_session()',
  'ALTER TABLE sessions ENABLE ROW LEVEL SECURITY',
  'CREATE POLICY own ON sessions TO tenant_app USING (user_id = 1)',
  'CREATE SEQUENCE untouched',
  'CREATE MATERIALIZED VIEW user_count AS SELECT count(*) AS n FROM users',
  'CREATE SCHEMA other',
  'CREATE TABLE other."odd ""name" (k text)',
].join('; ')

async function roundTrip(t: TestContext, { image, user }: (typeof IMAGES)[number]): Promise<void> {
  const runId = `ffrpg-${process.pid}-${Date.now().toString(36)}`
  const label = `dev.kovo.run=${runId}`
  t.after(async () => {
    for (const kind of ['container', 'volume', 'network'] as const) {
      const all = kind === 'container' ? ['-a'] : []
      const ids = (await raw([kind, 'ls', ...all, '-q', '--filter', `label=${label}`])).split('\n')
      const live = ids.filter(Boolean)
      const force = kind === 'network' ? [] : ['--force']
      if (live.length > 0) await raw([kind, 'rm', ...force, ...live]).catch(() => '')
    }
  })
  const signal = AbortSignal.timeout(170_000)
  const labels = ['--label', 'dev.kovo.lab=1', '--label', label]
  const net = `kovo-lab-livenet-${runId}`
  await docker(['network', 'create', '--driver', 'bridge', '--internal', ...labels, net], signal)
  const liveDb = `kovo-lab-livepg-${runId}`
  await docker(
    [
      ...['run', '-d', '--pull=never', '--name', liveDb, '--network', net, ...labels],
      ...['--user', user, '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges'],
      ...['--tmpfs', '/var/lib/postgresql/data:uid=70,gid=70,mode=0700'],
      ...['--env', 'POSTGRES_PASSWORD=su_pw', '--env', 'POSTGRES_DB=app', '--', image],
    ],
    signal,
  )
  const psql = (container: string, database: string): string[] => [
    ...['exec', '-i', '--env', 'PGPASSWORD=su_pw', container, 'psql', '--no-psqlrc', '-qAt'],
    ...['--set=ON_ERROR_STOP=1', '--username=postgres', `--dbname=${database}`],
  ]
  const sqlOn = async (container: string, sql: string, database = 'app'): Promise<string> =>
    (await docker([...psql(container, database), `--command=${sql}`], signal)).trim()
  const up = ['exec', liveDb, 'pg_isready', '--quiet', '--host=127.0.0.1']
  while (
    !(await docker(up, signal).then(
      () => true,
      () => false,
    ))
  ) {
    signal.throwIfAborted()
    await new Promise(resolve => setTimeout(resolve, 200))
  }
  await sqlOn(liveDb, SEED)
  await sqlOn(liveDb, 'CREATE DATABASE "it\'s two"')
  await sqlOn(liveDb, "CREATE TABLE cache (k text); INSERT INTO cache VALUES ('k')", "it's two")

  const root = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(root, { recursive: true })
  const stateDir = mkdtempSync(join(root, 'ffrpg-state-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const exec = createLabDbExecutor(process.env, signal)
  const supervisor = new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid })
  const io: ForkIo = { docker, exec, supervisor }
  const live: PgLiveConnection = {
    ...{ engine: 'postgres', container: liveDb, user: 'postgres', database: 'app' },
    auth: { kind: 'password_env', password: 'su_pw' },
  }
  const inspect = { live, networkName: net, fronts: () => [], signal }
  const spec = await inspectClonedServerSpec(PG_ADAPTER, exec, inspect)
  const s0 = await freezeServerS0(PG_ADAPTER, io, { runId, spec, identities: [live], signal })
  const ledger: ForkLedger = { runId, created: [] }
  const resolver = { kind: 'engine_internal' } as const
  const isolate = { runId, servers: [s0], peers: [], resolver, readyTimeoutMs: 60_000, signal }
  const isolation = await startForkIsolation(io, isolate, ledger)
  const clone = isolation.clones[0]?.container ?? assert.fail('no clone')

  const own =
    "SELECT string_agg(x, ',' ORDER BY x) FROM (SELECT rolname::text AS x FROM pg_roles " +
    'UNION ALL SELECT nspname::text FROM pg_namespace) AS n'
  assert.equal(await sqlOn(clone, own), await sqlOn(liveDb, own), 'S_0 gains no role and no schema')

  const bound = bindLabDbSnapshotPort({
    exec,
    connections: async () => ({ conns: [{ ...live, container: clone }], gaps: [] }),
  })
  const db = bound.kind === 'bound' ? bound : assert.fail('unbound')
  const digest = async (): Promise<string> => {
    const read = await db.digestScope(signal)
    return read.kind === 'attested' ? read.digest : assert.fail(JSON.stringify(read))
  }
  const warm = openForkWarmReset(exec, { kind: 'cloned_servers', servers: [s0], isolation })
  const port = warm.kind === 'bound' ? warm : assert.fail(JSON.stringify(warm))
  const reset = async () => {
    await db.drainSessions('snapshots')
    return resetWarmPod(port, signal)
  }

  const before = await digest()
  // One client connected throughout, as an app's pool is: its prepared statement outlives every reset.
  const pool = spawnDisposable(t, 'docker', psql(clone, 'app'), {
    stdio: ['pipe', 'pipe', 'inherit'],
  })
  const { stdin, stdout } = pool.child
  assert.ok(stdin !== null && stdout !== null)
  const ask = async (sql: string): Promise<string> => {
    stdin.write(`${sql};\n`)
    const [chunk] = (await once(stdout, 'data', { signal })) as [Buffer]
    return chunk.toString('utf8').trim()
  }
  stdin.write('PREPARE names AS SELECT count(*) FROM users;\n')
  assert.equal(await ask('EXECUTE names'), '2')
  const pid = await ask('SELECT pg_backend_pid()')

  const took: number[] = []
  for (let round = 0; round < 3; round++) {
    await sqlOn(
      clone,
      "INSERT INTO users (name) VALUES ('c'); INSERT INTO sessions (user_id) VALUES (3); DELETE FROM audit; " +
        'REFRESH MATERIALIZED VIEW user_count',
    )
    await sqlOn(clone, 'DELETE FROM cache', "it's two")
    assert.equal(await ask('EXECUTE names'), '3')
    assert.notEqual(await digest(), before, 'the drift is seen')
    const at = performance.now()
    assert.deepEqual(await reset(), { kind: 'reset' })
    assert.equal(await digest(), before, 'exactly the pre-round databases')
    took.push(Math.round(performance.now() - at))
    assert.equal(await ask('EXECUTE names'), '2', 'the live client reads S_0')
    assert.equal(await ask('SELECT pg_backend_pid()'), pid, 'on the connection it had')
    assert.equal(await sqlOn(clone, 'SELECT n FROM user_count'), '2')
  }
  t.diagnostic(`${image}: reset + verified digest took ${took.join(', ')} ms`)

  // `last_value` is 1 before and after a sequence's first `nextval()`: `is_called` alone tells them apart.
  await sqlOn(clone, "SELECT nextval('untouched')")
  assert.notEqual(await digest(), before, 'a first nextval() is seen')
  assert.deepEqual(await reset(), { kind: 'reset' })
  assert.equal(await digest(), before, 'and undone')

  const holder = sqlOn(clone, 'BEGIN; SELECT count(*) FROM sessions; SELECT pg_sleep(4)')
  const held =
    "SELECT count(*) FROM pg_stat_activity WHERE query LIKE '%pg_sleep(4)' AND pid <> pg_backend_pid()"
  while ((await sqlOn(clone, held)) === '0') signal.throwIfAborted()
  const refused = await reset()
  assert.match(
    refused.kind === 'cold_fork' ? refused.reason : 'reset',
    /reset_failed.*lock timeout/s,
  )
  await holder

  for (const [ddl, undo] of [
    ['CREATE POLICY more ON users USING (true)', 'DROP POLICY more ON users'],
    ['ALTER TABLE users DISABLE TRIGGER ALL', 'ALTER TABLE users ENABLE TRIGGER ALL'],
    ['ALTER TABLE audit ADD COLUMN extra int', 'ALTER TABLE audit DROP COLUMN extra'],
    ['GRANT SELECT ON users TO tenant_app', null],
    ['CREATE DATABASE made_by_round', null],
  ] as const) {
    const was = await digest()
    await sqlOn(clone, ddl)
    assert.deepEqual(await reset(), { kind: 'reset' })
    assert.notEqual(await digest(), was, `${ddl} outlives the replay, and is seen`)
    if (undo !== null) await sqlOn(clone, undo)
  }

  await db.drainSessions('all')
  await pool.killGroup('SIGKILL')
  await stopForkIsolation(io, ledger)
  await dropServerS0(io, runId, s0)
  assert.deepEqual(ledger.created, [])
}

for (const image of IMAGES)
  test(
    `${image.image}: a running clone resets to its exact pre-round digest under a live client`,
    { skip: REQUIRE_DOCKER ? false : 'KOVO_REQUIRE_DOCKER_TESTS is not set', timeout: 180_000 },
    t => roundTrip(t, image),
  )
