/**
 * Rung 1 (real engine) for the PostgreSQL warm reset (`lab-fork-pg-warm-reset.ts`): the REAL adapter clones a live server
 * whose app writes while it boots, and the fork's REAL digest port judges every reset to that post-boot state.
 *   - A drift over two databases (rows, a foreign key, a trigger, a serial key, a row-security table) resets to exactly
 *     the pre-round digest while a client that stays connected keeps its session and its prepared statement.
 *   - A sequence's first `nextval()`, a new policy, trigger, table or database each move the digest, and what the replay
 *     cannot undo still does after it.
 *   - A table an open transaction holds refuses the reset; `S_0` gains no role and no schema.
 *   - The whole path: the fork pipeline launches a real app container on an image that declares a `VOLUME`, and the prove
 *     host keeps that one fork over rounds that write its database and that mount. With a clone of its primary's volume
 *     too it keeps that fork as well, and no file a round wrote, edited or deleted in the clone reaches the next one.
 *     An app that writes its database while booting keeps its fork too, until a round changes what no replay undoes.
 *
 * Gate: runs only with `KOVO_REQUIRE_DOCKER_TESTS=1`, where a missing daemon or image FAILS it (never pulled). Every
 * container is non-root, `--cap-drop ALL`, `no-new-privileges`, on internal networks only (SANDBOX-RULE).
 * A warm-fork diff runs it before landing (merge-stream.sh `run_docker_fidelity`), on a node that holds these images:
 * @landing-docker-images postgres:16-alpine postgres:12-alpine node:24-bookworm-slim
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { once } from 'node:events'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { promisify } from 'node:util'
import { createContractScope, withContractScope } from '../src/server/core/contracts/index.ts'
import type { RuntimeRoundCaller } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { LAB_PROXY_IMAGE_DEFAULT } from '../src/server/lab-proxy.ts'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor } from '../src/server/lab-runner.ts'
import {
  labForkDbSnapshots,
  runForkUniverseBinding,
} from '../src/server/orchestration/run-fork-prewarm.ts'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { createLabDbExecutor } from '../src/server/runtime/lab/db-plant-read-session.ts'
import { bindLabDbSnapshotPort } from '../src/server/runtime/lab/lab-db-snapshot-binding.ts'
import { bootedLabForks } from '../src/server/runtime/lab/lab-fork-adapter-booted.ts'
import type { LabForkTemplate } from '../src/server/runtime/lab/lab-fork-adapter-booted.ts'
import {
  dropServerS0,
  freezeServerS0,
  inspectClonedServerSpec,
  startForkIsolation,
  stopForkIsolation,
} from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import type { ForkIo, ForkLedger } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import type {
  LabForkPort,
  LabForkUniverse,
} from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import { AttachRunIngress } from '../src/server/runtime/lab/lab-fork-ingress-proxy.ts'
import { PG_ADAPTER, type PgLiveConnection } from '../src/server/runtime/lab/lab-fork-pg-server.ts'
import { discoverLabForkLiveDbs } from '../src/server/runtime/lab/lab-fork-universe-discovery.ts'
import { resetWarmPod, takeDbBaselines } from '../src/server/runtime/lab/lab-fork-warm-pod.ts'
import { openForkWarmReset } from '../src/server/runtime/lab/lab-fork-warm-reset.ts'
import { buildLabContainerRunArgs } from '../src/server/runtime/lab/lab-proxy-container-args.ts'
import type { LabContainerRunArgsInput } from '../src/server/runtime/lab/lab-proxy-container-args.ts'
import { S0Ledger } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { spawnDisposable } from './helpers/disposable.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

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

/** Every engine object of `kind` that carries the run's label. */
async function labelled(
  kind: 'container' | 'volume' | 'network',
  label: string,
  format: string,
): Promise<string[]> {
  const all = kind === 'container' ? ['--all'] : []
  const listing = [kind, 'ls', ...all, '--format', format, '--filter', `label=${label}`]
  return (await raw(listing)).split('\n').filter(Boolean).sort()
}

async function reapRun(label: string): Promise<void> {
  for (const [kind, id, force] of [
    ['container', '{{.ID}}', ['--force', '--volumes']],
    ['volume', '{{.Name}}', ['--force']],
    ['network', '{{.ID}}', []],
  ] as const) {
    const live = await labelled(kind, label, id)
    if (live.length > 0) await raw([kind, 'rm', ...force, ...live]).catch(() => '')
  }
}

/** A live server answering `db` on its own internal network, once it accepts connections. */
async function startLivePg(input: {
  readonly runId: string
  readonly label: string
  readonly image: string
  readonly user: string
  readonly env: readonly string[]
  readonly signal: AbortSignal
}): Promise<{ readonly net: string; readonly liveDb: string }> {
  const { runId, label, image, user, env, signal } = input
  const labels = ['--label', 'dev.kovo.lab=1', '--label', label]
  const net = `kovo-lab-livenet-${runId}`
  await docker(['network', 'create', '--driver', 'bridge', '--internal', ...labels, net], signal)
  const liveDb = `kovo-lab-livepg-${runId}`
  await docker(
    [
      ...['run', '-d', '--pull=never', '--name', liveDb, '--network', net, ...labels],
      ...['--network-alias', 'db', '--user', user],
      ...['--cap-drop', 'ALL', '--security-opt', 'no-new-privileges'],
      ...['--tmpfs', '/var/lib/postgresql/data:uid=70,gid=70,mode=0700'],
      ...[...env, '--env', 'POSTGRES_DB=app', '--', image],
    ],
    signal,
  )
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
  return { net, liveDb }
}

async function roundTrip(t: TestContext, { image, user }: (typeof IMAGES)[number]): Promise<void> {
  const runId = `ffrpg-${process.pid}-${Date.now().toString(36)}`
  const label = `dev.kovo.run=${runId}`
  t.after(() => reapRun(label))
  const signal = AbortSignal.timeout(170_000)
  const env = ['--env', 'POSTGRES_PASSWORD=su_pw']
  const { net, liveDb } = await startLivePg({ runId, label, image, user, env, signal })
  const psql = (container: string, database: string): string[] => [
    ...['exec', '-i', '--env', 'PGPASSWORD=su_pw', container, 'psql', '--no-psqlrc', '-qAt'],
    ...['--set=ON_ERROR_STOP=1', '--username=postgres', `--dbname=${database}`],
  ]
  const sqlOn = async (container: string, sql: string, database = 'app'): Promise<string> =>
    (await docker([...psql(container, database), `--command=${sql}`], signal)).trim()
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

  const early = await reset()
  assert.match(early.kind === 'cold_fork' ? early.reason : 'reset', /no post-boot baseline/)
  // What an app writes while it boots, after `S_0` froze: rows, a table of its own, one in the second database.
  const frozen = await digest()
  await sqlOn(
    clone,
    'INSERT INTO audit VALUES (99); CREATE TABLE booted (id serial PRIMARY KEY, at timestamptz DEFAULT now()); ' +
      'INSERT INTO booted DEFAULT VALUES',
  )
  await sqlOn(clone, "INSERT INTO cache VALUES ('boot')", "it's two")
  await takeDbBaselines(port, signal)
  await assert.rejects(takeDbBaselines(port, signal), /already taken/)
  const bootRows = async (): Promise<string[]> => [
    await sqlOn(clone, 'SELECT n FROM audit ORDER BY n'),
    await sqlOn(clone, 'SELECT id, at FROM booted'),
    await sqlOn(clone, 'SELECT k FROM cache ORDER BY k', "it's two"),
  ]
  const booted = await bootRows()
  const onS0 = [
    'run',
    '--rm',
    '--pull=never',
    '--network',
    'none',
    '--user',
    user,
    '--label',
    label,
  ]
  const s0Files = await docker(
    [
      ...[...onS0, '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--read-only'],
      ...['--mount', `type=volume,source=${s0.volume},target=/s0,readonly`, '--entrypoint', 'find'],
      ...['--', image, '/s0', '-name', 'PG_VERSION', '-o', '-name', 'kovo*'],
    ],
    signal,
  )
  assert.match(s0Files, /PG_VERSION/)
  assert.doesNotMatch(s0Files, /kovo/, 'the baseline is on the clone alone, never on S_0')

  const before = await digest()
  assert.notEqual(before, frozen, 'the app booted away from S_0')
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
        'INSERT INTO booted DEFAULT VALUES; REFRESH MATERIALIZED VIEW user_count',
    )
    await sqlOn(clone, 'DELETE FROM cache', "it's two")
    assert.equal(await ask('EXECUTE names'), '3')
    assert.notEqual(await digest(), before, 'the drift is seen')
    const at = performance.now()
    assert.deepEqual(await reset(), { kind: 'reset' })
    assert.equal(await digest(), before, 'exactly the pre-round databases')
    assert.deepEqual(await bootRows(), booted, 'the boot-time writes included')
    took.push(Math.round(performance.now() - at))
    assert.equal(await ask('EXECUTE names'), '2', 'the live client reads the pre-round rows')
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

/** The app under test: a PostgreSQL client over the wire protocol (trust auth), writing a row and both of its volumes. */
const APP_JS = `
const fs = require('fs'), http = require('http'), net = require('net')
const frame = (type, text) => {
  const body = Buffer.from(text, 'latin1'), size = Buffer.alloc(4)
  size.writeInt32BE(body.length + 4)
  return Buffer.concat([Buffer.from(type), size, body])
}
const query = sql => new Promise((resolve, reject) => {
  const socket = net.connect(5432, 'db')
  let seen = Buffer.alloc(0), asked = false, value = ''
  socket.on('error', reject).on('close', () => reject(new Error('closed')))
  socket.on('connect', () =>
    socket.write(frame('', '\\0\\x03\\0\\0user\\0postgres\\0database\\0app\\0\\0')))
  socket.on('data', chunk => {
    seen = Buffer.concat([seen, chunk])
    while (seen.length >= 5 && seen.length > seen.readInt32BE(1)) {
      const end = seen.readInt32BE(1) + 1, type = String.fromCharCode(seen[0])
      if (type === 'E') reject(new Error(seen.toString('latin1', 5, end)))
      if (type === 'D') value = seen.toString('utf8', 11, end)
      if (type === 'Z' && asked) { resolve(value); socket.end() }
      else if (type === 'Z') { asked = true; socket.write(frame('Q', sql + '\\0')) }
      seen = seen.subarray(end)
    }
  })
})
const server = http.createServer(async (req, res) => {
  try {
    if (req.url === '/ddl') await query('CREATE TABLE made_by_round (n int)')
    if (req.method === 'POST') {
      await query("INSERT INTO notes (body) VALUES ('new')")
      for (const dir of ['/app/uploads', '/home/node']) if (fs.existsSync(dir)) fs.appendFileSync(dir + '/note', 'x')
    }
    if (req.url === '/files') {
      const dir = '/app/uploads', seen = fs.readdirSync(dir).sort().map(f => f + '=' + fs.readFileSync(dir + '/' + f, 'utf8'))
      fs.writeFileSync(dir + '/made', 'round')
      fs.appendFileSync(dir + '/seed', '+round')
      fs.rmSync(dir + '/gone', { force: true })
      return res.end(seen.join(' '))
    }
    res.end(await query('SELECT count(*) FROM notes'))
  } catch (error) { res.statusCode = 500; res.end(String(error)) }
})
const boot = process.env.WRITES_ON_BOOT === '1' ? query("INSERT INTO notes (body) VALUES ('boot')") : Promise.resolve()
boot.then(() => server.listen(3000, '0.0.0.0'))
`

async function warmPodRoundTrip(
  t: TestContext,
  holds: 'image_volume' | 'and_clone' | 'boot_writes',
) {
  const cloned = holds === 'and_clone'
  const bootWrites = holds === 'boot_writes'
  const runId = `ffrapp-${{ image_volume: 'i', and_clone: 'c', boot_writes: 'b' }[holds]}-${process.pid}-${Date.now().toString(36)}`
  const label = `dev.kovo.run=${runId}`
  const imageName = `kovo-ffr-app:${runId}`
  const signal = AbortSignal.timeout(170_000)
  const root = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(root, { recursive: true })
  const dir = mkdtempSync(join(root, 'ffrapp-'))
  t.after(async () => {
    await reapRun(label)
    await raw(['image', 'rm', '--force', imageName]).catch(() => '')
    rmSync(dir, { recursive: true, force: true })
  })
  const context = join(dir, 'image')
  mkdirSync(context)
  writeFileSync(join(context, 'Dockerfile'), `FROM ${LAB_PROXY_IMAGE_DEFAULT}\nVOLUME /home/node\n`)
  await docker(['build', '--network', 'none', '--quiet', '--tag', imageName, context], signal)

  const env = ['--env', 'POSTGRES_HOST_AUTH_METHOD=trust']
  const { net, liveDb } = await startLivePg({ ...IMAGES[0], runId, label, env, signal })
  const liveSql = async (sql: string): Promise<string> =>
    (
      await docker(['exec', liveDb, 'psql', '-U', 'postgres', '-d', 'app', '-Atc', sql], signal)
    ).trim()
  await liveSql(
    "CREATE TABLE notes (id serial PRIMARY KEY, body text); INSERT INTO notes (body) VALUES ('first')",
  )

  const supervisor = new ContainerSupervisor({ docker, stateDir: dir, ownerPid: process.pid })
  const exec: DbPlantExecutor = {
    run: (argv, s) => docker([...argv], s),
    readSession: { kind: 'startup_one_shot' },
  }
  const uploads = `kovo-lab-uploads-${runId}`
  if (cloned) {
    await docker(['volume', 'create', '--label', label, uploads], signal)
    // Seeded through `/tmp`, whose mode a fresh volume takes over: the app's user may write it.
    const seed =
      "const fs = require('fs'); for (const f of ['seed', 'gone']) fs.writeFileSync('/tmp/' + f, f)"
    await docker(
      [
        ...[
          'run',
          '--rm',
          '--pull=never',
          '--network',
          'none',
          '--user',
          '1000:1000',
          '--label',
          label,
        ],
        ...['--cap-drop', 'ALL', '--security-opt', 'no-new-privileges'],
        ...['--mount', `type=volume,source=${uploads},target=/tmp`, '--', LAB_PROXY_IMAGE_DEFAULT],
        ...['node', '-e', seed],
      ],
      signal,
    )
  }
  const runArgs: LabContainerRunArgsInput = {
    ...{ containerName: `kovo-lab-app-${runId}`, networkName: net, runId, serviceName: 'web' },
    ...{ imageName, cmd: ['node', '-e', APP_JS], internalPort: 3000 },
    ...{ env: bootWrites ? { WRITES_ON_BOOT: '1' } : {}, extraEnv: {} },
    mountArgs: cloned ? ['--mount', `type=volume,source=${uploads},target=/app/uploads`] : [],
    ...{ memoryLimit: '256m', cpus: '0.5', pidsLimit: 64, user: '1000:1000' },
    extraLabels: supervisor.ownerExtraLabels(),
    resolver: { kind: 'engine_internal', reason: 'sinkhole_not_bound' },
    networkIdentity: { kind: 'service_aliases' },
  }
  const primaryId = (await docker(buildLabContainerRunArgs(runArgs), signal)).trim()
  // The live app's own boot row is in before `S_0` freezes: the one a fork's app adds is what `S_0` lacks.
  const liveRows = bootWrites ? 2 : 1
  while ((await liveSql('SELECT count(*) FROM notes')) !== String(liveRows)) {
    signal.throwIfAborted()
    await new Promise(resolve => setTimeout(resolve, 100))
  }
  const forkRows = bootWrites ? liveRows + 1 : liveRows

  const deps = { docker, exec, supervisor, relayImage: { kind: 'lab_proxy_default' } } as const
  const ingress = new AttachRunIngress(deps, deps.relayImage, process.env)
  t.after(() => ingress.drop(runId))
  const { proxyDir, proxyContainer } = await ingress.open(runId, signal)
  const template: LabForkTemplate = {
    ...{ runArgs, proxyDir, proxyContainer, services: [], primaryData: { kind: 'none' } },
    primaryContainer: { name: runArgs.containerName, id: primaryId },
    ...{ liveOrigin: 'http://127.0.0.1:4021', internalPort: 3000 },
    ...{ healthPath: '/health', healthTimeoutMs: 60_000 },
  }
  const forks = bootedLabForks({
    ...{ ...deps, s0: new S0Ledger(), templateFor: () => template, dbFronts: () => () => [] },
    discover: (id, s) => discoverLabForkLiveDbs(exec, { kind: 'kovo_lab', runId: id }, s),
    ...{ forkResolverFor: () => ({ kind: 'engine_internal' }), fsSentinelFor: () => undefined },
    watchForkSensors: async () => async () => {},
  })
  t.after(() => forks.disposeRun(runId))

  const served: LabForkUniverse[] = []
  const refusals: string[] = []
  const port = forks.portFor(runId)
  const watched: LabForkPort = {
    ...port,
    fork: async s => {
      const out = await port.fork(s)
      if (out.kind === 'forked') served.push(out.fork)
      else refusals.push(out.reason)
      return out
    },
  }
  const reading = await port.forkability(signal)
  assert.equal(
    reading.kind === 'attested' && reading.value.kind,
    'forkable',
    JSON.stringify(reading),
  )

  const counters: string[] = []
  const count = (name: string) => counters.filter(c => c === `coding_prove.fork.${name}`).length
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    forkUniverse: runForkUniverseBinding(
      ...([{ forkPortFor: () => watched }, runId, { kind: 'lab' }, labForkDbSnapshots] as const),
    ),
    ...{ runId, targetOrigin: template.liveOrigin, allowedOrigins: [template.liveOrigin] },
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    onCounter: name => void counters.push(name),
    send: async (_persona, req, s) => {
      const dial = req.forkDial?.loopbackOrigin ?? assert.fail('the round dialed the live app')
      const res = await fetch(`${dial}${new URL(req.url).pathname}`, {
        method: req.method,
        signal: s,
      })
      return { status: res.status, headers: {}, body: await res.text() }
    },
  })
  const caller: RuntimeRoundCaller = {
    ...{ kind: 'swarm_worker', workerId: 'w1', refusedWrites: { refusedWrite: () => {} } },
    ...{ signal, sessionEnd: signal },
  }
  const explore = async (method: string, path = '/notes'): Promise<unknown> => {
    const script = `const r = await kovo.http('alice', { method: '${method}', url: '${path}' }); return [r.status, await r.text()]`
    const out = await host.runExploreScript({ script, timeoutMs: 60_000, caller }, signal)
    assert.equal(out.ok, true, JSON.stringify(out.error))
    return out.returnValue
  }

  const scope = createContractScope({ kind: 'enforce', expectDiagnostics: [] })
  await withContractScope(scope, async () => {
    for (let round = 0; round < 2; round++) {
      assert.deepEqual(
        await explore('POST'),
        [200, `${forkRows + 1}`],
        'the fork writes its own row',
      )
      assert.deepEqual(await explore('GET'), [200, `${forkRows}`], 'the next round never sees it')
    }
  })
  assert.deepEqual(refusals, [], 'fork_peers_unattested is never answered')
  scope.assertClean()
  assert.equal(count('explore_reused'), 3, String(counters))
  assert.equal(count('explore_pod_reset.postgres'), 2, 'both writing rounds moved the digest')
  assert.equal(count('explore_pod_reset'), cloned ? 4 : 2, 'a clone is put back after every round')
  assert.equal(count('explore_pod_reset.cloned_mounts'), cloned ? 4 : 0)
  assert.equal(count('explore_mounts_clean'), 4)
  assert.equal(count('explore_reset_unverified'), 0)
  assert.equal(count('explore_db_baseline_failed'), 0)
  for (const spent of ['writable_mounts', 'db_rows_changed'])
    assert.equal(count(`explore_spent.${spent}`), 0, spent)

  const [fork, ...more] = served
  assert.ok(fork !== undefined && more.length === 0, 'one fork served every round')
  assert.deepEqual(fork.writeSurface.writableMounts, [])
  assert.deepEqual(fork.writeSurface.clonedMounts, cloned ? ['/app/uploads'] : [])
  const mounts = JSON.parse(
    await docker(['inspect', '--format', '{{json .Mounts}}', fork.containerName], signal),
  ) as { Type: string; Name: string; Destination: string; RW: boolean }[]
  const volumeAt = (target: string): string => {
    const at = mounts.find(m => m.Destination === target && m.Type === 'volume' && m.RW)
    return at?.Name ?? assert.fail(`${target}: ${JSON.stringify(mounts)}`)
  }
  const minted = volumeAt('/home/node')
  const wrote = ['exec', fork.containerName, 'cat', '/home/node/note']
  assert.equal(await docker(wrote, signal), 'xx', 'the app wrote its image volume')
  assert.equal(
    await liveSql('SELECT count(*) FROM notes'),
    `${liveRows}`,
    'the live server is untouched',
  )
  if (cloned) {
    // A `GET` that edits, adds and deletes files: each of the three rounds reads the clone as the first one did.
    for (let round = 0; round < 3; round++)
      assert.deepEqual(
        await explore('GET', '/files'),
        [200, 'gone=gone seed=seed'],
        `round ${round}`,
      )
    assert.equal(served.length, 1, 'still the one fork')
    // A file the reset cannot remove (its directory is closed to it) retires the fork instead of leaking.
    const shut =
      "const fs = require('fs'), d = '/app/uploads/shut'; fs.mkdirSync(d); fs.writeFileSync(d + '/f', 'x'); fs.chmodSync(d, 0o500)"
    await docker(['exec', fork.containerName, 'node', '-e', shut], signal)
    assert.deepEqual(await explore('GET', '/notes'), [200, '1'])
    assert.equal(count('explore_reset_refused'), 1, String(counters))
    assert.equal(count('explore_spent.cloned_mounts_changed'), 1)
    assert.deepEqual(await explore('GET', '/files'), [200, 'gone=gone seed=seed'])
    assert.equal(served.length, 2, 'the next round got a fork of its own')
  }
  if (bootWrites) {
    // A table the round made outlives the replay: the read-back sees it and the fork is never served again.
    assert.deepEqual(await explore('GET', '/ddl'), [200, `${forkRows}`])
    assert.equal(count('explore_reset_unverified'), 1, String(counters))
    assert.equal(count('explore_spent.db_rows_changed'), 1)
    assert.deepEqual(await explore('GET', '/ddl'), [200, `${forkRows}`], 'no such table there yet')
    assert.equal(served.length, 2, 'the next round got a fork of its own')
  }

  await host.closeExploreForks()
  await forks.disposeRun(runId)
  await ingress.drop(runId)
  const names = '{{.Name}}'
  assert.deepEqual(await labelled('container', label, '{{.Names}}'), [
    runArgs.containerName,
    liveDb,
  ])
  assert.deepEqual(await labelled('network', label, names), [net])
  assert.deepEqual(await labelled('volume', label, names), cloned ? [uploads] : [])
  await assert.rejects(raw(['volume', 'inspect', minted]), /no such volume/i)
}

for (const [label, holds] of [
  ['an image VOLUME is reused after a round wrote its database', 'image_volume'],
  ['a cloned mount beside it is reused, and no file leaks across rounds', 'and_clone'],
  ['an app that writes its database while booting is reused, boot rows kept', 'boot_writes'],
] as const)
  test(
    `a real app fork with ${label}`,
    { skip: REQUIRE_DOCKER ? false : 'KOVO_REQUIRE_DOCKER_TESTS is not set', timeout: 180_000 },
    t => warmPodRoundTrip(t, holds),
  )
