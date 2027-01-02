/**
 * One whole stack, forked by the production attach router on a real engine, with everything at once that used to refuse a
 * fork or be left out of it:
 *
 *   - `web` (network `front`) and `worker` (network `back`) share the volume `uploads`, the worker only its subpath `jobs`;
 *     a finished `migrate` container mounts it too;
 *   - three databases: PostgreSQL on `back`, a SQLite file in the rootfs of `web`, and one both containers open;
 *   - `api` on both networks is the only way from `web` to `back`;
 *   - a container of nobody's runs in the network of the host.
 *
 *   (1) with `KOVO_REQUIRE_DOCKER_TESTS=1`, two forks that boot their own containers;
 *   (2) with `KOVO_REQUIRE_KVM_TESTS=1`, two clones of one VM template: never cold Docker instead.
 *
 * @landing-docker-images node:24-bookworm-slim postgres:16-alpine
 * @landing-requires-kvm
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { it } from 'node:test'
import type { TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { promisify } from 'node:util'
import { labForkDbSnapshots } from '../src/server/orchestration/run-fork-prewarm.ts'
import {
  listSqliteFiles,
  runEngineArgv,
} from '../src/server/runtime/lab/container-engine-runner.ts'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { discoverAttachLiveDbs } from '../src/server/runtime/lab/lab-fork-adapter-attach.ts'
import type { LabForkUniverse } from '../src/server/runtime/lab/lab-fork-coordinator.ts'
import { hostForkSnapshots } from '../src/server/runtime/lab/lab-fork-snapshot-host.ts'
import type { ForkSnapshots } from '../src/server/runtime/lab/lab-fork-snapshot.ts'
import type { DockerRunner } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import { S0Ledger } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import { ContainerSupervisor } from '../src/server/runtime/sandbox/container-supervisor.ts'
import {
  COLD_DOCKER_ONLY,
  FRESH_STATE,
  databasesOf,
  hostAttachForks,
} from './helpers/fork-db-ports.ts'
import { strangerOwned } from './helpers/owner-labels.ts'
import {
  NO_RUN_RELAYS,
  REQUIRE_KVM,
  VM_CACHE,
  provisionedCloningHost,
  published,
} from './helpers/vm-host-artifacts.ts'
import { unwatchedForks } from './helpers/fork-sensor-watch.ts'

const IMAGE = 'node:24-bookworm-slim'
const POSTGRES = 'postgres:16-alpine'
const exec = promisify(execFile)
const raw = async (...args: string[]): Promise<string> =>
  (await exec('docker', args, { maxBuffer: Infinity })).stdout.trim()

/** Both files stay in WAL mode with nothing checkpointed: a copy without the journals would miss every row. */
const OPEN_DB = `
const { DatabaseSync } = require('node:sqlite')
const open = file => {
  const db = new DatabaseSync(file)
  db.exec('PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; PRAGMA busy_timeout=5000')
  db.exec('CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, body TEXT)')
  return db
}
const bodies = db => JSON.stringify(db.prepare('SELECT body FROM notes ORDER BY id').all().map(r => r.body))
const dial = (host, port) => new Promise(done => {
  const s = require('net').connect(port, host, () => { s.destroy(); done('reached') })
  s.on('error', e => done(e.code))
})
`
/** `/cache` and `/jobs` list a database (with `?add=` one row more); `/dial/<host>/<port>` says who answers there. */
const WEB_JS = `${OPEN_DB}
const [cache, jobs] = [open('/home/node/cache.db'), open('/uploads/jobs/jobs.db')]
const add = (db, body) => { if (body) db.prepare('INSERT INTO notes (body) VALUES (?)').run(body); return bodies(db) }
require('http').createServer(async (req, res) => {
  const { pathname, searchParams } = new URL(req.url, 'http://web')
  const [, what, host, port] = pathname.split('/')
  if (what === 'cache') return res.end(add(cache, searchParams.get('add')))
  if (what === 'jobs') return res.end(add(jobs, searchParams.get('add')))
  if (what === 'dial') return res.end(await dial(host, Number(port)))
  if (what === 'api') return res.end(await fetch('http://api:4000/').then(r => r.text(), e => String(e.cause?.code)))
  if (what === 'env') return res.end(process.env.CACHE_FILE + ' ' + process.getuid())
  res.end('ok')
}).listen(3000, '0.0.0.0')`
/** Answers every open job in the database it shares with `web`. */
const WORKER_JS = `${OPEN_DB}
const jobs = open('/work/jobs.db')
setInterval(() => jobs.exec("UPDATE notes SET body = body || ' done' WHERE body LIKE 'job%' AND body NOT LIKE '% done'"), 50)`
const API_JS = `${OPEN_DB}
require('http').createServer(async (_req, res) => res.end(await dial('db', 5432))).listen(4000, '0.0.0.0')`

const HARDENED = ['--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', '--memory', '256m']

/** Start the stack, each part removed with `cleanup`, and answer its origin once it serves. */
async function startStack(tag: string, cleanup: AsyncDisposableStack, signal: AbortSignal) {
  const named = (part: string): string => `${tag}-${part}`
  const [front, back, uploads] = [named('front'), named('back'), named('uploads')]
  for (const network of [front, back]) {
    await raw('network', 'create', ...strangerOwned, network)
    cleanup.defer(async () => void (await raw('network', 'rm', network)))
  }
  await raw('volume', 'create', ...strangerOwned, uploads)
  cleanup.defer(async () => void (await raw('volume', 'rm', '--force', uploads)))
  const parts = ['web', 'worker', 'api', 'db', 'migrate', 'stranger'].map(named)
  cleanup.defer(async () => void (await raw('rm', '--force', '--volumes', ...parts)))
  const node = ['--user', '1000:1000', ...HARDENED]
  // The image ships this directory as uid 1000's, so the fresh volume is too.
  await raw(
    ...['run', '--rm', ...node, '--network', 'none', '--volume', `${uploads}:/home/node`],
    ...[IMAGE, 'mkdir', '/home/node/jobs'],
  )
  const service = (name: string, ...args: string[]) =>
    raw(
      ...['run', '--detach', ...strangerOwned, '--name', named(name), '--pull=never'],
      ...['--label', `com.docker.compose.project=${tag}`],
      ...['--label', `com.docker.compose.service=${name}`],
      ...['--label', 'com.docker.compose.oneoff=False', ...args],
    )
  await service(
    ...(['db', '--network', back, '--network-alias', 'db', '--memory', '256m'] as const),
    ...['--env', 'POSTGRES_USER=app', '--env', 'POSTGRES_PASSWORD=pw', '--env', 'POSTGRES_DB=app'],
    POSTGRES,
  )
  await service(
    ...(['migrate', ...node, '--network', 'none', '--volume', `${uploads}:/up`] as const),
    ...[IMAGE, 'true'],
  )
  const jobs = `type=volume,source=${uploads},target=/work,volume-subpath=jobs`
  await service(
    ...(['worker', ...node, '--network', back, '--mount', jobs] as const),
    ...['--env', 'DB_FILE=/work/jobs.db', IMAGE, 'node', '-e', WORKER_JS],
  )
  const api = ['--network-alias', 'api', '--expose', '4000', IMAGE, 'node', '-e', API_JS]
  await service('api', ...node, '--network', front, ...api)
  await raw('network', 'connect', back, named('api'))
  await service(
    ...(['web', ...node, '--network', front, '--volume', `${uploads}:/uploads`] as const),
    ...['--env', 'CACHE_FILE=/home/node/cache.db', '--env', 'JOBS_FILE=/uploads/jobs/jobs.db'],
    ...['--env', 'DATABASE_URL=postgres://app:pw@db:5432/app'],
    ...['--publish', '127.0.0.1::3000', IMAGE, 'node', '-e', WEB_JS],
  )
  const forever = 'setInterval(() => {}, 1000)'
  await raw(
    ...[
      'run',
      '--detach',
      ...strangerOwned,
      '--name',
      named('stranger'),
      ...node,
      '--network',
      'host',
    ],
    ...[IMAGE, 'node', '-e', forever],
  )
  const origin = `http://${await raw('port', named('web'), '3000/tcp')}`
  while ((await ask(origin, '/').catch(() => '')) !== 'ok') await delay(100, undefined, { signal })
  while ((await ask(origin, '/api')) !== 'reached') await delay(200, undefined, { signal })
  /** Every byte of the live volume, by content. */
  const uploadsDigest = () =>
    raw(
      ...['run', '--rm', ...node, '--network', 'none', '--volume', `${uploads}:/up:ro`, IMAGE],
      ...['sh', '-c', 'find /up -type f | sort | xargs sha256sum'],
    )
  return { origin, named, uploadsDigest }
}

const ask = async (origin: string, path: string): Promise<string> =>
  (await fetch(origin + path, { signal: AbortSignal.timeout(20_000) })).text()

async function forkWhole(
  t: TestContext,
  snapshots: ForkSnapshots,
  boots: LabForkUniverse['entropy']['kind'],
): Promise<void> {
  const signal = AbortSignal.any([t.signal, AbortSignal.timeout(400_000)])
  const tag = `closed-${randomBytes(4).toString('hex')}`
  const base = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(base, { recursive: true })
  await using cleanup = new AsyncDisposableStack()
  const stateDir = mkdtempSync(join(base, 'closed-'))
  cleanup.defer(() => rmSync(stateDir, { recursive: true, force: true }))
  const { origin, named, uploadsDigest } = await startStack(tag, cleanup, signal)
  assert.equal(await ask(origin, '/cache?add=seed'), '["seed"]')
  await ask(origin, '/jobs?add=job-0')
  const settled = async (at: string, body: string): Promise<string> => {
    let listed = await ask(at, '/jobs')
    while (!listed.includes(`${body} done`)) {
      await delay(50, undefined, { signal })
      listed = await ask(at, '/jobs')
    }
    return listed
  }
  assert.equal(await settled(origin, 'job-0'), '["job-0 done"]')

  const cold = published(t, 'lab.fork.snapshot_cold_docker_only')
  const closed = published(t, 'lab.fork.stack_closure_settled')
  const rebound = published(t, 'lab.fork.db_rebound')
  const { env } = process
  const docker: DockerRunner = (argv, on, role) => runEngineArgv(argv, on, role ?? 'lab', env)
  const run: DbPlantExecutor = {
    run: (argv, on) => docker([...argv], on),
    listSqliteFiles: (query, on) => listSqliteFiles(query, on, env),
    readSession: { kind: 'startup_one_shot' },
  }
  const router = hostAttachForks({
    ...{ docker, exec: run, env, healthTimeoutMs: 60_000, s0: new S0Ledger(), snapshots },
    relayImage: { kind: 'lab_proxy_default' },
    ...{ fsSentinelFor: () => undefined, watchForkSensors: unwatchedForks },
    discover: (at, on, attested) => discoverAttachLiveDbs(run, at, on, attested),
    supervisor: new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid }),
  })
  cleanup.defer(() => router.disposeAll())
  const port = router.portFor(tag, origin)
  const before = await uploadsDigest()
  const open = async (): Promise<LabForkUniverse> => {
    const out = await port.fork(signal, FRESH_STATE)
    if (out.kind !== 'forked') assert.fail(JSON.stringify([out, await port.forkability(signal)]))
    return out.fork
  }
  const [first, second] = [await open(), await open()]
  assert.deepEqual([first.entropy.kind, second.entropy.kind], [boots, boots], JSON.stringify(cold))
  assert.deepEqual(
    closed.map(({ members, networks, sharedSources }) => [members, networks, sharedSources]),
    [[4, 2, 1]],
    'web, worker, api and db',
  )
  assert.ok(rebound.length > 0)
  for (const { observers, gaps } of rebound) assert.deepEqual([observers, gaps], [4, 0])

  for (const fork of [first, second]) {
    // Every database is where it was, and the host reads them all.
    const { connections, gaps } = databasesOf(fork)
    const places = connections.map(c => (c.engine === 'sqlite' ? c.file : c.database)).sort()
    assert.deepEqual(places, ['/home/node/cache.db', '/uploads/jobs/jobs.db', 'app', 'postgres'])
    assert.deepEqual(gaps, [])
    const reads = labForkDbSnapshots(fork)
    assert.ok(reads.kind === 'bound')
    const whole = await reads.digestScope(signal)
    assert.equal(whole.kind, 'attested', JSON.stringify(whole))
    // The app starts from every committed row, under its own env and user.
    assert.equal(await ask(fork.origin, '/env'), '/home/node/cache.db 1000')
    assert.equal(await ask(fork.origin, '/cache'), '["seed"]')
    assert.equal(await ask(fork.origin, '/jobs'), '["job-0 done"]')
    // Its networks lead where the live ones do.
    assert.equal(await ask(fork.origin, '/api'), 'reached')
    // No name of `back` resolves on `front`, whose bridge leads to no resolver outside.
    assert.match(await ask(fork.origin, '/dial/db/5432'), /^(?:ENOTFOUND|EAI_AGAIN)$/)
  }

  // What one fork's app writes, the worker beside it handles; no other fork and no live service sees any of it.
  await ask(first.origin, '/jobs?add=job-1')
  assert.equal(await settled(first.origin, 'job-1'), '["job-0 done","job-1 done"]')
  assert.equal(await ask(first.origin, '/cache?add=forked'), '["seed","forked"]')
  for (const at of [second.origin, origin]) {
    assert.equal(await ask(at, '/jobs'), '["job-0 done"]')
    assert.equal(await ask(at, '/cache'), '["seed"]')
  }
  assert.equal(await uploadsDigest(), before, 'the live volume is byte for byte what it was')

  if (boots === 'independent_boot') {
    const facts = await raw('inspect', '--format', '{{json .Config.Labels}}', first.containerName)
    const labels = JSON.parse(facts) as Record<string, string>
    assert.equal(labels['com.docker.compose.project'], '', 'no service of the live project')
    assert.equal(labels['dev.kovo.role'], 'fork')
  }
  await router.disposeRun(tag)
  const mine = ['--filter', `label=dev.kovo.run=${tag}`]
  const left = [
    await raw('ps', '--all', '--quiet', ...mine),
    await raw('volume', 'ls', '--quiet', ...mine),
    await raw('network', 'ls', '--quiet', ...mine),
    await raw('ps', '--quiet', '--filter', 'status=paused', '--filter', `name=${named('')}`),
  ]
  assert.deepEqual(left, ['', '', '', ''], 'nothing of the run is left, and nothing stands still')
}

it(
  'two forks of a whole stack boot with every database, network and shared volume of it',
  {
    skip:
      process.env.KOVO_REQUIRE_DOCKER_TESTS === '1'
        ? false
        : 'live Docker contract: set KOVO_REQUIRE_DOCKER_TESTS=1 to run',
  },
  t => forkWhole(t, COLD_DOCKER_ONLY, 'independent_boot'),
)

it(
  'two VM clones of the same stack hold the same',
  { skip: REQUIRE_KVM ? false : 'KOVO_REQUIRE_KVM_TESTS is not set' },
  async t => {
    await provisionedCloningHost(t.signal)
    await forkWhole(t, hostForkSnapshots(VM_CACHE)(NO_RUN_RELAYS), 'template_clone')
  },
)
