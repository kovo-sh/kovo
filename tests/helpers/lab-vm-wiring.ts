/**
 * The lab of the VM wiring suites, one file per database (`lab-vm-snapshot-*-wiring.test.ts`), so that the Docker lane runs
 * them side by side. `LabRunner.startLabTarget` boots it on a host that clones: the filesystem sentinel is armed, the run's
 * sinkhole answers its bridge, and external services are bound. Nothing of the wiring is injected: the runner probes `~/.kovo`
 * itself, in a home whose `.kovo` was provisioned from this tree.
 *
 *   - Explore rounds and Round 1 wake clones of one captured template, each with its own host streams of the sinkhole and
 *     the external services;
 *   - Round 2, and a round that needs the sentinel, boot containers of their own;
 *   - no guest holds a mount of the sentinel, nor its secret anywhere in the template's RAM or disk;
 *   - a read-only volume nothing writes is in the clone, `readonly`;
 *   - with the `kovo-ext` container beside the app, no fork is a clone: a request that dials the mail catcher is answered
 *     as the live app answers it.
 *
 * Gate: a suite runs only with `KOVO_REQUIRE_KVM_TESTS=1`, where a missing `/dev/kvm`, artifact, Docker or image FAILS it
 * (images are never pulled). A fork-runtime diff runs each before landing, on a node that has what its header names.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { after, before, test } from 'node:test'
import type { TestContext } from 'node:test'
import { promisify } from 'node:util'
import { startSeedLabExt } from '../../src/server/app/cli/seed-lab-ext.ts'
import { LAB_PROXY_IMAGE_DEFAULT } from '../../src/server/lab-proxy.ts'
import { ContainerSupervisor, LabRunner } from '../../src/server/lab-runner.ts'
import {
  labForkDbSnapshots,
  runForkUniverseBinding,
} from '../../src/server/orchestration/run-fork-prewarm.ts'
import { labExtServicesBinding } from '../../src/server/runtime/lab/lab-ext-binding.ts'
import { LabExternalServicesHost } from '../../src/server/runtime/lab/lab-external-host.ts'
import { mintLabFsSentinel } from '../../src/server/runtime/lab/oss-onboarder.ts'
import { cachedWorkerPortabilityPlan } from '../../src/server/runtime/sandbox/worker-backend-portability.ts'
import { holdEnv } from './env-hold.ts'
import { FRESH_STATE, databasesOf } from './fork-db-ports.ts'
import { PREDICTED_REF, PREDICTED_REF_PERSONAS } from './predicted-ref-loopback.ts'
import { createSeamScanRuntime } from './seam-scan-runtime.ts'
import { storeScratchDir } from './store-scratch-root.ts'
import { openPrimedStore } from './store-template.ts'
import { REQUIRE_KVM, VM_HOME, provisionedCloningHost, published } from './vm-host-artifacts.ts'
import { readLabRunRecord } from './lab-run-record.ts'

const exec = promisify(execFile)
const HOME = homedir()
const SCRATCH = join(HOME, '.cache', 'kovo', 'tmp')
if (REQUIRE_KVM) {
  const held = new DisposableStack()
  // The runner looks its home up once per process, so every test of this file shares one.
  before(async t => {
    await provisionedCloningHost(t.signal)
    // Only `~/.kovo` moves: Docker's settings and Kovo's scratch directory stay the host's.
    const { DOCKER_CONFIG = join(HOME, '.docker'), KOVO_TMPDIR = SCRATCH } = process.env
    held.use(holdEnv({ HOME: VM_HOME, DOCKER_CONFIG, KOVO_TMPDIR }))
  })
  after(() => held.dispose())
}
const NEEDS_SENTINEL = {
  kind: 'independent_boot',
  why: 'host_bound_sensor_or_fs_sentinel',
} as const

/** `app-a`, as `predictedRefApp`: mails its recovery references in sequence, and takes one from whoever sends it. */
const serverApp = (port: number, hello: string): string => `
const http = require('http'), net = require('net')
const sessions = { 'tok-mia': 'mia', 'tok-olga': 'olga' }, bios = {}, mailed = new Map()
let signedInAs = {}
const reachDb = () => new Promise((resolve, reject) => {
  const socket = net.connect(${port}, 'db', () => socket.write(Buffer.from('${hello}', 'hex')))
  socket.once('data', () => { resolve(); socket.destroy() }).once('error', reject)
})
const mailBanner = () => new Promise((resolve, reject) => {
  const socket = net.connect(2525, 'mock-smtp')
  socket.once('data', data => { resolve(String(data)); socket.destroy() }).once('error', reject)
    .once('close', () => reject(new Error('closed unanswered')))
})
http.createServer((req, res) => {
  let body = ''
  const answer = (status, doc) =>
    res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(doc))
  req.on('data', chunk => (body += chunk)).on('end', async () => {
    if (req.url === '/') return reachDb().then(() => answer(200, {}), e => answer(500, String(e)))
    if (req.url === '/mail') return mailBanner().then(b => answer(200, b), e => answer(500, String(e)))
    const session = sessions[req.headers['x-session']]
    if (session === undefined) return answer(401, {})
    const op = req.method + ' ' + req.url, doc = JSON.parse(body || '{}')
    if (op === 'POST /api/recovery') {
      signedInAs = {}
      mailed.set('ref-' + (773000001 + mailed.size), session)
      return answer(202, { sent: true })
    }
    if (op === 'GET /api/status') return answer(200, { mailed: mailed.size })
    if (op === 'POST /api/recovery/confirm') {
      if (!mailed.has(doc.ref)) return answer(400, { error: 'invalid_ref' })
      signedInAs[session] = mailed.get(doc.ref)
      return answer(200, { ok: true })
    }
    const who = signedInAs[session] ?? session
    if (op === 'PATCH /api/me') bios[who] = doc.bio
    return answer(200, { id: 'usr_' + who + '_41c7', bio: bios[who] ?? '' })
  })
}).listen(3000, '0.0.0.0')
`

/** The same app over a SQLite file, in the one runtime whose image can read one. */
const SQLITE_APP = `
import http.server, json, os, sqlite3
FILE = os.environ["DATABASE_URL"].split("sqlite:", 1)[1]
with sqlite3.connect(FILE) as c:
    c.execute("CREATE TABLE IF NOT EXISTS notes (id INTEGER PRIMARY KEY, body TEXT)")
    c.execute("INSERT OR IGNORE INTO notes VALUES (1, 'first')")
sessions, bios, mailed, signed_in_as = {"tok-mia": "mia", "tok-olga": "olga"}, {}, {}, {}
class App(http.server.BaseHTTPRequestHandler):
    def answer(self, status, doc):
        body = json.dumps(doc).encode()
        self.send_response(status); self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(body))); self.end_headers(); self.wfile.write(body)
    def do_GET(self):
        if self.path == "/":
            with sqlite3.connect(FILE) as c: return self.answer(200, c.execute("SELECT count(*) FROM notes").fetchone())
        self.serve()
    def do_POST(self): self.serve()
    def do_PATCH(self): self.serve()
    def serve(self):
        doc = json.loads(self.rfile.read(int(self.headers.get("content-length") or 0)) or b"{}")
        session = sessions.get(self.headers.get("x-session"))
        if session is None: return self.answer(401, {})
        op = self.command + " " + self.path
        if op == "POST /api/recovery":
            signed_in_as.clear()
            mailed["ref-" + str(773000001 + len(mailed))] = session
            return self.answer(202, {"sent": True})
        if op == "GET /api/status": return self.answer(200, {"mailed": len(mailed)})
        if op == "POST /api/recovery/confirm":
            if doc.get("ref") not in mailed: return self.answer(400, {"error": "invalid_ref"})
            signed_in_as[session] = mailed[doc["ref"]]
            return self.answer(200, {"ok": True})
        who = signed_in_as.get(session, session)
        if op == "PATCH /api/me": bios[who] = doc["bio"]
        self.answer(200, {"id": "usr_" + who + "_41c7", "bio": bios.get(who, "")})
http.server.ThreadingHTTPServer(("0.0.0.0", 3000), App).serve_forever()
`

/** A read-only volume no container writes: the engine fills it with what the image ships there. */
const SHARED_DIR = '/srv/keys'
const APP_USER = '1000:1000'
const NOTES =
  'CREATE TABLE notes (id INT PRIMARY KEY, body VARCHAR(9)); INSERT INTO notes VALUES (1, 1)'

const web = {
  ...{ user: APP_USER, expose: ['3000'], mem_limit: '256m' },
  volumes: [`keys:${SHARED_DIR}:ro`],
}
/** `web`, a server named `db` beside it, and its volume. */
const withServer = (image: string, js: string, db: Readonly<Record<string, unknown>>) => ({
  web: {
    ...{ ...web, image, command: ['node', '-e', js] },
    depends_on: ['db'],
  },
  db,
})

interface Lab {
  /** The image of the app's runtime. */
  readonly runtime: string
  /** Its compose `services`; `image` is {@link appImage}'s. */
  readonly services: (image: string) => Readonly<Record<string, unknown>>
  /** What `docker exec <db>` runs to give the live server its one row; the SQLite app makes its own. */
  readonly seed: readonly string[] | null
}
const LABS: Readonly<Record<'postgres' | 'mysql' | 'sqlite', Lab>> = {
  postgres: {
    runtime: LAB_PROXY_IMAGE_DEFAULT,
    services: image =>
      withServer(image, serverApp(5432, '0000000804d2162f'), {
        ...{ image: 'postgres:16-alpine', user: '70:70' },
        environment: { POSTGRES_PASSWORD: 'pw' },
      }),
    seed: ['psql', '--no-psqlrc', '--username=postgres', `--command=${NOTES}`],
  },
  mysql: {
    runtime: LAB_PROXY_IMAGE_DEFAULT,
    services: image =>
      withServer(image, serverApp(3306, ''), {
        ...{ image: 'mysql:8.0', user: '999:999' },
        environment: { MYSQL_ROOT_PASSWORD: 'pw', MYSQL_DATABASE: 'app' },
      }),
    seed: [
      ...['mysql', '--user=root', '--password=pw', '--protocol=TCP', '-h127.0.0.1'],
      ...['--database=app', `--execute=${NOTES}`],
    ],
  },
  sqlite: {
    runtime: 'python:3.12-alpine',
    services: image => ({
      web: {
        ...{ ...web, image, command: ['python3', '-c', SQLITE_APP] },
        environment: { DATABASE_URL: 'sqlite:./data/app.db' },
      },
    }),
    seed: null,
  },
}

/** `app-a`'s image: `runtime`, with a data directory its user owns and one key everybody reads. */
async function appImage(t: TestContext, dir: string, runtime: string): Promise<string> {
  const [tag, context] = [`kovo-vmprod-app:${process.pid}-${Date.now()}`, join(dir, 'context')]
  mkdirSync(context)
  const own = `mkdir -p /app/data ${SHARED_DIR} && chown ${APP_USER} /app/data`
  const key = `echo benign > ${SHARED_DIR}/app.pub`
  writeFileSync(join(context, 'Dockerfile'), `FROM ${runtime}\nRUN ${own} && ${key}\n`)
  await exec('docker', ['build', '--quiet', '--network=none', '--tag', tag, context])
  t.after(() => exec('docker', ['image', 'rm', '--force', tag]))
  return tag
}

async function bootedLab(
  t: TestContext,
  engine: keyof typeof LABS,
  ext: 'bound' | 'bound_with_sidecar',
) {
  const runId = `vmprod-${engine}-${process.pid}-${Date.now().toString(36)}`
  mkdirSync(SCRATCH, { recursive: true })
  const dir = mkdtempSync(join(SCRATCH, 'vmprod-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const [stateDir, repoDir, extSockets] = ['state', 'repo', 'ext'].map(name => join(dir, name))
  if (stateDir === undefined || repoDir === undefined || extSockets === undefined)
    return assert.fail('unreachable')
  mkdirSync(repoDir)
  const { runtime, services, seed } = LABS[engine]
  // JSON is YAML; `$$` is compose's literal `$`.
  const compose = { services: services(await appImage(t, dir, runtime)), volumes: { keys: {} } }
  const composeText = JSON.stringify(compose).replaceAll('$', '$$$$')
  writeFileSync(join(repoDir, 'docker-compose.yml'), composeText)
  // The network front of the external services runs as another uid.
  mkdirSync(extSockets)
  chmodSync(extSockets, 0o711) // whatever the umask
  const storeDir = storeScratchDir('kovo-vmprod-')
  const storage = openPrimedStore(storeDir)
  const events: string[] = []
  const record = storage.event.bind(storage)
  t.mock.method(storage, 'event', (...args: Parameters<typeof record>) => {
    events.push(args[1])
  })

  const held = holdEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => held[Symbol.dispose]())
  const env = { ...process.env, KOVO_ALLOW_LOCAL_LAB: '1', KOVO_LAB_DB_VOLUMES: '1' }
  const supervisor = new ContainerSupervisor({ stateDir, env, ownerPid: process.pid })
  const runner = new LabRunner({ supervisor, env, stateDir })
  t.after(async () => {
    try {
      await runner.stopAll()
    } finally {
      storage.close()
      rmSync(storeDir, { recursive: true, force: true })
    }
    assert.equal(existsSync(storeDir), false, 'the store directory is gone')
  })
  const sentinel = mintLabFsSentinel({ baseDir: dir })
  const handle = await runner.startLabTarget({
    ...{ runId, environment: 'local-lab', repoDir, storage, fsSentinelMount: sentinel },
    labConfig: { dockerComposeFile: 'docker-compose.yml', internalPort: 3000, healthPath: '/' },
    signal: t.signal,
  })
  if (seed !== null) {
    const db = handle.containerNames.find(name => name !== handle.containerName)
    await exec('docker', ['exec', db ?? assert.fail('no database container'), ...seed])
  }
  const extHost = await LabExternalServicesHost.create(
    { issuer: 'http://mock-idp:8080', tokenLifetimeSec: 600, captureBudgetBytes: 1 << 20 },
    {
      ...{ statePath: join(dir, 'ext.json'), socketDir: extSockets },
      ...{ loopback: 'enabled', nowMs: () => Date.now() },
    },
  )
  const endpoints = await extHost.start()
  const close = (): Promise<void> => extHost.close()
  await runner.bindExternalServices(
    runId,
    labExtServicesBinding({ host: extHost, endpoints, signal: t.signal, close }),
    ...([{ kind: 'lab' }, t.signal] as const),
  )
  const removeExt =
    ext === 'bound'
      ? async (): Promise<void> => undefined
      : await startSeedLabExt(supervisor, {
          ...{ network: handle.networkName, ext: endpoints, runId, signal: t.signal },
          portability: cachedWorkerPortabilityPlan(env),
        })
  const stop = async (): Promise<void> => {
    await runner.disposeBootedForks(runId)
    await removeExt()
    await runner.stopLabTarget(runId)
  }
  t.after(() => removeExt().catch(() => undefined))
  return { runId, stateDir, runner, handle, sentinel, events, stop }
}

/** The wiring of a lab whose database is `engine`: what is a clone, what boots, and what a guest never holds. */
export function registerVmWiringSuite(engine: keyof typeof LABS): void {
  test(
    `${engine}: a booted lab with a sentinel, a sinkhole and external services is cloned where a clone may serve`,
    { skip: REQUIRE_KVM ? false : 'KOVO_REQUIRE_KVM_TESTS is not set' },
    async t => {
      const cold = published(t, 'lab.fork.snapshot_cold_docker_only')
      const captured = published(t, 'lab.fork.vm_template_captured')
      const served = published(t, 'lab.fork.vm_clone_served')
      const lab = await bootedLab(t, engine, 'bound')
      const { runId, stateDir, runner, sentinel, events } = lab
      const port = runner.forkPortFor(runId, { kind: 'lab' })

      const open = async <N extends Parameters<typeof port.fork>[1]>(need: N) => {
        const out = await port.fork(t.signal, need)
        return out.kind === 'forked' ? out.fork : assert.fail(JSON.stringify(out))
      }
      const clone = await open(FRESH_STATE)
      assert.equal(clone.entropy.kind, 'template_clone', JSON.stringify(cold))
      assert.equal((await fetch(clone.origin)).status, 200, 'the app reaches its own database')
      const { fsSentinel } = clone
      assert.ok(fsSentinel.kind === 'guest_witness', JSON.stringify(fsSentinel))
      const { witness } = fsSentinel
      await witness.arm('w1', t.signal)
      const drop = `echo benign > ${witness.witnessDir}/w1/drop`
      const dropping = ['exec', clone.containerName, 'sh', '-c', drop]
      await databasesOf(clone).dbExecutor.run(dropping, t.signal)
      assert.deepEqual((await witness.fence('w1', 0, t.signal)).capture, {
        ...{ kind: 'complete', loopbackRequests: [] },
        dropEntries: [{ name: 'drop', bytesUtf8: 'benign\n' }],
      })
      const inspect = ['inspect', '--format', '{{json .Mounts}}', clone.containerName]
      const mounts = await databasesOf(clone).dbExecutor.run(inspect, t.signal)
      for (const path of [sentinel.hostDir, sentinel.readPath, sentinel.writeDir])
        assert.ok(!mounts.includes(path), mounts)
      const listed = JSON.parse(mounts) as { Destination: string; RW: boolean }[]
      assert.equal(listed.find(m => m.Destination === SHARED_DIR)?.RW, false, mounts)
      const cat = ['exec', clone.containerName, 'cat', `${SHARED_DIR}/app.pub`]
      assert.equal((await databasesOf(clone).dbExecutor.run(cat, t.signal)).trim(), 'benign')
      const vmDirs = readdirSync(stateDir).filter(name => name.startsWith('kovo-lab-vm-'))
      assert.ok(vmDirs.length > 0)
      const holders = await exec(
        ...(['grep', ['-rlaF', '--', sentinel.readSecret, ...vmDirs], { cwd: stateDir }] as const),
      ).catch((err: { code?: unknown; stderr?: string }) =>
        err.code === 1 ? { stdout: '' } : assert.fail(String(err.stderr)),
      )
      assert.equal(holders.stdout, '', 'the secret is in no RAM or disk file of a guest')
      const scoped = events.filter(kind => kind === 'lab.ext_mock.vm_clone_scoped')
      assert.ok(scoped.length >= 2, 'the capture and each clone have a scope of their own')

      const boot = await open(NEEDS_SENTINEL)
      assert.equal(boot.entropy.kind, 'independent_boot')
      assert.equal(boot.fsSentinel.kind, 'private_write_dir')
      await Promise.all([clone.dispose(), boot.dispose()])

      const universe = runForkUniverseBinding(
        { forkPortFor: () => port },
        ...([runId, { kind: 'lab' }, labForkDbSnapshots] as const),
      )
      const forkUniverse = universe.kind === 'bound' ? universe : assert.fail(universe.kind)
      const target = lab.handle.origin
      const rt = await createSeamScanRuntime({
        target,
        personas: PREDICTED_REF_PERSONAS,
        forkUniverse,
      })
      t.after(() => rt.dispose())
      const script = `return (await kovo.user('mia').fetch('/api/recovery', { method: 'POST', json: {} })).status`
      const explored = await rt.kernel.runExploreScript({ script })
      assert.equal(explored.ok, true, JSON.stringify(explored))
      const proof = { oracle: 'identity_binding', script: PREDICTED_REF } as const
      const out = await rt.kernel.runProofScript(proof)
      assert.equal(out.confirmed, true, JSON.stringify(out))
      const count = (name: string) => rt.counters()[`coding_prove.fork.${name}`]
      assert.deepEqual([count('r1_snapshot_clone'), count('r2_independent_boot')], [1, 1])

      assert.deepEqual(cold, [])
      assert.equal(captured.length, 1, 'one capture for the whole run')
      assert.ok(served.length >= 3, 'explore, Round 1 and the first checkout each woke a clone')
      t.diagnostic(`capture ${Math.round(Number(captured[0]?.captureMs))} ms`)
      t.diagnostic(`clones ${served.map(s => Math.round(Number(s.restoreMs))).join(', ')} ms`)

      await lab.stop()
      const ours = ['--quiet', '--filter', `label=dev.kovo.run=${runId}`]
      for (const listing of [
        ['ps', '--all'],
        ['volume', 'ls'],
        ['network', 'ls'],
      ])
        assert.equal((await exec('docker', [...listing, ...ours])).stdout, '', listing.join(' '))
      assert.equal(readLabRunRecord(stateDir, runId), null)
      assert.deepEqual(
        readdirSync(stateDir).filter(name => name.startsWith('kovo-lab-vm-')),
        [],
      )
    },
  )
}

/** The same lab with the `kovo-ext` container beside the app: no fork is a clone. */
export function registerVmSidecarSuite(): void {
  test(
    'a booted lab whose app dials the external services beside it keeps them in every fork',
    { skip: REQUIRE_KVM ? false : 'KOVO_REQUIRE_KVM_TESTS is not set' },
    async t => {
      const cold = published(t, 'lab.fork.snapshot_cold_docker_only')
      const lab = await bootedLab(t, 'postgres', 'bound_with_sidecar')
      const signal = AbortSignal.any([t.signal, AbortSignal.timeout(60_000)])
      const mail = async (origin: string) => (await fetch(`${origin}/mail`, { signal })).text()
      // The container beside the app was only just started.
      while (/ECONNREFUSED/.test(await mail(lab.handle.origin)))
        await new Promise(resolve => setTimeout(resolve, 100))
      const live = await mail(lab.handle.origin)
      assert.match(live, /^"220 /)
      const out = await lab.runner
        .forkPortFor(lab.runId, { kind: 'lab' })
        .fork(t.signal, FRESH_STATE)
      assert.ok(out.kind === 'forked', out.kind)
      assert.deepEqual(await mail(out.fork.origin), live)
      assert.equal(out.fork.entropy.kind, 'independent_boot')
      assert.match(String(cold[0]?.detail), /^bridged_peer: kovo-lab-ext-/)
      await out.fork.dispose()
      await lab.stop()
    },
  )
}
