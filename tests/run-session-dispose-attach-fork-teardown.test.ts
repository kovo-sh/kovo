/**
 * Session close with a failing attach-fork teardown (`--local-lab --origin` + `kovo.fork()`, over a real shared
 * LabRunner whose container CLI is a PATH shim that refuses to remove the frozen rootfs): the run's scope is
 * still drained, and a turn source that settled cleanly keeps its own result (the teardown fault never replaces it).
 */
import assert from 'node:assert/strict'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { composeRun } from '../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { LAB_PROXY_IMAGE_DEFAULT } from '../src/server/lab-proxy.ts'
import { getSharedLabRunner } from '../src/server/lab-runner.ts'
import { runRunSession } from '../src/server/orchestration/run-session.ts'
import type { TurnSource } from '../src/server/orchestration/run-session.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { Store } from '../src/server/store.ts'
import { shimListings } from './helpers/sqlite-archives.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { FRESH_STATE } from './helpers/fork-db-ports.ts'
import { placeRun } from './helpers/place-run.ts'
import { sourceDirOf } from './helpers/source-repo.ts'

const PORT = 18_500 + (process.pid % 1_000)

/**
 * A `docker` CLI shim on PATH (the container exec outer edge): one attached compose container publishing PORT with a
 * SQLite DB at `/data/app.db` in its rootfs. Every argv is logged; the rootfs is committed to a `kovo-lab-s0` image, but
 * the volume SQLite would look at it in is never made. That one is only removed on a second try, and the image never.
 */
function writeDockerShim(dir: string): void {
  const shim = `#!${process.execPath}
const fs = require('node:fs'), path = require('node:path')
const a = process.argv.slice(2)
fs.appendFileSync(path.join(path.dirname(process.argv[1]), 'calls.jsonl'), JSON.stringify(a) + '\\n')
const ID = ${JSON.stringify('c0ffee'.padEnd(64, '0'))}, PROJECT = 'app-a'
const PORTS = { '8080/tcp': [{ HostIp: '127.0.0.1', HostPort: ${JSON.stringify(String(PORT))} }] }
const ENV = ['DATABASE_URL=sqlite:///data/app.db']
const NET = 'app-a_default'
const DOC = {
  Id: ID, Name: '/app-a-web-1', Image: 'sha256:' + 'a'.repeat(64),
  State: { Status: 'running', Running: true, Pid: 4242, StartedAt: '2026-01-01T00:00:00Z' },
  Config: {
    Env: ENV, Entrypoint: null, Cmd: ['node', 'server.js'], WorkingDir: '/', User: '1000:1000', Hostname: ID.slice(0, 12),
  },
  HostConfig: { NetworkMode: NET },
  Mounts: [],
  NetworkSettings: { Ports: PORTS, Networks: { [NET]: { NetworkID: 'net-' + NET, Aliases: ['web'] } } },
}
const FROZEN = path.join(path.dirname(process.argv[1]), 'paused')
DOC.State.Paused = fs.existsSync(FROZEN)
const ok = (s = '') => { process.stdout.write(s); process.exit(0) }
const fail = m => { process.stderr.write(m); process.exit(1) }
if (a[0] === 'ps') {
  const f = a.indexOf('--filter')
  if (f === -1) ok(ID + '\\n')
  const v = a[f + 1]
  ok(v === 'label=io.podman.compose.project=' + PROJECT || v === 'label=com.docker.compose.project=' + PROJECT ? ID + '\\n' : '')
}
// The engine runs on this host, and lists its one container whole.
if (a[0] === 'image' && a[1] === 'inspect' && a.at(-1) === ${JSON.stringify(LAB_PROXY_IMAGE_DEFAULT)}) ok('sha256:e\\n')
if (a[0] === 'info') ok(JSON.stringify({ Name: require('node:os').hostname(), DockerRootDir: '/var/lib/docker' }) + '\\n')
if (a[0] === 'inspect' && !a.includes('--format') && a.slice(3).join() === ID) ok(JSON.stringify([DOC]) + '\\n')
if (a[0] === 'inspect') {
  const fmt = a[a.indexOf('--format') + 1]
  if (fmt.startsWith('[{{json .ID}},{{json .NetworkSettings.Ports}}'))
    ok(JSON.stringify([ID, PORTS, { 'com.docker.compose.project': PROJECT }]) + '\\n')
  if (fmt === '{{json .}}')
    ok(JSON.stringify(DOC) + '\\n')
  if (fmt.startsWith('[{{json .Name}}')) ok(JSON.stringify(['/app-a-web-1', ENV, '/', [], null]) + '\\n')
}
if (a[0] === 'network' && a[1] === 'inspect') ok(JSON.stringify({ [ID]: { Name: 'app-a-web-1' } }) + '\\n')
const argv = a
${shimListings(['/data/app.db'])}
if (a[0] === 'pause') { fs.writeFileSync(FROZEN, ''); ok('') }
if (a[0] === 'unpause') { fs.rmSync(FROZEN); ok('') }
if (a[0] === 'diff') ok('C /data/app.db\\n')
if (a[0] === 'commit') ok('sha256:' + 'e'.repeat(64) + '\\n')
if (a[0] === 'image' && a[1] === 'rm') fail('image rm: cannot remove: Read-only file system')
if (a[0] === 'volume' && a[1] === 'rm') {
  const tried = path.join(path.dirname(process.argv[1]), 'tried')
  if (fs.existsSync(tried)) ok('')
  fs.writeFileSync(tried, '')
  fail('volume rm: volume is in use')
}
fail('unhandled ' + JSON.stringify(a))
`
  writeFileSync(join(dir, 'docker'), shim)
  chmodSync(join(dir, 'docker'), 0o755)
}

const callsOf = (dir: string): string[][] =>
  existsSync(join(dir, 'calls.jsonl'))
    ? readFileSync(join(dir, 'calls.jsonl'), 'utf8')
        .split('\n')
        .filter(l => l.length > 0)
        .map(l => JSON.parse(l) as string[])
    : []

test('a failing attach-fork teardown still drains the session scope and keeps the drive result', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-dispose-attach-fork-'))
  const shimDir = join(dir, 'bin')
  mkdirSync(shimDir)
  writeDockerShim(shimDir)
  const env = withEnv({
    KOVO_ALLOW_LOCAL_LAB: '1',
    PATH: `${shimDir}:${process.env.PATH ?? ''}`,
    DOCKER_HOST: 'unix:///run/kovo-test/docker.sock',
    KOVO_LAB_STATE_DIR: join(dir, 'lab-state'),
  })
  const storage = new Store(dir)
  const { runId } = await setupApprovedRun(storage, {
    environment: 'public',
    seeds: ['https://app-a.example.test'],
    tier: 2,
    budgetRequests: 10,
  })
  placeRun(storage, runId, { status: 'running', phase: 'threat_model' })
  t.after(() => {
    disposeRunScope(runId)
    storage.close()
    rmSync(dir, { recursive: true, force: true })
    env[Symbol.dispose]()
  })

  // A real attach fork universe over the container-CLI shim: the rootfs with the run's SQLite DB is committed, but nothing
  // can look at it, so the start fails. Its `image rm` exits 1 too: the image stays held, and the session close, which
  // tries again, reports the fault.
  const labRunner = getSharedLabRunner()
  await assert.rejects(
    labRunner
      .forkPortFor(runId, { kind: 'attach_origin', origin: `http://127.0.0.1:${PORT}` })
      .fork(new AbortController().signal, FRESH_STATE),
    /start of run .* and its drop both failed/,
  )
  const warnings: string[] = []
  t.mock.method(console, 'warn', (...args: unknown[]) => {
    warnings.push(args.map(String).join(' '))
  })

  const graph = composeRun(
    {
      storage,
      broker: new RequestBroker({ resolve: async () => [] }),
      personaAuth: new PersonaAuthManager(),
      canaryBroker: new CanaryBroker({ storage }),
      profiles: [],
      signal: new AbortController().signal,
      maxDurationMs: 60_000,
      permitted: () => true,
    },
    storage.run(runId),
  )
  // A session-scope resource the drain must dispose (browser context / vault slot / timer stand-in).
  let scopeResourceDisposed = false
  graph.scope.defer('probe.session_resource', () => {
    scopeResourceDisposed = true
  })

  const source: TurnSource<string> = {
    kind: 'null',
    worker: { title: 'dispose probe', objective: 'settle cleanly' },
    prepare: (_g, run) => run,
    drive: async () => 'drive-settled',
  }

  let outcome: { kind: 'resolved'; value: string } | { kind: 'rejected'; error: unknown }
  try {
    outcome = {
      kind: 'resolved',
      value: await runRunSession(graph, storage.run(runId), source, sourceDirOf(storage, runId)),
    }
  } catch (error) {
    outcome = { kind: 'rejected', error }
  }

  const teardown = callsOf(shimDir)
  assert.ok(
    teardown.some(c => c[0] === 'image' && c[1] === 'rm' && c.at(-1)?.startsWith('kovo-lab-s0:')),
    `the run attach universe is torn down: ${JSON.stringify(teardown)}`,
  )
  const faults = warnings.filter(w => w.includes('lab.attach_forks'))
  assert.equal(faults.length, 1, 'the real teardown fault surfaces once on the drain report')
  assert.match(faults[0]!, /^\[run-session\] lab\.attach_forks: .*rm: cannot remove/)
  assert.equal(
    scopeResourceDisposed,
    true,
    'graph.scope.drainAndDispose() still runs after a failing attach-fork teardown',
  )
  assert.deepEqual(
    outcome,
    { kind: 'resolved', value: 'drive-settled' },
    'a clean drive result is not replaced by the attach-fork teardown fault',
  )
})
