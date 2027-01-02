/**
 * A cold restart gives the fork app a new network namespace, and a container that joined the old one
 * (`network_mode: "service:web"`) stays behind. Two forks of the production attach router on a real engine: one whose app
 * dials such a sidecar on loopback, and its twin without one, which restarts as ever.
 *
 * Only with `KOVO_REQUIRE_DOCKER_TESTS=1`.
 *
 * @landing-docker-images node:24-bookworm-slim
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { promisify } from 'node:util'
import {
  listSqliteFiles,
  runEngineArgv,
} from '../src/server/runtime/lab/container-engine-runner.ts'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { discoverAttachLiveDbs } from '../src/server/runtime/lab/lab-fork-adapter-attach.ts'
import type { DockerRunner } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import { S0Ledger } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import { ContainerSupervisor } from '../src/server/runtime/sandbox/container-supervisor.ts'
import { COLD_DOCKER_ONLY, hostAttachForks } from './helpers/fork-db-ports.ts'
import { ENGINE_SKIP, scratchDir } from './helpers/lab-fork-real-docker.ts'
import { strangerOwned } from './helpers/owner-labels.ts'
import { unwatchedForks } from './helpers/fork-sensor-watch.ts'

const IMAGE = 'node:24-bookworm-slim'
const exec = promisify(execFile)
const raw = async (...args: string[]): Promise<string> =>
  (await exec('docker', args, { maxBuffer: Infinity })).stdout.trim()

/** `/` never needs the sidecar; `/sidecar` says what answers on loopback. */
const WEB_JS = `require('http').createServer(async (req, res) => {
  if (req.url !== '/sidecar') return res.end('ok')
  res.end(await fetch('http://127.0.0.1:4000/').then(r => r.text(), e => String(e.cause?.code)))
}).listen(3000, '0.0.0.0')`
const SIDECAR_JS = `require('http').createServer((_req, res) => res.end('sidecar')).listen(4000, '127.0.0.1')`

const ask = async (origin: string, path: string): Promise<string> =>
  (await fetch(origin + path, { signal: AbortSignal.timeout(20_000) })).text()

/** A fork of `web` that can be restarted, beside a sidecar in its network when `joined`. */
async function restartableFork(t: TestContext, joined: boolean) {
  const { signal } = t
  const tag = `joined-${randomBytes(4).toString('hex')}`
  const [network, web, sidecar] = [`${tag}-net`, `${tag}-web`, `${tag}-sidecar`]
  const stateDir = scratchDir(t, 'joined-')
  const cleanup = new AsyncDisposableStack()
  t.after(() => cleanup.disposeAsync())
  await raw('network', 'create', ...strangerOwned, network)
  cleanup.defer(async () => void (await raw('network', 'rm', network)))
  cleanup.defer(async () => void (await raw('rm', '--force', '--volumes', web, sidecar)))
  const service = (name: string, ...args: string[]) =>
    raw(
      ...['run', '--detach', ...strangerOwned, '--name', `${tag}-${name}`, '--pull=never'],
      ...['--label', `com.docker.compose.project=${tag}`],
      ...['--label', `com.docker.compose.service=${name}`],
      ...['--label', 'com.docker.compose.oneoff=False'],
      ...['--user', '1000:1000', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges'],
      ...['--memory', '256m', ...args],
    )
  const published = ['--network', network, '--publish', '127.0.0.1::3000']
  await service('web', ...published, IMAGE, 'node', '-e', WEB_JS)
  if (joined)
    await service('sidecar', '--network', `container:${web}`, IMAGE, 'node', '-e', SIDECAR_JS)
  const origin = `http://${await raw('port', web, '3000/tcp')}`
  const expected = joined ? 'sidecar' : 'ECONNREFUSED'
  while ((await ask(origin, '/sidecar').catch(() => '')) !== expected)
    await delay(100, undefined, { signal })

  const { env } = process
  const docker: DockerRunner = (argv, on, role) => runEngineArgv(argv, on, role ?? 'lab', env)
  const run: DbPlantExecutor = {
    run: (argv, on) => docker([...argv], on),
    listSqliteFiles: (query, on) => listSqliteFiles(query, on, env),
    readSession: { kind: 'startup_one_shot' },
  }
  const router = hostAttachForks({
    ...{ docker, exec: run, env, healthTimeoutMs: 60_000, s0: new S0Ledger() },
    ...{ snapshots: COLD_DOCKER_ONLY, relayImage: { kind: 'lab_proxy_default' } },
    ...{ fsSentinelFor: () => undefined, watchForkSensors: unwatchedForks },
    discover: (at, on, attested) => discoverAttachLiveDbs(run, at, on, attested),
    supervisor: new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid }),
  })
  cleanup.defer(() => router.disposeAll())
  const port = router.portFor(tag, origin)
  const out = await port.fork(signal, { kind: 'cold_restart_container' })
  if (out.kind !== 'forked') assert.fail(JSON.stringify([out, await port.forkability(signal)]))
  const { fork } = out
  assert.equal(
    await ask(fork.origin, '/sidecar'),
    expected,
    'the fork serves what the live app does',
  )
  const startedAt = () => raw('inspect', '--format', '{{.State.StartedAt}}', fork.containerName)
  return { fork, sidecar, startedAt, signal }
}

test(
  'real engine: an app whose sidecar shares its network is not restarted, and still reaches it',
  { skip: ENGINE_SKIP },
  async t => {
    const { fork, sidecar, startedAt, signal } = await restartableFork(t, true)
    const before = await startedAt()
    const out = await fork.coldRestart(signal)
    assert.equal(await ask(fork.origin, '/sidecar'), 'sidecar', JSON.stringify(out))
    assert.deepEqual(out, {
      ...{ kind: 'unsupported', reason: 'shared_network' },
      containers: [sidecar],
    })
    assert.equal(await startedAt(), before)
  },
)

test(
  'real engine: an app alone in its network restarts and serves again',
  { skip: ENGINE_SKIP },
  async t => {
    const { fork, startedAt, signal } = await restartableFork(t, false)
    const before = await startedAt()
    const out = await fork.coldRestart(signal)
    assert.equal(out.kind, 'restarted', JSON.stringify(out))
    assert.notEqual(await startedAt(), before)
    assert.equal(await ask(fork.origin, '/'), 'ok')
  },
)
