/**
 * `app-a` and its `worker` run as different users and both mount one config volume `readonly`; no container writes it. A
 * cold fork mounts that volume live, so its app opens what the live app opens. The pod a VM template is captured from gets
 * a copy instead, and what its app may open must be the same: or the pod must not start, and the run stays on cold Docker.
 *
 * With `KOVO_REQUIRE_DOCKER_TESTS=1`, on a real engine: the production router freezes the live stack and forks it cold, then
 * the production pod starts from that same `S_0`. The guest's engine is the host's own, behind a `docker` that gives the
 * volume another name there, so that the copy is a real one.
 *
 * @landing-docker-images node:24-bookworm-slim
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { delimiter, join } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { promisify } from 'node:util'
import { LAB_COLD_BOOT_DISCOVERY_MAX_MS } from '../src/server/run-safety-budgets.ts'
import {
  listSqliteFiles,
  runEngineArgv,
} from '../src/server/runtime/lab/container-engine-runner.ts'
import type { DbPlantExecutor } from '../src/server/runtime/lab/db-plant.ts'
import { discoverAttachLiveDbs } from '../src/server/runtime/lab/lab-fork-adapter-attach.ts'
import { snapshotPodOf } from '../src/server/runtime/lab/lab-fork-snapshot-pod.ts'
import { VM_SNAPSHOT_ENGINE } from '../src/server/runtime/lab/lab-fork-snapshot.ts'
import type { SnapshotCandidate } from '../src/server/runtime/lab/lab-fork-snapshot.ts'
import type { DockerRunner } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import { S0Ledger } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import type { VmGuestEngine } from '../src/server/runtime/lab/vm/vm-guest-engine.ts'
import { ContainerSupervisor } from '../src/server/runtime/sandbox/container-supervisor.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { FRESH_STATE, hostAttachForks } from './helpers/fork-db-ports.ts'
import { strangerOwned } from './helpers/owner-labels.ts'
import { unwatchedForks } from './helpers/fork-sensor-watch.ts'

const IMAGE = 'node:24-bookworm-slim'
const exec = promisify(execFile)
const raw = async (...args: string[]): Promise<string> =>
  (await exec('docker', args, { maxBuffer: Infinity })).stdout.trim()

/** `/` is healthy whatever the volume holds; `/setting` opens the file only then, and answers its text or the error. */
const SERVER_JS = `
require('http').createServer((req, res) => {
  if (req.url !== '/setting') return res.end('ok')
  try { res.end(require('fs').readFileSync('/config/setting', 'utf8')) }
  catch (e) { res.end('failed: ' + e.code) }
}).listen(3000, '0.0.0.0')`
const SETTING = 'benign-setting'

/** What `/setting` answered in each place. */
interface Answers {
  readonly live: string
  readonly coldFork: string
  /** `not_started`: the transfer was refused, so the run would go on with cold forks. */
  readonly pod:
    | { readonly kind: 'served'; readonly setting: string }
    | { readonly kind: 'not_started'; readonly why: string }
}

/** The guest's engine: the host's, where `volume` has a name of its own, and a port of 127.0.0.1 that leads to the app. */
async function guestEngineBeside(
  t: TestContext,
  dir: string,
  volume: string,
): Promise<VmGuestEngine> {
  const { stdout } = await exec('sh', ['-c', 'command -v docker'])
  // This host has no guest's witness directory: a directory of the test stands for it.
  const witness = join(dir, 'witness')
  mkdirSync(witness)
  chmodSync(witness, 0o777)
  const shim = `#!/bin/bash
set -- "\${@//${volume}/${volume}-guest}"
exec '${stdout.trim()}' "\${@/#type=bind,source=\\/run\\/kovo-witness,/type=bind,source=${witness},}"
`
  writeFileSync(join(dir, 'docker'), shim)
  chmodSync(join(dir, 'docker'), 0o755)
  const env = { ...process.env, PATH: `${dir}${delimiter}${process.env.PATH ?? ''}` }
  // No host route leads to a fork's bridge: the app is dialed inside its own network namespace, as in a guest.
  let app = ''
  const dial = `fetch('http://127.0.0.1:3000' + process.argv[1]).then(r => r.text()).then(t => process.stdout.write(t))`
  const { origin: appOrigin } = await listenDisposable(t, (req, res) => {
    raw('exec', app, 'node', '-e', dial, req.url ?? '/').then(
      text => res.end(text),
      (err: unknown) => res.writeHead(502).end(String(err)),
    )
  })
  const docker: DockerRunner = (argv, on) => {
    const name = argv[argv.indexOf('--name') + 1] ?? ''
    if (argv[0] === 'run' && name.startsWith('kovo-lab-fork-')) app = name
    return runEngineArgv(argv, on, 'lab', env)
  }
  return {
    ...{ docker, endpoint: { kind: 'guest' }, env },
    appOrigin,
    routeApp: async () => undefined,
  } as unknown as VmGuestEngine
}

/** Runs the stack with `/config/setting` as `0400` of `owner`, and asks the live app, a cold fork and the pod for it. */
async function settingOf(
  t: TestContext,
  { owner, app, worker }: { readonly owner: string; readonly app: string; readonly worker: string },
): Promise<Answers> {
  const tag = `rovol-${randomBytes(4).toString('hex')}`
  const [web, side, network, volume] = [
    `${tag}-web`,
    `${tag}-worker`,
    `${tag}-net`,
    `${tag}-config`,
  ]
  const base = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(base, { recursive: true })
  const stateDir = mkdtempSync(join(base, 'rovol-'))
  await using cleanup = new AsyncDisposableStack()
  cleanup.defer(() => rmSync(stateDir, { recursive: true, force: true }))
  await raw('network', 'create', ...strangerOwned, network)
  cleanup.defer(async () => void (await raw('network', 'rm', network)))
  await raw('volume', 'create', ...strangerOwned, volume)
  cleanup.defer(async () => void (await raw('volume', 'rm', '--force', volume, `${volume}-guest`)))
  cleanup.defer(async () => void (await raw('rm', '--force', '--volumes', web, side)))
  const hardened = ['--pull=never', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges']
  // Provisioned once by a container that is gone: nothing left can write the volume.
  await raw(
    ...['run', '--rm', '--network', 'none', ...hardened, '--cap-add', 'CHOWN', '--user', '0:0'],
    ...['--volume', `${volume}:/config`, IMAGE, 'sh', '-c'],
    `printf ${SETTING} > /config/setting; chmod 0400 /config/setting; chown ${owner} /config/setting`,
  )
  const start = (name: string, service: string, user: string, ...where: string[]) =>
    raw(
      ...['run', '--detach', ...strangerOwned, '--name', name, ...hardened, '--user', user],
      ...['--memory', '256m', '--network', network, '--volume', `${volume}:/config:ro`],
      ...['--label', `com.docker.compose.project=${tag}`],
      ...['--label', `com.docker.compose.service=${service}`],
      ...['--label', 'com.docker.compose.oneoff=False', ...where, IMAGE, 'node', '-e', SERVER_JS],
    )
  await start(web, 'web', app, '--publish', '127.0.0.1::3000')
  await start(side, 'worker', worker)
  const origin = `http://${await raw('port', web, '3000/tcp')}`
  // No time limit of its own: the product bounds its waits, and the lane ends a suite that hangs.
  const { signal } = t
  const ask = async (at: string, path = '/setting') => (await fetch(at + path, { signal })).text()
  while ((await ask(origin, '/').catch(() => '')) !== 'ok') {
    // An app that exited never answers.
    assert.equal(await raw('inspect', '--format', '{{.State.Running}}', web), 'true', 'it runs')
    await delay(50, undefined, { signal })
  }

  const { env } = process
  // As in an attached run: the product's own ceiling.
  const healthTimeoutMs = LAB_COLD_BOOT_DISCOVERY_MAX_MS
  const docker: DockerRunner = (argv, on, role) => runEngineArgv(argv, on, role ?? 'lab', env)
  const run: DbPlantExecutor = {
    run: (argv, on) => docker([...argv], on),
    listSqliteFiles: (query, on) => listSqliteFiles(query, on, env),
    readSession: { kind: 'startup_one_shot' },
  }
  const candidates: SnapshotCandidate[] = []
  const router = hostAttachForks({
    ...{ docker, exec: run, env, healthTimeoutMs, s0: new S0Ledger() },
    relayImage: { kind: 'lab_proxy_default' },
    ...{ fsSentinelFor: () => undefined, watchForkSensors: unwatchedForks },
    discover: (at, on, attested) => discoverAttachLiveDbs(run, at, on, attested),
    supervisor: new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid }),
    // The run forks cold, and hands over what a snapshot of it would be made of.
    snapshots: {
      engine: VM_SNAPSHOT_ENGINE,
      eligibilityOf: async candidate => {
        candidates.push(candidate)
        return { kind: 'cold_docker_only', detail: 'the test starts the pod itself' }
      },
    },
  })
  cleanup.defer(() => router.disposeAll())
  const outcome = await router.portFor(tag, origin).fork(signal, FRESH_STATE)
  assert.ok(outcome.kind === 'forked', JSON.stringify(outcome))
  const [live, coldFork] = [await ask(origin), await ask(outcome.fork.origin)]
  await outcome.fork.dispose()

  const [candidate] = candidates
  assert.ok(candidate, 'the run froze an S_0 a snapshot could be made of')
  const engine = await guestEngineBeside(t, stateDir, volume)
  // The guest ends whole; here that is every container, network and volume of the run.
  cleanup.defer(async () => {
    const ofRun = ['--quiet', '--filter', `label=dev.kovo.run=${tag}`]
    for (const [list, remove] of [
      [
        ['ps', '--all'],
        ['rm', '--force', '--volumes'],
      ],
      [
        ['network', 'ls'],
        ['network', 'rm'],
      ],
      [
        ['volume', 'ls'],
        ['volume', 'rm', '--force'],
      ],
    ] as const) {
      const ids = (await raw(...list, ...ofRun)).split('\n').filter(Boolean)
      if (ids.length > 0) await raw(...remove, ...ids)
    }
  })
  const guest = {} as Parameters<typeof snapshotPodOf>[1]
  const pod = snapshotPodOf(candidate, guest, [])
  const images = new Map(pod.images.map(ref => [ref, ref]))
  const started = await pod.start(engine, signal, images).then(
    () => null,
    (err: unknown) => String(err),
  )
  // A pod whose test was ended refused nothing.
  signal.throwIfAborted()
  // Only a volume that did not cross is a refusal; any other failure is this test's own.
  if (started !== null) assert.match(started, /(?:read|copy) of volume/)
  return {
    ...{ live, coldFork },
    pod:
      started === null
        ? { kind: 'served', setting: await ask(engine.appOrigin) }
        : { kind: 'not_started', why: started },
  }
}

const skip =
  process.env.KOVO_REQUIRE_DOCKER_TESTS === '1'
    ? false
    : 'live Docker contract: set KOVO_REQUIRE_DOCKER_TESTS=1 to run'

describe('a read-only volume nothing writes, in the pod of a VM template', { skip }, () => {
  for (const [what, worker] of [
    ['another uid', '2000:2000'],
    ['the same uid in another group', '1000:2000'],
  ] as const)
    test(`the app opens its own 0400 file beside a worker of ${what}, or no pod starts`, async t => {
      const { live, coldFork, pod } = await settingOf(t, {
        ...{ owner: '1000:1000', app: '1000:1000', worker },
      })
      assert.deepEqual([live, coldFork], [SETTING, SETTING])
      if (pod.kind === 'served')
        assert.equal(pod.setting, SETTING, 'a pod that serves opens what the live app opens')
    })

  test('control: beside a worker of the same user, the app opens it in the pod', async t => {
    const user = '1000:1000'
    const { live, coldFork, pod } = await settingOf(t, { owner: user, app: user, worker: user })
    assert.deepEqual([live, coldFork], [SETTING, SETTING])
    assert.deepEqual(pod, { kind: 'served', setting: SETTING })
  })

  test('clean twin: a 0400 file of root, denied to every live holder, stays out of the pod', async t => {
    const { live, coldFork, pod } = await settingOf(t, {
      ...{ owner: '0:0', app: '1000:1000', worker: '2000:2000' },
    })
    assert.deepEqual([live, coldFork], ['failed: EACCES', 'failed: EACCES'])
    if (pod.kind === 'served') assert.match(pod.setting, /^failed: (?:ENOENT|EACCES)$/)
  })
})
