/**
 * A sibling that keys its on-disk state by its own host name (as a message broker names its data directory after its
 * node) must find that state again in its clone: the clone of `lab-fork-opaque-clone.ts` keeps the live host name.
 *
 * Gate: as `lab-fork-opaque-quiesce.test.ts`, only with `KOVO_REQUIRE_DOCKER_TESTS=1`, where a missing daemon or image
 * fails. Every container is `--cap-drop ALL`, `no-new-privileges`, on an `--internal` bridge (SANDBOX-RULE).
 *
 * @landing-docker-images node:24-bookworm-slim
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { promisify } from 'node:util'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { LAB_COLD_BOOT_DISCOVERY_MAX_MS } from '../src/server/run-safety-budgets.ts'
import { LOCAL_CONTAINER_HOST } from '../src/server/runtime/lab/lab-container-processes.ts'
import { hostForkIo, stopForkIsolation } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import type { ForkLedger } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import type { AttachForkVolumeClone } from '../src/server/runtime/lab/lab-attach-fork-launch.ts'
import { mirroredBridges } from '../src/server/runtime/lab/lab-fork-cloned-server-contracts.ts'
import {
  cloneStackSources,
  startOpaqueSiblingClones,
} from '../src/server/runtime/lab/lab-fork-opaque-clone.ts'
import { closeStack } from '../src/server/runtime/lab/lab-fork-stack-closure.ts'
import { reapForkClones } from '../src/server/runtime/lab/lab-fork-volume-clone.ts'
import { LabForkMountCache } from '../src/server/runtime/lab/lab-fork-mount-cache.ts'
import { dropOpaqueS0, freezeStackS0 } from '../src/server/runtime/lab/lab-fork-opaque-sibling.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { ContainerSupervisor } from '../src/server/runtime/sandbox/container-supervisor.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import { strangerOwned } from './helpers/owner-labels.ts'
import { listDockerSqliteFiles } from '../src/server/lab-proxy.ts'
import { clonedOrThrow } from './helpers/volume-clone-results.ts'

const execFileAsync = promisify(execFile)
const REQUIRE_DOCKER = process.env.KOVO_REQUIRE_DOCKER_TESTS === '1'
const IMAGE = 'node:24-bookworm-slim'

/** Unbounded: a freeze inspects every container of the machine, which may be any number of them. */
const raw = async (args: readonly string[], signal?: AbortSignal): Promise<string> =>
  (await execFileAsync('docker', [...args], { signal, maxBuffer: Infinity })).stdout

const skip = REQUIRE_DOCKER ? false : 'live Docker contract: set KOVO_REQUIRE_DOCKER_TESTS=1 to run'
if (REQUIRE_DOCKER) await raw(['image', 'inspect', '--format', 'ok', IMAGE])

/** Keeps its queue in a directory named by its fully qualified host name, made empty when there is none. */
const BROKER_JS = `
const fs = require('node:fs')
const node = require('node:child_process').execFileSync('hostname', ['-f'], { encoding: 'utf8' }).trim()
const queue = '/home/node/broker@' + node
if (!fs.existsSync(queue)) fs.writeFileSync(queue, '')
require('node:net').createServer(socket => socket.once('data', data => {
  const [verb, message] = String(data).split(' ')
  if (verb === 'publish') fs.appendFileSync(queue, message)
  socket.end(JSON.stringify({ node, queue: fs.readFileSync(queue, 'utf8') }))
})).listen(7777, '0.0.0.0', () => console.log('up'))
`

const ASK_JS = `
const socket = require('node:net').connect(7777, '127.0.0.1', () => socket.write(process.argv[1]))
socket.pipe(process.stdout)
`

interface BrokerAnswer {
  readonly node: string
  readonly queue: string
}

async function ask(container: string, request: string): Promise<BrokerAnswer> {
  while (!(await raw(['logs', '--tail', '1', container])).includes('up'))
    assert.match(await raw(['inspect', '-f', '{{.State.Status}}', container]), /running/)
  return JSON.parse(await raw(['exec', container, 'node', '-e', ASK_JS, request])) as BrokerAnswer
}

/** What a live broker started with `flags` answers after `request`, and what its clone then answers. */
async function liveAndClone(t: TestContext, flags: readonly string[], request: string) {
  const root = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(root, { recursive: true })
  const stateDir = mkdtempSync(join(root, 'opaque-hostname-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const tag = randomBytes(4).toString('hex')
  const runId = `run-opaque-${tag}`
  const network = `opaque-target-${tag}`
  const forkNetwork = `${network}-fork`
  const [name, data] = [`opaque-broker-${tag}`, `opaque-data-${tag}`]
  const app = `opaque-app-${tag}`
  for (const bridge of [network, forkNetwork]) {
    await raw(['network', 'create', '--internal', ...strangerOwned, bridge])
    t.after(() => raw(['network', 'rm', bridge]))
  }
  // Disposed on return, last in first out, so before the after-hooks above remove the bridges.
  await using cleanup = new AsyncDisposableStack()
  cleanup.defer(async () => void (await raw(['volume', 'rm', '--force', data])))
  cleanup.defer(async () => void (await raw(['rm', '--force', '--volumes', name, app])))
  await raw(['volume', 'create', ...strangerOwned, data])
  const run = ['run', '--detach', ...strangerOwned, '--cap-drop', 'ALL', '--pull=never']
  const where = ['--security-opt', 'no-new-privileges', '--user', '1000:1000', '--network', network]
  const mount = ['--mount', `type=volume,source=${data},target=/home/node`]
  const id = (
    await raw([
      ...[...run, '--name', name, ...where, ...mount, ...flags],
      ...[IMAGE, 'node', '-e', BROKER_JS],
    ])
  ).trim()
  const primary = {
    name: app,
    id: (await raw([...run, '--name', app, ...where, IMAGE, 'sleep', '600'])).trim(),
  }
  const live = await ask(id, request)

  const docker: DockerRunner = (args, signal) => {
    assertSandboxRuleArgv(args, 'lab')
    return raw(args, signal)
  }
  const io = {
    docker,
    supervisor: new ContainerSupervisor({ docker, stateDir, env: {} }),
    exec: {
      run: (argv: readonly string[], signal: AbortSignal) => docker([...argv], signal),
      listSqliteFiles: listDockerSqliteFiles,
      readSession: HERMETIC_READS,
    },
  }
  // No time limit of its own: the product bounds its waits, and the lane ends a suite that hangs.
  const { signal } = t
  const attested = {
    ...{ runId, primary, hostOwnedMounts: [], mountCache: new LabForkMountCache(), signal },
    ...{ serverIds: new Set<string>(), externalBridgePeerIds: new Set<string>() },
  }
  const closure = await closeStack(io.exec, attested)
  if (closure.kind === 'unsettled') assert.fail(`${closure.fault}: ${closure.detail}`)
  const { stack } = closure
  const outcome = await freezeStackS0(io, {
    ...{ ...attested, stack, databases: [], helperImage: IMAGE, host: LOCAL_CONTAINER_HOST },
    app: { mounts: [], primaryUser: { kind: 'non_root', user: '1000:1000' } },
  })
  if (outcome.kind !== 'frozen') assert.fail(JSON.stringify(outcome))
  const { siblings, held, sources: frozen } = outcome.s0
  cleanup.defer(() => dropOpaqueS0(io, runId, held))
  const copies: AttachForkVolumeClone[] = []
  cleanup.defer(() => reapForkClones(io, runId, copies, step => step(), signal))
  const own = { runId, sources: frozen, helperImage: IMAGE }
  const sources = clonedOrThrow(await cloneStackSources(io, own, copies, signal))
  const [networkName = ''] = stack.networks
  const bridges = mirroredBridges([{ networkName, bridge: forkNetwork }])
  const ledger: ForkLedger = { runId, created: [] }
  cleanup.defer(async () => void (await stopForkIsolation(hostForkIo(io), ledger)))
  const clones = { siblings, bridges, sources, helperImage: IMAGE, env: {}, signal }
  const start = { ...clones, readyTimeoutMs: LAB_COLD_BOOT_DISCOVERY_MAX_MS }
  const { clones: started } = await startOpaqueSiblingClones(hostForkIo(io), start, ledger)
  const [clone] = started
  assert.ok(clone)
  return { id, live, clone: await ask(clone.container, 'get') }
}

describe('opaque sibling state keyed by host name', { skip, concurrency: 3 }, () => {
  test('a clone keeps a configured host and domain name, and serves the queue under it', async t => {
    const flags = ['--hostname', 'broker-1', '--domainname', 'app-a.test']
    const { live, clone } = await liveAndClone(t, flags, 'publish order-42')
    assert.deepEqual(live, { node: 'broker-1.app-a.test', queue: 'order-42' })
    assert.deepEqual(clone, live)
  })

  test("a clone keeps the engine's own default host name, and serves the queue under it", async t => {
    const { id, live, clone } = await liveAndClone(t, [], 'publish order-42')
    assert.deepEqual(live, { node: id.slice(0, 12), queue: 'order-42' })
    assert.deepEqual(clone, live)
  })

  test('clean twin: the clone of a broker with no message serves none', async t => {
    const { live, clone } = await liveAndClone(t, ['--hostname', 'broker-1'], 'get')
    assert.equal(live.queue, '')
    assert.deepEqual(clone, live)
  })
})
