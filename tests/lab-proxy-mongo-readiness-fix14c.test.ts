/**
 * A MongoDB lab sidecar is ready when its own shell pings it. Its image has no `node`, so the generic TCP probe could never
 * answer, and every MongoDB lab waited out the whole boot timeout.
 *
 * The last case starts a real `mongo:7` and runs only with `KOVO_REQUIRE_DOCKER_TESTS=1`.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { subscribe, unsubscribe } from 'node:diagnostics_channel'
import { test } from 'node:test'
import { promisify } from 'node:util'
import { ContainerSupervisor } from '../src/server/lab-runner.ts'
import {
  buildLabContainerRunArgs,
  buildWritableDataOverlay,
  createLabNetworkOnSubnetSlot,
  releaseLabNetworkSubnet,
} from '../src/server/runtime/lab/lab-proxy-container-args.ts'
import type { LabContainerRunArgsInput } from '../src/server/runtime/lab/lab-proxy-container-args.ts'
import { waitForContainerPort } from '../src/server/runtime/lab/lab-proxy-relay.ts'
import type { DockerRunner } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { removeEngineLeftovers } from './helpers/engine-leftovers.ts'
import { kovoOwned } from './helpers/owner-labels.ts'

const execFileAsync = promisify(execFile)
const DB = 'kovo-lab-docs-1'
const MONGO_USER = '999:999'

const runInput = {
  containerName: DB,
  networkName: 'kovo-lab-net-1',
  runId: 'run-1',
  serviceName: 'docs',
  imageName: 'mongo:7',
  cmd: [],
  internalPort: 27017,
  mountArgs: [],
  env: {},
  extraEnv: {},
  memoryLimit: '512m',
  cpus: '1',
  pidsLimit: 128,
  user: MONGO_USER,
  resolver: { kind: 'engine_internal', reason: 'sinkhole_not_bound' },
  networkIdentity: { kind: 'service_aliases' },
} as const satisfies Omit<LabContainerRunArgsInput, 'extraLabels'>

test('a MongoDB sidecar is pinged by its own shell on its port until it answers', async () => {
  const probes: string[][] = []
  const docker: DockerRunner = async args => {
    assertSandboxRuleArgv(args, 'lab')
    if (args[0] === 'inspect') return JSON.stringify({ Status: 'running', ExitCode: 0 })
    probes.push([...args])
    if (probes.length === 1) throw new Error('MongoNetworkError: connect ECONNREFUSED')
    return '{ ok: 1 }\n'
  }
  await waitForContainerPort(docker, DB, 27018, { kind: 'mongo', timeoutMs: 60_000 })
  assert.equal(probes.length, 2)
  const [verb, container, shell, flag, script = '', ...rest] = probes[1] ?? []
  assert.deepEqual(
    [verb, container, shell, flag, ...rest],
    ['exec', DB, 'bash', '-c', 'bash', '27018'],
  )
  assert.match(script, /bin=mongosh; .*\|\| bin=mongo$/m)
  assert.match(script, /--port "\$1" --eval "db\.adminCommand\(\{ ping: 1 \}\)"$/)
})

test('a lab container cannot be built without owner labels', () => {
  // @ts-expect-error `extraLabels` is required: a container without an owner is reaped by a sibling run
  const missing: LabContainerRunArgsInput = runInput
  assert.throws(() => buildLabContainerRunArgs(missing))
  assert.throws(
    () => buildLabContainerRunArgs({ ...runInput, extraLabels: {} }),
    /owner labels are required/,
  )
  const argv = buildLabContainerRunArgs({
    ...runInput,
    extraLabels: { 'dev.kovo.owner-pid': '4242' },
  })
  assert.ok(argv.includes('dev.kovo.owner-pid=4242'))
})

test(
  'real engine: the ping waits out the temporary server that creates the root user',
  {
    skip:
      process.env.KOVO_REQUIRE_DOCKER_TESTS === '1'
        ? false
        : 'live Docker contract: set KOVO_REQUIRE_DOCKER_TESTS=1 to run',
  },
  async t => {
    const signal = AbortSignal.any([t.signal, AbortSignal.timeout(90_000)])
    const docker: DockerRunner = async (args, abort, role) => {
      assertSandboxRuleArgv(args, role ?? 'lab')
      return (await execFileAsync('docker', [...args], { signal: abort, maxBuffer: Infinity }))
        .stdout
    }
    const runId = `mongo-${randomBytes(4).toString('hex')}`
    const networkName = `kovo-lab-${runId}`
    const containerName = `kovo-lab-docs-${runId}`
    const attested: unknown[] = []
    const onAttested = (message: unknown): void => void attested.push(message)
    subscribe('lab.fork.ready_attested', onAttested)
    t.after(() => {
      unsubscribe('lab.fork.ready_attested', onAttested)
      releaseLabNetworkSubnet(networkName)
      removeEngineLeftovers('docker', { labels: [`dev.kovo.run=${runId}`], images: [] })
    })
    await createLabNetworkOnSubnetSlot({
      ...{ docker, runId, networkName, serviceCount: 1, extraLabelArgs: kovoOwned, signal },
    })
    // Two starts of the server preallocate more than the default 256 MB data folder always holds.
    const overlay = buildWritableDataOverlay({
      ...{ kind: 'mongo', runId, serviceName: 'docs', containerUser: MONGO_USER },
      ...{ nonce: 'a1b2c3d4', sizeMb: 512 },
    })
    await docker(
      buildLabContainerRunArgs({
        ...{ ...runInput, containerName, networkName, runId, memoryLimit: '1024m' },
        ...{ readOnly: overlay.readOnlyRootfs, writableTmpfs: overlay.tmpfsArgs },
        env: { MONGO_INITDB_ROOT_USERNAME: 'root', MONGO_INITDB_ROOT_PASSWORD: 'lab' },
        extraLabels: new ContainerSupervisor({ ownerPid: process.pid }).ownerExtraLabels(),
      }),
      signal,
    )
    const wait = { kind: 'mongo', timeoutMs: 60_000, signal } as const
    await waitForContainerPort(docker, containerName, 27017, wait)
    assert.deepEqual(attested, [{ containerName }]) // an expired wait resolves too
    const { stdout } = await execFileAsync('docker', ['logs', containerName], {
      maxBuffer: Infinity,
    })
    assert.match(stdout, /MongoDB init process complete/)
  },
)
