/**
 * A primary on several networks (hermetic, < 3s, no Docker; the engine CLI is the wire boundary): its fork mirrors every one
 * of them, so no network of the stack is ever chosen, dropped or refused, whoever is on it and whoever the operator's
 * descriptor attests. What is on each network is for the stack closure to find: a sidecar the descriptor attests is
 * carried, any other container is a sibling `S_0` has to hold (`lab-fork-unified-isolation-leak5-leak6.test.ts`,
 * `lab-multi-bridge-segmentation.test.ts`).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { LAB_PROXY_IMAGE_DEFAULT } from '../src/server/lab-proxy.ts'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor } from '../src/server/lab-runner.ts'
import type { DbConnection } from '../src/server/runtime/lab/db-plant.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { S0Ledger } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { hostAttachForks, FRESH_STATE } from './helpers/fork-db-ports.ts'
import { freezableEngine } from './helpers/whole-inspect.ts'
import { unwatchedForks } from './helpers/fork-sensor-watch.ts'

const ORIGIN = 'http://127.0.0.1:18080'
const RUN_ID = 'run-sidecar-net'
const PRIMARY_ID = 'a'.repeat(64)
const SIDECAR_ID = 'b'.repeat(64)
const STRANGER_ID = 'c'.repeat(64)
const LIVE: DbConnection = { engine: 'sqlite', container: PRIMARY_ID, file: '/data/app.db' }
const signal = (): AbortSignal => AbortSignal.timeout(5_000)

/** Each network's member ids beside the primary, which is on every one. */
type Topology = Readonly<Record<string, readonly string[]>>

/** A root-user primary publishing 3000/tcp on host 18080, attached to every network of `topology`. */
function engine(topology: Topology) {
  const calls: string[][] = []
  const docker: DockerRunner = async args => {
    assertSandboxRuleArgv(args, 'lab')
    calls.push([...args])
    const [verb] = args
    const ports = { '3000/tcp': [{ HostIp: '127.0.0.1', HostPort: '18080' }] }
    if (verb === 'ps') return `${PRIMARY_ID}\n`
    if (verb === 'image' && args.at(-1) === LAB_PROXY_IMAGE_DEFAULT) return 'sha256:e\n'
    if (verb === 'inspect' && args[4]?.startsWith('[{{json .ID}}'))
      return `${JSON.stringify([PRIMARY_ID, ports, { 'com.docker.compose.project': 'app-a' }])}\n`
    if (verb === 'inspect' && args[4] === '{{json .}}')
      return JSON.stringify({
        Id: PRIMARY_ID,
        Name: '/app-a-web-1',
        State: { Status: 'running', Running: true },
        Image: `sha256:${'d'.repeat(64)}`,
        Config: { Env: [], Cmd: ['node', 'server.js'], User: '0:0', WorkingDir: '/srv/app' },
        Mounts: [],
        NetworkSettings: {
          Ports: ports,
          Networks: Object.fromEntries(Object.keys(topology).map(n => [n, {}])),
        },
      })
    // The stack is completed from the documents above.
    const isWhole = verb === 'info' || (verb === 'inspect' && args[3] !== '--format')
    return isWhole ? '' : assert.fail(`unexpected engine call: ${args.join(' ')}`)
  }
  return { calls, docker: freezableEngine(docker) }
}

async function forkReason(
  t: TestContext,
  topology: Topology,
  peers: ReadonlySet<string> | null,
): Promise<string> {
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-sidecar-net-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const { docker } = engine(topology)
  const router = hostAttachForks({
    watchForkSensors: unwatchedForks,
    s0: new S0Ledger(),
    docker,
    exec: {
      run: (argv, s) => docker([...argv], s),
      listSqliteFiles: noSqliteSearch,
      readSession: HERMETIC_READS,
    },
    discover: async () => ({ kind: 'discovered', conns: [LIVE] }),
    supervisor: new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid }),
    healthTimeoutMs: 1_000,
    fsSentinelFor: () => undefined,
    relayImage: { kind: 'lab_proxy_default' },
    env: {},
  })
  t.after(() => router.disposeAll())
  if (peers !== null) router.attestBridgePeers(RUN_ID, peers)
  const outcome = await router.portFor(RUN_ID, ORIGIN).fork(signal(), FRESH_STATE)
  assert.equal(outcome.kind, 'unavailable', JSON.stringify(outcome))
  return outcome.kind === 'unavailable' ? outcome.reason : ''
}

const APP_AND_SIDECAR: Topology = { 'app-a_default': [], 'app-a_mail': [SIDECAR_ID] }

test('no network of the primary refuses its fork, attested or not: the next gate is reached with every one of them', async t => {
  // A root-owned SQLite primary is the next gate after the networks: reaching it proves none of them decided anything.
  const attested = new Set([SIDECAR_ID])
  const topologies: readonly Topology[] = [
    APP_AND_SIDECAR,
    { ...APP_AND_SIDECAR, 'app-a_other': [STRANGER_ID] },
    { 'app-a_default': [], 'app-a_mail': [SIDECAR_ID, STRANGER_ID] },
    { 'app-a_mail': [SIDECAR_ID], 'app-a_hooks': [SIDECAR_ID] },
  ]
  for (const topology of topologies)
    for (const peers of [attested, new Set<string>(), null])
      assert.equal(await forkReason(t, topology, peers), 'sqlite_root_owned')
})
