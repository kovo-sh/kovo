/**
 * A sidecar of the target's own compose project that runs on the host's network (`network_mode: host`, say a metrics
 * agent) shares no network, namespace or written mount with the primary. What the `S_0` reading of the attached stack says
 * of it, over a real `docker` child process (`helpers/sealed-egress-docker-shim.ts`):
 *
 *   - TP twin: the operator's sensors descriptor attests its full engine id, so the stack stays forkable.
 *   - Clean twin: nothing attests it (or only another id is), so the stack is `fork_peers_unattested`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import type { TestContext } from 'node:test'
import type { DockerRunner } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import { S0Ledger } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import { ContainerSupervisor } from '../src/server/runtime/sandbox/container-supervisor.ts'
import { hostAttachForks } from './helpers/fork-db-ports.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import type { ShimContainer } from './helpers/sealed-egress-docker-shim.ts'
import { composeTopology, dockerShim } from './helpers/sealed-egress-lab.ts'
import { withEnv } from './helpers/with-env.ts'
import { unwatchedForks } from './helpers/fork-sensor-watch.ts'

const optIn = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
after(() => optIn[Symbol.dispose]())

const RUN = 'run-host-net-sidecar'
const ORIGIN = 'http://127.0.0.1:3000'
const FULL = composeTopology({ project: 'app-a', hostPort: 3000, oneOff: 'absent' })
const [WEB, WORKER] = FULL.containers as [ShimContainer, ShimContainer]

/** A service of the same compose project on the host's network: no network of the stack lists it. */
const AGENT: ShimContainer = {
  ...WORKER,
  ...{ id: 'a'.repeat(64), name: 'app-a-metrics-agent-1', service: 'metrics-agent', env: [] },
  ...{ networkMode: 'host', ownNetwork: 'elsewhere' },
}

/** The `S_0` reading of the attached stack once the descriptor attested `bridgePeers`. */
async function readingWith(t: TestContext, bridgePeers: readonly string[]) {
  t.mock.method(console, 'warn', () => undefined)
  const shim = dockerShim(t, { ...FULL, containers: [WEB, AGENT] })
  const docker: DockerRunner = (argv, signal) => shim.run(argv, signal ?? t.signal)
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-host-net-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const router = hostAttachForks({
    watchForkSensors: unwatchedForks,
    s0: new S0Ledger(),
    docker,
    exec: { run: shim.run, listSqliteFiles: noSqliteSearch, readSession: HERMETIC_READS },
    discover: async () => ({ kind: 'discovered', conns: [] }),
    supervisor: new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid }),
    healthTimeoutMs: 1_000,
    relayImage: { kind: 'lab_proxy_default' },
    fsSentinelFor: () => undefined,
    env: {},
  })
  t.after(() => router.disposeAll())
  router.attestBridgePeers(RUN, new Set(bridgePeers))
  return router.portFor(RUN, ORIGIN).forkability(t.signal)
}

test('TP twin: a host-network service of the stack whose engine id the operator attests leaves it forkable', async t => {
  const reading = await readingWith(t, [AGENT.id])
  assert.ok(reading.kind === 'attested', JSON.stringify(reading))
  assert.equal(reading.value.kind, 'forkable')
})

test('clean twin: the same service refuses the fork when its own engine id is not attested', async t => {
  for (const bridgePeers of [[], ['b'.repeat(64)]]) {
    const reading = await readingWith(t, bridgePeers)
    assert.ok(reading.kind === 'unsettled', JSON.stringify(reading))
    assert.equal(reading.fault, 'fork_peers_unattested')
    assert.ok(reading.detail.includes(AGENT.name), reading.detail)
  }
})
