/**
 * Attach fork network choice for a single-container stack (hermetic, < 3s, no Docker; the engine CLI is the wire
 * boundary): a primary hosting its own SQLite DB on several networks forks onto the ONE network left after dropping
 * every network whose non-primary members are all host-attested `bridgePeers` sidecars.
 *
 *   - 1 app net + 1 attested-sidecar-only net resolves to the app net (the router reaches its next gate).
 *   - Unattested (no descriptor), a second app net, an unattested member beside the attested sidecar, or every net
 *     being sidecar-only all stay `attach_network_ambiguous`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import type { DockerRunner } from '../src/server/lab-proxy.ts'
import { ContainerSupervisor } from '../src/server/lab-runner.ts'
import type { DbConnection } from '../src/server/runtime/lab/db-plant.ts'
import { LabAttachForkRouter } from '../src/server/runtime/lab/lab-attach-fork.ts'
import { createLabUniversePort } from '../src/server/runtime/lab/lab-universe-pool.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'

const ORIGIN = 'http://127.0.0.1:18080'
const RUN_ID = 'run-sidecar-net'
const PRIMARY_ID = 'a'.repeat(64)
const SIDECAR_ID = 'b'.repeat(64)
const STRANGER_ID = 'c'.repeat(64)
const LIVE: DbConnection = { engine: 'sqlite', container: PRIMARY_ID, file: '/data/app.db' }
const signal = (): AbortSignal => AbortSignal.timeout(5_000)

/** Each network's member ids (the primary is added to every one). */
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
    if (verb === 'inspect' && args[4]?.startsWith('[{{json .Id}}'))
      return `${JSON.stringify([PRIMARY_ID, ports, { 'com.docker.compose.project': 'app-a' }])}\n`
    if (verb === 'inspect' && args[4] === '{{json .}}')
      return JSON.stringify({
        Id: PRIMARY_ID,
        Name: '/app-a-web-1',
        Image: `sha256:${'d'.repeat(64)}`,
        Config: { Env: [], Cmd: ['node', 'server.js'], User: '0:0', WorkingDir: '/srv/app' },
        Mounts: [],
        NetworkSettings: {
          Ports: ports,
          Networks: Object.fromEntries(Object.keys(topology).map(n => [n, {}])),
        },
      })
    if (verb === 'network' && args[1] === 'inspect') {
      const members = topology[args.at(-1)!] ?? assert.fail(`unknown network ${args.at(-1)}`)
      const entries = [PRIMARY_ID, ...members].map(id => [
        id,
        { Name: id === PRIMARY_ID ? 'app-a-web-1' : `peer-${id.slice(0, 4)}`, IPv4Address: '' },
      ])
      return JSON.stringify(Object.fromEntries(entries))
    }
    return assert.fail(`unexpected engine call: ${args.join(' ')}`)
  }
  return { calls, docker }
}

async function forkReason(
  t: TestContext,
  topology: Topology,
  peers: ReadonlySet<string> | null,
): Promise<string> {
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-sidecar-net-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const { docker } = engine(topology)
  const universe = createLabUniversePort({ standby: 1 })
  t.after(() => universe.disposeAll())
  const router = new LabAttachForkRouter({
    exec: { run: (argv, s) => docker([...argv], s) },
    discover: async () => ({ kind: 'discovered', conns: [LIVE] }),
    supervisor: new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid }),
    universe,
    healthTimeoutMs: 1_000,
    fsSentinelFor: () => undefined,
    relayImage: { kind: 'lab_proxy_default' },
    env: {},
  })
  t.after(() => router.disposeAll())
  if (peers !== null) router.attestBridgePeers(RUN_ID, peers)
  const outcome = await router.portFor(RUN_ID, ORIGIN).fork(signal())
  assert.equal(outcome.kind, 'unavailable')
  return outcome.kind === 'unavailable' ? outcome.reason : ''
}

const APP_AND_SIDECAR: Topology = { 'app-a_default': [], 'app-a_mail': [SIDECAR_ID] }

test('1 app net + 1 attested-sidecar-only net resolves to the app net', async t => {
  // A root-owned SQLite primary is the next gate after the network: reaching it proves the network resolved.
  assert.equal(await forkReason(t, APP_AND_SIDECAR, new Set([SIDECAR_ID])), 'sqlite_root_owned')
})

test('without the attestation the sidecar net stays an app candidate: ambiguous', async t => {
  assert.equal(await forkReason(t, APP_AND_SIDECAR, null), 'attach_network_ambiguous')
  assert.equal(await forkReason(t, APP_AND_SIDECAR, new Set()), 'attach_network_ambiguous')
})

test('an unattested peer network or member, or no app net left, fails closed', async t => {
  const attested = new Set([SIDECAR_ID])
  const extraAppNet = { ...APP_AND_SIDECAR, 'app-a_other': [STRANGER_ID] }
  assert.equal(await forkReason(t, extraAppNet, attested), 'attach_network_ambiguous')
  const mixed = { 'app-a_default': [], 'app-a_mail': [SIDECAR_ID, STRANGER_ID] }
  assert.equal(await forkReason(t, mixed, attested), 'attach_network_ambiguous')
  const allSidecar = { 'app-a_mail': [SIDECAR_ID], 'app-a_hooks': [SIDECAR_ID] }
  assert.equal(await forkReason(t, allSidecar, attested), 'attach_network_ambiguous')
})
