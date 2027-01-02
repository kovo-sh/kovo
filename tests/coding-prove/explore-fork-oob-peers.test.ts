/**
 * Whose callbacks the host may take for a lab fork's own (`LaunchedForkUniverse.oobPeers`), over every way a fork is made
 * (hermetic, no Docker): the production booted and attach routers over a scripted engine edge, the copies of an installed
 * lab over a gate in this process, and a VM clone over a scripted QEMU.
 *
 *   - A booted fork whose bridges carry the run's own egress sink is known by the full engine ids of its app container
 *     and its opaque siblings, asked for in one engine call; its cloned database and the proxy are none of them.
 *   - Every other fork says that no sink of the host names its senders.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { labRunIds } from '../../src/server/core/ids/lab-ids.ts'
import type { DockerRunner } from '../../src/server/lab-proxy.ts'
import { ContainerSupervisor, writeLabRunRecord } from '../../src/server/lab-runner.ts'
import type { LabForkTemplate } from '../../src/server/runtime/lab/lab-fork-adapter-booted.ts'
import { InstalledLabCopies } from '../../src/server/runtime/lab/lab-fork-adapter-installed.ts'
import type {
  LabForkOutcome,
  LabForkUniverse,
} from '../../src/server/runtime/lab/lab-fork-coordinator.ts'
import {
  attestForkOobPeers,
  FORK_OOB_PEER_FORMAT,
} from '../../src/server/runtime/lab/lab-fork-oob-peers.ts'
import type { ForkBridgePeer } from '../../src/server/runtime/lab/lab-fork-pg-bridge.ts'
import type { OpaqueSiblingClone } from '../../src/server/runtime/lab/lab-fork-opaque-clone.ts'
import { LAB_LABELS, LAB_RELAY_ROLES } from '../../src/server/runtime/lab/lab-proxy-spec.ts'
import { S0Ledger } from '../../src/server/runtime/lab/lab-s0-forkability.ts'
import { attachedSqliteLab } from '../helpers/attached-sqlite-lab.ts'
import { fromTest } from '../helpers/disposable.ts'
import { fakeLabCopyGate } from '../helpers/fake-lab-copy-gate.ts'
import { FRESH_STATE, hostBootedForks } from '../helpers/fork-db-ports.ts'
import { CANNED_OK, serveForkSocket, withForkIngress } from '../helpers/fork-ingress-engine.ts'
import { HERMETIC_READS, noSqliteSearch } from '../helpers/hermetic-db-reads.ts'
import { idOf, pgForkEngine } from '../helpers/pg-fork-server-engine.ts'
import type { PgForkEngineHost } from '../helpers/pg-fork-server-engine.ts'
import { HEALTHY, runOver, scripted } from '../helpers/scripted-qemu.ts'
import { unwatchedForks } from '../helpers/fork-sensor-watch.ts'

const RUN = 'run-oob-peers'
const NETWORK = 'kovo-lab-runoob-0011aabb'
const PRIMARY = { name: 'kovo-lab-app-aabbccdd00', id: idOf('kovo-lab-app-aabbccdd00') }
const DATABASE = 'kovo-lab-db-0011aabbcc'
/** This run's own lab proxy, which the host labelled: its `kovo-egress` alias is the sink. */
const PROXY: PgForkEngineHost = {
  container: 'kovo-lab-proxy-0011aabb',
  aliases: ['kovo-egress'],
  labels: {
    [LAB_LABELS.lab]: '1',
    [LAB_LABELS.run]: RUN,
    [LAB_LABELS.role]: LAB_RELAY_ROLES.proxy,
  },
}
const UNATTRIBUTED = { kind: 'unattributed', reason: 'no_egress_sink' } as const
const signal = (): AbortSignal => AbortSignal.timeout(8_000)

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'oob-peers-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function forked(out: LabForkOutcome): LabForkUniverse {
  assert.ok(out.kind === 'forked', JSON.stringify(out))
  return out.fork
}

const isPeerRead = (argv: readonly string[]): boolean =>
  argv[0] === 'inspect' && argv[4] === FORK_OOB_PEER_FORMAT

/** One fork of a booted lab whose app dials a PostgreSQL server, with `peers` beside them on the live network. */
async function bootedFork(t: TestContext, peers: readonly PgForkEngineHost[]) {
  const [stateDir, proxyDir] = [scratch(t), scratch(t)]
  const engine = pgForkEngine({
    ...{ network: NETWORK, servers: [{ container: DATABASE, aliases: ['db'] }], peers },
    primary: { ...PRIMARY, mountArgs: [] },
  })
  const calls: (readonly string[])[] = []
  const cli: DockerRunner = async argv => engine.answer(argv) ?? ''
  const ingress = withForkIngress(fromTest(t), cli, CANNED_OK)
  const docker: DockerRunner = (argv, on, role) => {
    calls.push([...argv])
    return ingress.docker(argv, on, role)
  }
  const supervisor = new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid })
  const now = Date.now()
  writeLabRunRecord(stateDir, {
    ...{ version: 1, runId: RUN, networkName: NETWORK, containerNames: [PRIMARY.name] },
    ...{ containerIds: [PRIMARY.id], volumes: [], startedAt: now, updatedAt: now },
    pid: process.pid,
  })
  await serveForkSocket(fromTest(t), proxyDir, CANNED_OK)
  const template: LabForkTemplate = {
    runArgs: {
      ...{ containerName: PRIMARY.name, networkName: NETWORK, runId: RUN, serviceName: 'app' },
      ...{ imageName: 'kovo-lab-img-app:local', cmd: ['node', 'server.js'], internalPort: 3000 },
      ...{ env: { DATABASE_URL: 'postgres://app:pw@db:5432/appdb' }, extraEnv: {}, mountArgs: [] },
      ...{ memoryLimit: '512m', cpus: '1.0', pidsLimit: 128, user: '10001:10001' },
      ...{ networkAliases: ['app'], extraLabels: { 'dev.kovo.owner-pid': '4242' } },
      resolver: { kind: 'engine_internal', reason: 'sinkhole_not_bound' },
      networkIdentity: { kind: 'service_aliases' },
    },
    ...{ primaryContainer: PRIMARY, proxyContainer: PROXY.container, proxyDir },
    ...{ liveOrigin: 'http://127.0.0.1:18080', internalPort: 3000 },
    ...{ healthPath: '/health', healthTimeoutMs: 3_000 },
  }
  const router = hostBootedForks({
    ...{ docker, supervisor, s0: new S0Ledger(), relayImage: { kind: 'lab_proxy_default' } },
    exec: {
      run: async argv => engine.answer(argv) ?? assert.fail(argv.join(' ')),
      ...{ listSqliteFiles: noSqliteSearch, readSession: HERMETIC_READS },
    },
    discover: async () => ({
      kind: 'discovered',
      conns: [
        {
          ...{ engine: 'postgres', container: DATABASE, user: 'app', database: 'appdb' },
          auth: { kind: 'container_local' },
        },
      ],
    }),
    templateFor: () => template,
    dbFronts: () => () => [],
    forkResolverFor: () => ({ kind: 'engine_internal' }),
    fsSentinelFor: () => undefined,
    watchForkSensors: unwatchedForks,
  })
  t.after(() => router.disposeAll())
  const fork = forked(await router.portFor(labRunIds.of(RUN)).fork(signal(), FRESH_STATE))
  return { fork, engine, reads: calls.filter(isPeerRead) }
}

describe('a booted Docker fork', () => {
  test('with the run egress sink on its bridge is known by its app id alone, not its database or proxy', async t => {
    const { fork, engine, reads } = await bootedFork(t, [PROXY])
    assert.equal(engine.clones.length, 1, 'the fork has a cloned database')
    const { oobPeers } = fork
    assert.deepEqual(oobPeers, {
      kind: 'attested',
      containerIds: new Set([idOf(fork.containerName)]),
    })
    assert.deepEqual(
      reads.map(argv => argv.slice(5)),
      [[fork.containerName]],
    )
  })

  test('without the run egress sink says so, and asks the engine nothing', async t => {
    const { fork, reads } = await bootedFork(t, [])
    assert.deepEqual([fork.oobPeers, reads], [UNATTRIBUTED, []])
  })
})

describe('the ids of a fork and its opaque siblings', () => {
  const NAMES = ['kovo-lab-fork-a', 'kovo-lab-opaque-worker', 'kovo-lab-opaque-queue'] as const
  const [containerName, ...siblingNames] = NAMES
  const siblings = siblingNames.map(container => ({ container }) as OpaqueSiblingClone)
  const sunk: Pick<ForkBridgePeer, 'attestedBy'>[] = [
    { attestedBy: 'sensors_descriptor' },
    { attestedBy: 'run_egress_sink' },
  ]
  const booted = { mode: 'booted', peers: sunk, containerName, siblings } as const
  /** What the engine is asked, each time answered with `ids`. */
  const engineOf = (ids: readonly string[]) => {
    const asked: (readonly string[])[] = []
    const docker: DockerRunner = async argv => {
      asked.push(argv)
      return ids.map(id => `${id}\n`).join('')
    }
    return { docker, asked }
  }

  test('come from one inspect of them all', async () => {
    const engine = engineOf(NAMES.map(idOf))
    const peers = await attestForkOobPeers(engine, booted, signal())
    assert.deepEqual(peers, { kind: 'attested', containerIds: new Set(NAMES.map(idOf)) })
    assert.deepEqual(engine.asked, [
      ['inspect', '--type', 'container', '--format', FORK_OOB_PEER_FORMAT, ...NAMES],
    ])
  })

  const [first, second, third] = NAMES.map(idOf) as [string, string, string]
  const partial: Readonly<Record<string, readonly string[]>> = {
    'a container name': [first, second, NAMES[2]],
    'a short id': [first, second, third.slice(0, 12)],
    'one id too few': [first, second],
    'one id too many': [first, second, third, idOf('stranger')],
    'one id twice': [first, second, second],
    nothing: [],
  }
  for (const [what, ids] of Object.entries(partial))
    test(`are refused when the engine answers ${what}`, async () => {
      await assert.rejects(
        attestForkOobPeers(engineOf(ids), booted, signal()),
        /named no full container id for each of/,
      )
    })

  test('are not asked for in attach mode, nor behind any other peer', async () => {
    const engine = engineOf(NAMES.map(idOf))
    const others = [
      { attestedBy: 'run_ext_sidecar' },
      { attestedBy: 'sensors_descriptor' },
    ] as const
    for (const fork of [
      { ...booted, mode: 'attach' as const },
      { ...booted, peers: others },
    ])
      assert.deepEqual(await attestForkOobPeers(engine, fork, signal()), UNATTRIBUTED)
    assert.deepEqual(engine.asked, [])
  })
})

describe('a fork no egress sink of the host serves is unattributed', () => {
  test('attach mode', async t => {
    const { port } = await attachedSqliteLab(t, RUN)
    assert.deepEqual(forked(await port.fork(signal(), FRESH_STATE)).oobPeers, UNATTRIBUTED)
  })

  test('a copy of an installed lab', async t => {
    const copies = new InstalledLabCopies(5_000, scratch(t))
    t.after(() => copies.disposeAll())
    const gate = await fakeLabCopyGate(t)
    const fork = forked(await copies.portFor(RUN, gate.at).fork(signal(), FRESH_STATE))
    assert.deepEqual(fork.oobPeers, UNATTRIBUTED)
  })

  test('a VM clone', async t => {
    const qemu = await scripted(t, HEALTHY)
    const { run, target } = runOver(qemu.input)
    const out = await run.clone(target, qemu.signal)
    assert.ok(out.kind === 'launched', out.kind)
    const { universe, lifetime } = out.lease
    t.after(() => lifetime.close())
    assert.deepEqual(universe.oobPeers, UNATTRIBUTED)
    await lifetime.close()
    await run.close()
  })
})
