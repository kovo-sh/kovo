/**
 * A stack on several live networks keeps them apart in a fork: each has a bridge of its own, the names a server answers on
 * it, a route of its own to the attested peers there, and relays that dial those peers from that bridge alone.
 */
import assert from 'node:assert/strict'
import { connect } from 'node:net'
import type { Socket } from 'node:net'
import { test } from 'node:test'
import type { TestContext } from 'node:test'
import { labForkIds } from '../src/server/core/ids/lab-ids.ts'
import {
  bridgeMirroring,
  forkEndpointsOf,
  mirroredBridges,
} from '../src/server/runtime/lab/lab-fork-cloned-server-contracts.ts'
import {
  hostForkIo,
  inspectClonedServerSpec,
  startForkIsolation,
  stopForkIsolation,
} from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import type { ForkLedger } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import type {
  ForkBridgePeer,
  LabForkSinkholeSpec,
} from '../src/server/runtime/lab/lab-fork-pg-bridge.ts'
import { PG_ADAPTER } from '../src/server/runtime/lab/lab-fork-pg-server.ts'
import type { PgLiveConnection } from '../src/server/runtime/lab/lab-fork-pg-server.ts'
import type { LiveNetworkId } from '../src/server/runtime/lab/lab-fork-stack-closure.ts'
import type { DockerRunner } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import { assertSandboxRuleArgv } from '../src/server/runtime/lab/sandbox-rule.ts'
import { peerRoutesForStack } from '../src/server/runtime/lab/lab-podman-peer-route.ts'
import { sha256OfParts } from '../src/server/runtime/lab/lab-s0-universe.ts'
import { openCloneRelays } from '../src/server/runtime/lab/vm/vm-clone-relays.ts'
import type {
  ClonePeerTarget,
  ClonePeerTransport,
} from '../src/server/runtime/lab/vm/vm-clone-relays.ts'
import { listenDisposableStream } from '../src/server/runtime/disposable-handles.ts'
import { ContainerSupervisor } from '../src/server/runtime/sandbox/container-supervisor.ts'
import { fromTest } from './helpers/disposable.ts'
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { clonedOrThrow } from './helpers/volume-clone-results.ts'
import { noSiblings } from './helpers/fork-db-ports.ts'
import { flagValues, pgForkEngine } from './helpers/pg-fork-server-engine.ts'
import { BRIDGE_MAC, NETWORK_ID, ipv4, podmanShim, routeTable } from './helpers/podman-shim.ts'
import { scratch } from './helpers/scripted-qemu.ts'
import { published } from './helpers/vm-host-artifacts.ts'

const [FRONTEND, BACKEND, OOB] = ['app-a_frontend', 'app-a_backend', 'app-a_oob'] as const
const signal = () => AbortSignal.timeout(10_000)
const DB = 'app-a-db-1'
const POOLER = 'app-a-pooler-1'
const LIVE: PgLiveConnection = {
  engine: 'postgres',
  ...{ container: DB, user: 'app', database: 'app' },
  auth: { kind: 'password_env', password: 'pw' },
}

interface InspectDoc {
  readonly Name: string
  readonly NetworkSettings: { Networks: Record<string, object> }
}

/** `app-a`: its database is on the backend and out-of-band networks, and a pooler in front of it on the frontend too. */
function stack() {
  const engine = pgForkEngine({
    network: BACKEND,
    servers: [{ container: DB, aliases: [] }],
    fronts: [{ container: POOLER, aliases: [] }],
  })
  const at = (NetworkID: string, alias: string) => ({ NetworkID, Aliases: [alias] })
  const networks: Readonly<Record<string, Record<string, object>>> = {
    [`/${DB}`]: { [BACKEND]: at('n-back', 'db'), [OOB]: at('n-oob', 'db-admin') },
    [`/${POOLER}`]: { [FRONTEND]: at('n-front', 'pool'), [BACKEND]: at('n-back', 'pool-back') },
  }
  const exec = {
    run: async (argv: readonly string[]) => {
      const out = engine.answer(argv) ?? assert.fail(argv.join(' '))
      if (argv[0] !== 'inspect') return out
      const doc = JSON.parse(out) as InspectDoc
      doc.NetworkSettings.Networks = networks[doc.Name] ?? assert.fail(doc.Name)
      return JSON.stringify(doc)
    },
    listSqliteFiles: noSqliteSearch,
    readSession: HERMETIC_READS,
  }
  const inspect = (networkNames: readonly string[], fronts: readonly string[]) => {
    const input = { live: LIVE, networkNames, fronts: () => fronts, signal: signal() }
    return inspectClonedServerSpec(PG_ADAPTER, exec, input)
  }
  return { exec, inspect }
}

test('a server is attested on each network of its stack, with the names it answers there alone', async () => {
  const { inspect } = stack()
  const named = async (...asked: Parameters<typeof inspect>) =>
    (await inspect(...asked)).networks.map(({ networkName, aliases }) => [
      networkName,
      aliases.filter(alias => alias.startsWith('db') || alias.startsWith('pool')),
    ])
  assert.deepEqual(await named([FRONTEND, BACKEND, OOB], []), [
    [BACKEND, ['db']],
    [OOB, ['db-admin']],
  ])
  const fronted = await named([FRONTEND, BACKEND, OOB], [POOLER])
  assert.deepEqual(fronted, [
    [FRONTEND, ['pool']],
    [BACKEND, ['db', 'pool-back']],
    [OOB, ['db-admin']],
  ])
  assert.deepEqual(await named([BACKEND], [POOLER]), [[BACKEND, ['db', 'pool-back']]])
  await assert.rejects(inspect([FRONTEND], []), /has 0 endpoints on app-a_frontend/)
  await assert.rejects(inspect([OOB], [POOLER]), /front app-a-pooler-1 has 0 endpoints/)
})

test('each live network has a bridge of its own, or there is no fork', async () => {
  const { networks } = await stack().inspect([BACKEND, OOB], [])
  const pair = (networkName: string, bridge: string) => ({ networkName, bridge })
  const bridges = mirroredBridges([pair(BACKEND, 'forknet-1'), pair(OOB, 'forknet-2')])
  assert.deepEqual(
    forkEndpointsOf(networks, bridges),
    networks.map(({ aliases }, i) => ({ bridge: `forknet-${i + 1}`, aliases })),
  )
  assert.equal(bridgeMirroring(bridges, OOB), 'forknet-2')
  assert.throws(() => bridgeMirroring(bridges, FRONTEND), /no bridge mirrors .*frontend/)
  const partial = mirroredBridges([pair(BACKEND, 'forknet-1')])
  assert.throws(() => forkEndpointsOf(networks, partial), /no bridge mirrors .*oob/)
  for (const pairs of [
    [pair(BACKEND, 'forknet-1'), pair(OOB, 'forknet-1')],
    [pair(BACKEND, 'forknet-1'), pair(BACKEND, 'forknet-2')],
  ])
    assert.throws(() => mirroredBridges(pairs), /not one to one/)
})

/** Every engine call of an isolation of `app-a`'s database, and what `start` left in its ledger. */
async function isolationOf(
  t: TestContext,
  over: Partial<Parameters<typeof startForkIsolation>[1]> = {},
) {
  const { exec, inspect } = stack()
  const calls: string[][] = []
  const docker: DockerRunner = async argv => {
    assertSandboxRuleArgv(argv, 'lab')
    calls.push([...argv])
    return ''
  }
  const supervisor = new ContainerSupervisor({ docker, stateDir: scratch(t), env: {} })
  const digest = sha256OfParts(['s0'])
  const s0 = { volume: 's0', layout: 'volume_root', adapter: PG_ADAPTER, digest } as const
  const spec = await inspect([BACKEND, OOB], [])
  const ledger: ForkLedger = { runId: 'run-multi', created: [] }
  const io = hostForkIo({ docker, exec, supervisor })
  const start = () =>
    startForkIsolation(
      io,
      {
        ...{ runId: 'run-multi', servers: [{ ...s0, spec }], peers: [], readyTimeoutMs: 1_000 },
        ...{ ...noSiblings(FRONTEND, BACKEND), resolver: { kind: 'engine_internal' } },
        ...{ signal: signal(), ...over },
      },
      ledger,
    )
  return { calls, ledger, io, start }
}

test('an isolation makes one bridge for each network, and starts a server only once it is on all of its own', async t => {
  const mail: ForkBridgePeer = {
    ...{ container: 'e'.repeat(64), name: 'app-a-mail-1', aliases: ['mail', 'smtp'] },
    attestedBy: 'sensors_descriptor',
    endpoints: [
      { network: FRONTEND as LiveNetworkId, aliases: ['mail'] },
      { network: OOB as LiveNetworkId, aliases: ['smtp'] },
      { network: 'app-b_default' as LiveNetworkId, aliases: ['mail'] },
    ],
  }
  const { calls, ledger, io, start } = await isolationOf(t, { peers: [mail] })
  const isolation = clonedOrThrow(await start())
  const created = calls.filter(argv => argv[1] === 'create' && argv[0] === 'network')
  assert.equal(created.length, 3)
  assert.ok(created.every(argv => argv.includes('--internal')))
  const [front, , oob] = created.map(argv => argv.at(-1) ?? '')
  const [{ bridge: back } = { bridge: '' }] = isolation.appBridges
  assert.equal(isolation.network, front)
  assert.equal(new Set([front, back, oob]).size, 3)

  // The server is created on one of its two networks, joins the other, and only then runs: never on the frontend's.
  const run = calls.find(argv => argv[0] === 'create') ?? assert.fail('no server was created')
  const name = flagValues(run, '--name')[0] ?? ''
  assert.deepEqual(flagValues(run, '--network'), [back])
  assert.ok(flagValues(run, '--network-alias').includes('db'))
  assert.ok(!flagValues(run, '--network-alias').includes('db-admin'))
  const ofServer = calls.filter(argv => argv.at(-1) === name && argv[0] !== 'exec')
  const joinOob = ofServer[0] ?? []
  assert.deepEqual(joinOob.slice(0, 2), ['network', 'connect'])
  assert.equal(joinOob.at(-2), oob)
  assert.ok(flagValues(joinOob, '--alias').includes('db-admin'))
  assert.deepEqual(ofServer[1], ['start', name])
  assert.equal(ofServer.length, 2)

  // An attested sidecar is on each bridge of a network it is on, under its names there, and on no other.
  assert.deepEqual(
    calls.filter(argv => argv.at(-1) === mail.container).map(argv => argv.slice(2, -1)),
    [
      ['--alias', 'mail', front],
      ['--alias', 'smtp', oob],
    ],
  )
  await stopForkIsolation(io, ledger)
  assert.deepEqual(ledger.created, [])
  const removed = calls.filter(argv => argv[0] === 'network' && argv[1] === 'rm')
  assert.equal(removed.length, 3)
})

test('an app on no engine network still gets a bridge, and nothing else is on it', async t => {
  const { calls, start } = await isolationOf(t, { ...noSiblings(), servers: [] })
  const isolation = clonedOrThrow(await start())
  const [created, ...others] = calls.filter(argv => argv[0] === 'network')
  assert.deepEqual([created?.at(-1), others], [isolation.network, []])
  assert.deepEqual(isolation.appBridges, [])
})

test('one sinkhole never answers for two networks: refused before anything is created', async t => {
  const spec = { sensorDir: '/none' } as LabForkSinkholeSpec
  const { calls, ledger, start } = await isolationOf(t, {
    resolver: { kind: 'fork_sinkhole', spec },
  })
  await assert.rejects(start(), /one sinkhole cannot answer for 3 networks/)
  assert.deepEqual([calls, ledger.created], [[], []])
})

test('each network of a stack has its own route, and one without a route takes none from another', async t => {
  const unresolved = published(t, 'lab.fork.snapshot_peer_unresolved')
  const local = {
    ...{ id: NETWORK_ID, driver: 'bridge', network_interface: 'podman7' },
    subnets: [{ subnet: '10.89.6.0/24', gateway: '10.89.6.1' }],
  }
  const shim = podmanShim(t, () => local, {
    interfaces: { podman7: [ipv4('10.89.6.1', 24)] },
    routes: routeTable(['podman7', '0006590A', '00000000', '0001', '00FFFFFF']),
  })
  const live: Readonly<Record<string, object>> = {
    [FRONTEND]: { Id: 'a'.repeat(64), Driver: 'bridge' },
    [BACKEND]: { Id: NETWORK_ID, Driver: 'bridge' },
    [OOB]: { Id: 'c'.repeat(64), Driver: 'overlay' },
  }
  const routes = await peerRoutesForStack(
    {
      networkNames: [FRONTEND, BACKEND, OOB],
      exec: { run: async argv => JSON.stringify(live[argv.at(-1) ?? '']) },
      ...{ env: { PATH: shim.path }, signal: signal() },
    },
    () => ({ [`br-${'a'.repeat(12)}`]: [] }),
  )
  const podman = {
    ...{ kind: 'podman_rootless_netns_relay', podmanBinary: shim.binary, bridgeIf: 'podman7' },
    ...{ bridgeMac: BRIDGE_MAC, gatewayIp: '10.89.6.1', subnet: '10.89.6.0/24' },
  }
  assert.deepEqual(
    [...routes],
    [
      [FRONTEND, { kind: 'live_bridge_relay' }],
      [BACKEND, podman],
      [OOB, { kind: 'none' }],
    ],
  )
  assert.deepEqual(
    unresolved.map(said => (said as { peer: string }).peer),
    [OOB],
  )
})

/** The scripted bridges, each on a loopback address of its own so that dialing from it is real. */
const [BACK_IP, OOB_IP] = ['127.0.0.2', '127.0.0.3']
const HELD = { podman7: [ipv4(BACK_IP, 8)], podman8: [ipv4(OOB_IP, 8)] }

/** A clone's relays to one server, which answers the address it was dialed from, as a peer on each network. */
async function segmentedRelays(t: TestContext) {
  const shim = podmanShim(t, () => null, { interfaces: HELD, routes: '' })
  const serve = (socket: Socket): void =>
    void socket.on('error', () => {}).end(socket.remoteAddress ?? '')
  const server = await listenDisposableStream(fromTest(t), serve, {})
  const port = server.kind === 'tcp' ? server.port : assert.fail('no TCP port')
  const peerOn = (networkName: string): ClonePeerTarget => ({
    ...{ networkName, name: 'app-a-mail-1', ip: '127.0.0.1', port },
  })
  const over = (bridgeIf: string, gatewayIp: string): ClonePeerTransport => ({
    ...{ kind: 'podman_rootless_netns', podmanBinary: shim.binary },
    ...{ bridgeIf, bridgeMac: BRIDGE_MAC, gatewayIp },
  })
  const open = async (transports: Readonly<Record<string, ClonePeerTransport>>) => {
    const relays = await openCloneRelays({
      ...{ runId: 'run-multi', vm: { kind: 'copy', forkId: labForkIds.of('f1') } },
      ...{ sinkholeIp: null, ext: null, emit: () => {} },
      ...{ socketBaseDir: scratch(t, '/var/tmp'), overlayDir: scratch(t, '/var/tmp') },
      env: { PATH: process.env.PATH },
      peers: [FRONTEND, BACKEND, OOB].map(peerOn),
      peerTransports: new Map(Object.entries(transports)),
    })
    t.after(() => relays.close())
    return relays
  }
  return { open, over, shim }
}

const answerOf = (path: string): Promise<string> =>
  new Promise(resolve => {
    let got = ''
    const client = connect({ path })
    client.on('data', data => (got += data.toString())).on('error', () => {})
    client.on('close', () => resolve(got))
  })

test("a clone dials each network's peers from that network's bridge, through one child", async t => {
  const { open, over, shim } = await segmentedRelays(t)
  const relays = await open({
    ...{ [FRONTEND]: { kind: 'host_bridge' }, [BACKEND]: over('podman7', BACK_IP) },
    [OOB]: over('podman8', OOB_IP),
  })
  const answers = () =>
    Promise.all(relays.guestForwards.map(({ socketPath }) => answerOf(socketPath)))
  assert.deepEqual(await answers(), ['127.0.0.1', BACK_IP, OOB_IP])
  assert.deepEqual(
    shim.logged().map(({ verb }) => verb),
    ['unshare'],
  )
  // One bridge goes: its own peers go with it, and no other bridge carries them.
  shim.become({ interfaces: { podman8: HELD.podman8 }, routes: '' })
  assert.deepEqual(await answers(), ['127.0.0.1', '', OOB_IP])
  await relays.endHelpers()
  assert.deepEqual(await answers(), ['127.0.0.1', '', ''])
})

test('a network with no way of its own, or with the bridge of another, is refused', async t => {
  const { open, over, shim } = await segmentedRelays(t)
  const [host, back] = [{ kind: 'host_bridge' } as const, over('podman7', BACK_IP)]
  await assert.rejects(open({ [FRONTEND]: host, [BACKEND]: back }), /no way leads to .*oob/)
  const shared = { [FRONTEND]: host, [BACKEND]: back, [OOB]: over('podman7', OOB_IP) }
  await assert.rejects(open(shared), /two live networks name one bridge/)
  const other = { ...over('podman8', OOB_IP), podmanBinary: '/usr/bin/podman-other' }
  await assert.rejects(
    open({ [FRONTEND]: host, [BACKEND]: back, [OOB]: other }),
    /needs one podman, not 2/,
  )
  assert.deepEqual(shim.logged(), [], 'none of them ran')
})
