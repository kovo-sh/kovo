/**
 * What a refused fork checkout says about its target (`lab-s0-forkability.ts`, `lab-fork-netns-peers.ts`), over a real
 * `docker` child process (`helpers/sealed-egress-docker-shim.ts`):
 *
 *   - Only a primary that was really replaced is `fork_primary_drifted`: a mount, database or network the host cannot
 *     settle is `fork_mounts_unattested` / `fork_peers_unattested`, and keeps the started universe.
 *   - A primary somebody paused is `s0_quiesce_broken`, on Docker (`Running: true`) and Podman (`Running: false`) alike.
 *   - A container on the host's network refuses the fork only when it belongs to the target's own stack.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import type { TestContext } from 'node:test'
import type { StandingUnforkableReason } from '../src/server/core/ports/target-forkability.ts'
import type { DbConnection } from '../src/server/runtime/lab/db-plant.ts'
import { isUp } from '../src/server/runtime/lab/lab-container-lifecycle.ts'
import { LabForkMountCache } from '../src/server/runtime/lab/lab-fork-mount-cache.ts'
import { attestPgForkPeers } from '../src/server/runtime/lab/lab-fork-pg-peers.ts'
import { netnsOwnerOf, portClaimantsAmong } from '../src/server/runtime/lab/lab-netns-owner.ts'
import type { DockerRunner } from '../src/server/runtime/lab/lab-proxy-spec.ts'
import {
  checkoutFaultOf,
  S0Ledger,
  standingOnPrimary,
} from '../src/server/runtime/lab/lab-s0-forkability.ts'
import type { LabForkFault } from '../src/server/runtime/lab/lab-s0-forkability.ts'
import { ContainerSupervisor } from '../src/server/runtime/sandbox/container-supervisor.ts'
import { hostAttachForks } from './helpers/fork-db-ports.ts'
import { HERMETIC_READS } from './helpers/hermetic-db-reads.ts'
import type { ShimContainer, ShimTopology } from './helpers/sealed-egress-docker-shim.ts'
import { composeTopology, dockerShim } from './helpers/sealed-egress-lab.ts'
import { withEnv } from './helpers/with-env.ts'

const optIn = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
after(() => optIn[Symbol.dispose]())

const RUN = 'run-drift'
const ORIGIN = 'http://127.0.0.1:3000'
const FULL = composeTopology({ project: 'app-drift', hostPort: 3000, oneOff: 'absent' })
const [WEB, WORKER] = FULL.containers as [ShimContainer, ShimContainer]
const hexId = (digit: string): string => digit.repeat(64)

/** A service of the stack whose `HostConfig.NetworkMode` is `networkMode`; no network lists it. */
const beside = (digit: string, networkMode: string, rest: Partial<ShimContainer> = {}) => ({
  ...{ ...WORKER, id: hexId(digit), name: `beside-${digit}`, service: `beside-${digit}`, env: [] },
  ...{ networkMode, ownNetwork: 'elsewhere' },
  ...rest,
})
const UNLABELLED = { lifecycle: { kind: 'plain', labels: {} } } as const

test('no standing reason is ever reported as a replaced primary', () => {
  const faults: Record<StandingUnforkableReason, LabForkFault> = {
    run_has_no_lab: 'template_retargeting',
    live_mount_shared: 'fork_mounts_unattested',
    fork_peers_unreachable: 'fork_peers_unattested',
    engine_unforkable: 'fork_mounts_unattested',
    db_connections_ambiguous: 'fork_mounts_unattested',
    db_env_unrewritable: 'fork_mounts_unattested',
    sqlite_tmpfs_unshareable: 'fork_mounts_unattested',
    sqlite_root_owned: 'fork_mounts_unattested',
    attach_network_ambiguous: 'fork_peers_unattested',
  }
  for (const [reason, fault] of Object.entries(faults))
    assert.equal(checkoutFaultOf(reason as StandingUnforkableReason), fault, reason)
  // A fault of the moment stays what it is, a replaced primary included.
  for (const fault of ['fork_primary_drifted', 's0_freeze_refused', 'not_started'] as const)
    assert.equal(checkoutFaultOf(fault), fault)
})

/** The `S_0` reading of the stack attached at its origin, where discovery finds `conns`. */
async function forkabilityOf(
  t: TestContext,
  topology: ShimTopology,
  conns: readonly DbConnection[] = [],
) {
  t.mock.method(console, 'warn', () => undefined)
  const shim = dockerShim(t, topology)
  const docker: DockerRunner = (argv, signal) => shim.run(argv, signal ?? t.signal)
  const stateDir = mkdtempSync(join(tmpdir(), 'kovo-drift-'))
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  const router = hostAttachForks({
    watchForkSensors: async () => async () => undefined,
    s0: new S0Ledger(),
    docker,
    exec: { run: shim.run, readSession: HERMETIC_READS },
    discover: async () => ({ kind: 'discovered', conns }),
    supervisor: new ContainerSupervisor({ docker, stateDir, ownerPid: process.pid }),
    healthTimeoutMs: 1_000,
    relayImage: { kind: 'lab_proxy_default' },
    fsSentinelFor: () => undefined,
    env: {},
  })
  t.after(() => router.disposeAll())
  return router.portFor(RUN, ORIGIN).forkability(t.signal)
}

test('an attached stack without a database that joins several networks is no replaced primary', async t => {
  const side = { ...WORKER, id: hexId('5'), name: 'side', service: 'side', ownNetwork: 'side' }
  const reading = await forkabilityOf(t, {
    ...{ ...FULL, containers: [WEB, WORKER, side] },
    moreNetworks: [{ name: 'side', members: [WEB.id, side.id] }],
  })
  assert.ok(reading.kind === 'unsettled', JSON.stringify(reading))
  assert.equal(reading.fault, 'fork_peers_unattested')
  assert.match(reading.detail, /joins several networks/)
})

test('a paused primary is s0_quiesce_broken, never up and never a replaced one', async t => {
  const state = { Restarting: false, Paused: true }
  for (const Running of [true, false])
    assert.equal(isUp({ State: { ...state, Running } }), false, `Running: ${Running}`)
  assert.equal(isUp({ State: { ...state, Running: true, Paused: false } }), true)

  const about = (web: ShimContainer) =>
    standingOnPrimary(dockerShim(t, { ...FULL, containers: [web] }), {
      ...{ runId: RUN, primary: { name: WEB.name, id: WEB.id }, signal: t.signal },
      refusal: { proof: 'primary', reason: 'sqlite_root_owned' },
    })
  assert.equal((await about(WEB)).kind, 'standing')
  assert.deepEqual(await about({ ...WEB, paused: true }), {
    ...{ kind: 'unsettled', fault: 's0_freeze_refused' },
    detail: `s0_quiesce_broken: primary ${WEB.name} is already paused`,
  })
  const stopped = await about({ ...WEB, state: 'exited' })
  assert.equal(stopped.kind === 'unsettled' && stopped.fault, 'fork_primary_drifted')
})

test('the owner of a network namespace is one of five kinds, followed through every joined container', () => {
  const at = (id: string, networkMode: unknown) => ({
    id: hexId(id),
    name: `/c-${id}`,
    networkMode,
  })
  const [own, host] = [at('1', 'app-drift_default'), at('2', 'host')]
  const [path, lost] = [at('3', 'ns:/run/netns/a'), at('4', `container:${hexId('9')}`)]
  const joined = at('5', `container:${own.id}`)
  const [onHost, onPath] = [at('6', `container:${host.id}`), at('7', `container:${path.id}`)]
  const all = [own, host, path, lost, joined, onHost, onPath]
  assert.deepEqual(
    all.map(member => netnsOwnerOf(member, all)),
    [
      { kind: 'own' },
      { kind: 'host', via: host },
      { kind: 'ns_path', path: '/run/netns/a', via: path },
      { kind: 'unresolved' },
      { kind: 'joined', owner: own },
      { kind: 'host', via: host },
      { kind: 'ns_path', path: '/run/netns/a', via: path },
    ],
  )
  assert.deepEqual(netnsOwnerOf(at('8', 7), all), { kind: 'unresolved' })
  for (const unstated of [undefined, null])
    assert.deepEqual(netnsOwnerOf(at('8', unstated), all), { kind: 'own' })
  // A port claimed in a namespace others may share has no attested owner; what joined its claimant adds none.
  assert.deepEqual(
    portClaimantsAmong(all, () => true).map(({ container, netns }) => [container.name, netns]),
    [[own.name, 'own'], ...[host, path, lost].map(({ name }) => [name, 'unattested'])],
  )
})

/** What the peer survey of `web` finds unattested; `cached`: the engine's facts are known from an earlier survey. */
async function unattestedOf(
  t: TestContext,
  containers: readonly ShimContainer[],
  cached: 'cached' | 'uncached',
): Promise<readonly string[]> {
  const mountCache = new LabForkMountCache()
  if (cached === 'cached')
    for (const { id, name, networkMode } of containers)
      mountCache.remember(id, {
        ...{ name, rawMounts: [], networkMode: networkMode ?? FULL.network },
        labels: id === WEB.id ? { 'com.docker.compose.project': 'app-drift' } : {},
      })
  const exec = { run: dockerShim(t, { ...FULL, containers }).run, readSession: HERMETIC_READS }
  const { unattested, freezable } = await attestPgForkPeers(exec, {
    ...{ runId: RUN, networkName: FULL.network, servers: [], siblings: new Set<string>() },
    primary: { id: WEB.id, name: WEB.name },
    ...{ externalBridgePeerIds: new Set<string>(), mountCache, signal: t.signal },
  })
  assert.deepEqual(freezable, [])
  return unattested
}

test('a paused service in the network of the primary is left to the freeze, which refuses it as paused', async t => {
  const backend = { ...beside('1', `container:${WEB.id}`), paused: true }
  const shim = dockerShim(t, { ...FULL, containers: [WEB, backend] })
  const { freezable, unattested } = await attestPgForkPeers(
    { run: shim.run, readSession: HERMETIC_READS },
    {
      ...{ runId: RUN, networkName: FULL.network, servers: [], siblings: new Set<string>() },
      primary: { id: WEB.id, name: WEB.name },
      externalBridgePeerIds: new Set<string>(),
      ...{ mountCache: new LabForkMountCache(), signal: t.signal },
    },
  )
  assert.deepEqual(unattested, [])
  assert.deepEqual(freezable, [
    { name: backend.name, containerId: backend.id, service: null, netnsOwner: { kind: 'primary' } },
  ])
})

const ON_HOST = '(it runs in the network of the host)'
const UNKNOWN = '(the owner of its network is unknown)'

// `cached` pins the survey after the first one: a cached `host` or `ns:` mode is not a network of its own.
for (const cached of ['uncached', 'cached'] as const) {
  test(`a container on the host's network that is no part of the stack never blocks a fork (${cached})`, async t => {
    const agent = beside('1', 'host', UNLABELLED)
    const helper = beside('2', `container:${agent.id}`, UNLABELLED)
    const foreign = beside('3', 'host', { project: 'app-b' })
    const foreignPath = beside('4', 'ns:/run/netns/b', { project: 'app-b' })
    const strangers = [agent, helper, foreign, foreignPath]
    assert.deepEqual(await unattestedOf(t, [WEB, ...strangers], cached), [])
  })

  test(`a member of the stack on the host's network, or on one a path names, is unattested (${cached})`, async t => {
    const onHost = beside('1', 'host')
    const onPath = beside('2', 'ns:/run/netns/a')
    const unnamed = beside('3', 'ns:/run/netns/a', UNLABELLED)
    assert.deepEqual(await unattestedOf(t, [WEB, onHost, onPath, unnamed], cached), [
      `${onHost.name} ${ON_HOST}`,
      `${onPath.name} ${UNKNOWN}`,
      `${unnamed.name} ${UNKNOWN}`,
    ])
    for (const [networkMode, why] of [
      ['host', ON_HOST],
      ['ns:/run/netns/a', UNKNOWN],
    ] as const)
      assert.deepEqual(await unattestedOf(t, [{ ...WEB, networkMode }], cached), [
        `${WEB.name} ${why}`,
      ])
  })
}

test('the S_0 reading of a bridge stack: forkable beside a host-network stranger, unattested with a host-network service', async t => {
  const stranger = beside('1', 'host', UNLABELLED)
  const free = await forkabilityOf(t, { ...FULL, containers: [WEB, stranger] })
  assert.ok(free.kind === 'attested', JSON.stringify(free))
  assert.equal(free.value.kind, 'forkable')
  for (const networkMode of ['host', 'ns:/run/netns/a']) {
    const reading = await forkabilityOf(t, {
      ...FULL,
      containers: [WEB, beside('2', networkMode)],
    })
    assert.equal(reading.kind === 'unsettled' && reading.fault, 'fork_peers_unattested')
  }
})
