/**
 * What a refused fork checkout says about its target (`lab-s0-forkability.ts`, `lab-fork-netns-peers.ts`), over a real
 * `docker` child process (`helpers/sealed-egress-docker-shim.ts`):
 *
 *   - Only a primary that was really replaced is `fork_primary_drifted`: a mount, database or network the host cannot
 *     settle is `fork_mounts_unattested` / `fork_peers_unattested`, and keeps the started universe.
 *   - A primary somebody paused is `s0_quiesce_broken`, on Docker (`Running: true`) and Podman (`Running: false`) alike.
 *   - A container on the host's network refuses the fork only when it belongs to the target's own stack. So does one in
 *     an unknown network beside a lab Kovo started, whose run label says what belongs to it.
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
import { HERMETIC_READS, noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import type { ShimContainer, ShimTopology } from './helpers/sealed-egress-docker-shim.ts'
import { composeTopology, dockerShim } from './helpers/sealed-egress-lab.ts'
import { surveyStack } from './helpers/stack-survey.ts'
import { withEnv } from './helpers/with-env.ts'
import { unwatchedForks } from './helpers/fork-sensor-watch.ts'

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
    watchForkSensors: unwatchedForks,
    s0: new S0Ledger(),
    docker,
    exec: { run: shim.run, listSqliteFiles: noSqliteSearch, readSession: HERMETIC_READS },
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
  // Its fork mirrors both networks. The scripted engine cannot freeze what is on them, which says nothing about it.
  assert.equal(reading.fault, 's0_freeze_refused')
  assert.match(reading.detail, /^s0_quiesce_/)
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

/** The survey of the stack around `WEB` among `containers`. */
const surveyOf = (t: TestContext, containers: readonly ShimContainer[]) =>
  surveyStack(
    {
      run: dockerShim(t, { ...FULL, containers }).run,
      listSqliteFiles: noSqliteSearch,
      readSession: HERMETIC_READS,
    },
    { runId: RUN, primary: { id: WEB.id, name: WEB.name }, signal: t.signal },
  )

test('a paused service in the network of the primary refuses the stack as paused', async t => {
  const backend = { ...beside('1', `container:${WEB.id}`), paused: true }
  assert.deepEqual(await surveyOf(t, [WEB, backend]), {
    ...{ kind: 'unsettled', fault: 's0_freeze_refused' },
    detail: `s0_quiesce_broken: ${backend.name} is already paused`,
  })
})

const ON_HOST = '(it runs in the network of the host)'
const UNKNOWN = '(the owner of its network is unknown)'

test("a container on the host's network that is no part of the stack never blocks a fork", async t => {
  const agent = beside('1', 'host', UNLABELLED)
  const helper = beside('2', `container:${agent.id}`, UNLABELLED)
  const foreign = beside('3', 'host', { project: 'app-b' })
  const foreignPath = beside('4', 'ns:/run/netns/b', { project: 'app-b' })
  const survey = await surveyOf(t, [WEB, agent, helper, foreign, foreignPath])
  assert.ok(!('kind' in survey), JSON.stringify(survey))
  assert.deepEqual([survey.refused, survey.siblings], [[], []])
})

test("a service of the stack on the host's network, or on one a path names, is unattested", async t => {
  const onHost = beside('1', 'host')
  const onPath = beside('2', 'ns:/run/netns/a')
  const unnamed = beside('3', 'ns:/run/netns/a', UNLABELLED)
  const survey = await surveyOf(t, [WEB, onHost, onPath, unnamed])
  assert.ok(!('kind' in survey), JSON.stringify(survey))
  assert.deepEqual(survey.siblings, [])
  assert.deepEqual(survey.refused, [
    `${onHost.name} ${ON_HOST}`,
    `${onPath.name} ${UNKNOWN}`,
    `${unnamed.name} ${UNKNOWN}`,
  ])
  for (const networkMode of ['host', 'ns:/run/netns/a']) {
    const lost = await surveyOf(t, [{ ...WEB, networkMode }])
    assert.ok('kind' in lost)
    assert.equal(lost.fault, 'fork_peers_unattested')
    assert.match(lost.detail, new RegExp(`${WEB.name} runs in network namespace ${networkMode}`))
  }
})

test('a lab Kovo started loses only what carries its own run label, never a stranger', async t => {
  const labelled = (labels: Record<string, string>) =>
    ({ lifecycle: { kind: 'plain', labels } }) as const
  const ofRun = (run: string, rest: Record<string, string>) =>
    labelled({ 'dev.kovo.lab': '1', 'dev.kovo.run': run, ...rest })
  const service = { 'dev.kovo.service': 'jobs' }
  const lost = `container:${hexId('9')}`
  const jobs = beside('1', lost, ofRun(RUN, service))
  const strangers = [
    beside('2', lost, UNLABELLED),
    beside('3', 'ns:/run/netns/b', { project: 'app-b' }),
    beside('4', lost, ofRun('run-other', service)),
    // Kovo's own helpers and forks end with what they joined.
    beside('5', lost, ofRun(RUN, { 'dev.kovo.role': 'sqlite-helper' })),
    beside('6', lost, ofRun(RUN, { ...service, 'dev.kovo.role': 'fork' })),
  ]
  const web = { ...WEB, ...ofRun(RUN, { 'dev.kovo.service': 'web' }) }
  const refusedBeside = async (primary: ShimContainer, ...others: readonly ShimContainer[]) => {
    const survey = await surveyOf(t, [primary, ...others])
    assert.ok(!('kind' in survey), JSON.stringify(survey))
    return survey.refused
  }
  assert.deepEqual(await refusedBeside(web, jobs, ...strangers), [`${jobs.name} ${UNKNOWN}`])
  // Of a primary that names neither a project nor a run, nobody can say who belongs to it.
  const [plain, foreign] = strangers as [ShimContainer, ShimContainer]
  const unknown = [plain, foreign].map(({ name }) => `${name} ${UNKNOWN}`)
  assert.deepEqual(await refusedBeside({ ...WEB, ...UNLABELLED }, plain, foreign), unknown)
})

test('an attested engine id clears only its own container on the host or an unknown network', async t => {
  const onHost = beside('1', 'host')
  const onPath = beside('2', 'ns:/run/netns/a')
  const { run } = dockerShim(t, { ...FULL, containers: [WEB, onHost, onPath] })
  const refusedWith = async (...attested: readonly string[]) => {
    const survey = await surveyStack(
      { run, listSqliteFiles: noSqliteSearch, readSession: HERMETIC_READS },
      {
        ...{ runId: RUN, primary: { id: WEB.id, name: WEB.name }, signal: t.signal },
        externalBridgePeerIds: new Set(attested),
      },
    )
    assert.ok(!('kind' in survey), JSON.stringify(survey))
    return survey.refused
  }
  assert.deepEqual(await refusedWith(onHost.id), [`${onPath.name} ${UNKNOWN}`])
  assert.deepEqual(await refusedWith(onPath.id), [`${onHost.name} ${ON_HOST}`])
  assert.deepEqual(await refusedWith(onHost.id, onPath.id), [])
  // A name or a short id attests nothing.
  assert.equal((await refusedWith(onHost.name, onPath.id.slice(0, 12))).length, 2)
})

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
