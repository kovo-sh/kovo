/**
 * Run artifact ledger custody and egress peer-attestation races: fork claims survive every rewrite of the run's crash
 * record (patch swap, residual merge, owner round trip), a live attach-only run is spared by recovery and a stray stop,
 * a real process ended by a signal reaps its claims through a PATH-shimmed engine CLI, and a sibling fork's vanished
 * bridge never costs a live fork its peer attestation unless the proxy may still be on it.
 */
import assert from 'node:assert/strict'
import { EventEmitter, once } from 'node:events'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import type { Server } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import type { TestContext } from 'node:test'
import { LAB_PATHS } from '../src/server/lab-proxy.ts'
import { spawnDisposable } from '../src/server/runtime/disposable-handles.ts'
import {
  startForkIsolation,
  stopForkIsolation,
} from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import type { ForkLedger } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import { createLabNetworkPeerAttestor } from '../src/server/runtime/lab/lab-proxy-egress-sink.ts'
import { labRunIds } from '../src/server/core/ids/lab-ids.ts'
import type { LabPeerNetworks } from '../src/server/runtime/lab/lab-proxy-egress-sink.ts'
import type { RunArtifact } from '../src/server/runtime/sandbox/container-supervisor-contract.ts'
import {
  ContainerSupervisor,
  labRunRecordPath,
  writeLabRunRecord,
} from '../src/server/runtime/sandbox/container-supervisor.ts'
import type { LabRunRecord } from '../src/server/runtime/sandbox/container-supervisor.ts'
import { hostForkIo } from '../src/server/runtime/lab/lab-fork-cloned-server.ts'
import { noSiblings } from './helpers/fork-db-ports.ts'
import { noSqliteSearch } from './helpers/hermetic-db-reads.ts'
import { readLabRunRecord } from './helpers/lab-run-record.ts'
import { clearBooting, markBooting, putUp, type PlainStack } from './helpers/lab-states.ts'

const SUPERVISOR = new URL('../src/server/runtime/sandbox/container-supervisor.ts', import.meta.url)
  .href
const PID = 4242
const PID_NS = 'pid:[4026531836]'
const RUN = 'run-ledger-a'
const LAB = labRunIds.of(RUN)

const container = (name: string): RunArtifact => ({ kind: 'container', name, scope: 'fork' })
const volume = (name: string): RunArtifact => ({ kind: 'volume', name, scope: 'fork' })
const bridge = (name: string): RunArtifact => ({ kind: 'fork_network', name, scope: 'fork' })

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-ledger-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** Engine whose removals succeed, except of names in `busy`; `gone` lists what it removed. */
function engine() {
  const busy = new Set<string>()
  const gone: string[] = []
  const calls: string[][] = []
  const docker = async (args: string[]): Promise<string> => {
    calls.push(args)
    if (args[1] === 'rm') {
      if (args.some(a => busy.has(a))) throw new Error('Error response from daemon: engine busy')
      gone.push(...args.slice(2))
    }
    return ''
  }
  return { busy, gone, calls, docker }
}

function harness(t: TestContext) {
  t.mock.method(console, 'warn', () => undefined)
  const stateDir = scratch(t)
  const fake = engine()
  const supervisor = new ContainerSupervisor({
    docker: fake.docker,
    stateDir,
    env: {},
    ownerPid: PID,
    ownerPidNs: PID_NS,
    ownerStartTime: '777',
    isPidAlive: pid => pid === PID,
    readPidStartTime: () => '777',
  })
  // This process's own exit pass must find nothing claimed.
  t.after(async () => {
    fake.busy.clear()
    await supervisor.recover(RUN)
  })
  return { ...fake, stateDir, supervisor, record: () => readLabRunRecord(stateDir, RUN) }
}

function liveState(proxyDir = ''): PlainStack {
  const forwarder = new EventEmitter() as unknown as Server
  Object.assign(forwarder, { close: (cb: () => void) => cb() })
  return {
    handle: {
      targetId: `${RUN}:app`,
      runId: RUN,
      networkName: 'net-base',
      containerName: 'app-1',
      containerNames: ['app-1'],
      containerIp: '10.0.0.2',
      imageName: '',
      origin: 'http://127.0.0.1:1',
      baseUrls: {},
      hostPort: 1,
      internalPort: 8080,
      healthPath: '/',
      sanitizedRepoDir: '',
      seededPersonas: [],
      startedAt: 1,
      stop: async () => undefined,
    },
    labConfig: {},
    primaryService: { name: 'app' },
    builtImages: [],
    containerNames: ['app-1'],
    containerIds: [],
    volumes: ['vol-base'],
    forwarder,
    proxyContainerName: 'proxy-1',
    proxyDir,
  }
}

const identityOf = (r: LabRunRecord | null) => [r?.pid, r?.pidNs, r?.pidStartTime]

describe('run artifact ledger', () => {
  test('fork claims survive a patch swap, a residual merge and sibling releases', async t => {
    const h = harness(t)
    putUp(h.supervisor, RUN, liveState())
    const { sessionId } = h.record() ?? {}
    assert.equal(typeof sessionId, 'string')
    const forks = Array.from({ length: 12 }, (_, i) => i)
    await Promise.all(
      forks.map(async i => {
        const claims = [bridge(`net-${i}`), volume(`vol-${i}`), container(`fork-${i}`)]
        for (const claim of claims) {
          h.supervisor.claimArtifact(RUN, claim)
          await Promise.resolve()
          if (i % 3 === 0) h.supervisor.persistState(RUN)
          if (i % 4 === 0)
            h.supervisor.retainArtifactResidual(RUN, {
              volumes: [`residual-${i}`],
              images: [],
              networkName: '',
            })
        }
        if (i % 2 === 1)
          for (const claim of claims) h.supervisor.releaseArtifact(RUN, claim, 'removed')
        else h.supervisor.releaseArtifact(RUN, container(`fork-${i}`), 'retained')
      }),
    )
    const state = h.supervisor.getActiveRun(LAB)
    assert.ok(state)
    state.containerNames = ['app-2']
    h.supervisor.persistState(RUN)

    const live = forks.filter(i => i % 2 === 0)
    const record = h.record()
    assert.deepEqual(record?.containerNames, ['app-2', ...live.map(i => `fork-${i}`)])
    assert.deepEqual(record?.forkNetworks?.toSorted(), live.map(i => `net-${i}`).toSorted())
    assert.deepEqual(
      record?.volumes.toSorted(),
      ['vol-base', 'residual-0', 'residual-4', 'residual-8', ...live.map(i => `vol-${i}`)].sort(),
    )
    assert.deepEqual(identityOf(record), [PID, PID_NS, '777'])
    assert.equal(record?.sessionId, sessionId)

    // The run's stop drains what its forks could not remove; a bridge the engine still holds stays recorded.
    h.busy.add('net-0')
    await h.supervisor.stopRun(RUN)
    for (const i of live) assert.ok(h.gone.includes(`fork-${i}`) && h.gone.includes(`vol-${i}`))
    assert.deepEqual(h.record()?.forkNetworks, ['net-0'])
    assert.deepEqual(identityOf(h.record()), [0, null, null], 'disowned: recovery reclaims it')
    h.busy.clear()
    await h.supervisor.recoverAll()
    assert.equal(h.record(), null)
  })

  test('the owner identity of a record round-trips byte-exact', t => {
    const stateDir = scratch(t)
    const written: LabRunRecord = {
      version: 1,
      runId: RUN,
      networkName: 'net',
      forkNetworks: ['net-f'],
      containerNames: ['c'],
      containerIds: [],
      volumes: [],
      startedAt: 1,
      updatedAt: 2,
      pid: 7,
      pidNs: PID_NS,
      pidStartTime: null,
      sessionId: 'session-1',
    }
    writeLabRunRecord(stateDir, written)
    const read = readLabRunRecord(stateDir, RUN)
    assert.deepEqual(read, { ...written, updatedAt: read?.updatedAt })
  })

  test('a live attach-only run is spared by recoverAll and a stray stop until its last release', async t => {
    const h = harness(t)
    h.supervisor.claimArtifact(RUN, bridge('net-f'))
    h.supervisor.claimArtifact(RUN, container('fork-f'))
    assert.deepEqual(await h.supervisor.recoverAll(), [])
    await h.supervisor.stopRun(RUN)
    assert.deepEqual(h.gone, [])
    assert.deepEqual(h.record()?.forkNetworks, ['net-f'])

    h.supervisor.releaseArtifact(RUN, container('fork-f'), 'absent')
    h.supervisor.releaseArtifact(RUN, bridge('net-f'), 'retained')
    assert.ok(h.supervisor.hasOwnedArtifacts(RUN))
    h.supervisor.releaseArtifact(RUN, bridge('net-f'), 'removed')
    assert.ok(!h.supervisor.hasOwnedArtifacts(RUN))
    assert.equal(h.record(), null)
  })

  test('a claim on a foreign or unreadable record is refused and claims nothing', t => {
    const h = harness(t)
    const foreign = { pid: PID, pidNs: 'pid:[1]' }
    const base = { version: 1 as const, runId: RUN, networkName: '', containerNames: ['theirs'] }
    const rest = { containerIds: [], volumes: [], startedAt: 1, updatedAt: 1 }
    writeLabRunRecord(h.stateDir, { ...base, ...rest, ...foreign })
    assert.throws(() => h.supervisor.claimArtifact(RUN, container('ours')), /owned by pid/)
    writeFileSync(labRunRecordPath(h.stateDir, RUN), '{')
    assert.throws(() => h.supervisor.claimArtifact(RUN, container('ours')), /unreadable/)
    assert.ok(!h.supervisor.hasOwnedArtifacts(RUN))
    rmSync(labRunRecordPath(h.stateDir, RUN))
  })

  test('boot claims: a failed boot disowns them, a fork claim outlives it, one live proxy dir', async t => {
    const h = harness(t)
    const root = scratch(t)
    const [stale, dir] = ['stale', 'live'].map(n => join(root, `${LAB_PATHS.proxyPrefix}${n}`))
    assert.ok(stale && dir)
    for (const path of [stale, dir]) mkdirSync(path)
    const base = { version: 1 as const, runId: RUN, networkName: '', containerNames: [] }
    const rest = { containerIds: [], volumes: [], startedAt: 1, updatedAt: 1 }
    writeLabRunRecord(h.stateDir, { ...base, ...rest, pid: 0, proxyDir: stale })
    markBooting(h.supervisor, RUN)
    const claim: RunArtifact = { kind: 'proxy_dir', path: dir, scope: 'base' }
    h.supervisor.claimArtifact(RUN, claim)
    assert.ok(!existsSync(stale), "a crashed owner's carried-forward dir is removed, not forgotten")
    assert.throws(
      () => h.supervisor.claimArtifact(RUN, { ...claim, path: `${dir}2` }),
      /already owns a proxy dir/,
    )
    await clearBooting(h.supervisor, RUN)
    assert.ok(!h.supervisor.hasOwnedArtifacts(RUN))
    assert.deepEqual([h.record()?.pid, h.record()?.proxyDir], [0, dir])
    await h.supervisor.recoverAll()
    assert.ok(!existsSync(dir))
    assert.equal(h.record(), null)

    markBooting(h.supervisor, RUN)
    h.supervisor.claimArtifact(RUN, { ...container('app'), scope: 'base' })
    h.supervisor.claimArtifact(RUN, container('fork'))
    await clearBooting(h.supervisor, RUN)
    assert.ok(h.supervisor.hasOwnedArtifacts(RUN))
    assert.equal(h.record()?.pid, PID)
  })
})

describe('a fork bridge whose create was aborted', () => {
  for (const landed of [true, false])
    test(`${landed ? 'after' : 'before'} the engine made it is claimed until its teardown`, async t => {
      const h = harness(t)
      const docker = async (args: string[]): Promise<string> => {
        if (args[1] === 'create') throw new Error('The operation was aborted')
        if (args[1] === 'rm' && !landed) throw new Error(`Error: network ${args.at(-1)} not found`)
        return h.docker(args)
      }
      const spawn = (): never => {
        throw new Error('no server to exec in')
      }
      const lifetimeSignal = new AbortController().signal
      const exec = {
        run: async () => spawn(),
        listSqliteFiles: noSqliteSearch,
        readSession: { spawn, lifetimeSignal },
      }
      const io = hostForkIo({ docker, exec, supervisor: h.supervisor })
      const ledger: ForkLedger = { runId: RUN, created: [] }
      const launch = {
        runId: RUN,
        servers: [],
        peers: [],
        resolver: { kind: 'engine_internal' } as const,
        ...noSiblings('app-a_default'),
        readyTimeoutMs: 1_000,
        signal: new AbortController().signal,
      }
      await assert.rejects(startForkIsolation(io, launch, ledger), /aborted/)
      const [name] = h.record()?.forkNetworks ?? []
      assert.deepEqual(ledger.created, [{ kind: 'network', name }])
      await stopForkIsolation(io, ledger)
      assert.deepEqual(h.gone, landed ? [name] : [])
      assert.equal(h.record(), null)
    })
})

/** An attach-only process (no registered lab) with one claim of each kind, ended by SIGTERM. */
async function endAttachProcess(t: TestContext, stuck: string) {
  const dir = scratch(t)
  const stateDir = join(dir, 'state')
  const proxyDir = join(dir, `${LAB_PATHS.proxyPrefix}attach`)
  mkdirSync(proxyDir)
  const log = join(dir, 'argv.log')
  // Echo every operand, as the engine does for removed objects; a removal of `stuck` fails.
  const shim = [
    '#!/bin/sh',
    `echo "$*" >> '${log}'`,
    '[ "$1" = ps ] && exit 0',
    `case " $* " in *" ${stuck} "*) exit 1;; esac`,
    'for a; do echo "$a"; done',
  ].join('\n')
  writeFileSync(join(dir, 'docker'), `${shim}\n`)
  chmodSync(join(dir, 'docker'), 0o755)
  const script = join(dir, 'child.mjs')
  const claims = [
    container('fork-a'),
    volume('vol-a'),
    bridge('net-a'),
    { kind: 'proxy_dir', path: proxyDir, scope: 'fork' },
  ]
  writeFileSync(
    script,
    `import { ContainerSupervisor } from ${JSON.stringify(SUPERVISOR)}
const supervisor = new ContainerSupervisor({ stateDir: ${JSON.stringify(stateDir)} })
for (const claim of ${JSON.stringify(claims)}) supervisor.claimArtifact(${JSON.stringify(RUN)}, claim)
setInterval(() => {}, 1000)
console.log('ready')
`,
  )
  await using teardown = new AsyncDisposableStack()
  const { child } = spawnDisposable(teardown, process.execPath, [script], {
    env: { ...process.env, PATH: dir, DOCKER_HOST: 'unix:///run/kovo-test/docker.sock' },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  assert.ok(child.stdout && child.stderr)
  child.stderr.resume()
  const closed = once(child, 'close')
  await Promise.race([once(child.stdout, 'data'), closed])
  child.kill('SIGTERM')
  await closed
  assert.equal(child.signalCode, 'SIGTERM')
  const argv = readFileSync(log, 'utf8').trim().split('\n')
  return { argv, proxyDir, record: readLabRunRecord(stateDir, RUN) }
}

describe('exit reaping of an attach-only run', () => {
  test('the first claim arms the exit reaper, which removes every claim and then the record', async t => {
    const { argv, proxyDir, record } = await endAttachProcess(t, 'none')
    assert.deepEqual(argv, [
      `ps -aq --filter label=dev.kovo.run=${RUN}`,
      'container stop --time 0 fork-a',
      'container rm --force --volumes fork-a',
      'volume rm --force vol-a',
      'network rm net-a',
    ])
    assert.ok(!existsSync(proxyDir))
    assert.equal(record, null)
  })

  for (const [stuck, held] of [
    ['net-a', { containerNames: [], forkNetworks: ['net-a'] }],
    ['fork-a', { containerNames: ['fork-a'], forkNetworks: undefined }],
  ] as const)
    test(`${stuck}, which the engine kept, stays recorded for recovery`, async t => {
      const { record } = await endAttachProcess(t, stuck)
      assert.ok(record)
      const { containerNames, forkNetworks, volumes } = record
      assert.deepEqual({ containerNames, forkNetworks }, held)
      assert.deepEqual(volumes, [])
    })
})

const PROXY = 'kovo-lab-proxy-1'
const FORK_A = 'kovo-lab-forknet-a'
const FORK_B = 'kovo-lab-forknet-b'
const PEER = '10.220.0.3'

describe('egress peer attestation while a sibling fork is torn down', () => {
  /** `FORK_B`'s inspect fails with `failure`; from then on the proxy reports `after` as its networks. */
  function attestorFor(networks: LabPeerNetworks, failure: string, after: readonly string[]) {
    let attached: readonly string[] = [FORK_A, FORK_B]
    const docker = async (args: string[]): Promise<string> => {
      const target = args.at(-1)
      if (args[0] === 'network') {
        if (target === FORK_A)
          return JSON.stringify({ cidfork: { Name: 'fork-a', IPv4Address: `${PEER}/28` } })
        attached = after
        throw new Error(failure)
      }
      if (target === PROXY) {
        if (attached.length === 0) throw new Error('Cannot connect to the Docker daemon')
        return JSON.stringify(Object.fromEntries(attached.map(n => [n, {}])))
      }
      return JSON.stringify({ 'dev.kovo.lab': '1', 'dev.kovo.run': RUN })
    }
    return createLabNetworkPeerAttestor(docker, { runId: RUN, networks })
  }
  const proxied = { kind: 'proxy_attached', proxyContainer: PROXY } as const
  const fixed = { kind: 'fixed', networks: [FORK_A, FORK_B] } as const
  const docker = `Error response from daemon: network ${FORK_B} not found`
  const podman = `Error: unable to find network with name or ID ${FORK_B}: network not found`

  for (const [engineName, failure] of Object.entries({ docker, podman }))
    test(`${engineName}: a vanished bridge the proxy has left is skipped`, async () => {
      const attested = await attestorFor(proxied, failure, [FORK_A]).attest(PEER)
      assert.deepEqual(attested, {
        kind: 'attested',
        containerId: 'cidfork',
        containerName: 'fork-a',
      })
    })

  test('everything else fails closed', async () => {
    const refusals = {
      'proxy still on the bridge': attestorFor(proxied, docker, [FORK_A, FORK_B]),
      'detachment unconfirmed': attestorFor(proxied, docker, []),
      'daemon failure': attestorFor(proxied, 'Cannot connect to the Docker daemon', [FORK_A]),
      'fixed networks': attestorFor(fixed, docker, [FORK_A]),
    }
    for (const [why, attestor] of Object.entries(refusals)) {
      const outcome = await attestor.attest(PEER)
      assert.equal(outcome.kind === 'rejected' && outcome.reason, 'attestation_failed', why)
    }
  })
})
