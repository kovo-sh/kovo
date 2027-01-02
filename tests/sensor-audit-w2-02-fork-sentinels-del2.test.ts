/**
 * What a fork of a lab carries of the run's host sensors (<5s, $0, no Docker): which of its containers the eBPF collector
 * watches, which sentinel it mounts, and what the prove host says when one is missing.
 *
 * Real: the fork routers and their launch pipeline, the run's sensor custody (`openRunSensorJournal`), the prove host and
 * kernel. Scripted: the engine CLI, the fork's app, the `kovo-sensor-bpf` daemon's socket and Docker's pid lookup.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readdirSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { InstalledLabCopies } from '../src/server/runtime/lab/lab-fork-adapter-installed.ts'
import { openRunSensorJournal } from '../src/server/runtime/lab/lab-runner-sensors.ts'
import {
  LabPhysicalSensorJournal,
  processHostOrderClock,
} from '../src/server/runtime/lab/physical-sensor-envelope.ts'
import {
  carryMarkersInto,
  newForkSentinelLedger,
  trackPrePlantedSentinel,
} from '../src/server/verify/coding-prove/prove-fork-sentinel.ts'
import { installProveFork } from '../src/server/verify/coding-prove/prove-auto-fork.ts'
import {
  newRoundForkLedger,
  roundMarkerSiteOf,
} from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import { newRoundOrderClock } from '../src/server/verify/coding-prove/prove-host-order.ts'
import { On } from '../src/server/verify/coding-prove/prove-round-universe-machine.ts'
import type { ProveForkUniverse } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { bootedForkLab, type LabSensors } from './helpers/booted-fork-lab.ts'
import { fakeLabCopyGate } from './helpers/fake-lab-copy-gate.ts'
import { FORK_IDLE, FRESH_FORK_POD, FRESH_STATE, NO_FORK_DB } from './helpers/fork-db-ports.ts'
import { testProveHostCore } from './helpers/prove-host-test-ports.ts'
import { loopbackSensorDaemon } from './helpers/kovo-sensor-bpf-loopback.ts'
import { testRunSensorJournal } from './helpers/lab-run-sensor-journal.ts'
import { flagValues, idOf } from './helpers/pg-fork-server-engine.ts'

const linux = process.platform === 'linux'
const BOOT = { kind: 'independent_boot', why: 'host_bound_sensor_or_fs_sentinel' } as const

/** The run's real collector over a loopback daemon; the engine knows a pid of every container but those `unmapped` names. */
async function collector(t: TestContext, unmapped: (container: string) => boolean = () => false) {
  const daemon = await loopbackSensorDaemon(t)
  const journal = new LabPhysicalSensorJournal(1 << 20, Date.now, processHostOrderClock())
  const sensors = await openRunSensorJournal(testRunSensorJournal(journal, daemon.socketPath), {
    containers: ['app-a'],
    docker: async args => (unmapped(args.at(-1) ?? '') ? '0\n' : `${process.pid}\n`),
    fsSentinelRoots: [],
    attachDbWireJournal: () => () => undefined,
  })
  t.after(() => sensors.close())
  const watched: string[][] = []
  const lab: LabSensors = {
    watchForkSensors: (copy, signal) => {
      watched.push([...copy.containers])
      return sensors.watchFork(copy.containers, signal)
    },
    ...{ journal, execObserver: sensors },
  }
  return { lab, sensors, watched, daemon }
}

describe(
  'a fork and the eBPF collector',
  { skip: linux ? false : 'cgroup v2 is Linux only' },
  () => {
    for (const sibling of ['mapped', 'unmapped'] as const)
      test(`the app and its worker are both watched (worker ${sibling})`, async t => {
        const isLeftOut = (name: string) => sibling === 'unmapped' && name.includes('-opaque-')
        const { lab, sensors, watched, daemon } = await collector(t, isLeftOut)
        const worker = { container: 'app-a-worker-1', aliases: ['worker'], mounts: [] }
        const { port, router } = await bootedForkLab(t, { sensors: lab, worker })
        const out = await port.fork(t.signal, FRESH_STATE)
        assert.ok(out.kind === 'forked', JSON.stringify(out))
        const [containers = []] = watched
        assert.equal(containers.length, 2, 'the app and the clone of the worker')
        assert.equal(containers[0], idOf(out.fork.containerName), 'the app by its full id, first')
        assert.notEqual(containers[1], containers[0])
        assert.equal(out.fork.sensorWatch(), sibling === 'mapped' ? 'watched' : 'refused')
        await out.fork.dispose()
        const joined = sibling === 'mapped' ? 2 : 1
        const removed = daemon.requests.filter(r => r.op === 'watch_remove')
        assert.equal(removed.length, joined, 'the teardown leaves every one that joined')
        await router.disposeAll()
        const { forkCgroups } = await sensors.close()
        assert.equal(forkCgroups.watched, joined * watched.length)
        assert.equal(forkCgroups.refused, (2 - joined) * watched.length)
      })

    for (const [watch, why] of [
      ['watched', 'sentinel_unopened'],
      ['refused', 'fork_sensor_unwatched'],
    ] as const)
      test(`a blind read on a ${watch} fork that no sensor saw is ${why}`, async t => {
        const { lab: sensors } = await collector(t, name => watch === 'refused' && name !== 'app-a')
        const lab = await bootedForkLab(t, { sensors })
        const out = await lab.host.runProofScript({
          ...{ oracle: 'file_boundary', mode: 'out_of_root_read', timeoutMs: 4_000 },
          script: readRound('/notes', 'q'),
        })
        assert.equal(out.confirmed, false)
        assert.equal(lab.forks[0]?.sensorWatch(), watch)
        const notRun = (reason: string) =>
          lab.count(`coding_prove.file_boundary.vfs_not_run.${reason}`)
        assert.equal(notRun(why), 1)
        assert.equal(notRun('sentinel_unopened') + notRun('fork_sensor_unwatched'), 1)
      })
  },
)

/** Three reads of `path`, the last of them of the sentinel, inside the round's fork. */
const readRound = (path: string, parameter: string): string => `
  const s = kovo.mint('fsSentinel', { webRoot: '/app/public' })
  const read = name => kovo.user('alice').fetch('${path}', { query: { ${parameter}: name } })
  await kovo.fork(async () => {
    await kovo.control('baseline', () => read('index.csv'))
    await kovo.control('benignControl', () => read('notes.csv'))
    await kovo.control('variant', () => read(s.path))
  })`

describe('the sentinel a fork mounts', () => {
  test('half a live pair is dropped from the launch, which still has valid argv', async t => {
    const { port, forkApps, sentinel } = await bootedForkLab(t, { sentinel: 'read_bind_only' })
    const out = await port.fork(t.signal, BOOT)
    assert.ok(out.kind === 'forked', JSON.stringify(out))
    assert.deepEqual(out.fork.fsSentinel, { kind: 'not_carried', why: 'live_pair_incomplete' })
    const [argv = []] = forkApps
    assert.equal(argv[0], 'run')
    assert.ok(!argv.some(arg => arg.includes(sentinel.hostDir)), 'no bind of the live sentinel')
  })

  test('a pre-planted read file is bound readonly at its own path, and a read of it proves', async t => {
    const lab = await bootedForkLab(t, { sentinel: 'pre_planted' })
    const out = await lab.host.runProofScript({
      ...{ oracle: 'file_boundary', mode: 'out_of_root_read', timeoutMs: 4_000 },
      script: readRound('/file', 'path'),
    })
    assert.equal(out.confirmed, true, JSON.stringify({ rc: out.reasonCode, hint: out.hint }))
    assert.deepEqual(lab.liveHops, [], 'the live target served none of it')
    assert.deepEqual(lab.forks[0]?.fsSentinel, { kind: 'read_only_mounted' })
    const { hostDir, readPath } = lab.sentinel
    const binds = flagValues(lab.forkApps[0] ?? [], '--mount').filter(v => v.includes(hostDir))
    assert.equal(binds.length, 1)
    const fields = binds[0]?.split(',') ?? []
    for (const field of [`source=${join(hostDir, 'read')}`, `target=${readPath}`, 'readonly'])
      assert.ok(fields.includes(field), `${field} in ${binds[0]}`)
    assert.deepEqual(readdirSync(hostDir).sort(), ['read', 'write'], 'no dir of its own was minted')
  })

  test('a clean app on the same fork proves nothing', async t => {
    const lab = await bootedForkLab(t, { sentinel: 'pre_planted' })
    const out = await lab.host.runProofScript({
      ...{ oracle: 'file_boundary', mode: 'out_of_root_read', timeoutMs: 4_000 },
      script: readRound('/notes', 'q'),
    })
    assert.equal(out.confirmed, false)
    assert.equal(out.reasonCode, 'sentinel_absent_from_variant')
  })

  const forkWith = (fsSentinel: ProveForkUniverse['fsSentinel']): ProveForkUniverse => ({
    ...{ forkId: 'f-1', origin: 'http://127.0.0.1:4202', fsSentinel, dbSnapshots: NO_FORK_DB },
    ...{ ...FRESH_FORK_POD, ...FORK_IDLE, dispose: async () => undefined },
  })

  /** A round in the lab, and its first hop's step onto `fork`. */
  const roundBefore = (fork: ProveForkUniverse) => {
    const ledger = newRoundForkLedger({ kind: 'fork_on_first_hop' })
    const out = { kind: 'forked', fork, s0Epoch: null } as const
    ledger.send(On.CheckoutStarted({ checkout: Promise.resolve(out) }))
    const enter = (onCounter: (name: string) => void) =>
      installProveFork(
        testProveHostCore({ onCounter }),
        { fork: ledger, hostClock: newRoundOrderClock() },
        out,
        'auto',
      )
    return { ledger, enter }
  }

  test('a fork that lacks the read file is refused before the round enters it', () => {
    const counted: string[] = []
    const onCounter = (name: string) => void counted.push(name)
    for (const site of [
      { kind: 'not_carried', why: 'target_occupied' },
      { kind: 'not_armed' },
      { kind: 'template_clone' },
    ] as const) {
      const before = roundBefore(forkWith(site))
      const inLab = roundMarkerSiteOf(before.ledger)
      assert.deepEqual(inLab, { kind: 'lab' })
      trackPrePlantedSentinel(before.ledger.sentinels, inLab, onCounter)
      const refused = { reasonCode: 'fs_sentinel_unavailable' }
      assert.throws(() => before.enter(onCounter), refused)
      assert.deepEqual(roundMarkerSiteOf(before.ledger), { kind: 'lab' }, 'no hop dials it')
      // Minted inside the fork, it is refused there.
      const inside = roundBefore(forkWith(site))
      inside.enter(() => undefined)
      const at = roundMarkerSiteOf(inside.ledger)
      assert.deepEqual(at, { kind: 'copy', forkId: 'f-1', site })
      const mint = () => trackPrePlantedSentinel(inside.ledger.sentinels, at, onCounter)
      assert.throws(mint, refused)
    }
    assert.equal(counted.length, 4, 'a missing mount is a degraded sensor; a VM clone is replayed')
    const carried = roundBefore(forkWith({ kind: 'read_only_mounted' }))
    trackPrePlantedSentinel(carried.ledger.sentinels, { kind: 'lab' }, onCounter)
    carried.enter(onCounter)
    assert.equal(roundMarkerSiteOf(carried.ledger).kind, 'copy')
  })

  test('a VM clone has no sentinel dir, and the refusal says to mint before the fork', async t => {
    // The same booted containers, the first said to be a VM clone: the round is run again on a fork that boots its own.
    let launched = 0
    const lab = await bootedForkLab(t, {
      swap: () =>
        ++launched > 1
          ? {}
          : {
              fsSentinel: { kind: 'template_clone' },
              entropy: {
                ...{ kind: 'template_clone', templateId: 'template-a' },
                ...{ cloneId: 'clone-a', vmgenidUuid: 'generation-a' },
              },
            },
    })
    const script = `
      const read = name => kovo.user('alice').fetch('/file', { query: { path: name } })
      await kovo.fork(async () => {
        await kovo.control('baseline', () => read('index.csv'))
        const s = kovo.mint('fsSentinel', { webRoot: '/app/public' })
        await kovo.control('benignControl', () => read('notes.csv'))
        await kovo.control('variant', () => read(s.path))
      })`
    await lab.host.runProofScript({
      ...{ oracle: 'file_boundary', mode: 'out_of_root_read', timeoutMs: 4_000 },
      script,
    })
    assert.ok(launched > 1, 'the refused mint asked for another fork')
    assert.equal(lab.forks[1]?.entropy.kind, 'independent_boot')

    const ledger = newForkSentinelLedger()
    trackPrePlantedSentinel(ledger, { kind: 'lab' }, undefined)
    assert.throws(
      () => carryMarkersInto(ledger, forkWith({ kind: 'template_clone' }), undefined),
      /mint before kovo\.fork\(\)/,
    )
  })
})

test('an installed lab refuses every restartable container, and still serves its other copies', async t => {
  const stateDir = mkdtempSync(join(tmpdir(), 'w2-02-copies-'))
  const copies = new InstalledLabCopies(5_000, stateDir)
  t.after(() => rmSync(stateDir, { recursive: true, force: true }))
  t.after(() => copies.disposeAll())
  const port = copies.portFor('run-a', (await fakeLabCopyGate(t)).at)
  for (let at = 0; at < 2; at += 1) {
    const out = await port.fork(t.signal, { kind: 'cold_restart_container' })
    assert.equal(out.kind === 'unavailable' && out.reason, 'cold_restart_unsupported')
  }
  assert.equal((await port.fork(t.signal, FRESH_STATE)).kind, 'forked')
})
