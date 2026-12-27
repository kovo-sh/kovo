/**
 * Heavy lab apps (a ~4.5 GiB fork that boots in 35 s), three host accounting rules (< 5s, $0, virtual clocks):
 *   1. idle standby forks are bounded by the host's available memory, never by one container's cgroup ceiling;
 *   2. the host's own DB-snapshot and log reads pause the round clock, and an expired round says where its time went;
 *   3. a run whose fork checkouts wait on slow boots gives its in-flight rounds that long to settle, inside its duration.
 */
import assert from 'node:assert/strict'
import { subscribe, unsubscribe } from 'node:diagnostics_channel'
import { describe, it, type TestContext } from 'node:test'
import {
  runDeadlineReserveMs,
  runSettleGraceMs,
} from '../src/server/core/budgets/run-safety-budgets-deadline.ts'
import { NO_AUTO_SETTLE } from '../src/server/core/ports/explore-auto-settle.ts'
import type { KovoScanRuntime } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { ForkBootMeter } from '../src/server/engine/coding-swarm/fork-boot-meter.ts'
import { RunStopGate } from '../src/server/engine/coding-swarm/run-stop-gate.ts'
import { ORIGIN_QUIESCE_HOLD_MAX_MS } from '../src/server/run-safety-budgets.ts'
import {
  LabForkRssLedger,
  type LabForkStandbySized,
} from '../src/server/runtime/lab/lab-fork-memory.ts'
import { timedRoundDbRead } from '../src/server/verify/coding-prove/prove-db-bracket-scope.ts'
import type { ProveForkUniversePort } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import {
  ProveRoundClock,
  type RoundClockBreakdown,
} from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  attestedPersonas,
  proveHostTestPorts,
  testProveHostCore,
} from './helpers/prove-host-test-ports.ts'
import { OWN_BOOT } from './helpers/fork-db-ports.ts'
import { virtualHostRuntime } from './helpers/virtual-host-runtime.ts'

const GIB = 1024 ** 3
const BOOT_MS = 35_000
const NO_SERVERS = { kind: 'none' } as const

/** Every `lab.fork.standby_sized` record published while the test runs. */
function sizings(t: TestContext): LabForkStandbySized[] {
  const seen: LabForkStandbySized[] = []
  const onSized = (record: unknown): void => void seen.push(record as LabForkStandbySized)
  subscribe('lab.fork.standby_sized', onSized)
  t.after(() => void unsubscribe('lab.fork.standby_sized', onSized))
  return seen
}

describe('1. standby depth of a heavy fork set', () => {
  const heavy = async (): Promise<LabForkRssLedger> => {
    const ledger = new LabForkRssLedger(() => {})
    await ledger.sample('run-a', 'independent_boot', async () => ({
      kind: 'measured',
      bytes: 4.5 * GIB,
    }))
    return ledger
  }
  const busy = {
    ...{ armed: true, waiting: 0, activeNonIdle: 2, arrivalsInFastestBootWindow: 1 },
    ...{ stocked: 0, launching: 0, hostCpus: 8, forkCpus: 1 },
  }

  it('keeps more than one standby when the host has the memory, and reports what it was sized from', async t => {
    const seen = sizings(t)
    const ledger = await heavy()
    const load = { ...busy, hostAvailableBytes: 48 * GIB }
    assert.equal(ledger.sizing('run-a', 'independent_boot', '8g', NO_SERVERS, load).depth, 3)
    assert.equal(ledger.sizing('run-a', 'independent_boot', '8g', NO_SERVERS, load).depth, 3)
    assert.equal(seen.length, 1, 'an unchanged sizing is reported once')
    const { runId, forkMemory, forkMemoryBytes, depth, wanted, poolBytes } = seen[0]!
    assert.deepEqual(
      { runId, forkMemory, forkMemoryBytes, depth, wanted, poolBytes },
      {
        ...{ runId: 'run-a', forkMemory: 'measured', forkMemoryBytes: 4.5 * GIB },
        ...{ depth: 3, wanted: 3, poolBytes: 24 * GIB },
      },
    )
  })

  it('a tight host bounds the depth down to the one default standby, never below', async t => {
    const warned: string[] = []
    t.mock.method(console, 'warn', (line: string) => void warned.push(line))
    const ledger = await heavy()
    const depthAt = (hostGib: number, stocked = 0): number =>
      ledger.sizing('run-a', 'independent_boot', '8g', NO_SERVERS, {
        ...{ ...busy, stocked },
        hostAvailableBytes: hostGib * GIB,
      }).depth
    assert.equal(depthAt(20), 2)
    assert.equal(depthAt(6), 1)
    assert.equal(depthAt(0), 1)
    assert.ok(warned.length > 0 && warned.every(line => line.includes('"poolBytes"')))
    // Standbys that booted left the available memory: they do not shrink the depth they were launched for.
    assert.equal(depthAt(20 - 2 * 4.5, 2), 3)
  })
})

describe('2. the round clock and host instrumentation', () => {
  it('a DB-snapshot span never spends the script budget, up to its own ceiling', async () => {
    const runtime = virtualHostRuntime()
    const clock = new ProveRoundClock(runtime)
    let expired = 0
    clock.arm(30_000, () => void expired++)
    for (const readMs of [13_000, 13_000, 13_000]) {
      const release = clock.holdForDbSnapshot()
      await runtime.advance(readMs)
      assert.deepEqual(release(), { creditedMs: readMs, uncreditedMs: 0 })
    }
    assert.equal(clock.drainTimeoutMs(), 30_000)
    const hung = clock.holdForDbSnapshot()
    await runtime.advance(ORIGIN_QUIESCE_HOLD_MAX_MS - 39_000 + 30_000 - 1)
    assert.equal(expired, 0)
    await runtime.advance(1)
    assert.equal(expired, 1, 'a hung read ends the round at budget + ceiling')
    hung()
  })

  it('a DB bracket read pauses the clock of its round', async () => {
    const runtime = virtualHostRuntime()
    const counters: Record<string, number> = {}
    const core = testProveHostCore({
      runtime,
      onCounter: (name, delta = 1) => void (counters[name] = (counters[name] ?? 0) + delta),
    })
    const clock = new ProveRoundClock(runtime)
    clock.arm(10_000, () => assert.fail('must not expire'))
    const state = { clock, hostClock: { tick: 0, clockAt: [], nsAt: [] } } as unknown as RoundState
    const signal = new AbortController().signal
    const read = timedRoundDbRead(core, state, 'round_tick', () => runtime.sleep(13_000, signal))
    await runtime.advance(13_000)
    assert.deepEqual((await read)?.span, { startOrder: 1, endOrder: 2 })
    assert.equal(clock.drainTimeoutMs(), 10_000)
    assert.equal(counters['coding_prove.db_snapshot_wait_credited_ms'], 13_000)
    clock.end()
  })

  it('an expired phase reports each wait kind beside the script time', async () => {
    const runtime = virtualHostRuntime()
    const clock = new ProveRoundClock(runtime)
    let spent: RoundClockBreakdown | null = null
    clock.arm(1_000, (_cause, breakdown) => (spent = breakdown))
    for (const [hold, ms] of [
      ['holdForForkWait', 35_000],
      ['holdForHttpWait', 4_000],
      ['holdForDbSnapshot', 9_000],
    ] as const) {
      const release = clock[hold]()
      await runtime.advance(ms)
      release()
    }
    await runtime.advance(1_000)
    assert.deepEqual(spent, {
      ...{ forkWaitMs: 35_000, queueWaitMs: 0, httpWaitMs: 4_000, dbSnapshotMs: 9_000 },
      ...{ scriptMs: 1_000, uncreditedWaitMs: 0 },
    })
  })

  it('a live explore round outlasts slow log reads, and a hung one counts its breakdown', async () => {
    const counters: Record<string, number> = {}
    const READ_MS = 300
    const host = createCodingProveHost({
      ...proveHostTestPorts(),
      runId: 'p48-logs',
      targetOrigin: 'http://127.0.0.1:9',
      personas: attestedPersonas([]),
      send: async () => assert.fail('no request is sent'),
      onCounter: (name, delta = 1) => void (counters[name] = (counters[name] ?? 0) + delta),
      targetLogs: {
        kind: 'bound',
        reader: {
          dispose: async () => {},
          read: async query => {
            await new Promise(resolve => setTimeout(resolve, READ_MS))
            const { source = 'server' } = query
            return { available: true, source, lines: [], cursor: 'c', truncated: false }
          },
        },
      },
    })
    const reads = `await kovo.targetLogs(); await kovo.targetLogs()`
    const ok = await host.runExploreScript({ script: `${reads}; return 1`, timeoutMs: 400 })
    assert.equal(ok.ok, true, JSON.stringify(ok.error))
    assert.ok((counters['coding_prove.db_snapshot_wait_credited_ms'] ?? 0) >= 2 * READ_MS - 20)
    const hung = `${reads}; await new Promise(() => {})`
    const out = await host.runExploreScript({ script: hung, timeoutMs: 400 })
    assert.equal(out.error?.reasonCode, 'sandbox_timeout')
    const spent = (kind: string): number =>
      counters[`coding_prove.round_clock_expired.${kind}_ms`] ?? 0
    assert.ok(spent('db_snapshot') >= 2 * READ_MS - 20, JSON.stringify(counters))
    assert.ok(spent('script') >= 380, JSON.stringify(counters))
    assert.equal(spent('http_wait'), 0)
  })
})

const T0 = 1_700_000_000_000
const RUN_MS = 1_800_000

/** A gate over a run whose forks boot in `bootMs`; each explore round checks one fork out, then runs until released. */
function gated(bootMs: number) {
  const clock = virtualHostRuntime(T0)
  const signal = new AbortController().signal
  const boots = new ForkBootMeter(clock, () => {})
  const universe = boots.metered({
    kind: 'bound',
    port: {
      forkability: () => assert.fail('no attestation is read'),
      fork: async () => {
        await clock.sleep(bootMs, signal)
        return { kind: 'forked', fork: { entropy: OWN_BOOT } }
      },
    },
  } as unknown as ProveForkUniversePort)
  assert.ok(universe.kind === 'bound')
  const { port } = universe
  const rounds: PromiseWithResolvers<void>[] = []
  const rt = {
    hostRuntime: clock,
    telemetry: { recordCounter: () => undefined, spendUsd: () => 0, elapsedSec: () => 0 },
    kernel: {
      observedForkBootMs: () => boots.latestMs(),
      runExploreScript: async () => {
        await port.fork(signal, 'explore', { kind: 'fresh_state' })
        const round = Promise.withResolvers<void>()
        rounds.push(round)
        await round.promise
        return { ok: true, autoSettle: NO_AUTO_SETTLE }
      },
    },
  } as unknown as KovoScanRuntime
  const gate = new RunStopGate(rt, {
    target: 'http://127.0.0.1:9',
    budgetUsd: 1,
    deadlineMs: T0 + RUN_MS,
    signal: undefined,
  })
  const explore = () => gate.observe(rt).kernel.runExploreScript({ script: 's' })
  return { clock, gate, explore, release: (at: number) => rounds[at]!.resolve() }
}

describe('3. boot-aware settle grace', () => {
  it('grows with the measured boot, inside the run duration, and leaves the drain half alone', () => {
    for (const totalMs of [0, 1_000, 90_000, 300_000, RUN_MS]) {
      const drainMs = runDeadlineReserveMs(totalMs) - runSettleGraceMs(totalMs)
      let previous = runSettleGraceMs(totalMs)
      for (const bootMs of [0, 5_000, BOOT_MS, 120_000, 10 * RUN_MS]) {
        const graceMs = runSettleGraceMs(totalMs, bootMs)
        const reserveMs = runDeadlineReserveMs(totalMs, bootMs)
        assert.ok(graceMs >= previous && graceMs <= totalMs * 0.1)
        assert.equal(reserveMs - graceMs, drainMs)
        assert.ok(reserveMs <= totalMs)
        previous = graceMs
      }
    }
    assert.equal(runSettleGraceMs(RUN_MS), 7_500)
    assert.equal(runSettleGraceMs(RUN_MS, BOOT_MS), BOOT_MS)
    assert.equal(runSettleGraceMs(RUN_MS, Number.NaN), 7_500)
  })

  it('a slow-booting run closes admission one boot before the settle ends, at the instant it always ended', async () => {
    const h = gated(BOOT_MS)
    const first = h.explore()
    await h.clock.advance(BOOT_MS)
    h.release(0)
    await first
    const settleEndMs = RUN_MS + runSettleGraceMs(RUN_MS)
    const deadlineMs = settleEndMs - BOOT_MS
    // Admitted at the last moment: the round boots its fork and still has the whole grace to land.
    await h.clock.advance(deadlineMs - BOOT_MS - 1)
    void h.explore()
    assert.equal(h.gate.open(), true)
    await h.clock.advance(1)
    assert.equal(h.gate.first, 'deadline')
    await assert.rejects(h.explore(), /no new round may start/)
    await h.clock.advance(BOOT_MS - 1)
    assert.equal(h.gate.signal.aborted, false, 'the in-flight round outlives its own boot')
    await h.clock.advance(1)
    assert.equal(h.gate.signal.aborted, true)
    assert.equal(h.clock.wallNow(), T0 + settleEndMs)
  })

  it('warm checkouts keep the fixed deadline and grace', async () => {
    const h = gated(0)
    const first = h.explore()
    await h.clock.advance(0)
    h.release(0)
    await first
    void h.explore()
    await h.clock.advance(RUN_MS - 1)
    assert.equal(h.gate.first, null)
    await h.clock.advance(1)
    assert.equal(h.gate.first, 'deadline')
    await h.clock.advance(runSettleGraceMs(RUN_MS) - 1)
    assert.equal(h.gate.signal.aborted, false)
    await h.clock.advance(1)
    assert.equal(h.gate.signal.aborted, true)
  })
})
