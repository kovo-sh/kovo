/**
 * Live-headroom fast-test slot clamp (scripts/lib/dynamic-test-slots.mts) and the lane priority it rides beside
 * (scripts/lib/gate-priority-lane.sh): a busy node never gets more test children than it has free cores, and the
 * landing lane outranks advisory without ever asking for a privileged (negative) nice.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, rmSync, symlinkSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  type CpuProbe,
  CPU_SAMPLE_MS,
  createLiveSlotGovernor,
  gateShardReservedCores,
  type LiveSlotReading,
  MIN_DYNAMIC_TEST_SLOTS,
  planDynamicTestSlots,
} from '../scripts/lib/dynamic-test-slots.mts'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const CLI = join(ROOT, 'scripts/lib/dynamic-test-slots.mts')
const LANE_HELPER = join(ROOT, 'scripts/lib/gate-priority-lane.sh')

test('quiet 32-core node (2 busy cores) gets the full requested slots', () => {
  assert.equal(planDynamicTestSlots({ requested: 15, cores: 32, busyCores: 2 }).slots, 15)
  assert.equal(planDynamicTestSlots({ requested: 22, cores: 32, busyCores: 2 }).slots, 22)
  assert.deepEqual(planDynamicTestSlots({ requested: 15, cores: 32, busyCores: 2 }), {
    slots: 15,
    requested: 15,
    cores: 32,
    busyCores: 2,
    freeCores: 30,
  })
})

test('busy 32-core node (26 busy cores) scales down to free headroom, never below 2 nor above requested', () => {
  assert.equal(planDynamicTestSlots({ requested: 15, cores: 32, busyCores: 26 }).slots, 6)
  assert.equal(
    planDynamicTestSlots({ requested: 15, cores: 32, busyCores: 26.9 }).slots,
    5,
    'floor of free cores',
  )
  assert.equal(
    planDynamicTestSlots({ requested: 15, cores: 32, busyCores: 31.5 }).slots,
    MIN_DYNAMIC_TEST_SLOTS,
  )
  assert.equal(
    planDynamicTestSlots({ requested: 15, cores: 32, busyCores: 80 }).slots,
    2,
    'saturated: floor 2',
  )
  assert.equal(planDynamicTestSlots({ requested: 15, cores: 32, busyCores: 80 }).freeCores, 0)
  assert.equal(
    planDynamicTestSlots({ requested: 1, cores: 32, busyCores: 80 }).slots,
    1,
    'never above requested',
  )
  assert.equal(planDynamicTestSlots({ requested: 4, cores: 32, busyCores: 26 }).slots, 4)
  for (let busyCores = 0; busyCores <= 64; busyCores += 0.5)
    for (const requested of [1, 2, 3, 6, 15, 24]) {
      const { slots } = planDynamicTestSlots({ requested, cores: 32, busyCores })
      assert.ok(
        slots <= requested && slots >= Math.min(requested, 2),
        `${requested}@${busyCores} -> ${slots}`,
      )
    }
})

test('invalid inputs throw instead of guessing', () => {
  assert.throws(() => planDynamicTestSlots({ requested: 0, cores: 32, busyCores: 1 }), RangeError)
  assert.throws(() => planDynamicTestSlots({ requested: 4, cores: 0, busyCores: 1 }), RangeError)
  assert.throws(
    () => planDynamicTestSlots({ requested: 4, cores: 8, busyCores: Number.NaN }),
    RangeError,
  )
  assert.throws(() => planDynamicTestSlots({ requested: 4, cores: 8, busyCores: -1 }), RangeError)
})

/**
 * This suite itself runs inside merge gates: worker-gate.sh exports KOVO_MERGE_GATE=1 and shard children carry
 * KOVO_GATE_SHARD_CHILD, and run-fast-tests spreads process.env into every suite. Strip BOTH gate markers so a
 * "plain host" CLI spawn never inherits the gate's placement reservation.
 */
function plainHostEnv(base: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  const { KOVO_GATE_SHARD_CHILD: _shard, KOVO_MERGE_GATE: _gate, ...env } = base
  return env
}

test('CLI (real process) prints this host plan; bad arguments exit 64', () => {
  // Simulate running inside a solo merge gate / shard child: the inherited markers must not leak a reservation.
  const env = plainHostEnv({ ...process.env, KOVO_MERGE_GATE: '1', KOVO_GATE_SHARD_CHILD: '1' })
  const r = spawnSync(process.execPath, [CLI, '--requested', '15'], {
    encoding: 'utf8',
    env,
    timeout: 30_000,
  })
  assert.equal(r.status, 0, r.stderr)
  const plan = JSON.parse(r.stdout) as LiveSlotReading
  assert.deepEqual(Object.keys(plan), [
    'slots',
    'requested',
    'cores',
    'busyCores',
    'freeCores',
    'reservedCores',
    'source',
  ])
  assert.equal(plan.source, existsSync('/proc/stat') ? 'proc-stat' : 'load1-no-procfs')
  assert.ok(plan.slots >= 2 && plan.slots <= 15, JSON.stringify(plan))
  assert.deepEqual(plan, {
    ...planDynamicTestSlots({ requested: 15, cores: plan.cores, busyCores: plan.busyCores }),
    reservedCores: 0,
    source: plan.source,
  })
  for (const bad of [
    [],
    ['--requested'],
    ['--requested', '0'],
    ['--requested', 'x'],
    ['--jobs', '4'],
  ]) {
    const b = spawnSync(process.execPath, [CLI, ...bad], { encoding: 'utf8', timeout: 30_000 })
    assert.equal(b.status, 64, `${bad.join(' ')}: ${b.stderr}`)
    assert.match(b.stderr, /Usage: node scripts\/lib\/dynamic-test-slots\.mts --requested <N>/)
  }
})

test('CLI run through a symlinked scripts/ entry still prints its plan (ESM realpath main guard)', () => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-dts-'))
  try {
    symlinkSync(join(ROOT, 'scripts'), join(dir, 'scripts'))
    const r = spawnSync(
      process.execPath,
      [join(dir, 'scripts/lib/dynamic-test-slots.mts'), '--requested', '3'],
      {
        encoding: 'utf8',
        timeout: 30_000,
      },
    )
    assert.equal(r.status, 0, r.stderr)
    assert.equal((JSON.parse(r.stdout) as { requested: number }).requested, 3)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

/** Nice (field 19) of the command the lane helper exec'd: `cat /proc/self/stat` is that very process. */
function laneNice(lane: string, prefix: readonly string[] = []) {
  const env = { ...process.env }
  delete env.KOVO_GATE_PRIORITY_LANE
  const argv = [...prefix, 'bash', LANE_HELPER, lane, 'cat', '/proc/self/stat']
  const r = spawnSync(argv[0], argv.slice(1), { encoding: 'utf8', timeout: 30_000, env })
  assert.equal(r.status, 0, `${lane}: ${r.stderr}`)
  const nice = Number(r.stdout.slice(r.stdout.lastIndexOf(') ') + 2).split(' ')[16])
  return { nice, line: r.stderr.trim() }
}

/** The nice level the lane asked for: applied (`nice=N`) or refused (`nice=M(renice to N refused)`). */
function laneTarget(line: string): number {
  const m = /nice=(?:(\d+) |\d+\(renice to (\d+) refused\))/.exec(line)
  assert.ok(m, line)
  return Number(m[1] ?? m[2])
}

test(
  'landing outranks advisory; no lane asks for negative nice, and a refused lowering never fails (no EPERM exit)',
  { skip: !existsSync('/proc/self/stat') },
  () => {
    const landing = laneNice('landing')
    const speculative = laneNice('speculative')
    const advisory = laneNice('advisory')
    assert.deepEqual(
      [landing, speculative, advisory].map(l => laneTarget(l.line)),
      [0, 5, 10],
    )
    assert.ok(
      advisory.nice >= speculative.nice && speculative.nice >= landing.nice,
      JSON.stringify([landing, advisory]),
    )
    assert.ok(
      advisory.nice > landing.nice || landing.nice >= 10,
      'advisory runs strictly below landing',
    )
    assert.match(
      advisory.line,
      /^GATE_PRIORITY lane=advisory nice=.+ ionice=(idle|unchanged\(ionice)/,
    )
    for (const l of [landing, speculative, advisory])
      assert.ok(l.nice >= 0, `nice ${l.nice} is never negative`)
    // A landing tree under an already-niced parent: lowering to 0 needs CAP_SYS_NICE, so a non-root run is
    // refused and NAMED on the GATE_PRIORITY line, while the command still runs (exit 0 asserted in laneNice).
    const underNiced = laneNice('landing', ['nice', '-n', '5'])
    if (underNiced.nice !== 0) assert.match(underNiced.line, /nice=\d+\(renice to 0 refused\)/)
    assert.equal(laneTarget(underNiced.line), 0)
    const unknown = spawnSync('bash', [LANE_HELPER, 'urgent', 'true'], {
      encoding: 'utf8',
      timeout: 30_000,
    })
    assert.equal(unknown.status, 2, 'an unknown lane fails closed')
  },
)

/** A 32-core host at ~30 busy cores of non-gate load (no procfs flakiness: deterministic deltas). */
function saturatedHost(reserved: number): CpuProbe {
  let at = 0
  let times = { busy: 0, total: 0 }
  return {
    cores: () => 32,
    cpuTimes: () => {
      at += CPU_SAMPLE_MS
      times = { busy: times.busy + 3000, total: times.total + 3200 }
      return times
    },
    load1: () => 30,
    now: () => at,
    reservedCores: () => reserved,
  }
}

test('solo and sharded merge gates keep the reserved floor under load; non-gate runs still scale down', () => {
  const solo = gateShardReservedCores({ KOVO_MERGE_GATE: '1' })
  const shard = gateShardReservedCores({ KOVO_GATE_SHARD_CHILD: '1' })
  assert.ok(solo > MIN_DYNAMIC_TEST_SLOTS, `solo merge gate reserves above the floor (${solo})`)
  assert.equal(shard, solo)
  assert.equal(gateShardReservedCores({ KOVO_MERGE_GATE: '1', KOVO_GATE_SHARD_CHILD: '1' }), solo)
  assert.equal(gateShardReservedCores({}), 0, 'pre-enqueue / advisory / non-gate: no reservation')
  assert.throws(() => gateShardReservedCores({ KOVO_MERGE_GATE: 'yes' }), /illegal KOVO_MERGE_GATE/)
  for (const [reserved, want] of [
    [solo, Math.min(16, solo)],
    [shard, Math.min(16, shard)],
    [0, MIN_DYNAMIC_TEST_SLOTS],
  ] as const) {
    const gov = createLiveSlotGovernor(16, saturatedHost(reserved))
    for (let i = 0; i < 3; i++) assert.equal(gov(0).slots, want)
  }
})

test('real CLI: a solo merge gate env reaches the printed reservation; a plain env does not', () => {
  const run = (extra: Record<string, string>) => {
    const env = { ...plainHostEnv(process.env), ...extra }
    const r = spawnSync(
      process.execPath,
      [join(ROOT, 'scripts/lib/dynamic-test-slots.mts'), '--requested', '64'],
      {
        env,
        encoding: 'utf8',
        timeout: 30_000,
      },
    )
    assert.equal(r.status, 0, r.stderr)
    return JSON.parse(r.stdout) as { reservedCores: number; cores: number }
  }
  const gate = run({ KOVO_MERGE_GATE: '1' })
  assert.ok(gate.reservedCores > 0 && gate.reservedCores <= gate.cores, JSON.stringify(gate))
  assert.equal(run({}).reservedCores, 0)
})
