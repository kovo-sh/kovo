/**
 * The seeds of the recall contract cells, split over `recall-contracts-<lane>-shard-<k>.test.ts` files so each file and
 * each test fits the fast gate's budgets on a loaded host. Group `g` of `G` owns the seeds that are `g` modulo `G`, and
 * file `k` of `N` the groups that are `k` modulo `N`. {@link assertLaneCovered} pins that the shard files present are
 * exactly 0..N-1: to add one, copy a shard file to the next index and raise the count.
 *
 * A file is two processes: its own and one more ({@link startCells}). Starting one costs as much as a dozen of its
 * cells, so a file holds as many groups as its budget lets it, and both processes scan at the same time.
 */
import assert from 'node:assert/strict'
import { readdirSync } from 'node:fs'
import { basename } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  type CellId,
  type CellOutcome,
  type Lane,
  LANES,
  runCell,
  SWARM,
} from './recall-contracts.ts'
import { type CellRun, startCells, verdictOf } from './recall-contracts-cli.ts'
import { assertSameSchedule } from './schedule.ts'
import { SEAM_CELLS } from './recall-contracts-seams.ts'

const SEEDS: Readonly<Record<Lane, number>> = { virtual: 64, loopback: 8 }
const GROUPS: Readonly<Record<Lane, number>> = { virtual: 32, loopback: 4 }
const SHARDS: Readonly<Record<Lane, number>> = { virtual: 16, loopback: 2 }
const BUILDS = ['vulnerable', 'hardened'] as const

const SHARD_FILE = /^recall-contracts-(virtual|loopback)-shard-(0|[1-9][0-9]*)\.test\.ts$/

/** `0..count-1`. */
const indexes = (count: number): readonly number[] => Array.from({ length: count }, (_, i) => i)

/** The seeds group `group` of `lane` owns, ascending from 1. */
const seedsOf = (lane: Lane, group: number): readonly number[] =>
  indexes(SEEDS[lane])
    .map(i => i + 1)
    .filter(s => s % GROUPS[lane] === group)

/** Whole simulated scans: every seed is another schedule of them. */
const SCANS = LANES.virtual.filter(scenario => !SEAM_CELLS.has(scenario))

/** The shard files of `lane` are exactly 0..N-1, and each scan is some group's repeated one. */
export function assertLaneCovered(lane: Lane): void {
  const present = readdirSync(import.meta.dirname).flatMap(file => {
    const m = SHARD_FILE.exec(file)
    return m?.[1] === lane ? [Number(m[2])] : []
  })
  assert.deepEqual(
    present.sort((a, b) => a - b),
    indexes(SHARDS[lane]),
  )
  const owned = present.flatMap(shard => groupsOf(lane, shard)).flatMap(g => seedsOf(lane, g))
  assert.deepEqual(
    owned.sort((a, b) => a - b),
    indexes(SEEDS[lane]).map(i => i + 1),
    'every seed has one owner',
  )
  if (lane === 'virtual') assert.ok(GROUPS.virtual >= SCANS.length, 'every scan is repeated')
}

const groupsOf = (lane: Lane, shard: number): readonly number[] =>
  indexes(GROUPS[lane]).filter(g => g % SHARDS[lane] === shard)

function shardOf(lane: Lane, shardFileUrl: string): number {
  const file = basename(fileURLToPath(shardFileUrl))
  const m = SHARD_FILE.exec(file)
  assert.equal(m?.[1], lane, file)
  const shard = Number(m?.[2])
  assert.ok(shard < SHARDS[lane], `${file}: one of ${SHARDS[lane]} shards`)
  return shard
}

/** One place that can run a cell: this process, or the second one of the file. */
type RunCell = (at: CellId) => Promise<CellOutcome>

/** The seeds of one group, and the scan it repeats (another one per group). */
interface Group {
  readonly seeds: readonly number[]
  readonly repeated: string
}

const virtualGroup = (group: number): Group => ({
  seeds: seedsOf('virtual', group),
  repeated: SCANS[group % SCANS.length]!,
})

/** The repeated scan runs on both builds, the others on the hardened one. */
const buildsOf = ({ repeated }: Group, scenario: string) =>
  BUILDS.filter(b => b === 'hardened' || scenario === repeated)

/**
 * Per group, every scan on the hardened build under each own seed, and one scan on the vulnerable build too; that scan's
 * cells are then byte-identical in another process. This process scans the first half of the groups and repeats for the
 * other half, the second process the reverse. One cell at a time in each: a cell owns the process's `Date.now` and
 * `Math.random`.
 */
export function defineVirtualShard(shardFileUrl: string): void {
  const groups = groupsOf('virtual', shardOf('virtual', shardFileUrl)).map(virtualGroup)
  const half = Math.ceil(groups.length / 2)
  const [scannedHere, scannedThere] = [groups.slice(0, half), groups.slice(half)]
  const plan = { lane: 'virtual', fault: null } as const
  const runs = scannedHere.flatMap(({ seeds, repeated }, i): CellRun[] => {
    const own = scannedThere[i]
    return [
      { ...plan, scenario: repeated, twins: BUILDS, seeds },
      ...(own === undefined ? [] : SCANS).map(scenario => ({
        ...{ ...plan, scenario, twins: buildsOf(own!, scenario), seeds: own!.seeds },
      })),
    ]
  })
  const other = startCells(runs)
  const inTheOther: RunCell = at => other.cell(at)
  const inThisProcess: RunCell = at => runCell('virtual', at)
  const last = groups.at(-1)
  const settle = async (group: Group): Promise<void> => {
    if (group === last) await other.ended()
  }
  for (const group of scannedHere) defineGroup(group, inThisProcess, inTheOther, settle)
  for (const group of scannedThere) defineGroup(group, inTheOther, inThisProcess, settle)
}

function defineGroup(
  group: Group,
  scan: RunCell,
  repeat: RunCell,
  settle: (group: Group) => Promise<void>,
): void {
  const { seeds, repeated } = group
  describe(`recall contracts, virtual clock, seeds ${seeds}`, () => {
    const own: CellOutcome[] = []
    for (const scenario of SCANS)
      for (const twin of buildsOf(group, scenario))
        test(`${scenario}, ${twin} build`, async t => {
          const schedules = new Set<string>()
          for (const seed of seeds)
            await t.test(`seed ${seed}`, async () => {
              const cell = await scan({ scenario, twin, seed })
              assert.equal(cell.failure, null)
              assert.ok(cell.schedule !== null)
              if (scenario === SWARM) assert.ok(cell.checkouts > 0, 'the pool served the scan')
              schedules.add(JSON.stringify(cell.schedule))
              if (scenario === repeated) own.push(cell)
            })
          assert.equal(schedules.size, seeds.length, 'every seed is another schedule')
        })
    test(`${repeated}: byte-identical in another process`, async () => {
      const again: CellOutcome[] = []
      for (const seed of seeds)
        for (const twin of BUILDS) again.push(await repeat({ scenario: repeated, twin, seed }))
      const at = (c: CellOutcome): string => `${c.twin} ${c.seed}`
      const byCell = (cells: readonly CellOutcome[]) =>
        cells.toSorted((a, b) => at(a).localeCompare(at(b)))
      const [first, second] = [byCell(own), byCell(again)]
      assert.equal(first.length, BUILDS.length * seeds.length)
      assert.deepEqual(second.map(at), first.map(at))
      for (const [i, cell] of first.entries()) {
        assert.ok(cell.schedule !== null && second[i]!.schedule !== null)
        assertSameSchedule(`${repeated}, ${at(cell)}`, cell.schedule, second[i]!.schedule)
      }
      assert.deepEqual(second, first)
      await settle(group)
    })
  })
}

/**
 * Both builds of one scenario per own seed over real sockets, with the virtual lane's rows and trips. The socket cells
 * run in the second process, which ends only once no socket, server or child is left open.
 */
export function defineLoopbackShard(shardFileUrl: string): void {
  const groups = groupsOf('loopback', shardOf('loopback', shardFileUrl)).map(g =>
    seedsOf('loopback', g),
  )
  const scenarioOf = (seed: number): string => LANES.loopback[seed % LANES.loopback.length]!
  const sockets = startCells(
    groups.flat().map(seed => ({
      ...{ lane: 'loopback', scenario: scenarioOf(seed), twins: BUILDS, seeds: [seed] },
      fault: null,
    })),
  )
  for (const seeds of groups)
    describe(`recall contracts, real sockets, seeds ${seeds}`, () => {
      for (const seed of seeds) {
        const scenario = scenarioOf(seed)
        test(`${scenario}, seed ${seed}: the virtual lane's rows and trips`, async () => {
          for (const twin of BUILDS) {
            const at = { scenario, twin, seed }
            // The sockets' process scans on its own meanwhile.
            const virtual = await runCell('virtual', at)
            const cell = await sockets.cell(at)
            assert.equal(cell.failure, null)
            assert.ok(cell.sseStreams > 0, 'the model answered over the socket')
            assert.equal(virtual.failure, null)
            assert.deepEqual(verdictOf(cell), verdictOf(virtual))
          }
          if (seed === groups.at(-1)?.at(-1)) await sockets.ended()
        })
      }
    })
}
