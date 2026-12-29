/**
 * The seeds of the recall contract cells, split over `recall-contracts-<lane>-shard-<k>.test.ts` files so each file and
 * each test fits the fast gate's budgets on a loaded host. Shard `k` of `N` owns the seeds that are `k` modulo `N`.
 * {@link assertLaneCovered} pins that the shard files present are exactly 0..N-1: to add one, copy a shard file to the
 * next index and raise the count.
 */
import assert from 'node:assert/strict'
import { readdirSync } from 'node:fs'
import { basename } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { type CellOutcome, type Lane, LANES, runCell, SWARM } from './recall-contracts.ts'
import { runCells, verdictOf } from './recall-contracts-cli.ts'
import { assertSameSchedule } from './schedule.ts'
import { SEAM_CELLS } from './recall-contracts-seams.ts'

const SEEDS: Readonly<Record<Lane, number>> = { virtual: 64, loopback: 8 }
const SHARDS: Readonly<Record<Lane, number>> = { virtual: 32, loopback: 4 }
const BUILDS = ['vulnerable', 'hardened'] as const

const SHARD_FILE = /^recall-contracts-(virtual|loopback)-shard-(0|[1-9][0-9]*)\.test\.ts$/

/** The seeds shard `k` of `lane` owns, ascending from 1. */
const seedsOf = (lane: Lane, shard: number): readonly number[] =>
  Array.from({ length: SEEDS[lane] }, (_, i) => i + 1).filter(s => s % SHARDS[lane] === shard)

/** Whole simulated scans: every seed is another schedule of them. */
const SCANS = LANES.virtual.filter(scenario => !SEAM_CELLS.has(scenario))

/** The shard files of `lane` are exactly 0..N-1, and each scan is some shard's repeated one. */
export function assertLaneCovered(lane: Lane): void {
  const present = readdirSync(import.meta.dirname).flatMap(file => {
    const m = SHARD_FILE.exec(file)
    return m?.[1] === lane ? [Number(m[2])] : []
  })
  assert.deepEqual(
    present.sort((a, b) => a - b),
    Array.from({ length: SHARDS[lane] }, (_, k) => k),
  )
  if (lane === 'virtual') assert.ok(SHARDS.virtual >= SCANS.length, 'every scan is repeated')
}

function shardOf(lane: Lane, shardFileUrl: string): number {
  const file = basename(fileURLToPath(shardFileUrl))
  const m = SHARD_FILE.exec(file)
  assert.equal(m?.[1], lane, file)
  const shard = Number(m?.[2])
  assert.ok(shard < SHARDS[lane], `${file}: one of ${SHARDS[lane]} shards`)
  return shard
}

/**
 * Every scan on the hardened build under each own seed, and one scan (another one per shard) on the vulnerable build
 * too; that scan's cells are then byte-identical in another process. One cell at a time: a cell owns the process's
 * `Date.now` and `Math.random`.
 */
export function defineVirtualShard(shardFileUrl: string): void {
  const shard = shardOf('virtual', shardFileUrl)
  const seeds = seedsOf('virtual', shard)
  const repeated = SCANS[shard % SCANS.length]!
  describe(`recall contracts, virtual clock, seeds ${seeds}`, () => {
    const own: CellOutcome[] = []
    for (const scenario of SCANS)
      for (const twin of BUILDS.filter(b => b === 'hardened' || scenario === repeated))
        test(`${scenario}, ${twin} build`, async t => {
          const schedules = new Set<string>()
          for (const seed of seeds)
            await t.test(`seed ${seed}`, async () => {
              const cell = await runCell('virtual', { scenario, twin, seed })
              assert.equal(cell.failure, null)
              assert.ok(cell.schedule !== null)
              if (scenario === SWARM) assert.ok(cell.checkouts > 0, 'the pool served the scan')
              schedules.add(JSON.stringify(cell.schedule))
              if (scenario === repeated) own.push(cell)
            })
          assert.equal(schedules.size, seeds.length, 'every seed is another schedule')
        })
    test(`${repeated}: byte-identical in another process`, async t => {
      const again = await runCells(t, { scenario: repeated, twins: BUILDS, seeds })
      const at = (c: CellOutcome): string => `${c.twin} ${c.seed}`
      const byCell = (cells: readonly CellOutcome[]) =>
        cells.toSorted((a, b) => at(a).localeCompare(at(b)))
      const [first, second] = [byCell(own), byCell(again)]
      assert.deepEqual(second.map(at), first.map(at))
      for (const [i, cell] of first.entries()) {
        assert.ok(cell.schedule !== null && second[i]!.schedule !== null)
        assertSameSchedule(`${repeated}, ${at(cell)}`, cell.schedule, second[i]!.schedule)
      }
      assert.deepEqual(second, first)
    })
  })
}

/**
 * Both builds of one scenario per own seed over real sockets, with the virtual lane's rows and trips. The socket cells
 * run in a process of their own, which ends only once no socket, server or child is left open.
 */
export function defineLoopbackShard(shardFileUrl: string): void {
  const seeds = seedsOf('loopback', shardOf('loopback', shardFileUrl))
  describe(`recall contracts, real sockets, seeds ${seeds}`, () => {
    for (const seed of seeds) {
      const scenario = LANES.loopback[seed % LANES.loopback.length]!
      test(`${scenario}, seed ${seed}: the virtual lane's rows and trips`, async t => {
        const real = await runCells(t, { lane: 'loopback', scenario, twins: BUILDS, seeds: [seed] })
        for (const cell of real) {
          assert.equal(cell.failure, null)
          assert.ok(cell.sseStreams > 0, 'the model answered over the socket')
          const virtual = await runCell('virtual', { scenario, twin: cell.twin, seed })
          assert.equal(virtual.failure, null)
          assert.deepEqual(verdictOf(cell), verdictOf(virtual))
        }
      })
    }
  })
}
