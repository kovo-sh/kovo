/** `scripts/sim-recall-contracts.mts` as its own process, which ends only once nothing it opened is still open. */
import { spawn } from 'node:child_process'
import { join } from 'node:path'
import { LEDGER_FAULT_ENV, type LedgerFaultSpec } from '../scenarios/fault-injection-hook.ts'
import type { CellOutcome, Lane } from './recall-contracts.ts'
import type { TwinMode } from './sim-loopback-edge.ts'

const ROOT = join(import.meta.dirname, '..', '..')
const HOOK = join(ROOT, 'tests', 'scenarios', 'fault-injection-hook.ts')
const CLI = join(ROOT, 'scripts', 'sim-recall-contracts.mts')

export interface CellRun {
  readonly lane?: Lane
  readonly scenario: string
  readonly twins: readonly TwinMode[]
  readonly seeds: readonly number[]
  /** A source edit planted in memory as the process loads the module (the working tree is never touched). */
  readonly fault?: LedgerFaultSpec
}

/** Each process holds half a gigabyte or more, so a suite starts only as many at once as the operator's test jobs. */
let freeSlots = Number(process.env['KOVO_FAST_TEST_JOBS'] || 4)
const waiting: (() => void)[] = []

async function inSlot<T>(work: () => Promise<T>): Promise<T> {
  if (freeSlots > 0) freeSlots -= 1
  else await new Promise<void>(resolve => waiting.push(resolve))
  try {
    return await work()
  } finally {
    // A waiter takes this slot over as it is.
    const next = waiting.shift()
    if (next === undefined) freeSlots += 1
    else next()
  }
}

/** Every cell of `run`, in seed order; throws when the process printed anything but one outcome per cell. */
export const runCells = (run: CellRun): Promise<readonly CellOutcome[]> =>
  inSlot(() => spawnCells(run))

async function spawnCells(run: CellRun): Promise<readonly CellOutcome[]> {
  const { lane = 'virtual', scenario, twins, seeds, fault } = run
  const args = [
    ...(fault === undefined ? [] : ['--import', HOOK]),
    ...[CLI, '--json', '--lane', lane, '--scenario', scenario],
    ...twins.flatMap(twin => ['--twin', twin]),
    ...seeds.flatMap(seed => ['--seed', String(seed)]),
  ]
  const child = spawn(process.execPath, args, {
    cwd: ROOT,
    env: {
      ...process.env,
      [LEDGER_FAULT_ENV]: fault === undefined ? '' : JSON.stringify(fault),
    },
  })
  const [out, err] = [child.stdout, child.stderr].map(async stream =>
    Buffer.concat(await stream.toArray()).toString('utf8'),
  )
  const code = await new Promise<number | null>((resolve, reject) => {
    child.once('error', reject)
    child.once('close', resolve)
  })
  const outcomes = (await out!)
    .split('\n')
    .filter(line => line.startsWith('{'))
    .map(line => JSON.parse(line) as CellOutcome)
  const expected = outcomes.some(o => o.failure !== null) ? 1 : 0
  if (outcomes.length !== twins.length * seeds.length || code !== expected)
    throw new Error(
      `${args.join(' ')} exited ${code} after ${outcomes.length} cells:\n${await err}`,
    )
  return outcomes
}

/** What a repeat of a cell, or the same cell on the other lane, must agree on. */
export const verdictOf = ({ scenario, twin, seed, confirmed, trips }: CellOutcome) => ({
  ...{ scenario, twin, seed, confirmed, trips },
})
