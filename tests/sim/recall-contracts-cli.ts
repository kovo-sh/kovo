/** `scripts/sim-recall-contracts.mts` as its own process, which ends only once nothing it opened is still open. */
import { join } from 'node:path'
import type { TestContext } from 'node:test'
import { spawnAsync } from '../helpers/spawn-async.ts'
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

/** The test a process belongs to: it dies with it. */
type Owner = Pick<TestContext, 'after' | 'signal'>

/** Every cell of `run`, in seed order; throws when the process printed anything but one outcome per cell. */
export async function runCells(t: Owner, run: CellRun): Promise<readonly CellOutcome[]> {
  const { lane = 'virtual', scenario, twins, seeds, fault } = run
  const args = [
    ...(fault === undefined ? [] : ['--import', HOOK]),
    ...[CLI, '--json', '--lane', lane, '--scenario', scenario],
    ...twins.flatMap(twin => ['--twin', twin]),
    ...seeds.flatMap(seed => ['--seed', String(seed)]),
  ]
  const { status, stdout, stderr } = await spawnAsync(t, process.execPath, args, {
    cwd: ROOT,
    env: {
      ...process.env,
      [LEDGER_FAULT_ENV]: fault === undefined ? '' : JSON.stringify(fault),
    },
    signal: t.signal,
  })
  const outcomes = stdout
    .split('\n')
    .filter(line => line.startsWith('{'))
    .map(line => JSON.parse(line) as CellOutcome)
  const expected = outcomes.some(o => o.failure !== null) ? 1 : 0
  if (outcomes.length !== twins.length * seeds.length || status !== expected)
    throw new Error(`${args.join(' ')} exited ${status} after ${outcomes.length} cells:\n${stderr}`)
  return outcomes
}

/** What a repeat of a cell, or the same cell on the other lane, must agree on. */
export const verdictOf = ({ scenario, twin, seed, confirmed, trips }: CellOutcome) => ({
  ...{ scenario, twin, seed, confirmed, trips },
})
