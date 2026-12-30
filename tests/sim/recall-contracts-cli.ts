/**
 * `scripts/sim-recall-contracts.mts` in a process of its own (`recall-contracts-host.ts`), which runs it once per
 * {@link CellRun} and hands over every cell as it ends. One process serves a whole test file: most of what a cell costs
 * is the start of its process (the module graph, the compiler of the prove preflight, cold code), not the scan.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { join } from 'node:path'
import { createInterface } from 'node:readline'
import { after } from 'node:test'
import { startForTest } from '../helpers/spawn-async.ts'
import { LEDGER_FAULT_ENV, type LedgerFaultSpec } from '../scenarios/fault-injection-hook.ts'
import type { CellId, CellOutcome, Lane } from './recall-contracts.ts'
import type { TwinMode } from './sim-loopback-edge.ts'

const ROOT = join(import.meta.dirname, '..', '..')
const HOST = join(import.meta.dirname, 'recall-contracts-host.ts')

/** One run of the script: every seed on every twin, in that order. */
export interface CellRun {
  readonly lane: Lane
  readonly scenario: string
  readonly twins: readonly TwinMode[]
  readonly seeds: readonly number[]
  /** The id of the planted fault that is on during this run (`null`: none). */
  readonly fault: string | null
}

/** What the host process reads from its argument. */
export interface HostPlan {
  /** Source edits planted in memory as the process loads the modules (the working tree is never touched). */
  readonly faults: readonly LedgerFaultSpec[]
  readonly runs: readonly { readonly args: readonly string[]; readonly fault: string | null }[]
}

/** Source text for a planted edit: true only during a run whose `fault` is `id`. */
export const whilePlanted = (id: string): string =>
  `(globalThis.kovoPlantedFault === ${JSON.stringify(id)})`

export interface CellProcess {
  /** The outcome of one planned cell, once it ran; throws when the process ended without it. */
  cell(at: CellId, fault?: string): Promise<CellOutcome>
  /**
   * For the last test: let the process go and wait for its end, which comes only once nothing it opened is still open.
   * Throws unless it printed exactly the planned cells and its exit status says whether one of them broke its rule.
   */
  ended(): Promise<void>
}

const keyOf = ({ scenario, twin, seed }: CellId, fault: string | null): string =>
  JSON.stringify([scenario, twin, seed, fault])

/**
 * Start every cell of `runs`, one after the other, in one process. It belongs to the file or suite whose body calls this,
 * and dies with it.
 */
export function startCells(
  runs: readonly CellRun[],
  faults: readonly LedgerFaultSpec[] = [],
): CellProcess {
  const planned = runs.flatMap(({ scenario, twins, seeds, fault }) =>
    seeds.flatMap(seed =>
      twins.map(twin => ({ key: keyOf({ scenario, twin, seed }, fault), fault })),
    ),
  )
  const plan: HostPlan = {
    faults,
    runs: runs.map(({ lane, scenario, twins, seeds, fault }) => ({
      args: [
        ...['--json', '--lane', lane, '--scenario', scenario],
        ...twins.flatMap(twin => ['--twin', twin]),
        ...seeds.flatMap(seed => ['--seed', String(seed)]),
      ],
      fault,
    })),
  }
  const owner = { after: (stop: unknown) => after(stop as () => Promise<void>) }
  const { child } = startForTest(owner, process.execPath, [HOST, JSON.stringify(plan)], {
    cwd: ROOT,
    env: { ...process.env, [LEDGER_FAULT_ENV]: '' },
    stdin: 'pipe',
  })
  let stderr = ''
  child.stderr!.on('data', (chunk: string) => (stderr += chunk))
  const closed = once(child, 'close') as Promise<[number | null, NodeJS.Signals | null]>
  const outcomes: CellOutcome[] = []
  const strays: string[] = []
  const waiting = new Map(planned.map(({ key }) => [key, Promise.withResolvers<CellOutcome>()]))
  assert.equal(waiting.size, planned.length, 'every cell is planned once')
  // A cell nobody waits for yet must not end the test process when the child dies: `ended` reports it.
  for (const { promise } of waiting.values()) promise.catch(() => {})
  createInterface({ input: child.stdout! }).on('line', line => {
    if (!line.startsWith('{')) return
    const outcome = JSON.parse(line) as CellOutcome
    const next = planned[outcomes.length]
    outcomes.push(outcome)
    if (next?.key === keyOf(outcome, next?.fault ?? null)) waiting.get(next.key)!.resolve(outcome)
    else strays.push(line.slice(0, 200))
  })
  const ended = closed.then(([status, signal]) => {
    const expected = outcomes.some(o => o.failure !== null) ? 1 : 0
    if (outcomes.length === planned.length && strays.length === 0 && status === expected)
      return null
    const how = `exited ${status ?? signal} after ${outcomes.length} of ${planned.length} cells`
    const error = new Error(`${HOST} ${how}:\n${[...strays, stderr].join('\n')}`)
    for (const { reject } of waiting.values()) reject(error)
    return error
  })
  // It may be gone already: `ended` says how.
  child.stdin!.on('error', () => {})
  return {
    cell: (at, fault) => {
      const found = waiting.get(keyOf(at, fault ?? null))
      if (found === undefined) throw new Error(`no planned cell ${keyOf(at, fault ?? null)}`)
      return found.promise
    },
    ended: async () => {
      child.stdin!.end()
      const error = await ended
      if (error !== null) throw error
    },
  }
}

/** What a repeat of a cell, or the same cell on the other lane, must agree on. */
export const verdictOf = ({ scenario, twin, seed, confirmed, trips }: CellOutcome) => ({
  ...{ scenario, twin, seed, confirmed, trips },
})
