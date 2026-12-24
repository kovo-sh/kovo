#!/usr/bin/env node
// @coord-callable: run the full pre-R3-05 clean-twin fuzzer (twin-cell scenario seeds + the fast lane)
/**
 * The full pre-R3-05 clean-twin mutation fuzzer: `scripts/kernel-clean-twin-fuzzer.mts` (same flags, exits and report)
 * plus its twin-cell scenario lane. Each `active`, runnable record of the C103 TP scenario registry
 * (`tests/parity/tp-scenarios/*.json`) runs its vuln twin once through the real-seam fast lane (`runTwinCell`:
 * in-process seam pool -> real broker + fact log -> `createCodingProveHost` -> untouched kernel), and every confirmed
 * Kernel-Input Snapshot it persisted becomes a mutation seed beside the fast lane's corpus seeds.
 *
 * A separate entry so the `--fast` CLI (the pre-enqueue gate's base-pinned grader, the dispatcher pre-check) never
 * holds the seam pool / scenario catalog / app module graph: the test selector traces exactly what it reads.
 * LOCAL_DISABLED_FORBID_HEAVY applies unless `--fast` (exit 75 where the pool parks `local`).
 */
import type { FuzzFixture } from './lib/clean-twin-mutator.mts'
import {
  readKernelInputSnapshot,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  main as fuzzerMain,
  type FuzzerIo,
  type ScenarioSeeds,
  type SeedMiss,
} from './kernel-clean-twin-fuzzer.mts'
import { assertLocalHeavyAllowed } from './lib/forbid-local-heavy.mts'

const SCENARIOS_REL = 'tests/parity/tp-scenarios'

/**
 * The confirmed KIS seeds of every `active`, runnable TP scenario vuln twin. An unscoreable cell (`InvalidTwinCell`:
 * unreached fixture, unfired axis, unsound ledger, script failure) throws (exit 2); a verdict breach (the active vuln
 * twin no longer confirms) is a {@link SeedMiss}.
 */
async function scenarioFixtures(): Promise<ScenarioSeeds> {
  // Loaded only when the run uses the lane: `--fast` / `--no-scenarios` never pay for the seam pool module graph.
  const [{ createSeamPool }, { loadScenarioCatalog, recipeOf }, twin] = await Promise.all([
    import('../tests/helpers/quirk-kit/seam-pool.ts'),
    import('../tests/helpers/tp-scenarios/record-cell.ts'),
    import('../tests/helpers/tp-scenarios/twin-cell.ts'),
  ])
  const { InvalidTwinCell, runTwinCell } = twin
  const seeds = loadScenarioCatalog().filter(
    e => e.scenario.status.kind === 'active' && recipeOf(e).kind === 'runnable',
  )
  const pool = await createSeamPool()
  const fixtures: FuzzFixture[] = []
  const misses: SeedMiss[] = []
  try {
    for (const entry of seeds) {
      const fixture = `${SCENARIOS_REL}/${entry.stem}.json`
      let cell
      try {
        cell = await runTwinCell(pool, entry, 'vuln')
      } catch (err) {
        if (err instanceof InvalidTwinCell) throw err
        misses.push({
          fixture,
          rejectedBy: err instanceof Error ? err.message : String(err),
          armIdentityInterim: false,
        })
        continue
      }
      const { kisRows: rows, kisExchanges: exchanges } = cell
      const confirmed = rows.filter(r => r.outcome === 'confirmed')
      if (confirmed.length === 0) {
        misses.push({
          fixture,
          rejectedBy: rows.at(-1)?.reasonCode ?? 'no_kernel_input_snapshot',
          armIdentityInterim: false,
        })
        continue
      }
      for (const [i, row] of confirmed.entries()) {
        const read = readKernelInputSnapshot(row.snapshotJson, exchanges)
        if (!read.ok)
          throw new Error(`${fixture}: unparseable ${row.oracle} KIS capsule (${read.reason})`)
        fixtures.push({
          fixture: `${fixture}#${row.oracle}.${i}`,
          subject: { kind: 'kis', snapshot: sanitizeKernelInputSnapshot(read.snapshot) },
        })
      }
    }
  } finally {
    await pool.dispose()
  }
  return { fixtures, misses }
}

/** The full fuzzer over `argv` (the CLI args after the script path); resolves to the process exit code. */
export const main = (argv: readonly string[], io: FuzzerIo): Promise<number> =>
  fuzzerMain(argv, io, { kind: 'twin_cells', load: scenarioFixtures })

if (import.meta.main) {
  // LOCAL_DISABLED_FORBID_HEAVY: exit 75 where the pool parks `local`; `--fast` is pure in-process replay (no seam pool).
  if (!process.argv.includes('--fast')) assertLocalHeavyAllowed('kernel-clean-twin-fuzzer')
  process.exitCode = await main(process.argv.slice(2), {
    stdout: chunk => process.stdout.write(chunk),
    stderr: chunk => process.stderr.write(chunk),
  })
}
