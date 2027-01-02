/**
 * The process behind `recall-contracts-cli.ts`: runs `scripts/sim-recall-contracts.mts` once per planned run, then waits
 * for its stdin to end. The wait keeps it alive while the test file still scans: a child that exits in the middle of a
 * simulated scan takes its handles out of that scan's resource baseline.
 */
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'
import { LEDGER_FAULT_ENV } from '../scenarios/fault-injection-hook.ts'
import type { HostPlan } from './recall-contracts-cli.ts'

const CLI = join(import.meta.dirname, '..', '..', 'scripts', 'sim-recall-contracts.mts')
const HOOK = pathToFileURL(join(import.meta.dirname, '..', 'scenarios', 'fault-injection-hook.ts'))

const { faults, runs } = JSON.parse(process.argv[2]!) as HostPlan

// Each instance of the hook plants the one fault it finds in the environment, before the first module of a scan loads.
for (const [i, fault] of faults.entries()) {
  process.env[LEDGER_FAULT_ENV] = JSON.stringify(fault)
  await import(`${HOOK.href}?fault=${i}`)
}
delete process.env[LEDGER_FAULT_ENV]

let broken = 0
for (const [i, { args, fault }] of runs.entries()) {
  process.argv.splice(1, Infinity, CLI, ...args)
  Object.assign(globalThis, { kovoPlantedFault: fault })
  // The script reads its arguments as it loads: every run is a fresh instance of it over the same loaded modules.
  await import(`${pathToFileURL(CLI).href}?run=${i}`)
  broken = Math.max(broken, Number(process.exitCode))
}
process.exitCode = broken
process.stdin.resume()
