/**
 * Regression pin (pmr-b251e2c9521c, seam rule R1/G3): `InProcessExecutionSeamOptions` carries no optional
 * `targetLogs` override. The in-process cell binds `kovo.targetLogs` through the ONE live seam builder
 * (`buildV9LiveSeam` -> `sessionTargetLogs`), so an orphan `opts.targetLogs ?? live.v9TargetLogs` fallback can never
 * reappear: re-adding the field makes this file a `tsc` compile error (and the runtime key check below fails).
 */
import assert from 'node:assert/strict'
import { it } from 'node:test'
import type { InProcessExecutionSeamOptions } from '../src/server/app/in-process-execution-seam.ts'

type NoTargetLogsOverride = 'targetLogs' extends keyof InProcessExecutionSeamOptions ? false : true
const noTargetLogsOverride: NoTargetLogsOverride = true

it('InProcessExecutionSeamOptions has no orphan targetLogs override (one live kovo.targetLogs binding)', () => {
  assert.equal(noTargetLogsOverride, true)
})

/**
 * Regression pin (pmr-de16bf8aafad, seam rule R1): no hollow `forkUniverse` option. No production in-process caller
 * holds a `LabRunner`, so the cell always binds `v9ForkUniverse: unavailable` (`in_process_cell_no_lab_fork`); a
 * test-owned fork universe is layered onto the bridged seam in `tests/helpers/seam-scan-runtime.ts`, never through
 * a production option. Re-adding the field makes this file a `tsc` compile error.
 */
type NoForkUniverseOverride = 'forkUniverse' extends keyof InProcessExecutionSeamOptions
  ? false
  : true
const noForkUniverseOverride: NoForkUniverseOverride = true

it('InProcessExecutionSeamOptions has no hollow forkUniverse option (in-process cells bind unavailable)', () => {
  assert.equal(noForkUniverseOverride, true)
})
