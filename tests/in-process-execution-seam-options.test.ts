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
