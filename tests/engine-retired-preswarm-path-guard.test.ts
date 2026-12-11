/**
 * Retired-path guard: the orphaned v9 finding narrative module and the pre-swarm / matrix-sweep seam handoff stay
 * deleted. The live seam carries no `preSwarm` field, the engine contracts export no pre-swarm narrowing helper, and
 * the coding-swarm entry exposes only its live lifecycle API.
 */
import assert from 'node:assert/strict'
import { existsSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import * as codingSwarm from '../src/server/engine/coding-swarm/index.ts'
import * as engineContracts from '../src/server/engine/engine-contracts.ts'
import * as liveBootstrap from '../src/server/engine/live-bootstrap.ts'
import type { Option7RunResult } from '../src/server/engine/engine-contracts.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')

/** Compile-time pins: re-adding a retired seam/result field fails `tsc` on this file. */
type Absent<T, K extends string> = K extends keyof T ? false : true
const seamHasNoPreSwarm: Absent<V9Option7ExecutionSeam, 'preSwarm'> = true
const resultHasNoMatrixSweep: Absent<Option7RunResult, 'matrixSweep'> = true
const resultHasNoWave2: Absent<Option7RunResult, 'wave2'> = true

describe('retired pre-swarm path and finding narrative stay deleted', () => {
  it('the orphaned engine modules are gone from disk', () => {
    for (const rel of [
      'src/server/engine/finding-narrative.ts',
      'src/server/engine/code-auditor-missions.ts',
    ]) {
      assert.equal(existsSync(join(ROOT, rel)), false, `${rel} was re-added`)
    }
  })

  it('no runtime pre-swarm helper survives in the engine contracts or the coding-swarm entry', () => {
    assert.equal('isPreSwarmHandle' in engineContracts, false)
    assert.equal('settlePreSwarm' in codingSwarm, false)
    assert.equal('computeV9MaxTurnsPerBranch' in liveBootstrap, false)
    assert.equal(
      typeof codingSwarm.runCodingSwarmOnSeam,
      'function',
      'the live seam entry stays exported',
    )
  })

  it('the seam and run-result types carry no retired pre-swarm fields', () => {
    assert.deepEqual(
      [seamHasNoPreSwarm, resultHasNoMatrixSweep, resultHasNoWave2],
      [true, true, true],
    )
  })
})
