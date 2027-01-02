import assert from 'node:assert/strict'
import { isErr, unwrapOrThrow } from '../../src/server/core/fx/result.ts'
import type { Result } from '../../src/server/core/fx/result.ts'
import { volumeCloneError } from '../../src/server/runtime/lab/lab-fork-volume-clone.ts'
import type { VolumeCloneFault } from '../../src/server/runtime/lab/lab-fork-volume-clone.ts'

/** What a step that clones volumes made; one that could not fails the test. */
export const clonedOrThrow = <T>(made: Result<T, VolumeCloneFault>): T =>
  unwrapOrThrow(made, volumeCloneError)

/** The fault of a step that must fail to clone a volume, without a throw. */
export async function cloneFaultOf(
  step: Promise<Result<unknown, VolumeCloneFault>>,
  why?: string,
): Promise<VolumeCloneFault> {
  const made = await step
  assert.ok(isErr(made), why ?? 'the clone fails')
  const { kind, fault } = made.error
  assert.deepEqual(
    { kind, fault },
    { kind: 'unsettled', fault: 'fork_volume_clone_failed' },
    why ?? fault,
  )
  return made.error
}
