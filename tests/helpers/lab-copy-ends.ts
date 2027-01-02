/** How a step of the lab copy gate ended, for the tests that call one: with its value, or with the arm it names. */
import assert from 'node:assert/strict'
import type { LabCopyRefusalKind } from '../../src/domain/lab-copies.ts'
import { unwrapOrThrow } from '../../src/server/core/fx/result.ts'
import type { Result } from '../../src/server/core/fx/result.ts'
import type { EngineFault } from '../../src/server/runtime/lab-copy-gate/engine.ts'
import type { Undone } from '../../src/server/runtime/lab-copy-gate/refusal.ts'

/** The value of a step that went well. */
export const done = <T>(end: Result<T, Undone>): T =>
  unwrapOrThrow(end, fault => new Error(JSON.stringify(fault)))

/** Fails unless the gate refused the step as `kind`, in a sentence. */
export function assertRefused(end: Result<unknown, Undone>, kind: LabCopyRefusalKind): void {
  assert.ok(!end.ok && end.error.kind === 'refused', JSON.stringify(end))
  assert.equal(end.error.refusal.kind, kind)
  assert.ok(end.error.refusal.reason.endsWith('.'))
}

/** Fails unless the engine did not do the step, as `kind` and with words like `said`. */
export function assertFault(
  end: Result<unknown, Undone>,
  kind: EngineFault['kind'],
  said: RegExp,
): void {
  assert.ok(!end.ok && end.error.kind === kind, JSON.stringify(end))
  assert.match(end.error.said, said)
}
