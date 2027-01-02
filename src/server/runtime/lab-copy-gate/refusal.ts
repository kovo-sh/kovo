/** How a step of the gate says no (`layer: runtime`): turned into the answer in one place (`gate.ts`). */
import type { LabCopyRefusal, LabCopyRefusalKind } from '../../../domain/lab-copies.ts'
import { err } from '../../core/fx/result.ts'
import type { Err } from '../../core/fx/result.ts'
import type { EngineFault } from './engine.ts'

export interface Refused {
  readonly kind: 'refused'
  readonly refusal: LabCopyRefusal
}

/** Why a step was not done: the gate refuses it, or the engine did not do its part. */
export type Undone = Refused | EngineFault

/** `reason` is the gate's own sentence: never put a name, output or error text of the lab in it. */
export const refused = (kind: LabCopyRefusalKind, reason: string): Err<Refused> =>
  err({ kind: 'refused', refusal: { kind, reason } })

export const asRecord = (value: unknown): Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}
export const asText = (value: unknown): string => (typeof value === 'string' ? value : '')
export const asList = (value: unknown): readonly unknown[] =>
  Array.isArray(value) ? (value as unknown[]) : []
