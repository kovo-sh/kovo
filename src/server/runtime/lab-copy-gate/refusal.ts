/** How a step of the gate says no (`layer: runtime`): thrown, and turned into the answer in one place (`gate.ts`). */
import { brandAcrossModuleCopies } from '../../core/js/module-copy-brand.ts'
import type { LabCopyRefusal, LabCopyRefusalKind } from '../../../domain/lab-copies.ts'

export class Refused extends Error {
  static {
    brandAcrossModuleCopies(this, 'Refused')
  }

  readonly refusal: LabCopyRefusal

  /** `reason` is the gate's own sentence: never put a name, output or error text of the lab in it. */
  constructor(kind: LabCopyRefusalKind, reason: string) {
    super(`${kind}: ${reason}`)
    this.name = 'Refused'
    this.refusal = { kind, reason }
  }
}

export const asRecord = (value: unknown): Record<string, unknown> =>
  value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {}
export const asText = (value: unknown): string => (typeof value === 'string' ? value : '')
export const asList = (value: unknown): readonly unknown[] =>
  Array.isArray(value) ? (value as unknown[]) : []
