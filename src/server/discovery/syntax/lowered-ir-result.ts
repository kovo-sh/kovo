/**
 * The result of an IR statement walk or guard query that may cross an unlowered node (`layer: discovery`; consumers
 * `cam-guard-param-bound-ir.ts`, `cam-guard-polyglot-linkage.ts`). A Go `switch` / `select`, Python `match`, Ruby
 * `case`, Java `switch` or a tree-sitter `ERROR` subtree carries no structure the walk can read: it may hold a guard, an
 * exit or a continuation call. A query that overlaps one answers `opaque_blocked` instead of an empty array, `null` or
 * `false`, and its value is reachable only after narrowing on `kind === 'complete'`, so a caller cannot read a walk
 * past an opaque region by forgetting a separate check.
 */
import type { Span } from './polyglot-ir.ts'
import { assertNever } from '../../../shared/run-status.ts'

/** One unlowered region a query crossed: the grammar node-type name (`ERROR` for a parse-error region) and its span. */
export interface OpaqueSpan {
  readonly grammarType: string
  readonly span: Span
}

export type LoweredIrResult<T> =
  | { readonly kind: 'complete'; readonly value: T }
  | {
      readonly kind: 'opaque_blocked'
      readonly spans: readonly OpaqueSpan[]
      readonly reason: string
    }
type OpaqueBlocked = Extract<LoweredIrResult<never>, { kind: 'opaque_blocked' }>

export const loweredComplete = <T>(value: T): LoweredIrResult<T> => ({ kind: 'complete', value })
/** An `opaque_blocked` result over at least one crossed region (an empty span list is a complete walk, not a block). */
export const loweredOpaqueBlocked = (
  spans: readonly [OpaqueSpan, ...OpaqueSpan[]],
  reason: string,
): OpaqueBlocked => ({ kind: 'opaque_blocked', spans, reason })

export const isLoweredComplete = <T>(
  r: LoweredIrResult<T>,
): r is Extract<LoweredIrResult<T>, { kind: 'complete' }> => r.kind === 'complete'

/** Applies `f` to a complete value; an `opaque_blocked` result passes through unchanged (spans and reason kept). */
export function mapLoweredIr<T, U>(r: LoweredIrResult<T>, f: (value: T) => U): LoweredIrResult<U> {
  switch (r.kind) {
    case 'complete':
      return loweredComplete(f(r.value))
    case 'opaque_blocked':
      return r
    default:
      return assertNever(r, 'LoweredIrResult')
  }
}

/** Chains a further IR query on a complete value; the first `opaque_blocked` result wins. */
export function andThenLoweredIr<T, U>(
  r: LoweredIrResult<T>,
  f: (value: T) => LoweredIrResult<U>,
): LoweredIrResult<U> {
  switch (r.kind) {
    case 'complete':
      return f(r.value)
    case 'opaque_blocked':
      return r
    default:
      return assertNever(r, 'LoweredIrResult')
  }
}

/**
 * The complete value, else the caller's fail-closed answer (the verdict an unprovable walk yields: no gate, no bind).
 * The only exit from the ADT to a plain value, so every blocked walk resolves to an explicit fail-closed verdict.
 */
export function unwrapLoweredOrFailClosed<T, F>(r: LoweredIrResult<T>, failClosed: F): T | F {
  switch (r.kind) {
    case 'complete':
      return r.value
    case 'opaque_blocked':
      return failClosed
    default:
      return assertNever(r, 'LoweredIrResult')
  }
}
