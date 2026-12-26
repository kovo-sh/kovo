/**
 * The contract of one algebraic law over the KIS replay path and the confirmation kernel (`$0`: no network, no model).
 *
 * A law draws cases. A case is a base scenario plus a flat list of labelled parts, and is judged on any subset of them, so
 * one `ddmin` shrinks every law. Each `<id>.law.mts` exports `law` and is discovered by `runner.mts`.
 */
import type { Rng } from '../seeded-rng.mts'

export type LawOutcome =
  /** `strata`: the outcome classes the case exercised (a law that only ever sees one side proves little). */
  | { readonly kind: 'holds'; readonly strata: readonly string[] }
  /** `code` names the broken equation: a shrunk case must break the same one. */
  | { readonly kind: 'violated'; readonly code: string; readonly detail: string }

export interface LawCase {
  readonly base: string
  readonly parts: readonly string[]
  /** The outcome with only the parts at the ascending indexes `kept` applied. Pure: the same `kept`, the same outcome. */
  readonly judge: (kept: readonly number[]) => LawOutcome
}

export type DrawCase = (rng: Rng, index: number) => LawCase

export interface AlgebraicLaw {
  /** The module's `<id>.law.mts` basename. */
  readonly id: string
  readonly statement: string
  readonly draw: DrawCase
  /** Every outcome class a full run must exercise. */
  readonly strata: readonly string[]
  /** The same law over a deliberately broken seam: a run must refute it, or the law judges nothing. */
  readonly brokenSeam: DrawCase
}

export const holds = (...strata: readonly string[]): LawOutcome => ({ kind: 'holds', strata })
export const violated = (code: string, detail: string): LawOutcome => ({
  kind: 'violated',
  code,
  detail,
})
