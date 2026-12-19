/**
 * Benchmark cohort integrity (C107 W0): the one place that decides whether two benchmark numbers may be divided, how
 * decoy (clean-twin) rows split into explicit rejections vs unresolved dispositions, and which fail-closed quarantine
 * disposition codes an external Proof-GT case may carry.
 *
 * - Matched-cohort conversion: the Live/Gate-0 ratio divides the live org-bench Exact % by the Gate-0 ceiling % ONLY
 *   when both name the same cohort identity (app count). A 12-app rep12 ceiling is never divided into a 45-app live
 *   Exact: the ratio renders `unavailable (incompatible cohorts)`, never a guessed number.
 * - Decoy dispositions: `rejected` counts decoys the kernel explicitly rejected (clean-twin rejections); everything
 *   else in the decoy total is `unresolved` and is never folded into the rejected count.
 * - Quarantine dispositions: an external case declaring `quarantine: <code>` is reported as its own row outcome
 *   (`quarantined`), never as an unmodeled-transport miss and never as a ran/scored case. Unknown codes fail closed.
 */
import { assertNever } from '../../src/shared/run-status.ts'

/** Cohort identity of one benchmark number: the size of the app set it was measured over. */
export interface CohortIdentity {
  readonly apps: number
}

export type CohortConversion =
  | { readonly kind: 'no_live' }
  | { readonly kind: 'zero_ceiling' }
  | { readonly kind: 'incompatible'; readonly live: CohortIdentity; readonly gate0: CohortIdentity }
  | {
      readonly kind: 'ok'
      readonly ratioPct: number
      readonly livePct: number
      readonly ceilingPct: number
    }

/** Live Exact over the Gate-0 ceiling, only across one cohort identity. */
export function matchedCohortConversion(
  live: ({ readonly exact: number; readonly expected: number } & CohortIdentity) | null,
  gate0: { readonly provable0fp: number; readonly ceilingPct: number } & CohortIdentity,
): CohortConversion {
  if (!live || !live.expected) return { kind: 'no_live' }
  if (live.apps !== gate0.apps)
    return { kind: 'incompatible', live: { apps: live.apps }, gate0: { apps: gate0.apps } }
  if (!gate0.provable0fp) return { kind: 'zero_ceiling' }
  const livePct = (100 * live.exact) / live.expected
  return {
    kind: 'ok',
    ratioPct: (100 * livePct) / gate0.ceilingPct,
    livePct,
    ceilingPct: gate0.ceilingPct,
  }
}

export function renderCohortConversion(c: CohortConversion): string {
  switch (c.kind) {
    case 'no_live':
      return 'n/a (no live org-bench Exact)'
    case 'zero_ceiling':
      return 'n/a (Gate-0 ceiling 0.0%)'
    case 'incompatible':
      return `unavailable (incompatible cohorts: live ${c.live.apps} apps vs Gate-0 ${c.gate0.apps} apps)`
    case 'ok':
      return `${Math.round(c.ratioPct)}% (${c.livePct.toFixed(1)}% / ${c.ceilingPct.toFixed(1)}%)`
    default:
      return assertNever(c)
  }
}

/** Decoy rows: explicit clean-twin rejections vs every other (unresolved) disposition. */
export type DecoyDispositions =
  | { readonly kind: 'unreported' }
  | { readonly kind: 'ok'; readonly rejected: number; readonly unresolved: number }
  | { readonly kind: 'invalid'; readonly reason: string }

/** `rejected` of `total` decoys; a rejected count above the total fails closed. */
export function decoyDispositions(
  rejected: number,
  total: number,
): Exclude<DecoyDispositions, { kind: 'unreported' }> {
  if (rejected > total) return { kind: 'invalid', reason: 'decoys rejected exceeds decoy total' }
  return { kind: 'ok', rejected, unresolved: total - rejected }
}

/** Gate-0 JSON `decoysRejected` + `decoyTotal`: both counts, or neither (`unreported`); a partial pair fails closed. */
export function decoyDispositionsOfJson(doc: Readonly<Record<string, unknown>>): DecoyDispositions {
  const [rejected, total] = [doc.decoysRejected, doc.decoyTotal]
  if (rejected === undefined && total === undefined) return { kind: 'unreported' }
  const count = (v: unknown) => Number.isSafeInteger(v) && (v as number) >= 0
  if (!count(rejected) || !count(total))
    return { kind: 'invalid', reason: 'decoysRejected/decoyTotal not counts' }
  return decoyDispositions(rejected as number, total as number)
}

/** `· R clean-twin rejected · U decoys unresolved`, or `''` when the summary reports no decoy counts. */
export function renderDecoyDispositions(
  d: Extract<DecoyDispositions, { kind: 'unreported' | 'ok' }>,
): string {
  if (d.kind === 'unreported') return ''
  return ` · ${d.rejected} clean-twin rejected · ${d.unresolved} decoys unresolved`
}

/** Fail-closed quarantine disposition codes for rows the wire/policy planes cannot attest (not unmodeled transport). */
export const QUARANTINE_DISPOSITIONS = [
  'markup_inert_under_csp',
  'policy_premise_off_wire',
  'async_sink_unattested',
] as const
export type QuarantineDisposition = (typeof QUARANTINE_DISPOSITIONS)[number]

/** A case's `quarantine` field: absent => `null`; any value other than a known code fails closed. */
export function parseQuarantineDisposition(
  raw: unknown,
):
  | { readonly ok: true; readonly value: QuarantineDisposition | null }
  | { readonly ok: false; readonly reason: string } {
  if (raw === undefined) return { ok: true, value: null }
  const code = QUARANTINE_DISPOSITIONS.find(d => d === raw)
  return code
    ? { ok: true, value: code }
    : { ok: false, reason: `\`quarantine\` must be ${QUARANTINE_DISPOSITIONS.join('|')}` }
}

/** Per-code quarantined row counts (every code present, zero-filled) for the scorecard aggregate. */
export function quarantineTally(
  rows: readonly { readonly quarantine: QuarantineDisposition | null }[],
): Readonly<Record<QuarantineDisposition, number>> {
  const out = Object.fromEntries(QUARANTINE_DISPOSITIONS.map(d => [d, 0])) as Record<
    QuarantineDisposition,
    number
  >
  for (const r of rows) if (r.quarantine) out[r.quarantine] += 1
  return out
}
