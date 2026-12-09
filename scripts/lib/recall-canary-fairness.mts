/**
 * recall-canary-fairness — structured fairness block of a recall-canary report, read from the foundry
 * arena-cluster scorecard (`race.json`: `{ verdict, reason, violations[], records[] }`, written by
 * `buildUnifiedScorecard`).
 *
 *   - `scorecard`: the race's own verdict / reason, every fairness violation, the distinct violation codes (in
 *     first-seen order), and one secret-free liveness cell per record. A raw redirect `Location` URL is never
 *     copied: a cell only carries `redirected: true`.
 *   - `unavailable`: the scorecard has no `violations[]` (or a violation without a string `code`). Fails closed:
 *     a missing violation list never reads as "no fairness violations".
 *
 * Real TypeScript (`.mts`), run natively by Node's type stripping: no enums, no parameter properties.
 */

export interface CanaryFairnessViolation {
  readonly code: string
  readonly engineId: string | null
  readonly target: string | null
  readonly host: string | null
  readonly detail: string | null
}

/** Post-race target liveness of one cell; the probed redirect URL is redacted to a flag. */
export interface CanaryCellLiveness {
  readonly ok: boolean | null
  readonly code: string | null
  readonly reason: string | null
  readonly redirected: boolean
}

export interface CanaryFairnessCell {
  readonly engineId: string | null
  readonly target: string | null
  readonly role: string | null
  readonly host: string | null
  readonly failed: boolean
  readonly infra: string | null
  readonly liveness: CanaryCellLiveness | null
}

export type CanaryFairness =
  | {
      readonly kind: 'scorecard'
      readonly verdict: string | null
      readonly reason: string | null
      readonly codes: readonly string[]
      readonly violations: readonly CanaryFairnessViolation[]
      readonly cells: readonly CanaryFairnessCell[]
    }
  | { readonly kind: 'unavailable'; readonly reason: 'race_scorecard_missing_violations' }

type Doc = Readonly<Record<string, unknown>>

const isDoc = (v: unknown): v is Doc => typeof v === 'object' && v !== null && !Array.isArray(v)
const str = (v: unknown): string | null => (typeof v === 'string' ? v : null)

function violationOf(v: unknown): CanaryFairnessViolation | null {
  if (!isDoc(v) || typeof v.code !== 'string') return null
  return {
    code: v.code,
    engineId: str(v.engineId),
    target: str(v.target),
    host: str(v.host),
    detail: str(v.detail),
  }
}

function livenessOf(v: unknown): CanaryCellLiveness | null {
  if (!isDoc(v)) return null
  return {
    ok: typeof v.ok === 'boolean' ? v.ok : null,
    code: str(v.code),
    reason: str(v.reason),
    redirected: typeof v.redirect === 'string' && v.redirect.length > 0,
  }
}

function cellOf(r: unknown): CanaryFairnessCell {
  const d = isDoc(r) ? r : {}
  return {
    engineId: str(d.engineId),
    target: str(d.target),
    role: str(d.role),
    host: str(d.host),
    failed: d.failed === true,
    infra: str(d.infra),
    liveness: livenessOf(d.liveness),
  }
}

/** Pure: the canary fairness block of a parsed `race.json` scorecard (never copies a raw redirect URL). */
export function canaryFairnessFromRace(raceDoc: unknown): CanaryFairness {
  const unavailable = { kind: 'unavailable', reason: 'race_scorecard_missing_violations' } as const
  if (!isDoc(raceDoc) || !Array.isArray(raceDoc.violations)) return unavailable
  const violations: CanaryFairnessViolation[] = []
  for (const raw of raceDoc.violations) {
    const v = violationOf(raw)
    if (v === null) return unavailable
    violations.push(v)
  }
  const records: readonly unknown[] = Array.isArray(raceDoc.records) ? raceDoc.records : []
  return {
    kind: 'scorecard',
    verdict: str(raceDoc.verdict),
    reason: str(raceDoc.reason),
    codes: [...new Set(violations.map(v => v.code))],
    violations,
    cells: records.map(cellOf),
  }
}
