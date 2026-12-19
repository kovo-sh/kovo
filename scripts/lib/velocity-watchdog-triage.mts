/**
 * velocity-watchdog Layer 2 helpers kept beside the monolith (scripts/velocity-watchdog.mjs):
 *
 * - `redactFields`: mask credential-shaped values inside a signal's structured detail by walking the PARSED value
 *   and redacting each string leaf. Redacting the serialized JSON instead lets a `<key>=\S+` mask swallow quotes,
 *   commas and braces, and the re-parse then throws (that killed the daemon).
 * - `triageThrew`: the failed-triage result for a triage attempt that threw, so the caller logs + ledgers it and
 *   keeps scanning instead of dying on one bad item.
 * - `parseTriageReport`: extract the verdict JSON (raw, fenced, or the last inline object) from a triage report.
 */

const TRIAGE_VERDICTS: readonly string[] = Object.freeze([
  'HEALTHY_PROGRESS',
  'ABORT_AND_FIX',
  'SPLIT_WORKER',
  'LOCK_BUG',
])

type Redact = (line: string) => string

/** Deep copy of `value` with every string leaf (object keys kept) passed through `redact`. */
export function redactFields(value: unknown, redact: Redact): unknown {
  if (typeof value === 'string') return redact(value)
  if (Array.isArray(value)) return value.map(v => redactFields(v, redact))
  if (value && typeof value === 'object')
    return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, redactFields(v, redact)]))
  return value
}

export interface FailedTriage {
  verdict: null
  modelUsed: 'none'
  fallbackReason: null
  rootCause: string
  recommendedAction: string
  error: string
}

export function triageThrew(err: unknown, redact: Redact): FailedTriage {
  const e = err as { message?: unknown } | null
  const msg = typeof e?.message === 'string' ? e.message : String(err)
  const error = `triage_threw:${redact(msg).replace(/\s+/g, ' ').trim()}`
  return {
    verdict: null,
    modelUsed: 'none',
    fallbackReason: null,
    rootCause: error,
    recommendedAction: '',
    error,
  }
}

export interface TriageVerdict {
  verdict: string
  rootCause: string
  recommendedAction: string
}

export function parseTriageReport(text: unknown): TriageVerdict | null {
  const src = String(text ?? '')
  const fenced = [...src.matchAll(/```(?:json)?\s*\n([\s\S]*?)```/g)].map(m => m[1] ?? '')
  const inline = [...src.matchAll(/\{[^{}]*"verdict"[^{}]*\}/g)].map(m => m[0])
  for (const raw of [src, ...fenced, ...inline].reverse()) {
    let obj: Record<string, unknown> | null
    try {
      obj = JSON.parse(raw.trim()) as Record<string, unknown> | null
    } catch {
      continue // not this candidate; an earlier one may parse
    }
    if (typeof obj?.result === 'string' && obj.verdict === undefined) {
      const inner = parseTriageReport(obj.result)
      if (inner) return inner
    }
    if (typeof obj?.verdict !== 'string' || !TRIAGE_VERDICTS.includes(obj.verdict)) continue
    const str = (v: unknown) => (typeof v === 'string' ? v : '')
    return {
      verdict: obj.verdict,
      rootCause: str(obj.rootCause),
      recommendedAction: str(obj.recommendedAction),
    }
  }
  return null
}
