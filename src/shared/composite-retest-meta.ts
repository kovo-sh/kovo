/**
 * Pure (browser-safe, `Store`-free) composite patch-retest metadata resolution shared by the signed
 * ProofReceipt export (`src/server/app/export/receipt-export-retest.ts`) and the UI composite DAG
 * summary (`src/components/run/views/finding-verify-dag.tsx`), so the inspector, rail and Report can
 * never show "Patch broke at …" while the signed export says otherwise.
 *
 * Fail-closed rules (one authoritative copy):
 *   1. The newest finding-level retest outranks stale `proof_receipt` metadata (R4-H-10).
 *   2. The legacy summary parser runs only when NO structured field exists AND the verdict is `fixed`.
 *   3. Non-fixed verdicts NEVER carry a `patchBrokeHopId`.
 */

/** Composite DAG patch-retest outcome (mirrors `CompositePatchRetestVerdict` in remediation). */
export type CompositeRetestClass =
  | 'fixed'
  | 'still_vulnerable'
  | 'inconclusive'
  | 'precondition_changed'
/** Finding-level retest row outcome (`retest_runs.verdict`). */
export type RetestOutcomeClass = 'reproduced' | 'fixed' | 'inconclusive'

const COMPOSITE_CLASSES: ReadonlySet<string> = new Set<CompositeRetestClass>([
  'fixed',
  'still_vulnerable',
  'inconclusive',
  'precondition_changed',
])
const RETEST_OUTCOMES: ReadonlySet<string> = new Set<RetestOutcomeClass>([
  'reproduced',
  'fixed',
  'inconclusive',
])

export function isKnownCompositeVerdict(value: unknown): value is CompositeRetestClass {
  return typeof value === 'string' && COMPOSITE_CLASSES.has(value)
}

export function mapCompositeVerdictToRetestVerdict(
  verdict: CompositeRetestClass,
): 'reproduced' | 'fixed' | 'inconclusive' {
  if (verdict === 'fixed') return 'fixed'
  if (verdict === 'still_vulnerable') return 'reproduced'
  // Fail-closed invariant: precondition_changed and inconclusive NEVER map to 'fixed'.
  return 'inconclusive'
}

function retestOutcomeOf(value: unknown): RetestOutcomeClass | null {
  return typeof value === 'string' && RETEST_OUTCOMES.has(value)
    ? (value as RetestOutcomeClass)
    : null
}

function isHopIdChar(code: number): boolean {
  return (
    (code >= 48 && code <= 57) || // 0-9
    (code >= 65 && code <= 90) || // A-Z
    (code >= 97 && code <= 122) || // a-z
    code === 45 || // -
    code === 46 || // .
    code === 58 || // :
    code === 95 // _
  )
}

/** Longest hop id the legacy summary parser will read (linear scan, no regex). */
const LEGACY_HOP_ID_MAX_CHARS = 128

/**
 * Legacy pre-Q8 fallback parser for old retest summaries that lacked structured `patchBrokeHopId` /
 * `compositeVerdict` fields. Only invoked when NO structured metadata is present AND verdict === 'fixed'.
 */
function parseLegacyPatchBrokeHopId(summary: string): string | null {
  const needle = 'patchbrokehopid'
  const lower = summary.toLowerCase()
  let pos = 0
  while (pos < lower.length) {
    const idx = lower.indexOf(needle, pos)
    if (idx < 0) return null
    pos = idx + needle.length
    if (idx > 0 && isHopIdChar(summary.charCodeAt(idx - 1))) continue
    let cur = pos
    while (cur < summary.length && (summary[cur] === ' ' || summary[cur] === '\t')) cur += 1
    if (summary[cur] !== ':' && summary[cur] !== '=') continue
    cur += 1
    while (cur < summary.length && (summary[cur] === ' ' || summary[cur] === '\t')) cur += 1
    if (summary[cur] === '"' || summary[cur] === "'") cur += 1
    const start = cur
    while (
      cur < summary.length &&
      cur - start < LEGACY_HOP_ID_MAX_CHARS &&
      isHopIdChar(summary.charCodeAt(cur))
    )
      cur += 1
    if (cur > start) return summary.slice(start, cur)
  }
  return null
}

export interface ParsedCompositeRetest {
  patchBrokeHopId: string | null
  compositeVerdict: CompositeRetestClass | null
  hasStructured: boolean
  retestRunId: string | null
  patchId: string | null
}

const EMPTY_PARSED: ParsedCompositeRetest = Object.freeze({
  patchBrokeHopId: null,
  compositeVerdict: null,
  hasStructured: false,
  retestRunId: null,
  patchId: null,
})

const trimmedOrNull = (v: unknown): string | null =>
  typeof v === 'string' && v.trim() ? v.trim() : null

/** Structured composite retest fields from a retest row, artifact or proof envelope (flat or `compositeRetest`). */
export function parseCompositeRetestObject(raw: unknown): ParsedCompositeRetest {
  if (!raw || typeof raw !== 'object') return EMPTY_PARSED
  const rec = raw as Record<string, unknown>
  const nested =
    rec.compositeRetest && typeof rec.compositeRetest === 'object'
      ? (rec.compositeRetest as Record<string, unknown>)
      : null
  const rawVerdict = rec.compositeVerdict ?? nested?.compositeVerdict
  const rawHop = rec.patchBrokeHopId !== undefined ? rec.patchBrokeHopId : nested?.patchBrokeHopId
  const compositeVerdict = isKnownCompositeVerdict(rawVerdict) ? rawVerdict : null
  return {
    patchBrokeHopId: trimmedOrNull(rawHop),
    compositeVerdict,
    hasStructured: compositeVerdict !== null || rawHop !== undefined || nested !== null,
    retestRunId: trimmedOrNull(rec.retestRunId ?? nested?.retestRunId),
    patchId: trimmedOrNull(rec.patchId ?? nested?.patchId),
  }
}

/** Minimal finding-level retest row shape (server `retest_runs` row or UI detail row). */
export interface CompositeRetestRowLike {
  id?: string | null
  verdict?: string | null
  summary?: string | null
  evidenceIds?: readonly string[] | null
  /** Structured composite fields, read by `parseCompositeRetestObject` when the row carries them. */
  patchBrokeHopId?: string | null
  compositeVerdict?: string | null
}

export interface CompositeRetestMeta {
  patchBrokeHopId: string | null
  compositeVerdict: CompositeRetestClass | null
  patchRetestVerdict: RetestOutcomeClass | null
  hasStructured: boolean
}

/**
 * Resolve the authoritative patch-retest metadata for one composite proof. `latestRetest` must be the
 * newest finding-level retest (by `createdAt`); `retestArtifactsById` holds parsed
 * `composite_patch_retest` artifacts linked through `evidenceIds` (server only — the browser has none).
 */
export function resolveCompositeRetestMeta(
  specProofObj: Record<string, unknown>,
  latestRetest: CompositeRetestRowLike | undefined,
  retestArtifactsById?: ReadonlyMap<string, Record<string, unknown>>,
): CompositeRetestMeta {
  const fromRetestRow = parseCompositeRetestObject(latestRetest)
  let fromArtifact = EMPTY_PARSED
  if (!fromRetestRow.hasStructured && latestRetest && retestArtifactsById) {
    for (const evId of latestRetest.evidenceIds ?? []) {
      const art = retestArtifactsById.get(evId)
      const parsed = art ? parseCompositeRetestObject(art) : EMPTY_PARSED
      if (parsed.hasStructured) {
        fromArtifact = parsed
        break
      }
    }
  }
  const latestOutcome = retestOutcomeOf(latestRetest?.verdict)

  const fromSpecProof = parseCompositeRetestObject(specProofObj)
  const specMatchesLatestRetest = Boolean(
    latestRetest &&
    fromSpecProof.hasStructured &&
    !fromSpecProof.patchId &&
    fromSpecProof.retestRunId !== null &&
    fromSpecProof.retestRunId === latestRetest.id &&
    (!fromSpecProof.compositeVerdict ||
      mapCompositeVerdictToRetestVerdict(fromSpecProof.compositeVerdict) === latestOutcome),
  )

  // R4-H-10: the newest finding-level retest ALWAYS outranks stale `proof_receipt` metadata.
  const primary = latestRetest
    ? fromRetestRow.hasStructured
      ? fromRetestRow
      : fromArtifact.hasStructured
        ? fromArtifact
        : specMatchesLatestRetest
          ? fromSpecProof
          : EMPTY_PARSED
    : !fromSpecProof.patchId
      ? fromSpecProof
      : EMPTY_PARSED

  const compositeVerdict = primary.compositeVerdict
  const patchRetestVerdict = compositeVerdict
    ? mapCompositeVerdictToRetestVerdict(compositeVerdict)
    : latestOutcome

  let patchBrokeHopId = primary.patchBrokeHopId
  // Legacy fallback ONLY when NO structured fields exist anywhere AND the retest verdict is 'fixed'.
  if (!primary.hasStructured && !patchBrokeHopId && latestOutcome === 'fixed') {
    patchBrokeHopId = parseLegacyPatchBrokeHopId(String(latestRetest?.summary ?? ''))
  }
  // Fail-closed invariant: non-fixed verdicts (or an unknown one on an existing retest) NEVER carry a hop.
  if (patchRetestVerdict ? patchRetestVerdict !== 'fixed' : Boolean(latestRetest))
    patchBrokeHopId = null

  return {
    patchBrokeHopId,
    compositeVerdict,
    patchRetestVerdict,
    hasStructured: primary.hasStructured,
  }
}
