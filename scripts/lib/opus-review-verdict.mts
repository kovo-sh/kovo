/**
 * Reviewer-output parsing and verdict assembly for the 8-Rule Architecture & Seam Gate (scripts/opus-diff-review.mjs):
 * parse one shard's reviewer stdout into typed findings, merge findings across shards, and apply commit-trailer
 * overrides into the final PASS / BLOCK verdict.
 */
import { isAbsolute, relative, resolve } from 'node:path'
import { isClaudeLoginPrompt } from './dispatch-claude-auth.mts'
import { isExpectedModel } from './dispatch-frame-inspector.mts'
import { AUTH_MISSING_REASON } from './opus-diff-review-remote.mts'
import { parseOpusQuotaOutage } from './opus-quota-outage.mts'
import { REVIEWER_OUTAGE_REASON } from './review-proxy-outage.mts'
import { SEAM_RULE_IDS, seamFindingSeverity } from './seam-rules-contract.mts'

export type ReviewerFailover = 'auth' | 'outage'

export interface ReviewFinding {
  severity: string
  ruleId: string
  file: string
  line: number | null
  proof: string
  edge?: string
}

export interface ReviewOverride {
  ruleId: string
  files: string[]
  reason: string
  commit: string
}

function extractJson(text: unknown): any {
  const s = String(text)
    .trim()
    .replace(/^```(?:json)?\s*\n?/i, '')
    .replace(/\n?```\s*$/, '')
    .trim()
  try {
    return JSON.parse(s)
  } catch {
    /* fall through to the outermost-object scan */
  }
  const a = s.indexOf('{')
  const b = s.lastIndexOf('}')
  if (a < 0 || b <= a) throw new Error('no JSON object in reviewer output')
  return JSON.parse(s.slice(a, b + 1))
}

function normalizeFile(file: unknown, cwd: string): string {
  let f = String(file || '')
    .trim()
    .replace(/^\.\//, '')
  if (cwd && isAbsolute(f)) f = relative(resolve(cwd), f)
  return f
}

/** The reviewer's result text on one line (control characters and line breaks collapsed) for a failure reason. */
export const resultLine = (text: unknown): string =>
  String(text)
    .replace(/[\u0000-\u001f\u007f]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()

/**
 * Typed failure of a reviewer `is_error` result text: the CLI login prompt is `auth`, a typed quota outage
 * (opus-quota-outage `parseOpusQuotaOutage`: HTTP 429 / 503 API error) is `outage`, anything else null (a plain
 * review failure). The reason keeps the sanitized result text.
 */
export function classifyReviewerResult(
  text: unknown,
): { failover: ReviewerFailover; reason: string } | null {
  const line = resultLine(text)
  if (isClaudeLoginPrompt(line))
    return { failover: 'auth', reason: `${AUTH_MISSING_REASON}: ${line}` }
  const outage = parseOpusQuotaOutage(String(text))
  if (outage) return { failover: 'outage', reason: `${REVIEWER_OUTAGE_REASON}: ${outage}: ${line}` }
  return null
}

/** An `is_error` reviewer envelope; `failover` is its typed class ('auth' | 'outage') or null. */
export class ReviewerEnvelopeError extends Error {
  failover: ReviewerFailover | null
  constructor(message: string, failover: ReviewerFailover | null) {
    super(message)
    this.failover = failover
  }
}

/**
 * Parse reviewer stdout: a claude `--output-format json` envelope (checked for is_error / model downgrade)
 * or a bare verdict object. Throws on anything malformed (the caller degrades to DEGRADED_ASYNC), including a payload
 * whose every finding is out of contract, or a drop (a self-declared P0, or any drop under BLOCK) that leaves no P0 (a
 * lone out-of-contract non-P0 finding is dropped with a stderr warning); an `is_error`
 * envelope throws a ReviewerEnvelopeError carrying its typed class and the sanitized result text. `expectedModel` is
 * the pinned reviewer model (opus-diff-review `parseReviewOutput` binds REVIEW_MODEL).
 */
export function parseReviewerStdout(
  stdout: unknown,
  { cwd, expectedModel }: { cwd: string; expectedModel: string },
): { reviewerVerdict: 'PASS' | 'BLOCK'; findings: ReviewFinding[] } {
  let obj = extractJson(stdout)
  if (obj && typeof obj === 'object' && !('verdict' in obj) && typeof obj.result === 'string') {
    if (obj.is_error) {
      const typed = classifyReviewerResult(obj.result)
      const why = typed ? typed.reason : resultLine(obj.result)
      throw new ReviewerEnvelopeError(
        `reviewer error envelope (${obj.subtype || 'is_error'}): ${why}`,
        typed?.failover ?? null,
      )
    }
    const models = Object.keys(obj.modelUsage || {})
    if (models.length && !models.some(m => isExpectedModel(m, expectedModel)))
      throw new Error(`model-mismatch: ${models.join(',')}`)
    obj = extractJson(obj.result)
  }
  if (!obj || !['PASS', 'BLOCK'].includes(obj.verdict) || !Array.isArray(obj.findings))
    throw new Error('reviewer JSON missing verdict/findings')
  // One out-of-contract non-P0 finding (a stray P2, an unknown-rule P1) is dropped with a warning, never allowed to
  // erase the valid P0/P1 findings beside it; a payload whose every finding is out of contract, or a drop (a self-declared
  // P0, or any drop under BLOCK) that leaves no surviving P0, stays malformed (fail closed).
  const invalid: string[] = []
  const droppedSeverities: string[] = []
  const findings: ReviewFinding[] = obj.findings.flatMap((f: any, i: number): ReviewFinding[] => {
    const ruleId = String(f?.ruleId || '').toUpperCase()
    const severity = String(f?.severity || '').toUpperCase()
    if (!SEAM_RULE_IDS.includes(ruleId) || (severity !== 'P0' && severity !== 'P1')) {
      droppedSeverities.push(severity)
      invalid.push(
        `finding #${i} has invalid ruleId/severity (${ruleId || '?'}/${severity || '?'})`,
      )
      return []
    }
    const file = normalizeFile(f.file, cwd)
    const out: ReviewFinding = {
      severity: seamFindingSeverity(ruleId, file, severity),
      ruleId,
      file,
      line: Number.isInteger(f.line) ? f.line : null,
      proof: String(f.proof || ''),
    }
    if (f.edge) out.edge = String(f.edge)
    return [out]
  })
  if (invalid.length > 0 && findings.length === 0) throw new Error(invalid.join('; '))
  // Fail closed rather than let a drop turn BLOCK into PASS: when no in-contract P0 survives, a dropped finding that
  // self-declared P0, or a reviewer BLOCK, makes the whole shard malformed (the caller degrades it). A surviving P0
  // already BLOCKs, so throwing then would degrade a confirmed P0 into a non-blocking DEGRADED_ASYNC.
  const p0Survives = findings.some(f => f.severity === 'P0')
  const blockerLost =
    invalid.length > 0 &&
    !p0Survives &&
    (droppedSeverities.includes('P0') || obj.verdict === 'BLOCK')
  if (blockerLost)
    throw new Error(`out-of-contract finding would erase a reviewer BLOCK: ${invalid.join('; ')}`)
  for (const why of invalid) process.stderr.write(`opus-review: dropped out-of-contract ${why}\n`)
  return { reviewerVerdict: obj.verdict, findings }
}

/**
 * Merge findings from every review shard into one list. A finding repeated by another shard (same rule + file +
 * line, or same proof when no line) collapses into its first occurrence, upgraded to P0 when any copy is P0;
 * findings within one shard are kept verbatim. First-seen order is preserved.
 */
export function mergeShardFindings(findingLists: ReviewFinding[][]): ReviewFinding[] {
  const out: ReviewFinding[] = []
  const seen = new Map<string, { shard: number; index: number }>()
  findingLists.forEach((list, shard) => {
    for (const f of list) {
      const key = [f.ruleId, f.file, f.line ?? `proof:${f.proof}`].join('\0')
      const prev = seen.get(key)
      if (!prev || prev.shard === shard) {
        seen.set(key, { shard, index: out.length })
        out.push(f)
        continue
      }
      if (f.severity === 'P0' && out[prev.index].severity !== 'P0') out[prev.index] = f
    }
  })
  return out
}

/** Downgrade findings an override covers (same rule AND a file its commit changed); BLOCK iff an un-overridden P0 remains. */
export function applyOverrides(findings: ReviewFinding[], overrides: ReviewOverride[]) {
  const out = findings.map(f => {
    const o = overrides.find(
      x => x.ruleId === f.ruleId && x.files.includes(String(f.file ?? '').replace(/^\.\//, '')),
    )
    return o
      ? { ...f, overridden: true, overrideReason: o.reason, overrideCommit: o.commit }
      : { ...f, overridden: false }
  })
  const blocking = out.filter(f => f.severity === 'P0' && !f.overridden)
  return { verdict: blocking.length ? 'BLOCK' : 'PASS', findings: out, blocking }
}
