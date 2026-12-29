/**
 * Reviewer verdict contract of the kernel review loop (`scripts/kernel-review-loop.mjs`): sanitization (zero raw
 * probe strings cross from reviewer to author or stdout), the typed finding taxonomy, and the verdict parser.
 *
 * Taxonomy (KERNEL-REVIEW-FIRST a): every finding carries a `classification`; its `severity` is a pure function of it.
 * P0 = the reviewer claims all three blocking criteria: a script reproduces it, the app in the script behaves as ordinary
 * apps do (`blocking_fp_regression` / `new_oracle_fp`) or the change loses a real catch the base has (`lost_real_catch`),
 * and this change causes it. Everything else is a non-blocking P1 note (`contrived_app_fp`: only an app no ordinary app
 * resembles confirms). A finding WITHOUT a valid classification claims `blocking_fp_regression` / P0. The host repro gate
 * (kernel-review-repro-gate.mts) then runs every P0 claim, and one no script reproduces becomes a note.
 * The effective verdict is derived, never trusted:
 *   - any P0 finding -> REJECTED (a blocking claim beats a reviewer approval);
 *   - zero P0 and the reviewer approved -> APPROVED (P1 advisories are recorded, never blocking);
 *   - zero P0, the reviewer rejected with >= 1 P1 advisory -> ADVISORY (no author fix, no P0 filed);
 *   - the reviewer rejected with zero findings -> REJECTED (fail closed).
 */

/**
 * Rendering-only cap (author prompt / exhaustion summary, `renderFindings`). Parsing, the repro gate and the effective
 * verdict always see EVERY finding: a cap applied before verdict derivation could drop a P0 and flip REJECTED to ADVISORY.
 */
export const MAX_FINDINGS = 8 // kovo-cap: render:lane=reviewer-findings (raw verdict kept as <tag>.reviewer-verdict.json)
export const MAX_FINDING_CHARS = 900 // kovo-cap: render:lane=finding-text

export const FINDING_CLASSIFICATIONS = [
  'blocking_fp_regression',
  'new_oracle_fp',
  'lost_real_catch',
  'contrived_app_fp',
  'pre_existing_monotone',
  'hardening_advisory',
] as const
export type FindingClassification = (typeof FINDING_CLASSIFICATIONS)[number]
export type FindingSeverity = 'P0' | 'P1'
const SEVERITY: Readonly<Record<FindingClassification, FindingSeverity>> = {
  blocking_fp_regression: 'P0',
  new_oracle_fp: 'P0',
  lost_real_catch: 'P0',
  contrived_app_fp: 'P1',
  pre_existing_monotone: 'P1',
  hardening_advisory: 'P1',
}

/** Where a finding's classification comes from, and what the host repro gate (kernel-review-repro-gate.mts) attested. */
export type FindingProvenance =
  | { readonly kind: 'legacy_unclassified' }
  | { readonly kind: 'reviewer_typed' }
  | { readonly kind: 'repro_unverified'; readonly detail: string }
  /** The HEAD repro run faulted (timeout / spawn / signal): no answer and no attestation, so never a blocking P0. */
  | { readonly kind: 'repro_inconclusive'; readonly reproPath: string; readonly detail: string }
  | { readonly kind: 'repro_pre_existing'; readonly reproPath: string; readonly detail: string }
  | { readonly kind: 'repro_verified'; readonly reproPath: string; readonly detail: string }

export type RedblueFinding = {
  /** 1-based position in the reviewer's `findings[]` (names the host-materialized `repro-r<round>-<n>.mjs`). */
  readonly index: number
  readonly file: string | null
  readonly line: number | null
  readonly invariant: string | null
  readonly probeClass: string | null
  readonly summary: string | null
  readonly reproTest: string | null
  readonly classification: FindingClassification
  readonly severity: FindingSeverity
  readonly provenance: FindingProvenance
}

export type ReviewerVerdict = 'APPROVED' | 'REJECTED'
export type EffectiveVerdict = 'APPROVED' | 'REJECTED' | 'ADVISORY'
export type ParsedVerdict = {
  readonly verdict: EffectiveVerdict
  readonly reviewerVerdict: ReviewerVerdict
  /** P0 (blocking) findings. */
  readonly findings: readonly RedblueFinding[]
  /** P1 advisories: recorded, never blocking. */
  readonly advisories: readonly RedblueFinding[]
  /** Raw reviewer repro sources by finding index (host-executed only; never rendered into a prompt or stdout). */
  readonly repros: ReadonlyMap<number, string>
  readonly source: 'verdict_file' | 'stdout'
}

// ------------------------------------------------------------------------------------------------
// Sanitization
// ------------------------------------------------------------------------------------------------
/** Backticked, double-quoted, and standalone single-quoted spans (apostrophes inside words like "can't" are kept). */
const QUOTED_SPAN_RE = /`[^`]*`|"[^"\n]*"|(?<![A-Za-z0-9])'[^'\n]+'(?![A-Za-z0-9])/g
/** Variant-input-shaped token: markup/template/shell metacharacters, percent-escapes, traversal, inner `;`, stray quotes. */
const PROBE_TOKEN_RE =
  /[<>{}$|\\`"]|;(?=\S)|%[0-9a-f]{2}|\.\.[\\/]|(?:^|[^A-Za-z])'|'(?:[^A-Za-z]|$)/i
const URL_RE = /[a-z][a-z0-9+.-]*:\/\//i
/** Credential-shaped: a long alphanumeric run mixing letters and digits (API keys, tokens, hashes). */
const SECRET_RUN_RE = /[A-Za-z0-9]{20,}/g
/**
 * A JS code reference: identifier / dotted or path-like property chain / `file.ts:123`, optionally negated or called,
 * joined by JS binary operators (`a.b === c`, `!exchangeMentions`). Two bare words never match ("quoted probe").
 */
const OPERAND = String.raw`(?:!*[A-Za-z_][\w-]*(?:[.:/#][\w-]+)*(?:\(\))?|\d+)`
/** Operators that survive a second sanitize pass (`<`, `>`, `|` are variant-input metacharacters; rewrites stay stable). */
const OPERATOR = String.raw`(?:===|!==|==|!=|&&|\?\?|=)`
const CODE_EXPR_RE = new RegExp(`^${OPERAND}(?: ${OPERATOR} ${OPERAND})*$`)
const MAX_CODE_REF_CHARS = 120 // kovo-cap: render:lane=finding-code-ref
const KEPT_RE = /\u0001(\d+)\u0001/g
const CONTROL_RE = /[\u0000-\u0008\u000b-\u001f\u007f]/g
export const REDACTED = '[redacted-probe]'

const isSecretShaped = (s: string): boolean =>
  (s.match(SECRET_RUN_RE) ?? []).some(run => /\d/.test(run) && /[A-Za-z]/.test(run))
const isCodeRef = (s: string): boolean =>
  s.length <= MAX_CODE_REF_CHARS && CODE_EXPR_RE.test(s) && !isSecretShaped(s) && !URL_RE.test(s)
const isProbeWord = (w: string): boolean =>
  PROBE_TOKEN_RE.test(w) || URL_RE.test(w) || isSecretShaped(w)

/**
 * Keep code references inside quotes/backticks (unquoted); redact every other quoted span, variant-input-shaped token, URL
 * and credential-shaped run; collapse whitespace; cap length.
 */
export function sanitizeText(text: unknown, maxChars: number = MAX_FINDING_CHARS): string {
  const kept: string[] = []
  const spanned = String(text ?? '')
    .replace(CONTROL_RE, ' ')
    .replace(QUOTED_SPAN_RE, span => {
      const inner = span.slice(1, -1).trim()
      if (!isCodeRef(inner)) return ` ${REDACTED} `
      kept.push(inner)
      return `\u0001${kept.length - 1}\u0001`
    })
  const out: string[] = []
  for (const w of spanned.split(/\s+/).filter(Boolean)) {
    const bare = w.replace(KEPT_RE, 'x')
    const word =
      w !== REDACTED && isProbeWord(bare)
        ? REDACTED
        : w.replace(KEPT_RE, (_, i: string) => kept[Number(i)]!)
    if (word === REDACTED && out.at(-1) === REDACTED) continue
    out.push(word)
  }
  const joined = out.join(' ')
  return joined.length > maxChars ? `${joined.slice(0, maxChars - 1)}…` : joined
}

const safePath = (v: unknown): string | null => {
  const s = String(v ?? '').trim()
  return /^[\w./@-]{1,200}$/.test(s) && !s.split('/').includes('..') ? s : null
}
const safeSlug = (v: unknown, max = 60): string | null => {
  const s = String(v ?? '')
    .trim()
    .toLowerCase()
  return /^[a-z0-9][a-z0-9_.:-]*$/.test(s) ? s.slice(0, max) : null
}
const isClassification = (v: unknown): v is FindingClassification =>
  typeof v === 'string' && (FINDING_CLASSIFICATIONS as readonly string[]).includes(v)

/** A finding re-typed by the host (repro gate): severity always follows the classification. */
export function reclassify(
  f: RedblueFinding,
  classification: FindingClassification,
  provenance: FindingProvenance,
): RedblueFinding {
  return { ...f, classification, severity: SEVERITY[classification], provenance }
}

/**
 * One reviewer finding -> allowlisted, sanitized, typed shape. A missing/invalid classification (including a non-object
 * entry) fails closed to P0. Only a content-free P1 advisory is dropped (`null`): a P0 claim is never discarded, even
 * when sanitization leaves it without a file, summary or invariant.
 */
export function sanitizeFinding(raw: unknown, index: number): RedblueFinding | null {
  const r: Record<string, unknown> =
    raw && typeof raw === 'object' ? (raw as Record<string, unknown>) : {}
  const line = Number.isInteger(r.line) && (r.line as number) > 0 ? (r.line as number) : null
  const summary = sanitizeText(r.summary ?? r.description ?? '')
  const typed = isClassification(r.classification)
  const classification: FindingClassification = typed
    ? (r.classification as FindingClassification)
    : 'blocking_fp_regression'
  const finding: RedblueFinding = {
    index,
    file: safePath(r.file),
    line,
    invariant: sanitizeText(r.invariant ?? '', 160) || null,
    probeClass: safeSlug(r.probeClass ?? r.probe_class),
    summary: summary || null,
    reproTest: safePath(r.reproTest ?? r.repro_test),
    classification,
    severity: SEVERITY[classification],
    provenance: typed ? { kind: 'reviewer_typed' } : { kind: 'legacy_unclassified' },
  }
  return finding.severity === 'P0' || finding.file || finding.summary || finding.invariant
    ? finding
    : null
}

const HOST_REPRO_NOTE: Readonly<Record<FindingProvenance['kind'], string | null>> = {
  legacy_unclassified: 'unclassified (P0 claim, not run by the host)',
  reviewer_typed: null,
  repro_unverified: 'host repro NOT verified',
  repro_inconclusive: 'host repro run faulted (no verdict; not attested)',
  repro_pre_existing: 'host repro answers alike at HEAD AND base (not caused by this change)',
  repro_verified: 'host repro shows this change causes it (HEAD and base differ)',
}

export function formatFinding(f: RedblueFinding, i: number): string {
  const loc = f.file ? `${f.file}${f.line ? `:${f.line}` : ''}` : '(no file)'
  const parts = [`${i + 1}. ${loc}`, `${f.severity} ${f.classification}`]
  if (f.probeClass) parts.push(`probe class ${f.probeClass}`)
  if (f.invariant) parts.push(`invariant: ${f.invariant}`)
  if (f.summary) parts.push(f.summary)
  if (f.reproTest) parts.push(`repro test: ${f.reproTest}`)
  const p = f.provenance
  const note = HOST_REPRO_NOTE[p.kind]
  if (note)
    parts.push(p.kind === 'repro_verified' ? `${note}; run: node ${p.reproPath} <repo-root>` : note)
  if (
    p.kind === 'repro_unverified' ||
    p.kind === 'repro_inconclusive' ||
    p.kind === 'repro_pre_existing'
  )
    parts.push(sanitizeText(p.detail, 200))
  return parts.join(' — ')
}

/**
 * Render findings for a prompt / summary under the MAX_FINDINGS rendering cap, with explicit truncation telemetry
 * (the full list stays in the host-gated verdict file and drives the verdict).
 */
export function renderFindings(fs: readonly RedblueFinding[]): string[] {
  const lines = fs.slice(0, MAX_FINDINGS).map(formatFinding)
  const hidden = fs.length - MAX_FINDINGS
  return hidden > 0
    ? [
        ...lines,
        `… ${hidden} more finding(s) not rendered (render cap ${MAX_FINDINGS}; full list in the host-gated verdict file)`,
      ]
    : lines
}

/** Host-gated record of one finding (the rewritten verdict file, events): repro fields derive from the provenance. */
export function findingRecord(f: RedblueFinding): Record<string, unknown> {
  const p = f.provenance
  const { provenance: _, ...rest } = f
  return {
    ...rest,
    reproGate: p.kind,
    reproVerified: p.kind === 'repro_verified' || p.kind === 'repro_pre_existing',
    reproPath: p.kind === 'repro_verified' || p.kind === 'repro_pre_existing' ? p.reproPath : null,
    reproDiagnostic:
      p.kind === 'repro_unverified' ||
      p.kind === 'repro_inconclusive' ||
      p.kind === 'repro_pre_existing' ||
      p.kind === 'repro_verified'
        ? sanitizeText(p.detail, 300)
        : null,
  }
}

/** Split typed findings by severity and derive the effective verdict (module doc). */
export function withFindings(
  base: Pick<ParsedVerdict, 'reviewerVerdict' | 'repros' | 'source'>,
  all: readonly RedblueFinding[],
): ParsedVerdict {
  const findings = all.filter(f => f.severity === 'P0')
  const advisories = all.filter(f => f.severity === 'P1')
  const verdict: EffectiveVerdict =
    findings.length > 0
      ? 'REJECTED'
      : base.reviewerVerdict === 'APPROVED'
        ? 'APPROVED'
        : advisories.length > 0
          ? 'ADVISORY'
          : 'REJECTED'
  return { ...base, verdict, findings, advisories }
}

/** The host-gated verdict document the loop writes back over the reviewer's verdict file (raw copy kept beside it). */
export function gatedVerdictDoc(v: ParsedVerdict): Record<string, unknown> {
  return {
    verdict: v.verdict,
    reviewerVerdict: v.reviewerVerdict,
    hostGated: true,
    findings: [...v.findings, ...v.advisories].sort((a, b) => a.index - b.index).map(findingRecord),
  }
}

const VERDICT_LINE_RE = /^\s*VERDICT:\s*(APPROVED|REJECTED)\b/im
const BULLET_RE = /^\s*(?:[-*]|\d+[.)])\s+/

/**
 * Parse the reviewer verdict: the structured verdict file wins; else a `VERDICT: APPROVED|REJECTED` line in the
 * dispatch summary (bullet lines after it become findings). Returns `null` when no verdict is present (fail closed).
 * A verdict file token `ADVISORY` (the loop's own host-gated rewrite) is a non-approving verdict.
 */
export function parseVerdict({
  verdictFileText,
  stdoutText,
}: { verdictFileText?: string; stdoutText?: string } = {}): ParsedVerdict | null {
  if (verdictFileText && verdictFileText.trim()) {
    let doc: Record<string, unknown> | null
    try {
      doc = JSON.parse(verdictFileText) as Record<string, unknown>
    } catch {
      doc = null
    }
    const token = String(doc?.verdict ?? '')
      .trim()
      .toUpperCase()
    if (doc && (token === 'APPROVED' || token === 'REJECTED' || token === 'ADVISORY')) {
      const rawFindings = Array.isArray(doc.findings) ? (doc.findings as unknown[]) : []
      const repros = new Map<number, string>()
      rawFindings.forEach((f, i) => {
        const src =
          f && typeof f === 'object' ? (f as Record<string, unknown>).reproScript : undefined
        if (typeof src === 'string' && src.trim()) repros.set(i + 1, src)
      })
      const all = rawFindings.map((f, i) => sanitizeFinding(f, i + 1)).filter(f => f !== null)
      const reviewerVerdict: ReviewerVerdict = token === 'APPROVED' ? 'APPROVED' : 'REJECTED'
      return withFindings({ reviewerVerdict, repros, source: 'verdict_file' }, all)
    }
  }
  const text = String(stdoutText ?? '')
  const m = VERDICT_LINE_RE.exec(text)
  if (!m) return null
  const after = text
    .slice(m.index + m[0].length)
    .split('\n')
    .slice(1)
  const all = after
    .filter(l => BULLET_RE.test(l))
    .map((l, i) => sanitizeFinding({ summary: l.replace(BULLET_RE, '') }, i + 1))
    .filter(f => f !== null)
  const reviewerVerdict: ReviewerVerdict =
    m[1]!.toUpperCase() === 'APPROVED' ? 'APPROVED' : 'REJECTED'
  return withFindings({ reviewerVerdict, repros: new Map(), source: 'stdout' }, all)
}

/** Compact, sanitized summary of a red test run: failing test names + first assertion lines (never raw bodies). */
export function summarizeTestFailure(output: string, maxLines = 12): string[] {
  const keep: string[] = []
  for (const line of String(output ?? '').split('\n')) {
    const t = line.trim()
    if (/^(?:✖|not ok)\b/.test(t) && !/failing tests:$/.test(t)) keep.push(t)
    else if (/^(?:AssertionError|Error|TypeError)\b/.test(t) || /^\d+x \S+\//.test(t)) keep.push(t)
    if (keep.length >= maxLines) break
  }
  return [...new Set(keep)].map(l => sanitizeText(l, 220))
}
