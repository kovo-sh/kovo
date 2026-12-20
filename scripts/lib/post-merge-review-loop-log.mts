/**
 * Readers of one async kernel post-merge review's kernel review loop log dir (kernel-post-merge-review.mts `reviewOnce`;
 * the loop is `scripts/kernel-review-loop.mjs`, one round). The loop's own typed JSONL events (`loop.jsonl`) are the
 * authority: its exit / stdout fold every reviewer failure into `status=error exit=1`.
 */
import { join } from 'node:path'
import { readFileTextOrNull } from './file-lock.mts'
import { isReviewerAuthFailure } from './post-merge-review-health.mts'
import type { FindingProvenance, ParsedVerdict, RedblueFinding } from './kernel-review-verdict.mts'

export type { RedblueFinding }
/** The loop's own verdict parser output (`kernel-review-loop.mjs` `parseVerdict`, kernel-review-verdict.mts). */
export type LoopVerdict = ParsedVerdict | null
export interface RedblueLib {
  parseVerdict: (src: { verdictFileText: string; stdoutText: string }) => LoopVerdict
  DEFAULT_FUZZ_TEST: string
  OUTPUT_TAIL_BYTES: number
}

/** A round's file text, '' when absent (the loop treats an absent verdict file / output the same way). */
function readRoundText(file: string): string {
  return readFileTextOrNull(file) ?? ''
}

/**
 * The host repro gate's provenance of one finding of the loop's host-gated verdict file (`gatedVerdictDoc` /
 * `findingRecord`: `reproGate` + `reproPath` + `reproDiagnostic`). Re-parsing that file types every classified
 * finding `reviewer_typed`; this restores what the host attested. A record that does not carry a well-formed host
 * attestation keeps the parser's provenance (never an upgrade to verified, never a downgrade of a P0).
 */
function hostProvenance(rec: unknown, parsed: FindingProvenance): FindingProvenance {
  const r: Record<string, unknown> =
    rec && typeof rec === 'object' ? (rec as Record<string, unknown>) : {}
  const detail = typeof r.reproDiagnostic === 'string' ? r.reproDiagnostic : ''
  if (r.reproGate === 'repro_unverified') return { kind: 'repro_unverified', detail }
  if (r.reproGate === 'legacy_unclassified') return { kind: 'legacy_unclassified' }
  if (
    (r.reproGate === 'repro_verified' || r.reproGate === 'repro_pre_existing') &&
    typeof r.reproPath === 'string'
  )
    return { kind: r.reproGate, reproPath: r.reproPath, detail }
  return parsed
}

/**
 * Classify round 1 exactly as the loop did: its `parseVerdict` over the structured verdict file AND the reviewer's
 * stdout (tee'd in full to `review-r1.stdout.log`; the loop parsed only its last OUTPUT_TAIL_BYTES). Reading only the
 * verdict file would turn a stdout-only `VERDICT: REJECTED` into a review error, which the next landing re-rolls.
 * A verdict-file parse carries the host repro gate's per-finding provenance (`hostProvenance`).
 */
export function readLoopVerdict(rb: RedblueLib, logDir: string): LoopVerdict {
  const verdictFileText = readRoundText(join(logDir, 'review-r1.verdict.json'))
  const parsed = rb.parseVerdict({
    verdictFileText,
    stdoutText: readRoundText(join(logDir, 'review-r1.stdout.log')).slice(-rb.OUTPUT_TAIL_BYTES),
  })
  if (parsed?.source !== 'verdict_file') return parsed
  const doc = JSON.parse(verdictFileText) as { findings?: unknown }
  const recs: readonly unknown[] = Array.isArray(doc.findings) ? doc.findings : []
  const restore = (f: RedblueFinding): RedblueFinding => ({
    ...f,
    provenance: hostProvenance(recs[f.index - 1], f.provenance),
  })
  return {
    ...parsed,
    findings: parsed.findings.map(restore),
    advisories: parsed.advisories.map(restore),
  }
}

/**
 * How a final-round loop verdict settles the async review (R305-FLOOD-HOLISTIC-FIX):
 *   - `rejected`: >= 1 blocking finding, i.e. `severity === 'P0'` that the host repro gate did not mark
 *     `repro_unverified` (an unclassified P0 stays blocking), or a rejection with no findings at all (fail closed);
 *   - `advisory`: zero blocking findings and >= 1 P1 (`pre_existing_monotone` / `hardening_advisory`, or an
 *     unverified claim): settled once, recorded as non-cascading P1 backlog, never a fix-forward or a re-run;
 *   - `none`: no verdict, or an approval that failed the loop's own gates (a `review_error`).
 */
export type LoopSettlement =
  | {
      readonly kind: 'rejected'
      readonly blocking: readonly RedblueFinding[]
      readonly advisories: readonly RedblueFinding[]
    }
  | { readonly kind: 'advisory'; readonly advisories: readonly RedblueFinding[] }
  | { readonly kind: 'none' }

export function settleLoopVerdict(v: LoopVerdict): LoopSettlement {
  if (v === null || v.verdict === 'APPROVED') return { kind: 'none' }
  const all = [...v.findings, ...v.advisories].sort((a, b) => a.index - b.index)
  const blocks = (f: RedblueFinding) =>
    f.severity === 'P0' && f.provenance.kind !== 'repro_unverified'
  const blocking = all.filter(blocks)
  const advisories = all.filter(f => !blocks(f))
  if (blocking.length) return { kind: 'rejected', blocking, advisories }
  if (advisories.length) return { kind: 'advisory', advisories }
  // A rejection without findings: fail closed to one unclassified P0.
  const fallback: RedblueFinding = {
    ...{ index: 0, file: null, line: null, invariant: null, probeClass: null, reproTest: null },
    summary: 'reviewer REJECTED without structured findings',
    classification: 'blocking_fp_regression',
    severity: 'P0',
    provenance: { kind: 'legacy_unclassified' },
  }
  return { kind: 'rejected', blocking: [fallback], advisories: [] }
}

/** What an errored attempt's `loop.jsonl` says about it. */
export interface RedblueAttemptLog {
  /** A dispatch exited with the reviewer CLI's unauthenticated outcome (`{ kind: 'dispatch', code }`). */
  readonly authMissing: boolean
  /** The independent approval-gate failures of the attempt's last `approval_gates` event ([] when none failed). */
  readonly gateFailures: readonly string[]
}

/**
 * Read `<logDir>/loop.jsonl`. A missing file or an unparseable line is no evidence: not an auth outage and no gate
 * failure (the error stays `review_failed`, which the next landing re-dispatches).
 */
export function readRedblueAttemptLog(logDir: string): RedblueAttemptLog {
  const file = join(logDir, 'loop.jsonl')
  const text = readFileTextOrNull(file)
  if (text === null) return { authMissing: false, gateFailures: [] }
  let authMissing = false
  let gateFailures: readonly string[] = []
  for (const line of text.split('\n')) {
    if (!line.trim()) continue
    let ev: unknown
    try {
      ev = JSON.parse(line)
    } catch {
      continue // a torn line is no evidence (see the doc above)
    }
    const e = (ev && typeof ev === 'object' ? ev : {}) as Record<string, unknown>
    if (e.kind === 'dispatch' && isReviewerAuthFailure({ exit: e.code, text: '' }))
      authMissing = true
    if (e.kind === 'approval_gates')
      gateFailures = Array.isArray(e.gateFailures) ? e.gateFailures.map(String) : []
  }
  return { authMissing, gateFailures }
}
