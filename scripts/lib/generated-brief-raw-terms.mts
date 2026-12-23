/**
 * The one raw-terms rule for machine-generated worker briefs (merge-train orphan sweep, ci-auto-heal, post-merge P0
 * dispatch and its widened retry): neutralize the prose (`neutralizeSecurityBriefText`), then take the dispatcher's
 * `--allow-raw-security-terms` escape hatch only when every remaining lint finding is a raw-term wording finding
 * (a verbatim file path, branch or code span the neutralizer must not rewrite). Any other finding (home path,
 * Deliverable Check, lease baseline, ...) keeps the flag off, so the dispatcher's lint still rejects the brief; a
 * clean brief never takes the flag.
 */
import { createRequire } from 'node:module'
import { redact } from './log-redact.mts'

interface BriefLintModule {
  lintWorkerBrief(
    text: string,
    opts: { stream: string },
  ): { ok: boolean; findings: ReadonlyArray<{ id: string }> }
  neutralizeSecurityBriefText(text: string): string
  BRIEF_LINT_RULES: ReadonlyArray<{ id: string }>
  ALLOW_RAW_SECURITY_TERMS_FLAG: string
}
// Synchronous load (like worker-brief-neutral.mts): a top-level `await import` here would race that module's
// `require` of the same file in one import graph (ERR_REQUIRE_ESM_RACE_CONDITION).
const { lintWorkerBrief, neutralizeSecurityBriefText, BRIEF_LINT_RULES, ALLOW_RAW_SECURITY_TERMS_FLAG } =
  createRequire(import.meta.url)('../check-worker-brief.mjs') as BriefLintModule

const RAW_TERM_RULE_IDS: ReadonlySet<string> = new Set(BRIEF_LINT_RULES.map(r => r.id))

export { ALLOW_RAW_SECURITY_TERMS_FLAG }

/** A generated brief ready to write (`text` is neutralized + redacted) and whether it needs the raw-terms flag. */
export interface GeneratedBrief {
  readonly text: string
  readonly allowRawSecurityTerms: boolean
}

/** Neutralize `text` and decide the raw-terms flag against the lint the dispatcher runs for `stream`. */
export function generatedBriefRawTerms(text: string, { stream }: { stream: string }): GeneratedBrief {
  const neutral = redact(neutralizeSecurityBriefText(text))
  const { ok, findings } = lintWorkerBrief(neutral, { stream })
  return {
    text: neutral,
    allowRawSecurityTerms: !ok && findings.every(f => RAW_TERM_RULE_IDS.has(f.id)),
  }
}

/** The dispatcher argv suffix for a generated brief: the raw-terms flag, or nothing. */
export const rawTermsArgv = (b: GeneratedBrief): string[] =>
  b.allowRawSecurityTerms ? [ALLOW_RAW_SECURITY_TERMS_FLAG] : []
