/**
 * Neutral wording for machine-written worker briefs (orphan repair, repeat-failure-class backlog briefs).
 *
 * The standalone brief linter (scripts/check-worker-brief.mjs) inspects fences too: a brief quoting merge-log
 * evidence takes the linter's neutral replacements, any line still flagged afterwards is replaced by a pointer to
 * the original evidence, and a note at the top says so. The original text stays in the queue and merge log.
 */
import { createRequire } from 'node:module'

const {
  lintWorkerBrief,
}: {
  lintWorkerBrief(brief: string): {
    findings: readonly { line: number; matched: string; replacement: string }[]
  }
} = createRequire(import.meta.url)('../check-worker-brief.mjs')

/** `brief` unchanged when lint-clean, else rewritten with neutral wording (see the module doc). */
export function neutralizeBriefWording(brief: string): string {
  const { findings } = lintWorkerBrief(brief)
  if (findings.length === 0) return brief
  const lines = brief.split(/\r?\n/)
  for (const { line, matched, replacement } of findings) {
    lines[line - 1] = lines[line - 1]!.replaceAll(matched, replacement)
  }
  for (const { line } of lintWorkerBrief(lines.join('\n')).findings) {
    lines[line - 1] = '(see the original merge log for this evidence)'
  }
  lines.splice(
    2,
    0,
    'This brief uses neutral wording. Consult the original merge log for exact text and paths.',
    '',
  )
  return lines.join('\n')
}
