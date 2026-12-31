/**
 * What the author of a rejected kernel change reads: every blocking finding of the rejection in full, without the rest of
 * the review. The findings come from the reviewer's verdict line (`KERNEL_REVIEW_VERDICT {...}`), which the dispatch
 * summary never cuts; the reviewer's prose around it is dropped. A rejection that names no blocking finding there (a fuzzer
 * rejection, an unreadable verdict line) has no such extract, and its reader passes on the whole text.
 */
import { parseVerdict } from './kernel-review-verdict.mts'
import { reviewVerdictFromStdout } from './kovo-dispatch-review-commit.mts'

/** Heads the lines of the host repro gate in a rejection; a blank line ends them. */
const HOST_FINDINGS_HEADING = 'host-verified findings:'

/** The rejection `text` with the verdict line of the session that made it, when `text` does not hold one already. */
export function withVerdictLine(text: string, stdout: unknown): string {
  if (reviewVerdictFromStdout(text).kind !== 'absent') return text
  const line = String(stdout ?? '')
    .split('\n')
    .findLast(l => reviewVerdictFromStdout(l).kind !== 'absent')
  return line === undefined ? text : `${text}\n${line.trim()}`
}

/** A rejection whose findings this host reproduced: its marker line, the gate's lines, then what the reviewer said. */
export function hostVerifiedRejection(rejection: string, blocking: readonly string[]): string {
  const [marker, ...rest] = rejection.split('\n')
  return [marker, HOST_FINDINGS_HEADING, ...blocking, '', ...rest].join('\n')
}

function hostFindingLines(text: string): string[] {
  const lines = text.split('\n')
  const at = lines.indexOf(HOST_FINDINGS_HEADING)
  if (at < 0) return []
  const end = lines.indexOf('', at)
  return [...lines.slice(at, end < 0 ? undefined : end), '']
}

/** Every field the reviewer gave, whole: a field this host does not know is still part of the finding. */
function findingLines(raw: unknown, n: number, of: number): string[] {
  const fields =
    raw && typeof raw === 'object' ? Object.entries(raw) : [['finding', raw] as [string, unknown]]
  return [
    `Blocking finding ${n} of ${of}`,
    ...fields.map(([key, value]) => {
      const text = typeof value === 'string' ? value.trim() : JSON.stringify(value)
      return text.includes('\n') ? `${key}:\n${text}` : `${key}: ${text}`
    }),
    '',
  ]
}

/** The blocking findings of a rejection in full, or null when its verdict line names none. */
function blockingFindings(text: string): string | null {
  const session = reviewVerdictFromStdout(text)
  if (session.kind !== 'verdict') return null
  const { findings, verdict } = session
  // The repro gate's own reading of what blocks: an unclassified finding does.
  const claims =
    parseVerdict({ verdictFileText: JSON.stringify({ verdict: 'REJECTED', findings }) })
      ?.findings ?? []
  if (claims.length === 0) return null
  const counterexample = verdict.verdict === 'reject' ? verdict.counterexample?.trim() : null
  return [
    ...hostFindingLines(text),
    ...claims.flatMap((f, i) => findingLines(findings[f.index - 1], i + 1, claims.length)),
    ...(counterexample ? [`counterexample: ${counterexample}`] : []),
  ]
    .join('\n')
    .trim()
}

/** The current rejection as its author reads it: the marker line and the blocking findings, else the whole text. */
export function authorRejection(text: string): string {
  const findings = blockingFindings(text)
  const [marker] = text.split('\n', 1)
  return findings === null ? text : `${marker}\n${findings}`
}

/** A saved rejection (kernel-review-reject-log.mts) as an author reads it: its header and blocking findings, else all of it. */
export function authorRejectNote(note: string): string {
  const findings = blockingFindings(note)
  const [header] = note.split('\n## ', 1)
  return findings === null ? note : `${header!.trim()}\n\n${findings}`
}
