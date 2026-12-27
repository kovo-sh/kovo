/**
 * Carry the original brief's `## Deliverable Check` section into a machine-generated follow-up brief for the SAME
 * stream (an auto-repair re-dispatch, kovo-dispatch-dag-repair.mts `repairMergeFailedRow`).
 *
 * The worker self-check and the host's pre-enqueue check evaluate the Deliverable Check of the brief the worker ran
 * with. A repair brief built from scratch dropped it, so a cutover-shaped stream (`*-cutover*`, `*-delete-*`,
 * `*-retire-*`) failed `DELIVERABLE_SCHEMA_INVALID` ("requires a ## Deliverable Check block") on an otherwise green
 * branch, and a non-cutover stream silently lost its original rules. Carrying the section verbatim keeps the original
 * job's rules enforced against the repaired tree; a section the original brief carried broken stays broken (fail
 * closed), never repaired or waived here.
 */
import { readFileSync } from 'node:fs'
import { basename } from 'node:path'
import { DELIVERABLE_CHECK_HEADING } from './cutover-manifest-check.mts'

const SECTION_END_RE = /^#{1,2}\s/

/** The raw `## Deliverable Check` section of a brief (heading .. next h1/h2, trimmed), or null when it has none. */
export function deliverableCheckSection(brief: string): string | null {
  const lines = brief.split(/\r?\n/)
  const head = lines.findIndex(l => l.trim() === DELIVERABLE_CHECK_HEADING)
  if (head < 0) return null
  const rest = lines.slice(head + 1)
  const end = rest.findIndex(l => SECTION_END_RE.test(l))
  return [lines[head], ...(end < 0 ? rest : rest.slice(0, end))].join('\n').trimEnd()
}

const hasSection = (text: string): boolean =>
  text.split(/\r?\n/).some(l => l.trim() === DELIVERABLE_CHECK_HEADING)

export type CarriedBrief =
  | { readonly kind: 'carried'; readonly prompt: string }
  | { readonly kind: 'none'; readonly prompt: string }
  | { readonly kind: 'unreadable'; readonly error: string }

/**
 * `prompt` with the original brief's Deliverable Check appended verbatim (`carried`), unchanged when the original has
 * none or `prompt` already carries one (`none`), or `unreadable` when the original brief cannot be read: the caller
 * fails closed (the repair can't know which rules the original job required).
 */
export function carryDeliverableCheck(
  prompt: string,
  originalPromptFile: string,
  readFile: (path: string) => string = p => readFileSync(p, 'utf8'),
): CarriedBrief {
  if (hasSection(prompt)) return { kind: 'none', prompt }
  let original: string
  try {
    original = readFile(originalPromptFile)
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code
    return { kind: 'unreadable', error: code ?? (err instanceof Error ? err.message : String(err)) }
  }
  const section = deliverableCheckSection(original)
  if (section === null) return { kind: 'none', prompt }
  const from = basename(originalPromptFile)
  const note = `Deliverable Check copied verbatim from the original brief (${from}); it is checked before enqueue.`
  return { kind: 'carried', prompt: `${prompt.trimEnd()}\n\n${note}\n\n${section}\n` }
}
