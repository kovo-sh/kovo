/** The one write path of operator free text: lead, Tier 3, finding-triage and patch-review notes all store through it. */
import { OPERATOR_NOTE_MAX_CHARS } from '../core/budgets/run-safety-budgets-storage.ts'
import { redact } from '../redact.ts'
import { InvariantError } from './store-session.ts'

/** Operator free text is redacted before it is stored; an over-ceiling note fails closed (never truncated). */
export function storedOperatorNote(
  note: string | null | undefined,
  subject: string,
): string | null {
  const cleaned = redact(note ?? '').trim()
  if (cleaned.length > OPERATOR_NOTE_MAX_CHARS) {
    throw new InvariantError(
      'invariant.operator_note_too_long',
      `${subject} operator note is ${cleaned.length} chars; the ceiling is ${OPERATOR_NOTE_MAX_CHARS}.`,
    )
  }
  return cleaned || null
}
