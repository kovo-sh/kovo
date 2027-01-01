/**
 * The answer of a review job (prove-review-job.mts), read at the boundary: the one fenced `json` block of its final
 * message. Anything that is not exactly the asked shape throws; it is never read as "no bugs".
 */
import { z } from 'zod'

const text = z.string().trim().min(1)
const claim = {
  /** Where the wrong code is. */
  file: text,
  line: z.int().positive(),
  input: text,
  wrongResult: text,
  severity: z.enum(['P0', 'P1', 'P2']),
  /** Why a maintainer would call it a bug. */
  whyBug: text,
  proofFile: text,
  /** The test's name; inside `describe` blocks their names come first, joined by ` > `. */
  testName: text,
}
const Claim = z.discriminatedUnion('kind', [
  z.strictObject({ kind: z.literal('regression'), ...claim }),
  /** `lostFinding`: the real finding of Kovo that is lost; null when none is. */
  z.strictObject({ kind: z.literal('old_gap'), ...claim, lostFinding: text.nullable() }),
])
export type Claim = z.infer<typeof Claim>

/** `review` names the job, so a block quoted from somewhere else is not taken for its answer. */
const Answer = z.strictObject({ review: z.string(), findings: z.array(Claim) })

export class UnreadableAnswerError extends Error {}

/** The claims in `message`, the final message of the review job `review`. */
export function parseAnswer(message: string, review: string): Claim[] {
  const blocks = [...message.matchAll(/^```json[ \t]*\r?\n([\s\S]*?)^```[ \t]*\r?$/gm)]
  if (blocks.length !== 1)
    throw new UnreadableAnswerError(`the answer has ${blocks.length} json blocks, not one`)
  let value: unknown
  try {
    value = JSON.parse(blocks[0]![1]!)
  } catch (err) {
    throw new UnreadableAnswerError(`the answer is no JSON: ${(err as Error).message}`)
  }
  const read = Answer.safeParse(value)
  if (!read.success)
    throw new UnreadableAnswerError(`the answer has another shape: ${z.prettifyError(read.error)}`)
  if (read.data.review !== review)
    throw new UnreadableAnswerError(`the answer is for ${read.data.review}, not for ${review}`)
  return read.data.findings
}
