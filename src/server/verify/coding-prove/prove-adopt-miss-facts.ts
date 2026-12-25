/**
 * The masked, clipped response preview every unusable-response `adoptRecordedValue` refusal shows (`layer: verify`,
 * selection only). A host-minted plaintext never reaches the refusal: previews show minted values as their handles.
 */
import { ADOPT_RESPONSE_SNIPPET_MAX_CHARS } from '../../core/budgets/run-safety-budgets-nonauthz.ts'

/**
 * The clipped (`ADOPT_RESPONSE_SNIPPET_MAX_CHARS`, clip stated) preview of a body with every host-minted plaintext
 * replaced by its handle (`maskMinted`). When the body carries a minted value the window is centred on the first
 * one, so the worker sees the markup around its own row; otherwise it is the body's head.
 */
export function maskedPreviewFacts(body: string, maskMinted: (text: string) => string): string {
  const masked = maskMinted(body)
  let firstMasked = 0
  while (firstMasked < masked.length && masked[firstMasked] === body[firstMasked]) firstMasked += 1
  const carries = masked !== body
  const start = !carries
    ? 0
    : Math.max(
        0,
        Math.min(
          firstMasked - Math.floor(ADOPT_RESPONSE_SNIPPET_MAX_CHARS / 2),
          masked.length - ADOPT_RESPONSE_SNIPPET_MAX_CHARS,
        ),
      )
  const end = Math.min(masked.length, start + ADOPT_RESPONSE_SNIPPET_MAX_CHARS)
  const preview = JSON.stringify(masked.slice(start, end))
  const clip =
    start > 0
      ? ` (chars ${start}-${end} of ${masked.length})`
      : end < masked.length
        ? ` (first ${ADOPT_RESPONSE_SNIPPET_MAX_CHARS} of ${masked.length} chars)`
        : ''
  const note = carries ? ' (host-minted values shown as their handles)' : ''
  return ` preview=${preview}${clip}${note}`
}
