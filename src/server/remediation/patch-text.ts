/**
 * One line model for remediation patch text (council c76 M7). Every file body, `fixBefore`/`fixAfter` snippet and
 * patched result is viewed through `PatchText`, built once per text: CRLF folds to LF exactly once here, and the
 * terminal LF is dropped structurally (via `endsWithLf`) rather than by per-caller pattern edits.
 *
 * `raw` stays verbatim: the verbatim `fixBefore` admission check and exported patch bytes never read the LF view.
 */
export interface PatchText {
  /** The text exactly as read or supplied. */
  readonly raw: string
  /** `raw` with every CRLF folded to LF. */
  readonly lf: string
  /** Content lines of `lf`: a terminal LF ends the last line instead of opening an empty one; `''` has no lines. */
  readonly lines: readonly string[]
  /** Whether `lf` ends with a line feed. */
  readonly endsWithLf: boolean
}

export function patchText(raw: string): PatchText {
  const lf = raw.replaceAll('\r\n', '\n')
  const endsWithLf = lf.endsWith('\n')
  const lines = lf === '' ? [] : (endsWithLf ? lf.slice(0, -1) : lf).split('\n')
  return { raw, lf, lines, endsWithLf }
}

/** 1-based line number of the `lf` offset `offset` (the count of line feeds strictly before it, plus one). */
export function lineAtOffset(text: PatchText, offset: number): number {
  let line = 1
  for (let at = text.lf.indexOf('\n'); at !== -1 && at < offset; at = text.lf.indexOf('\n', at + 1))
    line += 1
  return line
}
