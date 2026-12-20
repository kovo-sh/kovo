/**
 * `kovo-run -e '<code>'`: an inline script source. The code is the round's script exactly like a heredoc / stdin script
 * (same preflight, same round, same `r<N>` explore staging), so `-e` is one more spelling of the ONE script input,
 * never a second execution path. A stdin script and `-e` together are a usage error (one source per run).
 */

/** The inline-script short flag. */
export const KOVO_RUN_INLINE_FLAG = '-e'

/** The help line naming the inline form. */
export const KOVO_RUN_INLINE_USAGE =
  "inline script: kovo-run --prove [<oracle>] -e '<code>' | kovo-run -e '<code>' (same preflight + round as a heredoc)"

/**
 * Consume `-e <code>` at `argv[i]`: the code and the index of its last token, or a usage reason. `seen` is the code an
 * earlier `-e` already named (a repeat fails closed).
 */
export function inlineScriptAt(
  argv: readonly string[],
  i: number,
  seen: string | undefined,
): { readonly code: string; readonly next: number } | string {
  if (seen !== undefined) return '-e given twice'
  const code = argv[i + 1]
  if (code === undefined || code.trim() === '')
    return "-e needs inline script code: kovo-run -e '<code>'"
  return { code, next: i + 1 }
}

/** The round's ONE script source: the `-e` code or the non-blank stdin / heredoc script (both: a usage reason). */
export function kovoRunScriptOf(
  inline: string | undefined,
  stdin: string | undefined,
): { readonly script: string | undefined } | { readonly usage: string } {
  const piped = stdin?.trim() ? stdin : undefined
  if (inline === undefined) return { script: piped }
  if (piped !== undefined)
    return { usage: 'kovo-run: pass either -e <code> or a stdin / heredoc script, not both' }
  return { script: inline }
}
