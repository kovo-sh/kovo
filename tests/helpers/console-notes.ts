/** Round-1 `console.log(label, detail)` lines of a non-confirmed proof outcome as `{ label: detail }` (last wins). */
export function consoleNotesOf(out: {
  readonly console?: { readonly round1: readonly string[] } | undefined
}): Record<string, string> {
  const notes: Record<string, string> = {}
  for (const line of out.console?.round1 ?? []) {
    const i = line.indexOf(' ')
    notes[i < 0 ? line : line.slice(0, i)] = i < 0 ? '' : line.slice(i + 1)
  }
  return notes
}

/** Every console line of both rounds of a non-confirmed proof outcome, newline-joined (for `^...$`m matching). */
export function consoleTextOf(out: {
  readonly console?:
    | { readonly round1: readonly string[]; readonly round2: readonly string[] }
    | undefined
}): string {
  return [...(out.console?.round1 ?? []), ...(out.console?.round2 ?? [])].join('\n')
}
