/** Boolean-operand grammar of one guard statement (`roleConditionBypassable` in `policy-model-extractor.ts`). */

/** String literals, trailing `#` / `//` comments and boolean connectives of one statement (grammar, never vocabulary). */
const COND_TOKEN_RE = /'(?:\\.|[^'\\])*'|"(?:\\.|[^"\\])*"|#.*$|\/\/.*$|\|\||&&|\b(?:or|and)\b/g
export const CONTINUED_END_RE = /(?:\|\||&&|\b(?:or|and|not)|[([{,\\])\s*$/
export const CONTINUING_HEAD_RE = /^\s*(?:\|\||&&|(?:or|and)\b|[)\]}])/
/** `text` split at its boolean connectives (string literals kept whole), up to a trailing comment. */
export function boolOperands(text: string): string[] {
  const out: string[] = []
  let from = 0
  for (const t of text.matchAll(COND_TOKEN_RE)) {
    if (t[0][0] === '#' || t[0].startsWith('//')) return [...out, text.slice(from, t.index)]
    if (t[0][0] === "'" || t[0][0] === '"') continue
    out.push(text.slice(from, t.index))
    from = t.index + t[0].length
  }
  return [...out, text.slice(from)]
}
