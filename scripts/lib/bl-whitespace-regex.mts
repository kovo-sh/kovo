/** Whitespace-only regex exemption for the bl-heuristic ratchet (REGEX-BURNDOWN-POLICY b). */

/**
 * Pure whitespace/line-break literal (`/\s+/g`, `/\r?\n/`, `/^\s+|\s+$/g`): only `\s \r \n \t` escapes plus
 * anchors / alternation / groups / classes / quantifiers, flags `gmu`. Any letter, word, or punctuation still counts.
 */
export function isWhitespaceOnlyRegexLiteral(literal: string): boolean {
  const end = literal.lastIndexOf('/')
  if (!literal.startsWith('/') || end < 2) return false
  if ([...literal.slice(end + 1)].some(f => !'gmu'.includes(f))) return false
  const body = literal.slice(1, end)
  let sawWhitespace = false
  for (let i = 0; i < body.length; i += 1) {
    const c = body[i]!
    if (c === '\\') {
      if (!'srnt'.includes(body[i + 1] ?? 'x')) return false
      sawWhitespace = true
      i += 1
    } else if (c === '{') {
      const close = body.indexOf('}', i)
      if (close < 0 || ![...body.slice(i + 1, close)].every(q => '0123456789,'.includes(q)))
        return false
      i = close
    } else if (!'^$|?+*()[]'.includes(c)) return false
  }
  return sawWhitespace
}
