/**
 * The depth-1 outline of a GraphQL document past the parser's own bound (`GRAPHQL_DOCUMENT_PARSE_BUDGETS`): every
 * operation and fragment head with its root selections, without argument lists, nested selection sets and comments. The ONE
 * parser then reads it, so it types, selects and names the operation as it does for a short document.
 *
 * Discovery and recorded-wire joins only. The kernel's GraphQL codec keeps such a document `opaque`.
 */

/** Index past the string or block string that opens at `at` (`-1`: it never closes). */
function stringEnd(source: string, at: number): number {
  const quote = source.startsWith('"""', at) ? '"""' : '"'
  for (let i = at + quote.length; i < source.length; i += 1) {
    if (source.startsWith(quote, i)) return i + quote.length
    if (source[i] !== '\\') continue
    // A block string escapes only its own delimiter.
    if (quote === '"') i += 1
    else if (source.startsWith(quote, i + 1)) i += quote.length
  }
  return -1
}

function commentEnd(source: string, at: number): number {
  let i = at
  while (i < source.length && source[i] !== '\n' && source[i] !== '\r') i += 1
  return i
}

function closerOf(c: string): string | null {
  if (c === '(') return ')'
  if (c === '[') return ']'
  return c === '{' ? '}' : null
}

/** Index past the bracket group that opens at `at` (`-1`: it never closes, or its brackets do not pair up). */
function groupEnd(source: string, at: number, onArguments: () => void): number {
  const closers: string[] = []
  let i = at
  while (i < source.length) {
    const c = source[i]!
    if (c === '"') {
      i = stringEnd(source, i)
      if (i < 0) return -1
      continue
    }
    if (c === '#') {
      i = commentEnd(source, i)
      continue
    }
    const closer = closerOf(c)
    if (c === '(') onArguments()
    if (closer !== null) closers.push(closer)
    else if (c === ')' || c === ']' || c === '}') {
      if (closers.pop() !== c) return -1
      if (closers.length === 0) return i + 1
    }
    i += 1
  }
  return -1
}

function isNameChar(c: string): boolean {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c === '_'
}

/** `null`: a string or bracket group never closes, so the text is no whole document. */
export function graphqlRootOutline(
  source: string,
): { readonly document: string; readonly hasArgumentGroups: boolean } | null {
  const out: string[] = []
  let hasArgumentGroups = false
  const onArguments = (): void => {
    hasArgumentGroups = true
  }
  // Open selection sets the outline keeps: a definition's own, and those of inline fragments at its root.
  let sets = 0
  // After `...`: whether a named spread or an inline fragment follows is still open, or the fragment's own set is next.
  let spread: 'none' | 'opened' | 'inline' = 'none'
  let i = 0
  while (i < source.length) {
    const c = source[i]!
    if (c === '"') {
      i = stringEnd(source, i)
      if (i < 0) return null
      out.push(' "" ')
    } else if (c === '#') {
      i = commentEnd(source, i)
      out.push(' ')
    } else if (c === '(' || (c === '{' && sets > 0 && spread === 'none')) {
      i = groupEnd(source, i, onArguments)
      if (i < 0) return null
      out.push(' ')
    } else if (c === ' ' || c === '\t' || c === '\r' || c === '\n' || c === ',') {
      if (out.at(-1) !== ' ') out.push(' ')
      i += 1
    } else if (source.startsWith('...', i)) {
      spread = 'opened'
      out.push('...')
      i += 3
    } else if (isNameChar(c)) {
      let end = i + 1
      while (end < source.length && isNameChar(source[end]!)) end += 1
      const name = source.slice(i, end)
      if (spread === 'opened') spread = name === 'on' ? 'inline' : 'none'
      out.push(name)
      i = end
    } else {
      if (c === '{') {
        sets += 1
        spread = 'none'
      } else if (c === '}') {
        if (--sets < 0) return null
      } else if (c === '@' && spread === 'opened') spread = 'inline'
      out.push(c)
      i += 1
    }
  }
  return sets === 0 ? { document: out.join(''), hasArgumentGroups } : null
}
