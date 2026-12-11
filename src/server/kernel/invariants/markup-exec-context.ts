/**
 * BH73: the structural JavaScript tokenizer state at a host-minted probe nonce. A nonce reflected into executable markup
 * proves script injection only when it lands in a code token. A string literal, template text, comment or regex literal
 * (a correctly escaped reflection) never counts, and neither does source that does not tokenize (it would not run).
 */

/** Words after which `/` starts a regex literal rather than a division. */
const EXPRESSION_KEYWORDS: ReadonlySet<string> = new Set(
  'return typeof instanceof in of new delete void throw case do else yield await'.split(' '),
)

const isIdentChar = (c: string): boolean => /[\w$]/.test(c) || c > '\x7f'
const isLineTerminator = (c: string | undefined): boolean => c === '\n' || c === '\r'

/**
 * Half-open `[start, end)` spans of `src` that are NOT code (strings, template text, comments, regex literals), or null
 * when `src` does not tokenize (an unterminated string, template, comment or regex).
 */
function nonCodeSpans(src: string): Array<readonly [number, number]> | null {
  const spans: Array<readonly [number, number]> = []
  const templateDepths: number[] = []
  let depth = 0
  let prev: 'expr' | 'operand' = 'expr'
  let lineStart = true
  let i = 0
  // Skip a quoted run starting after `open`; returns the index after the closing quote, or -1 when unterminated.
  const skipQuoted = (from: number, quote: string): number => {
    for (let j = from; j < src.length; j += 1) {
      const c = src[j]
      if (c === '\\') j += src[j + 1] === '\r' && src[j + 2] === '\n' ? 2 : 1
      else if (c === quote) return j + 1
      else if (isLineTerminator(c)) return -1
    }
    return -1
  }
  // Skip template text from `from` up to the closing backtick (returns [end, true]) or `${` (returns [end, false]).
  const skipTemplate = (from: number): readonly [number, boolean] | null => {
    for (let j = from; j < src.length; j += 1) {
      if (src[j] === '\\') j += 1
      else if (src[j] === '`') return [j + 1, true]
      else if (src[j] === '$' && src[j + 1] === '{') return [j + 2, false]
    }
    return null
  }
  const lineComment = (from: number): number => {
    let j = from
    while (j < src.length && !isLineTerminator(src[j])) j += 1
    return j
  }
  while (i < src.length) {
    const c = src[i]!
    const start = i
    if (isLineTerminator(c)) {
      lineStart = true
      i += 1
      continue
    }
    if (c === ' ' || c === '\t' || c === '\f' || c === '\v' || c === '\u00a0' || c === '\ufeff') {
      i += 1
      continue
    }
    if (src.startsWith('<!--', i) || (lineStart && src.startsWith('-->', i))) {
      i = lineComment(i)
      spans.push([start, i])
      continue
    }
    lineStart = false
    if (c === '/' && src[i + 1] === '/') {
      i = lineComment(i)
      spans.push([start, i])
    } else if (c === '/' && src[i + 1] === '*') {
      const end = src.indexOf('*/', i + 2)
      if (end < 0) return null
      if (/[\n\r]/.test(src.slice(i, end))) lineStart = true
      i = end + 2
      spans.push([start, i])
    } else if (c === '/' && prev === 'expr') {
      let inClass = false
      let j = i + 1
      for (; j < src.length; j += 1) {
        const r = src[j]!
        if (isLineTerminator(r)) return null
        if (r === '\\') j += 1
        else if (r === '[') inClass = true
        else if (r === ']') inClass = false
        else if (r === '/' && !inClass) break
      }
      if (j >= src.length) return null
      i = j + 1
      while (i < src.length && isIdentChar(src[i]!)) i += 1
      spans.push([start, i])
      prev = 'operand'
    } else if (c === '"' || c === "'") {
      i = skipQuoted(i + 1, c)
      if (i < 0) return null
      spans.push([start, i])
      prev = 'operand'
    } else if (c === '`' || (c === '}' && templateDepths.at(-1) === depth)) {
      if (c === '}') templateDepths.pop()
      const t = skipTemplate(i + 1)
      if (t === null) return null
      i = t[0]
      spans.push([start, i])
      if (t[1]) prev = 'operand'
      else {
        templateDepths.push(depth)
        prev = 'expr'
      }
    } else if (isIdentChar(c)) {
      while (i < src.length && isIdentChar(src[i]!)) i += 1
      prev = EXPRESSION_KEYWORDS.has(src.slice(start, i)) ? 'expr' : 'operand'
    } else {
      if (c === '{') depth += 1
      else if (c === '}') depth -= 1
      prev = c === ')' || c === ']' ? 'operand' : 'expr'
      i += 1
    }
  }
  return templateDepths.length === 0 ? spans : null
}

/**
 * `nonce` occurs in a code token of the JavaScript source `src` (both compared as given; callers fold case). False for
 * a nonce only inside string, template-text, comment or regex tokens, and for source that does not tokenize.
 */
export function jsCodeCarriesNonce(src: string, nonce: string): boolean {
  if (!nonce || !src.includes(nonce)) return false
  const spans = nonCodeSpans(src)
  if (spans === null) return false
  for (let at = src.indexOf(nonce); at >= 0; at = src.indexOf(nonce, at + 1)) {
    if (!spans.some(([s, e]) => at >= s && at < e)) return true
  }
  return false
}

/** A `<script>` open tag (lower-cased) whose `type` runs as classic or module JavaScript (absent/empty/JS MIME/module). */
export function isExecutableScriptOpenTag(openTag: string): boolean {
  const m = /\stype\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/.exec(openTag)
  if (!m) return true
  const type = (m[1] ?? m[2] ?? m[3] ?? '').trim()
  return (
    type === '' ||
    type === 'module' ||
    /^(?:text|application)\/(?:x-)?(?:java|ecma)script$/.test(type) ||
    /^text\/(?:javascript1\.[0-5]|jscript|livescript)$/.test(type)
  )
}

/**
 * The entity-decoded URL attribute value runs `nonce` as JavaScript code: a `javascript:` URL whose percent-decoded body
 * carries the nonce in a code token. Undecodable percent escapes fail closed.
 */
export function scriptUrlCarriesNonce(decodedValue: string, nonce: string): boolean {
  // The URL parser drops tab/newline anywhere and C0/space at the edges.
  const url = decodedValue.replace(/[\t\n\r]/g, '').replace(/^[\x00-\x20]+/, '')
  if (url.slice(0, 11).toLowerCase() !== 'javascript:') return false
  try {
    return jsCodeCarriesNonce(decodeURIComponent(url.slice(11)).toLowerCase(), nonce.toLowerCase())
  } catch {
    return false
  }
}
