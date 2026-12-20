/**
 * BH73: the structural JavaScript tokenizer state at a host-minted probe nonce. A nonce reflected into executable markup
 * proves script injection only when it lands in a code token. A string literal, template text, comment or regex literal
 * (a correctly escaped reflection) never counts, and neither does source that does not tokenize (it would not run).
 */

import { decodeHtmlCharRefs } from '../../core/http/html-char-refs.ts'
import { htmlDomTokens, type HtmlAttribute } from '../../core/http/html-dom-codec.ts'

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

// --- R2-C-5 real start tags over the canonical WHATWG tokenizer (`core/http/html-dom-codec.ts`) ---

/** A browser's one-pass attribute-value decode (confirm direction: double-escaped / case-folded names stay literal). */
const decodeHtmlAndNumericEntities = (input: string): string =>
  decodeHtmlCharRefs(input, 'attribute')

type HtmlStartTag = { name: string; attrs: Array<[string, string]>; body: string }
const HTML_SPACE = ' \t\n\r\f'
const SVG_HTML_INTEGRATION = ' foreignobject desc '
const MATH_TEXT_INTEGRATION = ' mi mo mn ms mtext '
const FOREIGN_BREAKOUT_TAGS =
  ' b big blockquote body br center code dd div dl dt em embed font h1 h2 h3 h4 h5 h6 head hr i img li listing menu meta nobr ol p pre ruby s small span strong strike sub sup table tt u ul var '
/** `<math><annotation-xml>` is an HTML integration point only with `encoding` text/html or application/xhtml+xml. */
function annotationXmlIsHtml(attributes: readonly HtmlAttribute[]): boolean {
  const enc = attributes.find(a => a.name === 'encoding')
  const v = enc ? asciiLower(decodeHtmlAndNumericEntities(enc.value)) : ''
  return v === 'text/html' || v === 'application/xhtml+xml'
}

function asciiLower(s: string): string {
  let out = ''
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i)
    out += c >= 65 && c <= 90 ? String.fromCharCode(c + 32) : s[i]!
  }
  return out
}

function trimHtmlSpace(s: string): string {
  let start = 0,
    end = s.length
  while (start < end && HTML_SPACE.includes(s[start]!)) start++
  while (end > start && HTML_SPACE.includes(s[end - 1]!)) end--
  return s.slice(start, end)
}

/**
 * Body of a foreign-content `<svg><script>` from `from` (just past its start tag): the tokenizer stays in the data state
 * there, so `<!-- ... -->` comments are dropped, `<![CDATA[ ... ]]>` sections keep their text and any other `<` is
 * literal, up to the first `</script` + delimiter (`end`, its `<`). `null` when a comment, CDATA or the body runs to EOF.
 */
function svgScriptBody(html: string, from: number): { body: string; end: number } | null {
  let body = ''
  for (let i = from; ;) {
    const lt = html.indexOf('<', i)
    if (lt < 0) return null
    body += html.slice(i, lt)
    if (html.startsWith('<!--', lt)) {
      if (html[lt + 4] === '>') i = lt + 5
      else if (html.startsWith('->', lt + 4)) i = lt + 6
      else {
        const a = html.indexOf('-->', lt + 4),
          b = html.indexOf('--!>', lt + 4)
        if (a < 0 && b < 0) return null
        i = b >= 0 && (a < 0 || b < a) ? b + 4 : a + 3
      }
    } else if (html.startsWith('<![CDATA[', lt)) {
      const close = html.indexOf(']]>', lt + 9)
      if (close < 0) return null
      body += html.slice(lt + 9, close)
      i = close + 3
    } else if (
      html[lt + 1] === '/' &&
      asciiLower(html.slice(lt + 2, lt + 8)) === 'script' &&
      ' \t\n\r\f/>'.includes(html[lt + 8] ?? '<')
    )
      return { body, end: lt }
    else {
      body += '<'
      i = lt + 1
    }
  }
}

/**
 * Real HTML start tags of `html` (n14 / R3-05): a projection of the canonical WHATWG tokenizer (`html-dom-codec.ts`:
 * comments / `--!>`, a quoted `>` inside a value, first-wins duplicate attrs, ASCII-only case folding, RCDATA / RAWTEXT /
 * script-data bodies with the script escape states) plus the tree-construction state it lacks: inert `<template>`
 * subtrees, `<plaintext>`, and `<svg>` / `<math>` foreign content (breakout tags, HTML integration points). The tokenizer
 * runs no tree builder, so wherever foreign content tokenizes differently the scan stops (fail closed: no later tag is
 * ever read): a CDATA section under any open `<svg>` / `<math>` (HTML integration points included) that the tokenizer
 * cut early, a `<math><script>` whose body hides markup, and an
 * `<svg><script>` that is self-closing, unterminated, or whose data-state body ({@link svgScriptBody}) ends anywhere but
 * the canonical raw-text extent. Also stopping it: a non-script raw-text element (`<svg><style>`) whose foreign data-state
 * body holds a `<`, and an end tag popping through an integration point an untracked HTML child may still sit above (a
 * browser ignores that end tag and the foreign ancestor stays open). `annotation-xml` counts as an integration point only
 * with an HTML `encoding`; `mglyph` / `malignmark` stay MathML under `mi`-class text integration points. An unclosed HTML
 * `<script>` and EOF inside a tag also stop the scan.
 */
function scanHtmlStartTags(html: string): HtmlStartTag[] {
  // `htmlChild`: an untracked start tag was read while this html-namespace entry was the top, so an HTML element may sit
  // above it (a browser then ignores an end tag that would pop through it: a foreign ancestor stays open).
  const tags: HtmlStartTag[] = [],
    nsStack: Array<{ tag: string; ns: 'svg' | 'math' | 'html'; htmlChild: boolean }> = []
  const currentNs = (): 'svg' | 'math' | 'html' => nsStack[nsStack.length - 1]?.ns ?? 'html'
  const attrsOf = (attributes: readonly HtmlAttribute[]): Array<[string, string]> =>
    attributes.map(a => [a.name, a.value])
  let templateDepth = 0
  for (const token of htmlDomTokens(html).tokens) {
    if (token.kind === 'text') continue
    if (token.kind === 'comment') {
      // The tokenizer opens a CDATA section whenever the adjusted current node is foreign. An HTML integration point
      // (`foreignObject`, `mi`, ...) is itself a foreign element, and untracked HTML children may or may not sit above
      // it, so any open foreign ancestor counts: a CDATA the canonical tokenizer cut early stops the scan.
      const span = html.slice(token.start, token.end)
      const underForeign = nsStack.some(e => e.ns !== 'html')
      if (underForeign && span.startsWith('<![CDATA[') && !span.endsWith(']]>')) return tags
      continue
    }
    if (token.kind === 'endTag') {
      const { name } = token
      if (name === 'template' && templateDepth > 0) {
        templateDepth--
        for (let k = nsStack.length - 1; k >= 0; k--) {
          if (nsStack[k]!.tag === 'template') {
            nsStack.length = k
            break
          }
        }
      } else {
        for (let k = nsStack.length - 1; k >= 0; k--) {
          if (nsStack[k]!.tag === 'template') break
          if (nsStack[k]!.tag === name) {
            if (nsStack.slice(k).some(e => e.htmlChild)) return tags
            nsStack.length = k
            break
          }
        }
      }
      continue
    }
    const { name } = token
    if (name === 'plaintext') break
    let ns = currentNs()
    if (ns !== 'html' && FOREIGN_BREAKOUT_TAGS.includes(` ${name} `)) {
      while (nsStack.length > 0 && nsStack[nsStack.length - 1]!.ns !== 'html') nsStack.pop()
      ns = currentNs()
    }
    const top = nsStack[nsStack.length - 1]
    let body = ''
    if (token.kind === 'rawText') {
      // Foreign content keeps the tokenizer in the data state: a comment / CDATA / tag inside the body desyncs the scan.
      if (ns !== 'html' && name !== 'script' && token.text.includes('<')) return tags
      if (name === 'script' && ns === 'math') {
        if (token.text.includes('<')) return tags
        continue
      }
      if (name === 'script' && (!token.terminated || (ns === 'svg' && token.selfClosing)))
        return tags
      if (name === 'script' && ns === 'svg') {
        // The canonical extent must end where the data-state body does, else later tokens are out of sync.
        const svg = svgScriptBody(html, token.textStart)
        if (svg === null || svg.end !== token.textStart + token.text.length) return tags
        body = svg.body
      } else body = token.text
    } else if (!token.selfClosing) {
      const mathTextTop = top?.ns === 'html' && MATH_TEXT_INTEGRATION.includes(` ${top.tag} `)
      if (name === 'svg' || name === 'math') nsStack.push({ tag: name, ns: name, htmlChild: false })
      else if (ns === 'svg' && SVG_HTML_INTEGRATION.includes(` ${name} `))
        nsStack.push({ tag: name, ns: 'html', htmlChild: false })
      else if (ns === 'math' && MATH_TEXT_INTEGRATION.includes(` ${name} `))
        nsStack.push({ tag: name, ns: 'html', htmlChild: false })
      else if (ns === 'math' && name === 'annotation-xml' && annotationXmlIsHtml(token.attributes))
        nsStack.push({ tag: name, ns: 'html', htmlChild: false })
      // A MathML text integration point keeps `mglyph` / `malignmark` foreign (fail closed if an HTML child is open).
      else if (mathTextTop && (name === 'mglyph' || name === 'malignmark'))
        nsStack.push({ tag: name, ns: 'math', htmlChild: false })
      else if (top?.ns === 'html') top.htmlChild = true
    } else if (top?.ns === 'html' && name !== 'svg' && name !== 'math') top.htmlChild = true
    if (name === 'template') {
      templateDepth++
      nsStack.push({ tag: 'template', ns: 'html', htmlChild: false })
    } else if (templateDepth === 0) tags.push({ name, attrs: attrsOf(token.attributes), body })
  }
  return tags
}

function iframeSandboxBlocksScripts(attrs: ReadonlyArray<readonly [string, string]>): boolean {
  const sb = attrs.find(([k]) => k === 'sandbox')
  if (!sb) return false
  const dec = asciiLower(decodeHtmlAndNumericEntities(sb[1]))
  for (let i = 0, tok = ''; i <= dec.length; i++) {
    if (dec[i] === undefined || HTML_SPACE.includes(dec[i]!)) {
      if (tok === 'allow-scripts') return false
      tok = ''
    } else tok += dec[i]
  }
  return true
}

function isExecutableInlineScript(tag: HtmlStartTag): boolean {
  if (tag.name !== 'script' || tag.attrs.some(([k]) => k === 'src')) return false
  const typeAttr = tag.attrs.find(([k]) => k === 'type')
  let scriptType: string | null = null
  if (typeAttr) {
    scriptType = asciiLower(trimHtmlSpace(decodeHtmlAndNumericEntities(typeAttr[1])))
  } else {
    const langAttr = tag.attrs.find(([k]) => k === 'language')
    const langVal = langAttr ? decodeHtmlAndNumericEntities(langAttr[1]) : ''
    if (langVal) scriptType = asciiLower(trimHtmlSpace(`text/${langVal}`))
  }
  const isModule = scriptType === 'module'
  if (tag.attrs.some(([k]) => k === 'nomodule') && !isModule) return false
  if (scriptType === null || scriptType === '') return true
  if (scriptType.includes('"') || scriptType.trim() !== scriptType) return false
  return isExecutableScriptOpenTag(`<script type="${scriptType}">`)
}

function isNavigableScriptUrlAttr(tag: HtmlStartTag, attrName: string): boolean {
  return (
    (attrName === 'href' && (tag.name === 'a' || tag.name === 'area')) ||
    (attrName === 'xlink:href' && tag.name === 'a') ||
    (attrName === 'src' &&
      ((tag.name === 'iframe' && !iframeSandboxBlocksScripts(tag.attrs)) ||
        tag.name === 'frame' ||
        tag.name === 'embed')) ||
    (attrName === 'action' && tag.name === 'form') ||
    (attrName === 'formaction' && (tag.name === 'button' || tag.name === 'input')) ||
    (attrName === 'data' && tag.name === 'object')
  )
}

/**
 * `nonce` sits in a JS code token (BH73 `jsCodeCarriesNonce`) of a closed inline executable `<script>`, `on<event>=`,
 * navigable `javascript:` URL, or unsandboxed `<iframe srcdoc>` of a real start tag (`scanHtmlStartTags`).
 */
export function hasNonceInExecutableMarkupContext(body: string, nonce: string): boolean {
  if (!body || !nonce) return false
  const slice = body.slice(0, 256 * 1024)
  if (!slice.includes(nonce)) return false
  const lowerNonce = asciiLower(nonce)
  for (const tag of scanHtmlStartTags(slice)) {
    if (isExecutableInlineScript(tag) && jsCodeCarriesNonce(asciiLower(tag.body), lowerNonce))
      return true
    for (const [attrName, rawVal] of tag.attrs) {
      const attrVal = rawVal.trim()
      if (!asciiLower(attrVal).includes(lowerNonce)) continue
      const decoded = decodeHtmlAndNumericEntities(attrVal)
      if (/^on[a-z]{2,32}$/.test(attrName) && jsCodeCarriesNonce(asciiLower(decoded), lowerNonce))
        return true
      if (isNavigableScriptUrlAttr(tag, attrName) && scriptUrlCarriesNonce(decoded, nonce))
        return true
      if (
        tag.name === 'iframe' &&
        attrName === 'srcdoc' &&
        !iframeSandboxBlocksScripts(tag.attrs) &&
        hasNonceInExecutableMarkupContext(decoded, nonce)
      )
        return true
    }
  }
  return false
}
