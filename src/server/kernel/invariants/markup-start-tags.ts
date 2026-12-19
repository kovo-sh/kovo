/**
 * R2-C-5 markup execution context (pure k2 invariant leaf, split from `oracle-invariants-4.ts`): whether a host-minted
 * probe nonce sits in executable markup of a response, read over the real HTML start tags the canonical WHATWG tokenizer
 * (`core/http/html-dom-codec.ts`) emits. Zero I/O, clocks, randomness or env.
 */
import { decodeHtmlCharRefs } from '../../core/http/html-char-refs.ts'
import { htmlDomTokens, type HtmlAttribute } from '../../core/http/html-dom-codec.ts'
import {
  isExecutableScriptOpenTag,
  jsCodeCarriesNonce,
  scriptUrlCarriesNonce,
} from './markup-exec-context.ts'

/** A browser's one-pass attribute-value decode (confirm direction: double-escaped / case-folded names stay literal). */
const decodeHtmlAndNumericEntities = (input: string): string => decodeHtmlCharRefs(input, 'attribute')

type HtmlStartTag = { name: string; attrs: Array<[string, string]>; body: string }
const HTML_SPACE = ' \t\n\r\f'
const SVG_HTML_INTEGRATION = ' foreignobject desc '
const MATH_HTML_INTEGRATION = ' mi mo mn ms mtext annotation-xml '
const FOREIGN_BREAKOUT_TAGS =
  ' b big blockquote body br center code dd div dl dt em embed font h1 h2 h3 h4 h5 h6 head hr i img li listing menu meta nobr ol p pre ruby s small span strong strike sub sup table tt u ul var '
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
  for (let i = from; ; ) {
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
 * ever read): a foreign CDATA section the tokenizer cut early, a `<math><script>` whose body hides markup, and an
 * `<svg><script>` that is self-closing, unterminated, or whose data-state body ({@link svgScriptBody}) ends anywhere but
 * the canonical raw-text extent. An unclosed HTML `<script>` and EOF inside a tag also stop the scan.
 */
function scanHtmlStartTags(html: string): HtmlStartTag[] {
  const tags: HtmlStartTag[] = [],
    nsStack: Array<{ tag: string; ns: 'svg' | 'math' | 'html' }> = []
  const currentNs = (): 'svg' | 'math' | 'html' => nsStack[nsStack.length - 1]?.ns ?? 'html'
  const attrsOf = (attributes: readonly HtmlAttribute[]): Array<[string, string]> =>
    attributes.map(a => [a.name, a.value])
  let templateDepth = 0
  for (const token of htmlDomTokens(html).tokens) {
    if (token.kind === 'text') continue
    if (token.kind === 'comment') {
      const span = html.slice(token.start, token.end)
      if (currentNs() !== 'html' && span.startsWith('<![CDATA[') && !span.endsWith(']]>'))
        return tags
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
    let body = ''
    if (token.kind === 'rawText') {
      if (name === 'script' && ns === 'math') {
        if (token.text.includes('<')) return tags
        continue
      }
      if (name === 'script' && (!token.terminated || (ns === 'svg' && token.selfClosing))) return tags
      if (name === 'script' && ns === 'svg') {
        // The canonical extent must end where the data-state body does, else later tokens are out of sync.
        const svg = svgScriptBody(html, token.textStart)
        if (svg === null || svg.end !== token.textStart + token.text.length) return tags
        body = svg.body
      } else body = token.text
    } else if (!token.selfClosing) {
      if (name === 'svg' || name === 'math') nsStack.push({ tag: name, ns: name })
      else if (ns === 'svg' && SVG_HTML_INTEGRATION.includes(` ${name} `))
        nsStack.push({ tag: name, ns: 'html' })
      else if (ns === 'math' && MATH_HTML_INTEGRATION.includes(` ${name} `))
        nsStack.push({ tag: name, ns: 'html' })
    }
    if (name === 'template') {
      templateDepth++
      nsStack.push({ tag: 'template', ns: 'html' })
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
