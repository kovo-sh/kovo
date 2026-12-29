/**
 * Whether an anonymous plain `GET` of a GraphQL mount shows anything of the record a GraphQL read was served. The public
 * veto keeps every such page, so each unclear case counts as shown. Pure: no I/O, clock or randomness.
 */
import { hasMediaType } from '../core/http/header-read.ts'
import { decodeHtmlCharRefs } from '../core/http/html-char-refs.ts'
import { htmlDomTokens } from '../core/http/html-dom-codec.ts'
import { carriesBrokerCutMark } from '../core/http/stream-horizon.ts'
import { inspectGraphqlRequestView } from './codecs/graphql.ts'
import { isSubstantive } from './codecs/rest.ts'
import { lowerHeaders, toRequestView } from './operation-args.ts'
import type {
  DecodedRequest,
  ProtocolRequestInput,
  ProtocolResponseInput,
} from './operation-types.ts'
import { isRecord } from './wire-error.ts'
import { bodyTextOf, jsonReadingsOf, wireBodyOf } from './wire-payload.ts'

/** One exchange with its operation and its reply already read. */
export interface AnsweredExchange {
  readonly op: DecodedRequest
  readonly req: ProtocolRequestInput
  readonly res: ProtocolResponseInput
  /** A 2xx that speaks for the whole request, never a per-item `207` / `208`. */
  readonly isWhole2xx: boolean
  /** Every JSON reading of the reply; empty for a body that is no JSON. */
  readonly replies: readonly unknown[]
}

/**
 * An anonymous plain `GET` names no operation, and its whole 2xx served none of the GraphQL read the probe ran at
 * another method of the path. Both halves rest on replies, never on the probe's framing: the server ran the probe's
 * document (every `data` member of every reading is a root field it selects, one with a value), and the anonymous reply
 * is a whole HTML document or a JSON object that shows no value the probe was served and names none of its root fields.
 * Any other reply, a probe value no text can be searched for, or an operation known only in part, overlaps.
 */
export function plainGetServesNoneOf(anon: AnsweredExchange, probe: AnsweredExchange): boolean {
  if (anon.op.transport !== 'rest' || probe.op.transport !== 'graphql') return false
  const [anonMethod, probeMethod] = [anon, probe].map(x => toRequestView(x.req).method)
  if (anonMethod !== 'GET' || probeMethod === 'GET') return false
  if (!anon.isWhole2xx) return false
  if (carriesBrokerCutMark(anon.res.headers) || !probe.op.isReadOperation) return false
  if (anon.op.fidelity.kind === 'opaque' || probe.op.fidelity.kind === 'opaque') return false
  const slots = inspectGraphqlRequestView(toRequestView(probe.req)) ?? []
  const selected = slots.map(slot => new Set(slot.rootSelections.map(sel => sel.responseKey)))
  const ran = probe.replies.map(reply => {
    const results = Array.isArray(reply) ? reply : [reply]
    return (
      results.length === selected.length &&
      selected.every((keys, i) => {
        const data: unknown = isRecord(results[i]) ? results[i].data : undefined
        if (!isRecord(data)) return false
        const members = Object.keys(data).filter(k => k !== '__typename')
        return members.every(k => keys.has(k)) && members.some(k => isSubstantive(data[k]))
      })
    )
  })
  if (ran.length === 0 || ran.includes(false)) return false
  const probed = probe.replies.flatMap(reply =>
    (Array.isArray(reply) ? reply : [reply]).map(r => servedLeaves(isRecord(r) ? r.data : r)),
  )
  if (probed.some(p => p.isLossy)) return false
  const values = [...new Set(probed.flatMap(p => p.values))]
    .map(foldedReadings)
    .filter(readings => readings.length > 0)
  if (values.length === 0) return false
  // The recorded text, even beside a caller's parse of it.
  const text = bodyTextOf(wireBodyOf(anon.res.body)) ?? ''
  const folded = values.flat()
  const served = anon.replies
  if (served.length === 0)
    return (
      hasMediaType(lowerHeaders(anon.res.headers), 'text/html') &&
      text.toLowerCase().includes('</html') &&
      !showsAnyOf(text, servedMarkup(text), folded)
    )
  const fields = new Set(
    slots.flatMap(s => s.rootSelections.flatMap(r => [r.field, r.responseKey])),
  )
  return served.every(v => {
    if (!isRecord(v)) return false
    const { values: shown, members } = servedLeaves(v)
    const json = [text, ...members.map(([name]) => name), ...shown].join('\n')
    // The wire text too: a number past the safe integers keeps its digits only there.
    return (
      !members.some(([name, held]) => fields.has(name) && isSubstantive(held)) &&
      !showsAnyOf(json, json, folded)
    )
  })
}

/** Elements whose content no longer tokenizes, or nests, as plain HTML: a `<style>` in there need not be a stylesheet. */
// @syntactic-regex: lexer WHATWG HTML §13.2.6 — foreign-content roots and the select insertion mode
const OTHER_CONTENT: ReadonlySet<string> = new Set(['svg', 'math', 'select'])

/**
 * The quoted strings of a stylesheet (CSS Syntax §4.3.5), one per line: the text a stylesheet itself can print
 * (`content: "Balance $44"`; `attr()` prints an attribute, which the markup keeps, and `counter()` only counts). A comment
 * holds no string; a line end or the end of the sheet ends an unclosed one.
 */
function stylesheetStrings(css: string): string {
  let strings = ''
  let quote = ''
  for (let i = 0; i < css.length; i += 1) {
    const c = css[i]!
    if (quote === '') {
      if (c === '"' || c === "'") quote = c
      else if (c === '\\') i += 1
      else if (css.startsWith('/*', i)) {
        const end = css.indexOf('*/', i + 2)
        if (end === -1) break
        i = end + 1
      }
    } else if (c === quote || c === '\n') {
      quote = ''
      strings += '\n'
    } else {
      strings += c
      if (c === '\\' && i + 1 < css.length) strings += css[(i += 1)]!
    }
  }
  return strings
}

/**
 * An HTML document without what holds a short value by chance: the text of its `<style>` elements, but for
 * {@link stylesheetStrings}, and the values of its `lang` attributes (WHATWG HTML §4.2.6, §3.2.6.2). Everything else stays
 * as written, a `<style>` that is never closed, or that only a comment or a script spells, included; so does all that
 * follows a start tag of {@link OTHER_CONTENT}.
 */
function servedMarkup(html: string): string {
  let kept = ''
  let from = 0
  const cut = (at: number, length: number, instead: string): void => {
    kept += html.slice(from, at) + instead
    from = at + length
  }
  for (const token of htmlDomTokens(html).tokens) {
    if (token.kind !== 'startTag' && token.kind !== 'rawText') continue
    if (OTHER_CONTENT.has(token.name)) break
    const lang = token.attributes.find(a => a.name === 'lang')
    if (lang && lang.value !== '') {
      const isQuoted = html[lang.at - 1] === '"' || html[lang.at - 1] === "'"
      cut(lang.at, lang.value.length, isQuoted ? '' : '""')
    }
    if (token.kind === 'rawText' && token.name === 'style' && token.terminated)
      cut(token.textStart, token.text.length, `\n${stylesheetStrings(token.text)}\n`)
  }
  return kept + html.slice(from)
}

interface ServedLeaves {
  /** Every object member at any depth. */
  readonly members: readonly (readonly [string, unknown])[]
  /** Every string and number, but a `__typename` (schema, not data). */
  readonly values: readonly string[]
  /** Some number whose parsed digits need not be the ones on the wire, or JSON text too large to read. */
  readonly isLossy: boolean
}

/** A fraction a double holds as written. */
const isExactFraction = (n: number): boolean =>
  Number.isFinite(n) &&
  !Number.isInteger(n) &&
  Number(n.toPrecision(15)) === n &&
  !String(n).includes('e')

/**
 * What a JSON value holds, whatever envelope wraps it (explicit stack: no depth bound). A string that is itself JSON (a
 * `JSON` scalar, a decimal such as `"1234.50"`) also holds what it spells, beside the string as written.
 */
function servedLeaves(root: unknown): ServedLeaves {
  const members: (readonly [string, unknown])[] = []
  const values: string[] = []
  let isLossy = false
  const stack: unknown[] = [root]
  while (stack.length > 0) {
    const node = stack.pop()
    if (typeof node === 'string') {
      values.push(node)
      const inner = wireBodyOf(node)
      isLossy ||= inner.kind === 'json_oversized'
      for (const v of jsonReadingsOf(inner))
        // The string keeps the digits a parse would lose.
        if (typeof v !== 'number' || Number.isSafeInteger(v) || isExactFraction(v)) stack.push(v)
    } else if (typeof node === 'number') {
      values.push(String(node))
      isLossy ||= !Number.isSafeInteger(node) && !isExactFraction(node)
    } else if (Array.isArray(node)) for (const item of node) stack.push(item)
    else if (isRecord(node))
      for (const member of Object.entries(node)) {
        members.push(member)
        if (member[0] !== '__typename') stack.push(member[1])
      }
  }
  return { members, values, isLossy }
}

const unescapeScript = (text: string): string =>
  text.replace(
    // @syntactic-regex: lexer ECMA-262 §12.9.4 — string escape sequences
    /\\(?:u([0-9a-f]{4})|x([0-9a-f]{2})|([nrtbf])|([^]))/gi,
    (_, u?: string, x?: string, blank?: string, other?: string) =>
      blank ? ' ' : (other ?? String.fromCharCode(parseInt(u ?? x ?? '', 16))),
  )
const unescapePercent = (text: string): string =>
  // @syntactic-regex: rfc RFC 3986 §2.1 — a run of percent-encoded octets
  text.replace(/(?:%[0-9a-f]{2})+/gi, run =>
    Buffer.from(run.replaceAll('%', ''), 'hex').toString('utf8'),
  )
// @syntactic-regex: lexer WHATWG HTML §13.2.5 — one tag
const ANY_TAG = /<[^<>]*>/g
const withoutTags = (text: string): string => text.replace(ANY_TAG, '')
const lettersAndNumbers = (text: string): string =>
  // @syntactic-regex: wire-grammar Unicode general categories — everything but letters and numbers
  text.replace(/[^\p{L}\p{N}]+/gu, '')

/** The text as written, and with character references, up to two levels of script escapes, or percent escapes undone. */
function unescapedReadings(text: string): readonly string[] {
  const plain = decodeHtmlCharRefs(text, 'text')
  const script = unescapeScript(plain)
  const readings = [text, plain, script, unescapeScript(script), unescapePercent(plain)]
  return [...new Set(readings.map(t => t.normalize('NFKC').toLowerCase()))]
}

/**
 * The letters and digits a text may show a reader, so neither layout (`1,234.50`, `<b>`) nor an escape (JSON inside a
 * script string) hides a value: {@link unescapedReadings} of the text and of the text without its tags. Empty for a
 * text of punctuation alone.
 */
function foldedReadings(text: string): readonly string[] {
  const folded = [text, withoutTags(text)].flatMap(unescapedReadings).map(lettersAndNumbers)
  return [...new Set(folded)].filter(t => t !== '')
}

/**
 * Whether a text shows one of the folded values. A long value counts wherever its letters and digits stand. One of at
 * most four ASCII letters and digits also turns up by chance inside version numbers, words and file names, so it counts
 * only where it stands on its own ({@link standsAlone}), and only in `prose`: the text without what holds one by chance.
 */
function showsAnyOf(text: string, prose: string, values: readonly string[]): boolean {
  // @syntactic-regex: wire-grammar Unicode Basic Latin — a folded value of one to four letters and digits
  const isShort = (v: string): boolean => /^[a-z0-9]{1,4}$/.test(v)
  const long = values.filter(v => !isShort(v))
  if (long.length > 0) {
    const page = foldedReadings(text)
    if (long.some(v => page.some(t => t.includes(v)))) return true
  }
  const short = [...new Set(values.filter(isShort))]
  if (short.length === 0) return false
  const pieces = pageTexts(prose)
  return short.some(v => pieces.some(piece => standsAlone(piece, v)))
}

/** `head`: an attribute value before the end of the document head, where a page describes itself. */
type TextPlace = 'text' | 'attribute' | 'head'
interface PlacedText {
  readonly text: string
  readonly place: TextPlace
}

// @syntactic-regex: lexer WHATWG HTML §13.1.2.3 — one attribute name and value
const ATTRIBUTE = /\s([^\s"'<>/=]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"']+))/g
// @syntactic-regex: lexer WHATWG Infra §4.6 — a run of ASCII whitespace
const BLANKS = /\s+/

/** An attribute value without its settings (`initial-scale=1`). A URL query (`?id=1`) is no setting. */
const withoutSettings = (value: string): string =>
  value
    .split(BLANKS)
    .map(word => {
      if (!word.includes('=') || word.includes('?')) return word
      const parts = word.replaceAll(';', ',').split(',')
      return parts.filter(part => !part.includes('=')).join(',')
    })
    .join(' ')

/**
 * What the attributes of one head tag tell a reader about the page (`Invoice-1, total USD44`): each value of several
 * words, and, even as a single word (`USD44`), a `content`, a `title` (the label of a link) and the page's own address
 * (RFC 6596 `rel=canonical`). A single word elsewhere is a charset, a hash or the file name of a resource the page loads.
 */
function headProseOf(attributes: readonly (readonly [string, string])[]): readonly string[] {
  const isCanonical = attributes.some(
    ([name, value]) => name === 'rel' && value.toLowerCase().split(BLANKS).includes('canonical'),
  )
  return attributes
    .filter(
      ([name, value]) =>
        name === 'content' ||
        name === 'title' ||
        (isCanonical && name === 'href') ||
        value.trim().split(BLANKS).length > 1,
    )
    .map(([, value]) => withoutSettings(value))
}

/** The text between the tags and every attribute value. Markup that is no well-formed tag stays text. */
function pageTexts(page: string): readonly PlacedText[] {
  // @syntactic-regex: lexer WHATWG HTML §13.1.2 — the end of the head, or the start of the body
  const headEnd = page.search(/<\/head\s*>|<body[\s>]/i)
  const attributes: Record<'attribute' | 'head', Set<string>> = {
    attribute: new Set(),
    head: new Set(),
  }
  const between = page.replace(
    // @syntactic-regex: lexer WHATWG HTML §13.1.2 — one well-formed start or end tag
    /<\/?[a-z][a-z0-9:-]*((?:\s+[^\s"'<>/=]+(?:\s*=\s*(?:"[^"<>]*"|'[^'<>]*'|[^\s"'=<>`]+))?)*)\s*\/?>/gi,
    (_, inner: string, at: number) => {
      const own = [...inner.matchAll(ATTRIBUTE)].map(
        ([, name, double, single, bare]) =>
          [name!.toLowerCase(), double ?? single ?? bare ?? ''] as const,
      )
      for (const [, value] of own) attributes[at < headEnd ? 'head' : 'attribute'].add(value)
      if (at < headEnd) for (const prose of headProseOf(own)) attributes.attribute.add(prose)
      return ' '
    },
  )
  const placed = (texts: Iterable<string>, place: TextPlace): PlacedText[] =>
    [...new Set([...texts].flatMap(unescapedReadings))].map(text => ({ text, place }))
  return [
    // Without any tag-like run too: a comment may split a value (`12<!-- -->.50`).
    ...placed([between, between.replace(ANY_TAG, ' ')], 'text'),
    ...placed(attributes.attribute, 'attribute'),
    ...placed(attributes.head, 'head'),
  ]
}

const isDigit = (c: string | undefined): boolean => c !== undefined && c >= '0' && c <= '9'
const isLetter = (c: string | undefined): boolean => c !== undefined && c >= 'a' && c <= 'z'
// @syntactic-regex: wire-grammar Unicode general categories — one letter or number
const isWordChar = (c: string): boolean => /[\p{L}\p{N}]/u.test(c)

/** Whether a folded short value stands somewhere in a text as a word or number of its own, however it is punctuated. */
function standsAlone({ text, place }: PlacedText, value: string): boolean {
  for (let at = text.indexOf(value[0]!); at !== -1; at = text.indexOf(value[0]!, at + 1)) {
    if (!startsWord(text, at)) continue
    if (place !== 'text' && isNamePart(text, at, place)) continue
    const end = endOfValue(text, at, value)
    if (end === null || !endsWord(text, at, end)) continue
    if (place === 'head' && isLetter(text[end])) continue
    return true
  }
  return false
}

/** Where the value that starts here ends, its characters apart by punctuation at most; `null` when it is another one. */
function endOfValue(text: string, start: number, value: string): number | null {
  let end = start + 1
  for (const c of value.slice(1)) {
    while (end < text.length && text[end] !== c) {
      const other = String.fromCodePoint(text.codePointAt(end)!)
      if (isWordChar(other)) return null
      end += other.length
    }
    if (end >= text.length) return null
    end += 1
  }
  return end
}

/**
 * No letter runs on into a letter, nor a digit into a digit (`USD3` shows 3). A dotted number is one number, and its
 * leading zeros say nothing (`0.05` shows 5 cents, `18.3` shows no 3).
 */
function startsWord(text: string, start: number): boolean {
  if (isLetter(text[start])) return !isLetter(text[start - 1])
  let i = start - 1
  if (text[start] !== '0')
    while (text[i] === '0' || (text[i] === '.' && isDigit(text[i - 1]))) i -= 1
  else if (text[i] === '.') i -= 1
  return !isDigit(text[i])
}

/** The same at the end of a value, where the closing zeros of a fraction say nothing (`3.00` shows 3). */
function endsWord(text: string, start: number, end: number): boolean {
  if (isLetter(text[end - 1])) return !isLetter(text[end])
  const written = text.slice(start, end)
  const opensFraction = text[end] === '.' && text[end + 1] === '0'
  let i = opensFraction ? end + 1 : end
  if (opensFraction || written.includes('.') || written.includes(','))
    while (text[i] === '0') i += 1
  return !isDigit(text[i]) && !(text[i] === '.' && isDigit(text[i + 1]))
}

/**
 * Whether the value only ends a longer name inside an attribute: a versioned package (`name@3`) anywhere, and in the head
 * also a joined name (`utf-8`) or a setting (`initial-scale=1`), but never a URL query parameter (`?id=1`).
 */
function isNamePart(text: string, start: number, place: 'attribute' | 'head'): boolean {
  const joint = text[start - 1]
  const isNamed = isLetter(text[start - 2]) || isDigit(text[start - 2])
  if (joint === '@') return isNamed
  if (place === 'attribute') return false
  if (isLetter(joint)) return true
  if (joint === '=') return isNamed && !text.slice(0, start).includes('?')
  return (joint === '-' || joint === '_') && isNamed
}
