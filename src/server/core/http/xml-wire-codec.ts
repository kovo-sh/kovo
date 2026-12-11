/**
 * Pure XML wire-body codec (zero transport, zero verify imports): the ONE fail-closed XML tokenizer
 * ({@link tokenizeXml}, shared with the kernel wire-leaf walk), strict XML media-type scoping, and a faithful projection of a well-formed XML document into a plain record tree. Element names (namespace prefix dropped) become
 * keys, repeated siblings become arrays, text-only elements become strings, attributes become plain keys (a same-named
 * child element wins), and mixed text lands under `#text`.
 *
 * Fail-closed: only an `application|text/[*+]xml` media type is decoded (HTML and XHTML never), a DOCTYPE is accepted in
 * the prolog only and never with an internal subset (entity declarations / external entities are never expanded),
 * only the five predefined and numeric character entities decode, and any malformed, truncated, oversized, too-deep
 * or too-wide document — including trailing content after the root element — yields `null`. Values are never
 * invented: the projection carries exactly the document's own element/attribute text.
 */

const XML_CONTENT_TYPE_RE = /^(?:application|text)\/(?:[\w.-]+\+)?xml$/
const MAX_XML_BYTES = 1_048_576
const MAX_XML_DEPTH = 32
const MAX_XML_NODES = 10_000 // kovo-cap: physical:UNTRUSTED_XML_PARSE_DOS_GUARD
const ENTITIES: Readonly<Record<string, string>> = {
  lt: '<',
  gt: '>',
  amp: '&',
  quot: '"',
  apos: "'",
}
const XML_NAME_START_RE = /^[\p{L}_:]$/u
const XML_NAME_CHAR_RE = /^[\p{L}\p{M}\p{N}_.:\u00B7-]$/u
const XML_REF_RE = /^&(?:#x([0-9a-fA-F]+)|#(\d+)|([A-Za-z]+));$/
const XML_SPACE_RE = /[ \t\r\n]/
/** Structure-only walk ({@link xmlRefusedForStrictness}): any whitespace separates, names run to a delimiter. */
const LAX_SPACE_RE = /\s/
const LAX_NAME_END_RE = /[\s/>=]/

export type XmlNode = string | XmlRecord | XmlNode[]
export interface XmlRecord {
  [key: string]: XmlNode
}
export type XmlAttr = readonly [qname: string, value: string]
/** Event sink of {@link tokenizeXml}; `text` only ever fires inside an open element. */
export interface XmlTokenSink {
  /** Element start (`depth` = open ancestors) with its attributes; `false` stops the walk (caller budget breach). */
  readonly open: (qname: string, attrs: readonly XmlAttr[], depth: number) => boolean
  /** Decoded character data (text segments and CDATA, in document order) of the innermost open element. */
  readonly text: (chunk: string) => void
  /** Element end (fires right after `open` for a self-closing tag). */
  readonly close: (qname: string) => void
}
export type XmlTokenizeResult = 'ok' | 'malformed' | 'stopped'

function mediaTypeOf(headers: Readonly<Record<string, string>> | undefined, name: string): string {
  const hit = Object.entries(headers ?? {}).find(([k]) => k.toLowerCase() === name)
  return (hit?.[1] ?? '').split(';')[0]!.trim().toLowerCase()
}

/** Predefined + numeric (valid code point) references only; any other `&` (bare, unknown, DTD-declared) is `null`. */
function decodeXmlEntities(raw: string): string | null {
  let out = '',
    i = 0
  for (let amp = raw.indexOf('&'); amp >= 0; amp = raw.indexOf('&', i)) {
    const m = XML_REF_RE.exec(raw.slice(amp, raw.indexOf(';', amp) + 1))
    if (!m) return null
    const [ref, hex, dec, name] = m
    const cp = name === undefined ? Number.parseInt(hex ?? dec!, hex ? 16 : 10) : 0
    if (name !== undefined ? !Object.hasOwn(ENTITIES, name) : cp < 1 || cp > 0x10ffff) return null
    if (cp >= 0xd800 && cp <= 0xdfff) return null // lone surrogates are not XML characters
    out += raw.slice(i, amp) + (name !== undefined ? ENTITIES[name]! : String.fromCodePoint(cp))
    i = amp + ref.length
  }
  return out + raw.slice(i)
}

function readName(
  s: string,
  i: number,
  lax: boolean,
): { readonly name: string; readonly end: number } | null {
  if (!XML_NAME_START_RE.test(s[i] ?? '')) return null
  let e = i + 1
  while (e < s.length && (lax ? !LAX_NAME_END_RE.test(s[e]!) : XML_NAME_CHAR_RE.test(s[e]!))) e++
  return { name: s.slice(i, e), end: e }
}
const skipSpace = (s: string, i: number, lax: boolean): number => {
  while (i < s.length && (lax ? LAX_SPACE_RE : XML_SPACE_RE).test(s[i]!)) i++
  return i
}

/** End (`>` index) of a prolog `<!DOCTYPE ...>` without an internal subset (quote-aware); `-1` otherwise. */
function doctypeEnd(s: string, lt: number): number {
  if (!s.startsWith('<!DOCTYPE', lt) || !XML_SPACE_RE.test(s[lt + 9] ?? '')) return -1
  for (let e = lt + 9, q = ''; e < s.length; e++) {
    const c = s[e]!
    if (q) q = c === q ? '' : q
    else if (c === '"' || c === "'") q = c
    else if (c === '[') return -1
    else if (c === '>') return e
  }
  return -1
}
/**
 * End (`>` index) of any `<!...>` markup declaration, internal-subset brackets balanced (structure-only walk). Quote-aware
 * first so it ends every DOCTYPE {@link doctypeEnd} accepts at the same `>` (r305: quoted `>` / `[` in an external id);
 * stray quotes in non-XML declarations fall back to a quote-blind scan.
 */
function markupDeclEnd(s: string, lt: number, quoted = true): number {
  for (let e = lt + 2, depth = 0, q = ''; e < s.length; e++) {
    const c = s[e]!
    if (q) q = c === q ? '' : q
    else if (quoted && (c === '"' || c === "'")) q = c
    else if (c === '[') depth++
    else if (c === ']') depth--
    else if (c === '>' && depth <= 0) return e
  }
  return quoted ? markupDeclEnd(s, lt, false) : -1
}

/**
 * The ONE well-formedness-checked XML tokenizer (record projection here + kernel wire leaves). Fail-closed
 * (`'malformed'`): text outside the single root, a DOCTYPE that is late / repeated / carries an internal subset, any
 * non-predefined or invalid entity reference (never expanded), unquoted / duplicate / `<`-bearing attributes,
 * mismatched or unclosed tags, and anything after the root element. Comments and PIs are skipped.
 */
export const tokenizeXml = (body: string, sink: XmlTokenSink): XmlTokenizeResult =>
  walkXml(body, sink, false)

/**
 * `lax` (structure-only, never a decoder): tolerates every strictness rule above — undecodable entity references,
 * internal subsets and markup declarations anywhere, non-name characters, duplicate / unseparated / `<`-bearing
 * attributes — but still requires one tag-balanced root with no text outside it.
 */
function walkXml(body: string, sink: XmlTokenSink, lax: boolean): XmlTokenizeResult {
  const open: string[] = []
  let i = 0,
    rootDone = false,
    sawDoctype = false
  while (i < body.length) {
    const lt = body.indexOf('<', i)
    const seg = body.slice(i, lt < 0 ? body.length : lt)
    if (seg && open.length === 0) {
      if (seg.trim()) return 'malformed'
    } else if (seg) {
      const dec = decodeXmlEntities(seg) ?? (lax ? seg : null)
      if (dec === null) return 'malformed'
      sink.text(dec)
    }
    if (lt < 0) break
    const skip = body.startsWith('<?', lt) ? '?>' : body.startsWith('<!--', lt) ? '-->' : null
    if (skip) {
      const e = body.indexOf(skip, lt + (skip === '?>' ? 2 : 4))
      if (e < 0) return 'malformed'
      i = e + skip.length
      continue
    }
    if (body.startsWith('<![CDATA[', lt)) {
      const e = body.indexOf(']]>', lt + 9)
      if (e < 0 || open.length === 0) return 'malformed'
      sink.text(body.slice(lt + 9, e))
      i = e + 3
      continue
    }
    if (body.startsWith('<!', lt)) {
      const e = lax
        ? markupDeclEnd(body, lt)
        : sawDoctype || rootDone || open.length > 0
          ? -1
          : doctypeEnd(body, lt)
      if (e < 0) return 'malformed'
      sawDoctype = true
      i = e + 1
      continue
    }
    if (body[lt + 1] === '/') {
      const nm = readName(body, lt + 2, lax),
        top = open.pop()
      const gt = nm ? skipSpace(body, nm.end, lax) : -1
      if (!nm || top !== nm.name || body[gt] !== '>') return 'malformed'
      sink.close(top)
      rootDone = open.length === 0
      i = gt + 1
      continue
    }
    const nm = rootDone ? null : readName(body, lt + 1, lax)
    if (!nm) return 'malformed'
    const attrs: XmlAttr[] = [],
      seen = new Set<string>()
    let j = nm.end,
      selfClose = false
    for (;;) {
      const k = skipSpace(body, j, lax)
      if (body[k] === '>' || body.startsWith('/>', k)) {
        selfClose = body[k] === '/'
        j = k + (selfClose ? 2 : 1)
        break
      }
      const an = k > j || lax ? readName(body, k, lax) : null
      const eq = an ? skipSpace(body, an.end, lax) : -1
      const q0 = body[eq] === '=' ? skipSpace(body, eq + 1, lax) : -1
      const q = body[q0]
      const qe = q === '"' || q === "'" ? body.indexOf(q, q0 + 1) : -1
      const raw = qe < 0 ? null : body.slice(q0 + 1, qe)
      const val =
        raw === null || (raw.includes('<') && !lax)
          ? null
          : (decodeXmlEntities(raw) ?? (lax ? raw : null))
      if (!an || val === null || (seen.has(an.name) && !lax)) return 'malformed'
      seen.add(an.name)
      attrs.push([an.name, val])
      j = qe + 1
    }
    if (!sink.open(nm.name, attrs, open.length)) return 'stopped'
    if (selfClose) {
      sink.close(nm.name)
      rootDone = open.length === 0
    } else open.push(nm.name)
    i = j
  }
  return rootDone && open.length === 0 ? 'ok' : 'malformed'
}

const XML_STRUCTURE_PROBE: XmlTokenSink = { open: () => true, text: () => {}, close: () => {} }
/**
 * XML-shaped markup {@link tokenizeXml} refuses only for a strictness rule (entities, DTD subsets / markup declarations,
 * attribute or name syntax): it tag-balances under the structure-only walk. Unreadable XML, never a leaf-less body.
 */
export const xmlRefusedForStrictness = (body: string): boolean =>
  walkXml(body, XML_STRUCTURE_PROBE, false) === 'malformed' &&
  walkXml(body, XML_STRUCTURE_PROBE, true) === 'ok'

const localName = (qname: string): string => qname.slice(qname.indexOf(':') + 1)

interface Frame {
  readonly name: string
  readonly attrs: readonly XmlAttr[]
  readonly children: Array<readonly [string, XmlNode]>
  text: string
}
function finishFrame(f: Frame): XmlNode {
  const text = f.text.trim()
  if (f.children.length === 0 && f.attrs.length === 0) return text
  const acc = new Map<string, XmlNode>() // Map + fromEntries: element names like `__proto__` stay plain own keys
  for (const [k, v] of f.children) {
    const prev = acc.get(k)
    acc.set(k, prev === undefined ? v : Array.isArray(prev) ? [...prev, v] : [prev, v])
  }
  for (const [k, v] of f.attrs) if (!acc.has(k)) acc.set(k, v)
  if (text) acc.set('#text', text)
  return Object.fromEntries(acc) as XmlRecord
}

/** Parse a well-formed XML document into a record tree, or `null` on any malformation or budget breach. */
export function parseXmlDocument(body: string): XmlRecord | null {
  if (body.length === 0 || body.length > MAX_XML_BYTES) return null
  const stack: Frame[] = []
  let root: XmlRecord | null = null,
    nodes = 0
  const res = tokenizeXml(body, {
    open: (name, attrs, depth) => {
      if (++nodes > MAX_XML_NODES || depth >= MAX_XML_DEPTH) return false
      const own = attrs.filter(([qn]) => qn !== 'xmlns' && !qn.startsWith('xmlns:'))
      stack.push({ name, attrs: own.map(([qn, v]) => [localName(qn), v]), children: [], text: '' })
      return true
    },
    text: chunk => {
      stack[stack.length - 1]!.text += chunk
    },
    close: () => {
      const f = stack.pop()!,
        node = finishFrame(f)
      if (stack.length === 0) root = { [localName(f.name)]: node }
      else stack[stack.length - 1]!.children.push([localName(f.name), node])
    },
  })
  return res === 'ok' ? root : null
}

/**
 * Decode a response body as XML when (and only when) its `content-type` is an XML media type (never XHTML); `null`
 * for any other media type, a non-string body, or a malformed document.
 */
export function decodeXmlWireBody(
  headers: Readonly<Record<string, string>> | undefined,
  body: unknown,
): XmlRecord | null {
  const ctype = mediaTypeOf(headers, 'content-type')
  if (typeof body !== 'string' || !XML_CONTENT_TYPE_RE.test(ctype)) return null
  return ctype === 'application/xhtml+xml' ? null : parseXmlDocument(body)
}
