/**
 * Pure XML wire-body codec (zero transport, zero verify imports): strict XML media-type scoping plus a faithful
 * projection of a well-formed XML document into a plain record tree. Element names (namespace prefix dropped) become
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
const NAME_RE = /^[A-Za-z_][\w.:-]*$/
const ATTR_RE = /([A-Za-z_][\w.:-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')/g
const ENTITIES: Readonly<Record<string, string>> = {
  lt: '<',
  gt: '>',
  amp: '&',
  quot: '"',
  apos: "'",
}

export type XmlNode = string | XmlRecord | XmlNode[]
export interface XmlRecord {
  [key: string]: XmlNode
}
interface Frame {
  readonly name: string
  readonly attrs: Array<readonly [string, string]>
  readonly children: Array<readonly [string, XmlNode]>
  text: string
}

function mediaTypeOf(headers: Readonly<Record<string, string>> | undefined, name: string): string {
  const hit = Object.entries(headers ?? {}).find(([k]) => k.toLowerCase() === name)
  return (hit?.[1] ?? '').split(';')[0]!.trim().toLowerCase()
}

function decodeEntities(raw: string): string | null {
  let bad = false
  const out = raw.replace(
    /&(#x[0-9a-fA-F]+|#\d+|[A-Za-z]+)?(;?)/g,
    (_m, ent: string | undefined, semi: string) => {
      if (!ent || !semi) return ((bad = true), '')
      if (ent[0] !== '#') return ENTITIES[ent] ?? ((bad = true), '')
      const cp =
        ent[1] === 'x' ? Number.parseInt(ent.slice(2), 16) : Number.parseInt(ent.slice(1), 10)
      if (!Number.isFinite(cp) || cp < 0 || cp > 0x10ffff) return ((bad = true), '')
      return String.fromCodePoint(cp)
    },
  )
  return bad ? null : out
}

const localName = (qname: string): string => qname.slice(qname.indexOf(':') + 1)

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
    nodes = 0,
    i = 0
  while (i < body.length) {
    const lt = body.indexOf('<', i)
    const textEnd = lt < 0 ? body.length : lt
    if (textEnd > i) {
      const seg = body.slice(i, textEnd)
      if (stack.length === 0) {
        if (seg.trim()) return null
      } else {
        const dec = decodeEntities(seg)
        if (dec === null) return null
        stack[stack.length - 1]!.text += dec
      }
    }
    if (lt < 0) break
    if (body.startsWith('<?', lt)) {
      const e = body.indexOf('?>', lt + 2)
      if (e < 0) return null
      i = e + 2
      continue
    }
    if (body.startsWith('<!--', lt)) {
      const e = body.indexOf('-->', lt + 4)
      if (e < 0) return null
      i = e + 3
      continue
    }
    if (body.startsWith('<![CDATA[', lt)) {
      const e = body.indexOf(']]>', lt + 9)
      if (e < 0 || stack.length === 0) return null
      stack[stack.length - 1]!.text += body.slice(lt + 9, e)
      i = e + 3
      continue
    }
    if (body.startsWith('<!', lt)) {
      if (stack.length > 0 || root) return null // DOCTYPE only in the prolog; internal subsets / entity decls are never expanded
      const e = body.indexOf('>', lt + 2)
      if (e < 0 || body.slice(lt, e).includes('[')) return null
      i = e + 1
      continue
    }
    const gt = body.indexOf('>', lt + 1)
    if (gt < 0) return null
    const inner = body.slice(lt + 1, gt)
    i = gt + 1
    if (inner.startsWith('/')) {
      const name = inner.slice(1).trim(),
        top = stack.pop()
      if (!top || top.name !== name) return null
      const node = finishFrame(top)
      if (stack.length === 0) root = { [localName(name)]: node }
      else stack[stack.length - 1]!.children.push([localName(name), node])
      continue
    }
    if (root) return null // a single root element only
    const selfClose = inner.endsWith('/'),
      tag = (selfClose ? inner.slice(0, -1) : inner).trim()
    const nameEnd = tag.search(/\s/),
      name = nameEnd < 0 ? tag : tag.slice(0, nameEnd)
    if (!NAME_RE.test(name) || ++nodes > MAX_XML_NODES || stack.length >= MAX_XML_DEPTH) return null
    const attrs: Array<readonly [string, string]> = []
    const attrSrc = nameEnd < 0 ? '' : tag.slice(nameEnd)
    if (attrSrc.replace(ATTR_RE, '').trim()) return null
    for (const m of attrSrc.matchAll(ATTR_RE)) {
      const qn = m[1]!
      if (qn === 'xmlns' || qn.startsWith('xmlns:')) continue
      const val = decodeEntities(m[2] ?? m[3] ?? '')
      if (val === null) return null
      attrs.push([localName(qn), val])
    }
    const frame: Frame = { name, attrs, children: [], text: '' }
    if (!selfClose) {
      stack.push(frame)
      continue
    }
    const node = finishFrame(frame)
    if (stack.length === 0) root = { [localName(name)]: node }
    else stack[stack.length - 1]!.children.push([localName(name), node])
  }
  return stack.length === 0 ? root : null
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
