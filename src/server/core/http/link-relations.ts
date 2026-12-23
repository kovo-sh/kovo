/**
 * Standard web-linking reads for served API description discovery. Pure, synchronous, zero I/O, character-level (no
 * regex):
 * - RFC 8288 `Link` field values (`<uri>; rel="a b"; type=...`, comma-separated links, §3.3 space-separated `rel`
 *   relation types compared case-insensitively, the first `rel` parameter wins);
 * - RFC 9264 linksets, JSON (`application/linkset+json`) or the `Link`-syntax text form (`application/linkset`), the
 *   body format of an RFC 9727 `/.well-known/api-catalog` (root-only per RFC 8615).
 * Relation types are IANA-registered protocol tokens: `service-desc` (RFC 8631, a machine-readable API description),
 * `api-catalog` and `item` (RFC 9727). Unregistered look-alikes (`x-service-description`) and `describedby` /
 * `service-doc` alone name no spec document and are never followed.
 */

/** One web link: the raw target reference (unresolved) and its relation types (lowercased). */
export interface WebLink {
  readonly href: string
  readonly rels: readonly string[]
}

/** RFC 9727 §3: the well-known API catalog location, probed at the origin root only (RFC 8615). */
export const API_CATALOG_WELL_KNOWN_PATH = '/.well-known/api-catalog'

/** Relation types a `Link` header names a served API description (or its catalog) with. */
// @syntactic-regex: IANA link relation registry tokens (RFC 8631 `service-desc`, RFC 9727 `api-catalog`)
const SPEC_LINK_RELS: ReadonlySet<string> = new Set(['service-desc', 'api-catalog'])

/** Relation types an API catalog linkset names APIs (`item`) and their descriptions with. */
// @syntactic-regex: IANA link relation registry tokens (RFC 8631, RFC 9727 `item` / `api-catalog`)
const CATALOG_LINK_RELS: ReadonlySet<string> = new Set(['service-desc', 'api-catalog', 'item'])

/** Whitespace between link elements: RFC 9110 OWS, plus CR / LF for the multi-line `application/linkset` form. */
const isSpace = (ch: string | undefined): boolean =>
  ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r'

/** RFC 9110 `tchar`: a parameter-name character. */
function isTokenChar(ch: string | undefined): boolean {
  if (ch === undefined) return false
  const c = ch.charCodeAt(0)
  return (
    (c >= 48 && c <= 57) ||
    (c >= 65 && c <= 90) ||
    (c >= 97 && c <= 122) ||
    "!#$%&'*+-.^_`|~".includes(ch)
  )
}

/** Space-separated relation types of one `rel` value, lowercased (RFC 8288 §2.1.1: case-insensitive). */
function relTypesOf(value: string): string[] {
  const out: string[] = []
  let cur = ''
  for (const ch of `${value} `) {
    if (!isSpace(ch)) cur += ch
    else if (cur !== '') {
      out.push(cur.toLowerCase())
      cur = ''
    }
  }
  return out
}

/**
 * The links of an RFC 8288 `Link` field value (several field lines arrive comma-joined), in order. `null` when the
 * value is malformed anywhere (fail closed: a value that is not link syntax, such as an HTML body, names no link). A
 * link without a `rel` parameter carries no relation types. Parameter values are quoted strings (backslash escapes) or
 * bare runs up to the next `;`, `,` or whitespace.
 */
export function parseLinkHeader(value: string): readonly WebLink[] | null {
  const out: WebLink[] = []
  let i = 0
  const skipSpace = (): void => {
    while (isSpace(value[i])) i += 1
  }
  for (;;) {
    while (isSpace(value[i]) || value[i] === ',') i += 1
    if (i >= value.length) return out
    if (value[i] !== '<') return null
    const close = value.indexOf('>', i + 1)
    if (close === -1) return null
    const href = value.slice(i + 1, close).trim()
    i = close + 1
    let rel: string | null = null
    for (;;) {
      skipSpace()
      if (i >= value.length || value[i] === ',') break
      if (value[i] !== ';') return null
      i += 1
      skipSpace()
      const nameStart = i
      while (isTokenChar(value[i])) i += 1
      if (i === nameStart) return null
      const name = value.slice(nameStart, i).toLowerCase()
      skipSpace()
      let param = ''
      if (value[i] === '=') {
        i += 1
        skipSpace()
        if (value[i] === '"') {
          i += 1
          for (; i < value.length && value[i] !== '"'; i += 1) {
            if (value[i] === '\\') i += 1
            param += value[i] ?? ''
          }
          if (value[i] !== '"') return null
          i += 1
        } else {
          const start = i
          while (i < value.length && value[i] !== ';' && value[i] !== ',' && !isSpace(value[i]))
            i += 1
          if (i === start) return null
          param = value.slice(start, i)
        }
      }
      if (name === 'rel' && rel === null) rel = param // §3.3: only the first `rel` parameter counts
    }
    out.push({ href, rels: rel === null ? [] : relTypesOf(rel) })
  }
}

/**
 * The links of an RFC 9264 JSON linkset (`{"linkset": [{"anchor": ..., "<rel>": [{"href": ...}]}]}`), in document
 * order. `null` when `text` is not JSON or not a linkset object (a soft-404 page, an arbitrary JSON body). Target
 * objects without a string `href` are not links and are dropped.
 */
function parseLinksetJson(text: string): readonly WebLink[] | null {
  let parsed: unknown
  try {
    parsed = JSON.parse(text)
  } catch {
    return null // not JSON: the caller tries the `application/linkset` text form
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return null
  const contexts = (parsed as Record<string, unknown>)['linkset']
  if (!Array.isArray(contexts)) return null
  const out: WebLink[] = []
  for (const ctx of contexts) {
    if (typeof ctx !== 'object' || ctx === null || Array.isArray(ctx)) continue
    for (const [rel, targets] of Object.entries(ctx as Record<string, unknown>)) {
      if (rel === 'anchor' || !Array.isArray(targets)) continue
      for (const t of targets) {
        const href =
          typeof t === 'object' && t !== null ? (t as Record<string, unknown>)['href'] : null
        if (typeof href === 'string') out.push({ href, rels: [rel.toLowerCase()] })
      }
    }
  }
  return out
}

/** Same-origin `http(s)` targets of the links carrying any of `rels`, as `pathname + search` in first-seen order. */
function sameOriginTargets(
  links: readonly WebLink[],
  rels: ReadonlySet<string>,
  base: URL,
): string[] {
  const out = new Set<string>()
  for (const link of links) {
    if (!link.rels.some(r => rels.has(r))) continue
    if (!URL.canParse(link.href, base)) continue // an unparseable reference names no location
    const target = new URL(link.href, base)
    if (target.origin !== base.origin) continue // cross-origin: out of the probed origin's custody
    out.add(`${target.pathname}${target.search}`)
  }
  return [...out]
}

/**
 * Same-origin served API description locations a response's `Link` field value names (`rel="service-desc"` /
 * `rel="api-catalog"`), resolved against the response URL `base`. A malformed value names none.
 */
export function serviceDescTargets(linkHeader: string, base: URL): string[] {
  return sameOriginTargets(parseLinkHeader(linkHeader) ?? [], SPEC_LINK_RELS, base)
}

/**
 * Same-origin locations an RFC 9727 API catalog body names (`item`, `service-desc`, `api-catalog`), resolved against
 * the catalog URL `base`: a JSON linkset, else the `application/linkset` text form. A body that is neither (an HTML
 * soft-404) names none.
 */
export function apiCatalogTargets(body: string, base: URL): string[] {
  const links = parseLinksetJson(body) ?? parseLinkHeader(body) ?? []
  return sameOriginTargets(links, CATALOG_LINK_RELS, base)
}
