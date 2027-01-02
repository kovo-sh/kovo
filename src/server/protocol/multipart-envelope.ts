/**
 * Pure RFC 2046 `multipart/*` envelope decoder (RFC 7578 `Content-Disposition` / `Content-Type` per part): byte-exact
 * raw framing for re-encode, fail-closed on any parser-ambiguous boundary, delimiter, or header parameter. Zero I/O;
 * `protocol/codecs/rest.ts` owns the bounded `multipart/form-data` field views.
 */

/** One RFC 2046 body part: raw framing (byte-exact re-encode) plus its RFC 7578 `Content-Disposition` / `Content-Type`. */
export interface MultipartPart {
  readonly rawHeaders: string
  readonly headerSeparator: string
  readonly rawBody: string
  /** `null` when the part declares no `name` (never a form field). */
  readonly name: string | null
  readonly filename?: string
  readonly partContentType?: string
  /**
   * Every part header value the sender chose except the `Content-Disposition` field `name` (a field name is schema, like a
   * JSON object key): each other header line verbatim, the disposition type, and each other disposition parameter
   * (`filename`, RFC 5987 `filename*`, any extension parameter) as BOTH its verbatim wire segment (key case, quotes and
   * escapes kept) and its decoded value (quoted-pairs unescaped, as a server parser stores it).
   */
  readonly headerValues: readonly string[]
}

/** Decoded `multipart/*` envelope; `boundarySource` is wire provenance (`body` = inferred from a header-less capture). */
export interface MultipartEnvelope {
  readonly boundary: string
  readonly boundarySource: 'header' | 'body'
  readonly eol: '\r\n' | '\n'
  readonly preamble: string
  readonly epilogue: string
  readonly parts: readonly MultipartPart[]
}

/** Declared `boundary=` parameter, else the first `--<token>` line of a header-less body. */
export function multipartBoundaryOf(
  contentType: string | undefined,
  body: string | undefined,
): string | null {
  return resolveBoundary(contentType, body)?.boundary ?? null
}

/** One RFC 2045 header parameter: its decoded `value` (quoted-string unescaped) and its verbatim `raw` wire segment. */
interface HeaderParam {
  readonly value: string
  /** The `key[=value]` segment exactly as sent (key case, quotes and escapes kept): a veto plane, never case-folded. */
  readonly raw: string
}

/**
 * RFC 2045 `;` parameters after a header's first value (keys lower-cased, quoted-string aware; each keeps its verbatim
 * segment). `null` when ambiguous across server parsers: an unterminated quote, junk after a quoted value, whitespace /
 * `"` in a token, or a repeated key.
 */
function headerParams(v: string): Map<string, HeaderParam> | null {
  const out = new Map<string, HeaderParam>()
  for (let i = v.indexOf(';'); i >= 0 && i < v.length;) {
    let j = i + 1,
      val = ''
    while (j < v.length && v[j] !== '=' && v[j] !== ';') j += 1
    const key = v
      .slice(i + 1, j)
      .trim()
      .toLowerCase()
    if (v[j] === '=') {
      j += 1
      while (v[j] === ' ' || v[j] === '\t') j += 1
      if (v[j] === '"') {
        for (j += 1; v[j] !== '"'; j += 1) {
          if (v[j] === '\\') j += 1
          if (j >= v.length) return null
          val += v[j]
        }
        j += 1
        while (v[j] === ' ' || v[j] === '\t') j += 1
        if (j < v.length && v[j] !== ';') return null
      } else {
        const end = v.indexOf(';', j) < 0 ? v.length : v.indexOf(';', j)
        val = v.slice(j, end).trim()
        if ([' ', '\t', '"'].some(c => val.includes(c))) return null
        j = end
      }
    }
    if (key && out.has(key)) return null
    if (key) out.set(key, { value: val, raw: v.slice(i + 1, j).trim() })
    i = j
  }
  return out
}

function resolveBoundary(
  contentType: string | undefined,
  body: string | undefined,
): Pick<MultipartEnvelope, 'boundary' | 'boundarySource'> | null {
  const declared = headerParams(contentType ?? '')?.get('boundary')?.value
  if (declared && declared.length <= 200) return { boundary: declared, boundarySource: 'header' }
  const dash = body ? body.indexOf('--') : -1,
    nl = dash >= 0 ? body!.indexOf('\n', dash) : -1
  const line =
    nl > dash + 2
      ? body!
          .slice(dash + 2, nl)
          .replace(/\r$/, '')
          .trimEnd()
      : ''
  return line && !line.endsWith('--') ? { boundary: line, boundarySource: 'body' } : null
}

/** After a boundary marker: `'close'` (`--`), the part start past RFC 2046 LWSP + EOL, or `-1` (not a delimiter). */
function delimiterTail(raw: string, pos: number, eol: string): number | 'close' {
  if (raw.startsWith('--', pos)) return 'close'
  let p = pos
  while (raw[p] === ' ' || raw[p] === '\t') p += 1
  return raw.startsWith(eol, p) ? p + eol.length : raw.startsWith('\n', p) ? p + 1 : -1
}

function decodePart(chunk: string, eol: string): MultipartPart | null {
  const crlf = chunk.indexOf('\r\n\r\n'),
    lf = chunk.indexOf('\n\n')
  const useLf = lf >= 0 && (crlf < 0 || (eol === '\n' && lf < crlf))
  const at = useLf ? lf : crlf,
    headerSeparator = useLf ? '\n\n' : '\r\n\r\n'
  if (at < 0) return null
  const rawHeaders = chunk.slice(0, at)
  let cd: Map<string, HeaderParam> | null | undefined, partContentType: string | undefined
  const headerValues: string[] = []
  for (const line of rawHeaders.split(/\r?\n/)) {
    const colon = line.indexOf(':'),
      h = line.slice(0, Math.max(colon, 0)).trim().toLowerCase(),
      v = line.slice(colon + 1).trim()
    if (h === 'content-type') partContentType = v
    if (h !== 'content-disposition') {
      headerValues.push(line)
      continue
    }
    // A repeated disposition (parsers disagree on first- vs last-wins) or an unparseable one makes the part ambiguous.
    if (cd !== undefined || (cd = headerParams(v)) === null) return null
    headerValues.push(v.split(';', 1)[0] ?? '')
    // Verbatim segment (QA-7D42-B P0 be7201957292): a parameter rebuilt from its lower-cased key would case-fold an
    // owner-chosen token the prober presents exactly as sent. Decoded value too: a quoted-pair escape splits the verbatim
    // segment, yet the server stores (and the prober presents) the unescaped value. Both planes only widen the veto.
    for (const [k, p] of cd) if (k !== 'name') headerValues.push(p.raw, p.value)
  }
  // RFC 5987 `name*` is decoded by some server parsers and ignored by others: the field name is ambiguous.
  if (cd && [...cd.keys()].some(k => k.startsWith('name*'))) return null
  const name = cd?.get('name')?.value ?? null,
    filename = (cd?.get('filename') ?? cd?.get('filename*'))?.value
  return {
    rawHeaders,
    headerSeparator,
    rawBody: chunk.slice(at + headerSeparator.length),
    name,
    ...(filename !== undefined ? { filename } : {}),
    ...(partContentType !== undefined ? { partContentType } : {}),
    headerValues,
  }
}

/**
 * THE RFC 2046 `multipart/*` envelope decoder shared by the Operation IR and the bidirectional slot codec. Only a marker
 * followed by `--` or LWSP* EOL delimits; a longer `--boundaryX` line is body text, parts after the close delimiter are
 * epilogue, and a missing close delimiter or part header block makes the whole envelope `null` (never a partial field set).
 */
export function decodeMultipartEnvelope(
  contentType: string | undefined,
  body: string | undefined,
): MultipartEnvelope | null {
  const b = typeof body === 'string' ? resolveBoundary(contentType, body) : null
  if (!b || typeof body !== 'string') return null
  const marker = `--${b.boundary}`,
    first = body.indexOf(marker)
  if (first < 0) return null
  let pos = first + marker.length,
    p0 = pos,
    epilogue = ''
  while (body[p0] === ' ' || body[p0] === '\t') p0 += 1
  const eol: MultipartEnvelope['eol'] = body.startsWith('\r\n', p0) ? '\r\n' : '\n',
    next = `${eol}${marker}`
  const parts: MultipartPart[] = []
  for (;;) {
    const tail = delimiterTail(body, pos, eol)
    if (tail === 'close') {
      epilogue = body.slice(pos + 2)
      break
    }
    if (tail < 0) return null
    let at = body.indexOf(next, tail)
    while (at >= 0 && delimiterTail(body, at + next.length, eol) === -1)
      at = body.indexOf(next, at + 1)
    const part = at < 0 ? null : decodePart(body.slice(tail, at), eol)
    if (!part) return null
    parts.push(part)
    pos = at + next.length
  }
  return { ...b, eol, preamble: body.slice(0, first), epilogue, parts }
}

export interface MultipartBytesPart {
  /** The part's header block as sent (Latin-1), without the blank line that ends it. */
  readonly head: string
  readonly bytes: Buffer
}

/**
 * The exact part bytes of a framed `multipart/form-data` body, read through Latin-1 (every byte is one character and
 * back). Only the framing `core/http/multipart-rfc2046.ts` writes is read: a header-declared boundary, CRLF delimiters,
 * no preamble and no epilogue. Parsers disagree on anything else, so it is `null`.
 */
export function multipartPartBytes(
  contentType: string,
  body: Buffer,
): readonly MultipartBytesPart[] | null {
  const media = contentType.split(';', 1)[0]!.trim().toLowerCase()
  if (media !== 'multipart/form-data') return null
  const envelope = decodeMultipartEnvelope(contentType, body.toString('latin1'))
  if (envelope === null || envelope.boundarySource !== 'header' || envelope.eol !== '\r\n')
    return null
  if (envelope.preamble !== '' || (envelope.epilogue !== '' && envelope.epilogue !== '\r\n'))
    return null
  if (envelope.parts.some(p => p.headerSeparator !== '\r\n\r\n')) return null
  return envelope.parts.map(p => ({ head: p.rawHeaders, bytes: Buffer.from(p.rawBody, 'latin1') }))
}
