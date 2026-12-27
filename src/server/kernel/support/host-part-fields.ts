/**
 * OB-R7-1: the wire readings a veto uses to decide whether an exchange already
 * names a PRG create's id (pure k2 support leaf; veto polarity: a reading it cannot make counts as a mention).
 *
 *   - `stripOriginAuthority`: the exchange's own origin authority (`127.0.0.1:4417`) is the server's address, never an
 *     object handle, so it is blanked before a whole-token read (a small id `1` is a token of `127.0.0.1`).
 *   - `requestRawMentionsId` / `clientSentMentionsId` (OB R8: a 3-state {@link RequestMention}): a request names the id
 *     in a decoded address slot (`mentioned`), provably does not (`absent`), or cannot be read (`unreadable`). A
 *     declared form TEXT body the slot decoder does not model (a multipart envelope of text parts, a repeated form key)
 *     no longer makes the WHOLE request undecidable: its target and headers keep their slot reading and each text leaf
 *     the server decodes from the body (`extractVerifiedFormTextLeaves`: a part value JSON-decoded out of a live part
 *     list, never its escaped wrapper) is read as whole tokens, raw and under every one-layer ASCII decoding. Any other
 *     undecidable body (an undeclared
 *     or non-form media type, a multipart part declaring a non-text media type, a `_charset_` field, a JSON gap) reads
 *     `unreadable`. A body token, a repeated header, a lossy body, nested escapes, a transfer-encoded part, a NUL byte
 *     or a digest-only (hashed, never read) upload reads `unreadable`, never `mentioned`: a veto caller (`!== 'absent'`)
 *     and an exemption caller (`=== 'mentioned'`) both fail closed on it.
 *   - `locationReissuesId`: a `Location` names the id other than as a verbatim echo of one of its own request's query
 *     parameters (a login redirect forwarding `?next=/en/123/notes/2/` reissues nothing; a server-injected id does).
 *     The query is read losslessly (raw, echoed values blanked), never only through a pair or form parser.
 *   - `refAddresses`: a served URI reference addresses the id. Only an `&` in the reference's PATH (a character
 *     reference that can respell a separator or the id) widens the reading, to every one-layer decoding; an `&` in the
 *     query never changes which path the reference names. A reference whose decoded path still carries `&` (a named
 *     reference outside the decoder) keeps the substring reading.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import { creditReading, parseWireJsonText } from '../../core/json/wire-json.ts'

/** The prove recorder's part head (`prove-wire-body.ts` `multipartObservation`). */
const TRANSCRIPT_HEAD = '--part '
const PART_FIELDS: ReadonlySet<string> = new Set(['name', 'filename', 'contentType', 'value'])

/** One declared-text part of a host part record. `line`: its raw head line (transcript only). */
export interface HostPartField {
  readonly line?: string
  readonly name: string
  readonly filename?: string
  readonly value: string
}

/**
 * The parts of a host part record whose every part is declared text: the prove transcript (`--part name="n"[;
 * filename="f"][; type="t"]` + CRLF + content per part, an untyped part sent with no `Content-Type`: RFC 7578
 * `text/plain`; per part its raw head line, its JSON-decoded `name` / `filename` and its raw content) or the live JSON
 * part list (`live-wire-body.ts` `recordedRequestBody`: `{ name, filename?, contentType?, value }`, an untyped text part
 * sent as `text/plain; charset=utf-8`; per part its JSON-decoded `name`, `filename` and `value`, never the JSON-escaped
 * wrapper). A hashed (`content`) part, any other field, a repeated key or a transcript head line (a value spelling one
 * included) that does not parse reads `null`.
 */
export function hostPartFields(body: string): readonly HostPartField[] | null {
  if (body.startsWith(TRANSCRIPT_HEAD)) {
    const fields: HostPartField[] = []
    for (const seg of `\r\n${body}`.split(`\r\n${TRANSCRIPT_HEAD}`).slice(1)) {
      const eol = seg.indexOf('\r\n')
      const line = eol < 0 ? seg : seg.slice(0, eol)
      const head = transcriptHead(line)
      if (head === null || (head.type !== undefined && !isTextType(head.type))) return null
      const { type: _type, ...named } = head
      fields.push({ line, ...named, value: eol < 0 ? '' : seg.slice(eol + 2) })
    }
    return fields
  }
  const list = jsonReading(body)
  if (!Array.isArray(list) || list.length === 0) return null
  const fields: HostPartField[] = []
  for (const p of list as unknown[]) {
    if (typeof p !== 'object' || p === null || Array.isArray(p)) return null
    const part = p as Record<string, unknown>
    const { name, filename, contentType: type, value } = part
    if (
      !Object.keys(part).every(k => PART_FIELDS.has(k)) ||
      typeof name !== 'string' ||
      typeof value !== 'string' ||
      (filename !== undefined && typeof filename !== 'string') ||
      (type !== undefined && (typeof type !== 'string' || !isTextType(type)))
    )
      return null
    fields.push({ name, ...(filename === undefined ? {} : { filename }), value })
  }
  return fields
}

/**
 * A prove transcript part head (after `--part `) as its JSON-decoded fields, or `null` when the head is not exactly
 * `name=` then optional `filename=` and `type=`, each a JSON string, joined by `; `.
 */
function transcriptHead(
  head: string,
): { readonly name: string; readonly filename?: string; readonly type?: string } | null {
  const fields = new Map<string, unknown>()
  let at = 0
  for (const key of ['name', 'filename', 'type']) {
    if (!head.startsWith(`${key}=`, at)) continue
    const from = at + key.length + 1
    let end = from + 1
    while (head[from] === '"' && end < head.length && head[end] !== '"')
      end += head[end] === '\\' ? 2 : 1
    if (head[from] !== '"' || end >= head.length) return null
    const value = jsonReading(head.slice(from, end + 1))
    if (typeof value !== 'string') return null
    fields.set(key, value)
    at = end + 1
    if (at < head.length && !head.startsWith('; ', at)) return null
    if (at < head.length) at += 2
  }
  const name = fields.get('name')
  if (at !== head.length || typeof name !== 'string') return null
  const filename = fields.get('filename') as string | undefined
  const type = fields.get('type') as string | undefined
  return {
    name,
    ...(filename === undefined ? {} : { filename }),
    ...(type === undefined ? {} : { type }),
  }
}

/**
 * `text` read as one unambiguous JSON document (the lossless wire decoder), or `null`: malformed, truncated or with a
 * repeated key (a second `contentType` a last-wins reader would hide) is never a reading the caller takes as text.
 */
const jsonReading = (text: string): unknown => creditReading(parseWireJsonText(text))?.value ?? null

/** A `text/plain` media type whose every parameter is an ASCII-compatible charset ({@link isTextCharset}). */
function isTextType(value: string): boolean {
  const params = mediaParams(value)
  return (
    value.split(';')[0]!.trim().toLowerCase() === 'text/plain' &&
    params !== null &&
    params.every(isTextCharset)
  )
}

/** A `charset` parameter spelling ASCII as ASCII (`utf-8`, `us-ascii`): every ASCII id token reads verbatim. */
const isTextCharset = ([k, v]: readonly [string, string]): boolean =>
  k === 'charset' && (v.toLowerCase() === 'utf-8' || v.toLowerCase() === 'us-ascii')

/** A media type's `;` parameters (names lower-cased, values verbatim, unquoted), or `null` on any unparsed one. */
function mediaParams(value: string): readonly (readonly [string, string])[] | null {
  const out: [string, string][] = []
  for (const raw of value.split(';').slice(1)) {
    const eq = raw.indexOf('=')
    if (eq < 0) return null
    let v = raw.slice(eq + 1).trim()
    if (v.length >= 2 && v.startsWith('"') && v.endsWith('"')) v = v.slice(1, -1)
    if (v === '' || v.includes('"') || v.includes('\\')) return null
    out.push([raw.slice(0, eq).trim().toLowerCase(), v])
  }
  return out
}
