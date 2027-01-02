/**
 * The one search for secrets in what a browser of Kovo's is about to send. The lab's vendor route asks it about every request
 * (`lab-vendor-route.ts`), and a sign-in page's judge about every request to an outside host (`sign-in-account-service.ts`).
 */
import { assertNever } from '../../../shared/run-status.ts'

/** A body to search: its bytes, or every text of one that was read already, without the credential it may hold. */
export type SentBody =
  | { readonly kind: 'none' }
  | { readonly kind: 'bytes'; readonly bytes: Buffer }
  | { readonly kind: 'texts'; readonly texts: readonly string[] }

/**
 * A secret to look for: a text, wherever it stands, or a whole value. A one-time code of a few digits stands by chance in a time or
 * another long number, so it counts only where it is all of a value: of a field, a part of a path, a header, or JSON.
 */
export type SoughtSecret = string | { readonly wholeValue: string }

/** `undecodable`: an address or a form with a malformed percent escape, which receivers read differently. */
export type SecretSearch = 'clean' | 'secret' | 'undecodable'

/**
 * Whether a secret appears in a request's address, its body, or a name or value of its headers (names in lower case), in any way
 * in which a receiver reads them ({@link readingsOf}, {@link withoutJsonEscapes}). A `%` that begins no escape makes an address
 * or a form `undecodable`. In a body not declared as a form (a file sent to a presigned upload URL) it is data.
 */
export function searchSecrets(
  address: string,
  headers: ReadonlyMap<string, string>,
  body: SentBody,
  secrets: readonly SoughtSecret[],
): SecretSearch {
  const wanted = secrets.flatMap(secret => (typeof secret === 'string' && secret ? [secret] : []))
  const wantedWhole = secrets.flatMap(secret =>
    typeof secret === 'object' && secret.wholeValue ? [secret.wholeValue] : [],
  )
  if (wanted.length === 0 && wantedWhole.length === 0) return 'clean'
  // A header name reaches the wire in small letters.
  for (const name of headers.keys())
    if (wanted.some(secret => name.includes(secret.toLowerCase()))) return 'secret'
  const texts: string[] = [...headers.values()]
  const encoded: Buffer[] = [Buffer.from(address)]
  switch (body.kind) {
    case 'none':
      break
    case 'bytes':
      if (isFormBody(headers.get('content-type'))) encoded.push(body.bytes)
      else texts.push(...readingsOf(body.bytes))
      break
    case 'texts':
      texts.push(...body.texts.flatMap(text => readingsOf(Buffer.from(text))))
      break
    default:
      return assertNever(body, 'SentBody')
  }
  for (const bytes of encoded) {
    if (MALFORMED_ESCAPE.test(bytes.toString('latin1'))) return 'undecodable'
    texts.push(...readingsOf(bytes))
  }
  // A page may keep JSON as a text inside its JSON, and then each escape stands there twice.
  const read = texts.flatMap(text => {
    const once = withoutJsonEscapes(text)
    return once === text ? [text] : [text, once, withoutJsonEscapes(once)]
  })
  return wanted.some(secret => read.some(text => text.includes(secret))) ||
    wantedWhole.some(secret => read.some(text => hasWholeValue(text, secret)))
    ? 'secret'
    : 'clean'
}

/** What stands around a value in an address, a form, a header, JSON or a part of a multipart body. */
// @syntactic-regex: wire-grammar RFC 3986 §2.2, RFC 8259 §2, RFC 9110 §5.6 — delimiters; no `.`, `-`, `+` or `:`, which numbers and times have
const AROUND_VALUES: ReadonlySet<string> = new Set('/?&=#"\'`,;[]{}()<>|\r\n')
// @syntactic-regex: wire-grammar RFC 8259 §4 — the end of a name, before its value
const AFTER_NAME = /"\s*:$/

/** Whether `value` is, somewhere in `text`, all that stands between two delimiters. */
function hasWholeValue(text: string, value: string): boolean {
  for (let at = text.indexOf(value); at >= 0; at = text.indexOf(value, at + 1)) {
    let [from, to] = [at, at + value.length]
    while (isBlank(text[from - 1])) from--
    while (isBlank(text[to])) to++
    const [before, after] = [text[from - 1], text[to]]
    const begins =
      before === undefined || AROUND_VALUES.has(before) || AFTER_NAME.test(text.slice(0, from))
    if (begins && (after === undefined || AROUND_VALUES.has(after))) return true
  }
  return false
}
const isBlank = (char: string | undefined): boolean => char === ' ' || char === '\t'

// @syntactic-regex: wire-grammar RFC 3986 §2.1 — one percent-encoded octet
const PERCENT_OCTET = /%[0-9a-fA-F]{2}/g
// @syntactic-regex: wire-grammar RFC 3986 §2.1 — a percent sign that begins no octet
const MALFORMED_ESCAPE = /%(?![0-9a-fA-F]{2})/

/**
 * `sent` as it is, with its percent escapes decoded, and so with `+` as a space (URL Standard §5.1). Bytes that are no UTF-8 are
 * read as Latin-1 beside it: an old address writes `é` as `%E9`.
 */
function readingsOf(sent: Buffer): string[] {
  const raw = sent.toString('latin1')
  const unescaped = (text: string): string =>
    text.replace(PERCENT_OCTET, escape => String.fromCharCode(Number.parseInt(escape.slice(1), 16)))
  return [raw, unescaped(raw), unescaped(raw.replaceAll('+', ' '))].flatMap(bytes => {
    const text = Buffer.from(bytes, 'latin1').toString('utf8')
    return text === bytes ? [text] : [text, bytes]
  })
}

// @syntactic-regex: wire-grammar RFC 8259 §7 — one escape of a JSON string
const JSON_ESCAPE = /\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4})/g

/**
 * `text` with the escapes of JSON decoded where they stand. JSON has them in its names and values alone, so each of those is in
 * here as a parser gives it, one that stands twice too, whichever type the body or the form field around it declares.
 */
const withoutJsonEscapes = (text: string): string =>
  text.replace(JSON_ESCAPE, escape => String(JSON.parse(`"${escape}"`)))

/** Whether a content type declares a percent-encoded form body. */
const isFormBody = (contentType: string | undefined): boolean =>
  (contentType ?? '').split(';', 1)[0]!.trim().toLowerCase() === 'application/x-www-form-urlencoded'
