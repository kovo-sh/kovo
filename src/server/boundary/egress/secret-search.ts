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

/** `undecodable`: a malformed escape of an address or a form could hide a secret. */
export type SecretSearch = 'clean' | 'secret' | 'undecodable'

/**
 * Whether a secret appears in a request's address or body (raw, percent-decoded, or form-decoded with `+` as a space) or its
 * headers, names in lower case. An address or form body that does not percent-decode is `undecodable`: its escapes could
 * hide a secret, so it is refused rather than checked on its raw text alone. A body not declared as
 * a form (a file sent to a presigned upload URL) is not percent-encoded, so a stray `%` in it is data: it is checked raw
 * and with every well-formed escape decoded.
 */
export function searchSecrets(
  address: string,
  headers: ReadonlyMap<string, string>,
  body: SentBody,
  secrets: readonly string[],
): SecretSearch {
  const wanted = secrets.filter(secret => secret.length > 0)
  if (wanted.length === 0) return 'clean'
  const texts: string[] = [...headers.values()]
  const encoded = [address]
  switch (body.kind) {
    case 'none':
      break
    case 'bytes':
      if (isFormBody(headers.get('content-type'))) encoded.push(body.bytes.toString('utf8'))
      else texts.push(...unescapedTexts(body.bytes))
      break
    case 'texts':
      // A header name reaches the wire in small letters.
      for (const name of headers.keys())
        if (wanted.some(secret => name.includes(secret.toLowerCase()))) return 'secret'
      texts.push(...body.texts.flatMap(text => unescapedTexts(Buffer.from(text))))
      break
    default:
      return assertNever(body, 'SentBody')
  }
  for (const text of encoded) {
    const decoded = decodeURIComponentOrNull(text)
    const formDecoded = decodeURIComponentOrNull(text.replaceAll('+', ' '))
    if (decoded === null || formDecoded === null) return 'undecodable'
    texts.push(text, decoded, formDecoded)
  }
  return wanted.some(secret => texts.some(text => text.includes(secret))) ? 'secret' : 'clean'
}

// @syntactic-regex: wire-grammar RFC 3986 §2.1 — one percent-encoded octet
const PERCENT_OCTET = /%[0-9a-fA-F]{2}/g

/** A body that is no form, raw and with every well-formed escape decoded. */
function unescapedTexts(body: Buffer): string[] {
  const bytes = body.toString('latin1')
  const unescaped = bytes.replace(PERCENT_OCTET, escape =>
    String.fromCharCode(Number.parseInt(escape.slice(1), 16)),
  )
  return [bytes, unescaped, unescaped.replaceAll('+', ' ')].map(text =>
    Buffer.from(text, 'latin1').toString('utf8'),
  )
}

/** Whether a content type declares a percent-encoded form body. */
const isFormBody = (contentType: string | undefined): boolean =>
  (contentType ?? '').split(';', 1)[0]!.trim().toLowerCase() === 'application/x-www-form-urlencoded'

function decodeURIComponentOrNull(text: string): string | null {
  try {
    return decodeURIComponent(text)
  } catch (error) {
    if (error instanceof URIError) return null
    throw error
  }
}
