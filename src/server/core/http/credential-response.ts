/**
 * Whether one answer hands its caller a credential, and how (`layer: core`): a cookie it stores, or a token in a header or
 * the body. The one reading of it: the surface ledger, and the sign-in reading of the policy review, both take it from here.
 *
 * A page or a read is full of names that only sound secret (a form's CSRF field, a script's `password:`, a page cursor), so
 * there only a value that is a credential by its own shape counts. A field's name counts only in the JSON answer of a write.
 */
import { JWT_RE, KNOWN_CREDENTIAL_TOKEN_RE, REDACTED } from '../../../secret-redaction.ts'
import { redact } from '../../redact.ts'
import { CREDENTIAL_HEADERS } from './credential-headers.ts'
import type { CredentialIssuance } from './credential-response-types.ts'
import { type HeaderBag, headerCI } from './header-read.ts'
import { isStateChangingMethod } from './method-semantics.ts'
import { storesCookie } from './redirect-location.ts'

export type { CredentialIssuance, RecordedCredentialIssuance } from './credential-response-types.ts'

export interface CredentialAnswer {
  readonly method: string
  readonly status: number
  readonly headers: HeaderBag
  /** `''`: no body, or none was recorded. */
  readonly body: string
  /** When an answer without a `Date` was given, to read a cookie's `Expires` against. */
  readonly undatedAtMs: number
}

const TOKEN_HEADERS = [...CREDENTIAL_HEADERS].filter(name => name !== 'cookie')

/** A JSON media type; an answer that declares none is JSON when it opens as an object or array (RFC 9110 §8.3). */
function isJsonAnswer({ headers, body }: CredentialAnswer): boolean {
  const type = (headerCI(headers, 'content-type').split(';', 1)[0] ?? '').trim().toLowerCase()
  if (type === '') {
    const text = body.trimStart()
    return text.startsWith('{') || text.startsWith('[')
  }
  return type === 'application/json' || type.endsWith('+json')
}

function bodyShowsCredential(answer: CredentialAnswer): boolean {
  const { body, method, status } = answer
  // A refusal issues nothing: what its body spells is an error text.
  if (body === '' || status >= 400) return false
  if (body.includes(REDACTED)) return true
  // @syntactic-regex: redaction `KNOWN_CREDENTIAL_TOKEN_RE` — whole credential tokens
  if (body.search(KNOWN_CREDENTIAL_TOKEN_RE) >= 0) return true
  // @syntactic-regex: redaction `JWT_RE` — whole credential tokens
  if (body.includes('eyJ') && body.search(JWT_RE) >= 0) return true
  return isStateChangingMethod(method) && isJsonAnswer(answer) && redact(body) !== body
}

export function responseCredentialIssuance(answer: CredentialAnswer): CredentialIssuance {
  const { headers, undatedAtMs } = answer
  // A `Set-Cookie` the broker hid whole shows no attribute, so nothing says it was a deletion.
  const isCookie =
    storesCookie(headers, undatedAtMs) || headerCI(headers, 'set-cookie') === REDACTED
  const isToken =
    TOKEN_HEADERS.some(name => headerCI(headers, name) !== '') || bodyShowsCredential(answer)
  if (isCookie) return isToken ? 'both' : 'cookie'
  return isToken ? 'non_cookie' : 'none'
}
