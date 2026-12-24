/**
 * What an answer the host read first gives the page of a scripted sign-in (`layer: boundary`), for
 * `form-login-write-guard.ts`: every credential-shaped value (`credential-provenance.ts`) of its headers and, where the
 * page's script can read it, its body. None of them says that the page is signed in: a request id or a salt looks the
 * same. A value counts once a later write carries it. What cannot be read whole within `CREDENTIAL_PROVENANCE_BUDGET` is
 * `unreadable`, never "nothing given".
 */
import { CREDENTIAL_PROVENANCE_BUDGET } from '../../core/budgets/run-safety-budgets-auth.ts'
import type { LosslessHeaderList } from '../../core/http/header-planes.ts'
import { credentialShape, exchangeCredentialMints } from './credential-provenance.ts'
import { readsBody } from './observed-custody-manifest.ts'

export type ResponseMints =
  | { readonly kind: 'unreadable' }
  | { readonly kind: 'mints'; readonly values: readonly string[] }

/** One whole answer as the host received it, its content decoded. */
export interface HostReadResponse {
  readonly method: string
  readonly url: string
  readonly status: number
  readonly resourceType: string | undefined
  readonly headers: LosslessHeaderList
  readonly body: Buffer
}

/** A body that is one bare token, as text or as a JSON string: no JSON object to walk. */
function bareCredential(body: string): string[] {
  let value: unknown
  try {
    value = JSON.parse(body)
  } catch {
    value = body // not JSON: the text itself
  }
  const text = typeof value === 'string' ? value.trim() : ''
  return credentialShape(text) === null ? [] : [text]
}

export function readApiResponseMints(response: HostReadResponse): ResponseMints {
  const { method, url, status, resourceType, headers, body } = response
  const read = readsBody(resourceType, status)
  if (read && body.byteLength > CREDENTIAL_PROVENANCE_BUDGET.maxResponseBodyChars)
    return { kind: 'unreadable' }
  // Decoded as the page's `response.json()` decodes it, a leading BOM dropped.
  const text = read ? new TextDecoder().decode(body) : undefined
  const responseHeaders = Object.fromEntries(
    headers.map(([name]) => [name, headers.filter(([n]) => n === name).map(([, value]) => value)]),
  )
  const { mints, truncated } = exchangeCredentialMints({
    ...{ method, url, status, resourceType, requestHeaders: {} },
    ...{ responseHeaders, responseBody: text },
  })
  if (truncated) return { kind: 'unreadable' }
  const bare = text === undefined ? [] : bareCredential(text)
  return { kind: 'mints', values: [...mints.map(mint => mint.value), ...bare] }
}
