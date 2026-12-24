/**
 * What the answer to a write gave the page of a scripted sign-in (`layer: boundary`), for `form-login-write-guard.ts`.
 * Any `Set-Cookie` counts, whatever its value looks like: a session id may be `1`. A body and the other headers hold
 * mostly ids and text, so there only a credential-shaped value counts (`credential-provenance.ts`). What cannot be read
 * whole within `CREDENTIAL_PROVENANCE_BUDGET` is `unreadable`, never "nothing given".
 */
import { CREDENTIAL_PROVENANCE_BUDGET } from '../../core/budgets/run-safety-budgets-auth.ts'
import { credentialShape, exchangeCredentialMints } from './credential-provenance.ts'
import { readsBody } from './observed-custody-manifest.ts'

export type ResponseMints =
  | { readonly kind: 'unreadable' }
  /** A cookie, or a credential-shaped value in the body: the page may be signed in. */
  | { readonly kind: 'session' }
  /** Nothing but these credential-shaped header values, a request id as likely as a token. */
  | { readonly kind: 'headers'; readonly values: readonly string[] }

/** The Playwright `Response` surface the read needs. */
export interface SignInResponse {
  url(): string
  status(): number
  request(): { url(): string; method?(): string; resourceType?(): string }
  allHeaders(): Promise<Record<string, string>>
  text(): Promise<string>
}

/** RFC 9110 §15: these answers have no content, and the browser has no body to hand out for them. */
const hasContent = (status: number): boolean => status !== 204 && status !== 205 && status !== 304

/** A body that is one bare token, as text or as a JSON string: no JSON object to walk. */
function isBareCredential(body: string): boolean {
  let value: unknown
  try {
    value = JSON.parse(body)
  } catch {
    value = body // not JSON: the text itself
  }
  return typeof value === 'string' && credentialShape(value.trim()) !== null
}

async function mintsOf(response: SignInResponse): Promise<ResponseMints> {
  const responseHeaders = await response.allHeaders()
  if (Object.keys(responseHeaders).some(name => name.toLowerCase() === 'set-cookie'))
    return { kind: 'session' }
  const [status, resourceType] = [response.status(), response.request().resourceType?.()]
  const body =
    hasContent(status) && readsBody(resourceType, status) ? await response.text() : undefined
  if (body !== undefined && body.length > CREDENTIAL_PROVENANCE_BUDGET.maxResponseBodyChars)
    return { kind: 'unreadable' }
  const { mints, truncated } = exchangeCredentialMints({
    ...{ method: response.request().method?.() ?? '', url: response.url(), requestHeaders: {} },
    ...{ status, resourceType, responseHeaders, responseBody: body },
  })
  if (truncated) return { kind: 'unreadable' }
  const inBody = mints.some(mint => mint.source.kind === 'json_path')
  if (inBody || (body !== undefined && isBareCredential(body))) return { kind: 'session' }
  return { kind: 'headers', values: mints.map(mint => mint.value) }
}

/** Never rejects: an answer whose page is gone, or that is still streaming at the deadline, is `unreadable`. */
export async function readResponseMints(response: SignInResponse): Promise<ResponseMints> {
  const late = Promise.withResolvers<ResponseMints>()
  const deadline = setTimeout(
    () => late.resolve({ kind: 'unreadable' }),
    CREDENTIAL_PROVENANCE_BUDGET.settleDeadlineMs,
  )
  try {
    return await Promise.race([mintsOf(response), late.promise])
  } catch {
    return { kind: 'unreadable' }
  } finally {
    clearTimeout(deadline)
  }
}
