/**
 * Refresh-token custody of a scoped page. A page is seeded with its persona's web storage, refresh token included. Such
 * a token is often single-use, and a disposable page that spends it signs the persona out; only the host's own refresher
 * (`refreshBrowserSession`) may.
 */
import type { HeaderBag } from '../../core/http/header-read.ts'
import { isBodilessReadMethod } from '../../core/http/method-semantics.ts'
import { buildSecretEncodingVariants } from '../../redact.ts'
import { credentialShape } from '../auth/credential-provenance.ts'
import { admittedRefreshTuples } from '../auth/observed-custody-manifest.ts'
import type { MintedPersonaSession } from '../custody/vault-bundle.ts'
import type { ResolvedPersona } from '../custody/vault-types.ts'
import { isFrameworkRpcPost, isReadOnlyProtocolPost } from './scoped-browser-request-policy.ts'

/** The request facts the custody decision reads. */
interface PageRequest {
  readonly method: string
  readonly url: URL
  readonly headers: NonNullable<HeaderBag>
  readonly body: string | null
  readonly resourceType: string
}

/**
 * Whether a page request would replay a refresh token out of its seeded web storage: a script-issued write to an
 * endpoint the host's own refresher may renew at: one the persona's sign-in saw mint its credentials, or the
 * `refreshUrl` the operator declared. On a REST endpoint the route is the operation, so the route
 * decides. An RPC endpoint (`POST /graphql`) serves sign-in and the whole app on one route, so there only a
 * non-read operation that carries a stored credential is refused. A read, a page navigation, and a session that keeps
 * nothing in web storage are never refused.
 */
export function spendsPersonaRefresh(
  persona: Pick<ResolvedPersona, 'custodyManifest' | 'loginConfig' | 'session'> | undefined,
  request: PageRequest,
): boolean {
  const { method, url, resourceType } = request
  if (isBodilessReadMethod(method) || resourceType === 'document') return false
  const session = persona?.session
  if (!session || Object.keys(session.bundle?.storageByOrigin ?? {}).length === 0) return false
  const mintsCredentials = admittedRefreshTuples(
    persona.custodyManifest,
    persona.loginConfig?.refreshUrl,
  ).some(
    tuple => tuple.method === method && tuple.origin === url.origin && tuple.path === url.pathname,
  )
  if (!mintsCredentials) return false
  if (!isFrameworkRpcPost(request)) return true
  return !isReadOnlyProtocolPost(request) && carriesStoredCredential(session, request)
}

/** Whether the request's query or body holds, in any encoding, a credential the page's storage holds or once held. */
function carriesStoredCredential(
  session: MintedPersonaSession,
  { url, body }: PageRequest,
): boolean {
  const sent = [url.search, body ?? '']
  // `scrubTokens` keeps rotated-out tokens: a page opened before a host refresh still holds one, and replaying it can
  // revoke the whole token family.
  return storedCredentials([session.bundle?.storageByOrigin, session.scrubTokens]).some(value =>
    buildSecretEncodingVariants(value).some(form => sent.some(text => text.includes(form))),
  )
}

/** Every credential-shaped string under `root`, reading through JSON documents stored as strings. */
function storedCredentials(root: unknown): string[] {
  const found = new Set<string>()
  const pending: unknown[] = [root]
  while (pending.length > 0) {
    const value = pending.pop()
    if (typeof value === 'string') {
      const text = value.trim()
      if (credentialShape(text) !== null) found.add(text)
      else pending.push(jsonOrNull(text))
    } else if (typeof value === 'object' && value !== null) {
      for (const nested of Object.values(value)) pending.push(nested)
    }
  }
  return [...found]
}

function jsonOrNull(text: string): unknown {
  try {
    return JSON.parse(text)
  } catch {
    return null // a plain string holds no nested value
  }
}
