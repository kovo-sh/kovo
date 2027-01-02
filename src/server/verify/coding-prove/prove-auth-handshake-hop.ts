/**
 * One hop of a `user.loginAs` external flow (`prove-auth-handshake.ts`): the placeholder substitution of its request,
 * and the request its redirect asks for next, over the egress layer's one redirect rule (`nextRedirectHop`). A `307` /
 * `308` resends the step's method, headers and body; a redirect that ends in a `GET` is a bare navigation (no script
 * header rides it).
 *
 * A redirect maps the request as the SCRIPT wrote it, placeholders still in place, so the caller substitutes every vault
 * value again for the next origin: a `307` never carries a password to an origin its persona does not sign in to.
 */
import { headersToRecord } from '../../boundary/egress/gateway-headers.ts'
import { nextRedirectHop } from '../../boundary/egress/redirect-transition.ts'
import type {
  RoundlessHttpRequest,
  RuntimeHttpResponse,
} from '../../core/ports/kovo-scan-runtime.ts'
import type { NamedSecret } from '../../redact.ts'
import { wireKeyRecord } from '../wire-key-fold.ts'
import {
  PLAIN_CARRIER,
  holdsSecretPlaceholder,
  resolveSecretPlaceholders,
  type RequestFactors,
  type SecretCarrier,
  type SecretPlaceholderCustody,
  type SecretRefusal,
} from './prove-secret-placeholders.ts'
import { headerOf } from './prove-wire-diff.ts'

type Substitution =
  | {
      readonly kind: 'substituted'
      readonly request: RoundlessHttpRequest
      readonly used: readonly NamedSecret[]
    }
  | { readonly kind: 'refused'; readonly reason: 'secret_in_url' | SecretRefusal }

/** Replace registered placeholders in header / body carriers only; a URL placeholder or foreign origin fails closed. */
export function substituteSecrets(
  session: SecretPlaceholderCustody,
  req: RoundlessHttpRequest,
  factors: RequestFactors,
): Substitution {
  const origin = new URL(req.url).origin
  const used: NamedSecret[] = []
  if (holdsSecretPlaceholder(session, req.url)) return { kind: 'refused', reason: 'secret_in_url' }
  const replace = (
    carrier: SecretCarrier,
    text: string,
  ): string | { readonly refused: SecretRefusal } => {
    const resolved = resolveSecretPlaceholders(session, carrier, text, origin, factors)
    if (resolved.kind === 'refused') return { refused: resolved.reason }
    used.push(...resolved.used)
    return resolved.text
  }
  const headers = wireKeyRecord<string>()
  for (const [name, value] of Object.entries(req.headers ?? {})) {
    const next = replace(PLAIN_CARRIER, value)
    if (typeof next !== 'string') return { kind: 'refused', reason: next.refused }
    headers[name] = next
  }
  let body = req.body
  if (body !== undefined) {
    const next = replace({ kind: 'body', headers: req.headers }, body)
    if (typeof next !== 'string') return { kind: 'refused', reason: next.refused }
    body = next
  }
  return {
    kind: 'substituted',
    request: { ...req, headers, ...(body === undefined ? {} : { body }) },
    used,
  }
}

type FlowRedirect =
  | { readonly kind: 'final' }
  | { readonly kind: 'follow'; readonly to: URL; readonly asked: RoundlessHttpRequest }

/** Where `res` sends the flow after `asked` was answered at `at` (`final`: no followable redirect). */
export function nextFlowHop(
  asked: RoundlessHttpRequest,
  at: URL,
  res: RuntimeHttpResponse,
): FlowRedirect {
  const next = nextRedirectHop({
    url: at,
    method: asked.method ?? 'GET',
    headers: new Headers(asked.headers ?? {}),
    status: res.status,
    location: headerOf(res.headers ?? {}, 'location') ?? null,
  })
  if (next.kind !== 'follow') return { kind: 'final' }
  const url = next.url.href
  if (next.method === 'GET') return { kind: 'follow', to: next.url, asked: { method: 'GET', url } }
  const headers = headersToRecord(next.headers)
  const body = next.body === 'drop' || asked.body === undefined ? {} : { body: asked.body }
  return { kind: 'follow', to: next.url, asked: { method: next.method, url, headers, ...body } }
}
