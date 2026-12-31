/**
 * How {@link MockOidcProvider} answers a sign-in request at the app: what the app wants back, and the way there. A code goes in the
 * address of a redirect or in a form; an ID token only in a form, because an address stays in the browser's history and in logs.
 *
 * The form is OAuth 2.0 Form Post Response Mode 1.0: a page that posts its one form to the app's registered address by itself. Pure: no
 * code or token is kept or logged here.
 */
import { createHash } from 'node:crypto'
import type { ExtHttpReply } from './ext-mock-http.ts'
import { hasScope } from './ext-oidc-tokens.ts'

type OidcResponseMode = 'query' | 'form_post'

/** What a sign-in request wants back. `refused`: the error goes to the app the way the request asked for. */
export type OidcResponseAsk =
  | { readonly kind: 'code'; readonly mode: OidcResponseMode }
  | { readonly kind: 'id_token'; readonly mode: 'form_post'; readonly nonce: string }
  | {
      readonly kind: 'refused'
      readonly mode: OidcResponseMode
      readonly refusal: Readonly<Record<string, string>>
    }

/** Reads what `asked` wants back. `takesForms`: whether the provider answers in a form, and so gives an ID token at once. */
export function readResponseAsk(asked: URLSearchParams, takesForms: boolean): OidcResponseAsk {
  const mode = takesForms && asked.get('response_mode') === 'form_post' ? 'form_post' : 'query'
  const type = asked.get('response_type')
  if (type === 'code') return { kind: 'code', mode }
  const refused = (error: string, error_description: string): OidcResponseAsk => {
    return { kind: 'refused', mode, refusal: { error, error_description } }
  }
  if (type !== 'id_token' || !takesForms)
    return { kind: 'refused', mode, refusal: { error: 'unsupported_response_type' } }
  if (mode !== 'form_post')
    return refused('unsupported_response_type', 'id_token needs response_mode form_post')
  // OpenID Connect Core 3.2.2.1: without a code only the nonce ties the token to the app's request.
  const nonce = asked.get('nonce')
  if (!nonce) return refused('invalid_request', 'response_type id_token needs a nonce')
  if (!hasScope(asked.get('scope') ?? '', 'openid'))
    return refused('invalid_request', 'response_type id_token needs the scope openid')
  return { kind: 'id_token', mode, nonce }
}

/** `value` as the text of a double-quoted attribute, which it cannot leave. A bare line break would reach the app as another one. */
const attribute = (value: string): string =>
  value
    .replaceAll('&', '&amp;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('\r', '&#13;')
    .replaceAll('\n', '&#10;')

const SUBMIT = 'document.forms[0].submit()'
/** The page loads nothing and runs {@link SUBMIT} alone. */
const POLICY = `default-src 'none'; base-uri 'none'; script-src 'sha256-${createHash('sha256').update(SUBMIT).digest('base64')}'`

const field = (name: string, value: string): string =>
  `<input type="hidden" name="${attribute(name)}" value="${attribute(value)}">`

/** The answer that takes `values` to the app. `redirectUri`: one the client has registered. */
export function answerAtApp(
  redirectUri: string,
  mode: OidcResponseMode,
  values: Readonly<Record<string, string>>,
): ExtHttpReply {
  if (mode === 'form_post') {
    const fields = Object.entries(values).map(([name, value]) => field(name, value))
    return {
      status: 200,
      headers: [
        ['content-type', 'text/html; charset=utf-8'],
        ['cache-control', 'no-store'],
        ['content-security-policy', POLICY],
      ],
      body:
        '<!doctype html><title>Kovo lab sign-in</title>' +
        `<form method="post" action="${attribute(redirectUri)}">${fields.join('')}</form><script>${SUBMIT}</script>`,
    }
  }
  const location = new URL(redirectUri)
  for (const [name, value] of Object.entries(values)) location.searchParams.set(name, value)
  return {
    status: 302,
    headers: [
      ['location', location.toString()],
      ['cache-control', 'no-store'],
    ],
    body: '',
  }
}

/** The OAuth error an answer takes to the app, by redirect or in a form of {@link answerAtApp}; null when it takes none. */
export function errorAtApp({ headers, body }: ExtHttpReply): string | null {
  const location = headers.find(([name]) => name === 'location')?.[1]
  if (location !== undefined)
    return new URL(location, 'https://lab.invalid').searchParams.get('error')
  // No value can hold this text: its quotes are escaped.
  const [start, end] = field('error', '\n').split('&#10;') as [string, string]
  const at = body.indexOf(start)
  return at < 0 ? null : body.slice(at + start.length, body.indexOf(end, at + start.length))
}
