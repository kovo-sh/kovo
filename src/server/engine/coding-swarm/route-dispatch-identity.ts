/**
 * What a request line names beyond `METHOD /path`: the front-controller action its query dispatches on, and the verb a
 * method-override carrier turns a `POST` into. Structural only (no parameter-name or action-word table).
 */
import { detectMethodOverride } from '../../core/scope/policy-method-override.ts'
import { canonicalMethod, isStateChangingMethod } from '../../core/http/method-semantics.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { redact } from '../../redact.ts'

/** A dispatch token: letters with `_ - . /` separators, so no counter, object id or opaque token ever keys a route. */
const DISPATCH_TOKEN_RE = /^[a-z_][a-z_./-]*$/i

/** Whether a path names one script entry (`/`, `/index.php`) rather than a REST resource. */
function isScriptEntry(pathname: string): boolean {
  const last = pathname.split('/').at(-1) ?? ''
  const dot = last.lastIndexOf('.')
  return pathname === '/' || (dot > 0 && dot < last.length - 1)
}

/**
 * `?name=token[&...]` (sorted) of a `POST` to a script entry, else `''`. A read's query and any REST path's query
 * (`?sort=`, `?tab=`, `?filter=`) never key an operation; id-shaped, opaque and credential-shaped values never do either.
 */
export function dispatchQueryOf(method: string, url: URL): string {
  if (canonicalMethod(method) !== 'POST' || !isScriptEntry(url.pathname)) return ''
  const pairs = [...url.searchParams].flatMap(([name, value]) => {
    const pair = `${name}=${value}`
    const keyed =
      DISPATCH_TOKEN_RE.test(name) &&
      DISPATCH_TOKEN_RE.test(value) &&
      normalizePathTemplate(`/${value}`) === `/${value}` &&
      redact(pair) === pair
    return keyed ? [pair] : []
  })
  return pairs.length === 0 ? '' : `?${[...new Set(pairs)].sort().join('&')}`
}

/** The request facts a method-override carrier rides in. */
export interface OverrideCarriers {
  readonly method: string
  readonly url: string
  readonly headers: Readonly<Record<string, string>>
  readonly body: string | null
}

/**
 * The method a request asks its app to run: the state-changing verb a `POST`'s override carrier names, else the wire
 * method (frameworks honor an override on `POST` only, and a `POST` spelled as a read stays a write).
 */
export function effectiveMethodOf(r: OverrideCarriers): string {
  const method = canonicalMethod(r.method)
  if (method !== 'POST') return method
  const { headers, body } = r
  const { overriddenVerb } = detectMethodOverride({ method, pathAndQuery: r.url, headers, body })
  return overriddenVerb !== null && isStateChangingMethod(overriddenVerb) ? overriddenVerb : method
}
