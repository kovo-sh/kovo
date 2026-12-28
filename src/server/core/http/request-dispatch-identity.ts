/**
 * What a request line names beyond `METHOD /path`: the front-controller action its query dispatches on, and the verb a
 * method-override carrier turns a `POST` into. A script entry's pairs are read structurally. A REST path's query names an
 * action in two parameters only (`command`, `action`), and only for the surface ledger, which keeps such an action apart
 * once source or a spec declared it (`OperationTemplateIndex`). Persisted lead and board keys never carry it.
 */
import { detectMethodOverride } from '../scope/policy-method-override.ts'
import { canonicalMethod, isStateChangingMethod } from './method-semantics.ts'
import { normalizeRouteTemplate } from '../url/route-template.ts'
import { redact } from '../../redact.ts'

/** Whether a query pair names a fixed action: URL-literal text the route normalizer folds no id or opaque token out of. */
function isDispatchPair(name: string, value: string): boolean {
  const literal = [name, ...value.split('/')].every(s => s !== '' && encodeURIComponent(s) === s)
  const pair = `${name}=${value}`
  return literal && normalizeRouteTemplate(`/${value}`) === `/${value}` && redact(pair) === pair
}

/** Whether a path names one script entry (`/`, `/index.php`) rather than a REST resource. */
export function isScriptEntry(pathname: string): boolean {
  const last = pathname.split('/').at(-1) ?? ''
  const dot = last.lastIndexOf('.')
  return pathname === '/' || (dot > 0 && dot < last.length - 1)
}

/** The distinct `name=token` dispatch pairs (sorted) of a script entry's query; `[]` for any REST path. */
export function dispatchPairsOf(url: URL): string[] {
  if (!isScriptEntry(url.pathname)) return []
  const pairs = [...url.searchParams].flatMap(([name, value]) =>
    isDispatchPair(name, value) ? [`${name}=${value}`] : [],
  )
  return [...new Set(pairs)].sort()
}

/**
 * `?name=token[&...]` (sorted) of a `POST` to a script entry, else `''`. A read's query and any REST path's query
 * (`?sort=`, `?tab=`, `?filter=`) never key an operation; id-shaped, opaque and credential-shaped values never do either.
 */
export function dispatchQueryOf(method: string, url: URL): string {
  const pairs = canonicalMethod(method) === 'POST' ? dispatchPairsOf(url) : []
  return pairs.length === 0 ? '' : `?${pairs.join('&')}`
}

/**
 * `?command=token` / `?action=token` (sorted) of a state-changing request to a REST path, else `''`. Any other parameter
 * (`?page=`, `?sort=`, `?filter=`) and any id-shaped, opaque or credential-shaped value is left out.
 */
export function restActionQueryOf(method: string, url: URL): string {
  if (!isStateChangingMethod(canonicalMethod(method)) || isScriptEntry(url.pathname)) return ''
  const pairs = ['action', 'command'].flatMap(name =>
    url.searchParams.getAll(name).flatMap(v => (isDispatchPair(name, v) ? [`${name}=${v}`] : [])),
  )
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
