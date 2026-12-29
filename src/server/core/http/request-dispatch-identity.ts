/**
 * What a request line names beyond `METHOD /path`: the front-controller action its query dispatches on, and the verb a
 * method-override carrier turns a `POST` into. A script entry's pairs are read structurally. A REST path's query names an
 * action in two parameters only (`command`, `action`), and only for the surface ledger, which keeps such an action apart
 * once source or a spec declared it (`OperationTemplateIndex`). A handler may also branch on which parameter is present
 * (`/items/new?source_id` against `?template_id`): source declares such a branch by the bare name, and only then does the
 * surface ledger keep it apart. Persisted lead and board keys never carry either.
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
 * Whether a path is a directory's index (`/`, `/index.php`): the one script whose name says nothing about what it serves.
 * Any other script (`/list.php`) is a page its path already names, so a read's query only filters that page.
 */
const isDirectoryIndex = (pathname: string): boolean =>
  isScriptEntry(pathname) && (pathname === '/' || pathname.split('/').at(-1)!.startsWith('index.'))

/** Whether a request's query may name its action: a `POST` to any script entry, a `GET` to a directory index only. */
function mayDispatch(method: string, pathname: string): boolean {
  const verb = canonicalMethod(method)
  return verb === 'POST' || (verb === 'GET' && isDirectoryIndex(pathname))
}

/**
 * `?name=token[&...]` (sorted) of a request whose query may name its action, else `''`. A REST path's query (`?sort=`,
 * `?tab=`, `?filter=`) never keys an operation; id-shaped, opaque and credential-shaped values never do either. No
 * parameter name is special, so a literal `?sort=asc` on a front controller reads as a dispatch pair too.
 */
export function dispatchQueryOf(method: string, url: URL): string {
  const pairs = mayDispatch(method, url.pathname) ? dispatchPairsOf(url) : []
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

/** Whether a parameter name may name a branch: URL-literal text that reads as no id, opaque token or credential. */
const isBranchName = (name: string): boolean =>
  name !== '' &&
  encodeURIComponent(name) === name &&
  normalizeRouteTemplate(`/${name}`) === `/${name}` &&
  redact(name) === name

const branchNamesOf = (url: URL, names: readonly string[]): string[] =>
  isScriptEntry(url.pathname) ? [] : [...new Set(names.filter(isBranchName))].sort()

/**
 * The parameters a source route declares as its branch selectors: the bare names of a REST path's query (`?source_id`,
 * no `=`), sorted. A parameter spelled with a value (`?page=2`) declares none.
 */
export const declaredBranchNamesOf = (url: URL): string[] =>
  branchNamesOf(
    url,
    url.search
      .slice(1)
      .split('&')
      .filter(pair => !pair.includes('=')),
  )

/** Every parameter name a request to a REST path sent, sorted, its values left out. */
export const sentParamNamesOf = (url: URL): string[] =>
  branchNamesOf(url, [...url.searchParams.keys()])

/** The query the surface ledger reads a sent request by: its REST action (`?command=x` or `''`) and parameter names. */
export function surfaceQueryOf(action: string, names: readonly string[]): string {
  const query = [action.slice(1), ...names].filter(Boolean).join('&')
  return query === '' ? '' : `?${query}`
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
