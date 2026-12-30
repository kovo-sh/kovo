/**
 * What a request line names beyond `METHOD /path`: the front-controller action its query dispatches on, and the verb a
 * method-override carrier turns a `POST` into. A script entry's pairs are read structurally. A REST path's query names an
 * action in two parameters only (`command`, `action`), and only for the surface ledger, which keeps such an action apart
 * once source or a spec declared it (`OperationTemplateIndex`), as it does a page script's `GET` pairs. A handler may also branch on which parameter is present
 * (`/items/new?source_id` against `?template_id`): source declares such a branch by the bare name, and only then does the
 * surface ledger keep it apart. Persisted lead and board keys never carry either.
 */
import { detectMethodOverride } from '../scope/policy-method-override.ts'
import { canonicalMethod, isStateChangingMethod } from './method-semantics.ts'
import { normalizeRouteTemplate } from '../url/route-template.ts'
import { redact } from '../../redact.ts'

/**
 * The `name=value` spelling of a query pair that names a fixed action, else `null`: URL-literal text the route normalizer
 * folds no id or opaque token out of. A value may be a rooted path (one leading `/`), and the segments of a path may hold
 * single spaces between words, spelled `%20` so the operation key stays one token. Text without a `/` holds no space.
 */
function dispatchPairOf(name: string, value: string): string | null {
  const segments = (value.startsWith('/') ? value.slice(1) : value).split('/')
  const words = value.includes('/') ? segments.flatMap(s => s.split(' ')) : segments
  if (!words.every(s => s !== '' && encodeURIComponent(s) === s)) return null
  if (name === '' || (encodeURIComponent(name) !== name && !isBranchName(name))) return null
  // Read word by word: an id beside a word (`Plan 42/edit`) is still an id.
  const path = `/${words.join('/')}`
  const pair = `${name}=${value}`
  if (normalizeRouteTemplate(path) !== path || redact(pair) !== pair) return null
  return pair.replaceAll(' ', '%20')
}

/** The distinct dispatch pairs of `entries`, sorted. */
const pairsIn = (entries: Iterable<readonly [string, string]>): string[] =>
  [...new Set([...entries].flatMap(([name, value]) => dispatchPairOf(name, value) ?? []))].sort()

const queryOf = (pairs: readonly string[]): string =>
  pairs.length === 0 ? '' : `?${pairs.join('&')}`

/** Whether a path names one script entry (`/`, `/index.php`) rather than a REST resource. */
export function isScriptEntry(pathname: string): boolean {
  const last = pathname.split('/').at(-1) ?? ''
  const dot = last.lastIndexOf('.')
  return pathname === '/' || (dot > 0 && dot < last.length - 1)
}

/** The distinct `name=token` dispatch pairs (sorted) of a script entry's query; `[]` for any REST path. */
export function dispatchPairsOf(url: URL): string[] {
  return isScriptEntry(url.pathname) ? pairsIn(url.searchParams) : []
}

/**
 * Whether a path is a directory's index (`/`, `/index.php`): the one script whose name says nothing about what it serves.
 * Any other script (`/list.php`) is a page its path already names, so a read's query only filters that page.
 */
const isDirectoryIndex = (pathname: string): boolean =>
  isScriptEntry(pathname) && (pathname === '/' || pathname.split('/').at(-1)!.startsWith('index.'))

/**
 * The literal `?name=value` pairs (sorted) that tell two redirect targets on one path apart; `''`: none. Id-shaped, opaque
 * and credential-shaped values are left out. So is a value holding a path, unless a directory index dispatches on it: a
 * sign-in page is told where to return to (`/session/new?next=/items`), which makes it no other page.
 */
export const redirectQueryOf = (url: URL): string =>
  queryOf(
    pairsIn(
      [...url.searchParams].filter(
        ([, value]) => isDirectoryIndex(url.pathname) || !value.includes('/'),
      ),
    ),
  )

/**
 * Whether a script request's query names its action undeclared: a `POST` to any script entry, a `GET` to a directory index
 * only.
 */
export function mayDispatch(method: string, pathname: string): boolean {
  const verb = canonicalMethod(method)
  return (
    (verb === 'POST' && isScriptEntry(pathname)) || (verb === 'GET' && isDirectoryIndex(pathname))
  )
}

/**
 * `?name=token[&...]` (sorted) of a request whose query may name its action, else `''`. A REST path's query (`?sort=`,
 * `?tab=`, `?filter=`) never keys an operation; id-shaped, opaque and credential-shaped values never do either. No
 * parameter name is special, so a literal `?sort=asc` on a front controller reads as a dispatch pair too.
 */
export function dispatchQueryOf(method: string, url: URL): string {
  return mayDispatch(method, url.pathname) ? queryOf(dispatchPairsOf(url)) : ''
}

/**
 * Whether a query parameter names the action itself, wherever it is sent. Any other literal pair may be a plain option
 * (`?format=json`, `?lang=en`) of the same handler.
 */
export const isActionParam = (name: string): boolean => name === 'action' || name === 'command'

/**
 * The `?name=token[&...]` (sorted) that names an operation only once source or a spec declared it: every dispatch pair of
 * a page script (`GET /page.php?view=a/b`), or the `?command=` / `?action=` of a state-changing request to a REST path.
 * `''`: none, or the query already dispatches undeclared (`dispatchQueryOf`). Id-shaped, opaque and credential-shaped
 * values are left out.
 */
export function declarableQueryOf(method: string, url: URL): string {
  if (mayDispatch(method, url.pathname)) return ''
  if (isScriptEntry(url.pathname)) return queryOf(dispatchPairsOf(url))
  if (!isStateChangingMethod(canonicalMethod(method))) return ''
  return queryOf(pairsIn([...url.searchParams].filter(([name]) => isActionParam(name))))
}

/** URL-literal text the route normalizer reads no id or opaque token in. */
const isLiteralWord = (word: string): boolean =>
  encodeURIComponent(word) === word && normalizeRouteTemplate(`/${word}`) === `/${word}`

/**
 * Whether a parameter name may name a branch: literal text that reads as no id, opaque token or credential. A form key keeps
 * its brackets (`filter[owner_id]`, `items[]`), each step read on its own: one holding an id (`items[42]`) names no branch.
 */
export function isBranchName(name: string): boolean {
  const [head, ...steps] = name.split('[').flatMap(part => part.split(']'))
  return (
    head !== undefined &&
    head !== '' &&
    isLiteralWord(head) &&
    steps.every(step => step === '' || isLiteralWord(step)) &&
    redact(name) === name
  )
}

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
      .flatMap(pair => (pair.includes('=') ? [] : [...new URLSearchParams(pair).keys()])),
  )

/** Every parameter name a request to a REST path sent, sorted, its values left out. */
export const sentParamNamesOf = (url: URL): string[] =>
  branchNamesOf(url, [...url.searchParams.keys()])

/** The query the surface ledger reads a sent request by: its declarable pairs (`?command=x` or `''`) and parameter names. */
export function surfaceQueryOf(declarable: string, names: readonly string[]): string {
  const query = [declarable.slice(1), ...names].filter(Boolean).join('&')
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
