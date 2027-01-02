/**
 * Which query or body parameters of a request carried the id of an object the app had already served: read off the run's host
 * fact log by exact value, never by a parameter's name. A form field is named by its key, a JSON leaf by its dotted path
 * (`source.ref`; an array adds no step, so a list of ids is one parameter). A form key keeps its brackets (`items[]`). An id is served by a JSON body's own id field,
 * or by an `:id` segment (the shared path normalizer's) of an answered path, a `Location`, or a same-origin link or form of
 * an HTML page. A parameter the app itself spelled in such a URL (`/doc?doc=7`) names an object once an answer shows that
 * value as an id. The open-work lists keep one operation apart per distinct set of them (`GET /items?alpha=:id` beside
 * `GET /items?beta=:id`); any other value (a page, a filter, an id nothing served yet) names no parameter. Only names ever
 * leave this module, never a value.
 */
import { servedObjectIdsOf } from '../../boundary/transport/run-disposable-objects.ts'
import { sameOriginHtmlTargets } from '../../core/http/csrf-extract.ts'
import { parseDecodedFormUrlEncodedPlane } from '../../core/http/decoded-param-plane.ts'
import { hasMediaType, headerCI } from '../../core/http/header-read.ts'
import { foldHostMarkers } from '../../core/url/host-marker-path.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import { splitOperationSuffix } from '../../protocol/operation-key.ts'
import { redact } from '../../redact.ts'
import { tryParseJson } from '../../verify/coding-prove/support/json-leaves.ts'

const ID_VALUE = ':id'

/** Sorted, each once: how every set of parameter names is spelled and compared. */
const nameSetOf = (names: Iterable<string>): readonly string[] => [...new Set(names)].sort()

/** Whether a name holds no host marker and no credential, so a row may print it. */
const isPrintable = (name: string): boolean =>
  name !== '' && foldHostMarkers(`?${name}`) === `?${name}` && redact(name) === name

/** The concrete segments of a pathname that the shared path normalizer folds to `:id` (a literal `:id` names no object). */
function pathIdsOf({ pathname }: URL): string[] {
  const shaped = normalizePathTemplate(pathname).split('/').filter(Boolean)
  const segments = pathname.split('/').filter(Boolean)
  return segments.filter((segment, i) => shaped[i] === ID_VALUE && segment !== ID_VALUE)
}

/** Every same-origin URL one answer served: its own path and page targets on a `2xx`, its `Location` on a `2xx` / `3xx`. */
function servedUrlsOf(fact: HostExchangeFact, url: URL, isJson: boolean): readonly URL[] {
  const { status, responseHeaders, rawResponseBody } = fact
  if (status === null || status < 200 || status > 399) return []
  const location = headerCI(responseHeaders, 'location')
  const to = location === '' ? null : URL.parse(location, url)
  const redirect = to?.origin === url.origin ? [to] : []
  if (status > 299) return redirect
  const mediaType = headerCI(responseHeaders, 'content-type')
  const targets = isJson ? [] : sameOriginHtmlTargets(mediaType, rawResponseBody ?? '', url)
  return [url, ...redirect, ...targets]
}

type Param = readonly [name: string, value: string]

/**
 * Every string and exact integer leaf of a JSON request body under its dotted path. A key that is itself a served id reads
 * `:id` (names only ever leave this module). Unlike `scalarLeaves`, arrays are transparent and no depth is refused: a
 * request the run already sent must always be readable.
 */
function jsonParamsOf(json: unknown, isServedId: (value: string) => boolean): Param[] {
  const params: Param[] = []
  const pending: (readonly [name: string, node: unknown])[] = [['', json]]
  for (let next = pending.pop(); next !== undefined; next = pending.pop()) {
    const [name, node] = next
    if (typeof node === 'string' || Number.isSafeInteger(node)) params.push([name, String(node)])
    else if (Array.isArray(node)) for (const item of node) pending.push([name, item])
    else if (typeof node === 'object' && node !== null)
      for (const [key, value] of Object.entries(node)) {
        const step = isServedId(key) ? ID_VALUE : key
        pending.push([name === '' ? step : `${name}.${step}`, value])
      }
  }
  return params
}

/** `name` with each bracket step that is itself a served id as `:id` (`items[42][qty]` -> `items[:id][qty]`), the rest kept. */
const foldServedSteps = (name: string, isServedId: (value: string) => boolean): string =>
  name
    .split('[')
    .map(part =>
      part
        .split(']')
        .map(step => (isServedId(step) ? ID_VALUE : step))
        .join(']'),
    )
    .join('[')

/** The parameters of a recorded request body: a declared form's fields, else a JSON body's leaves, else none. */
function bodyParamsOf(
  { requestHeaders, rawRequestBody }: HostExchangeFact,
  isServedId: (value: string) => boolean,
): readonly Param[] {
  if (rawRequestBody === null) return []
  if (!hasMediaType(requestHeaders, 'application/x-www-form-urlencoded'))
    return jsonParamsOf(tryParseJson(rawRequestBody), isServedId)
  const form = parseDecodedFormUrlEncodedPlane(rawRequestBody)
  return form.kind === 'malformed_percent_encoding' ? [] : form.entries
}

/** Reads one exchange's parameters; the names are sorted and distinct (`[]`: none carried a served id). */
export type ServedIdParamsOf = (exchangeId: string) => readonly string[]

/** One parameter with its value, as one comparable key. */
const pairOf = (name: string, value: string): string =>
  new URLSearchParams([[name, value]]).toString()

/**
 * The reader of one run's fact log. It folds each exchange once, in host order, so a reading never changes later. A value
 * counts when an earlier answer showed it as an id, or when an earlier answer linked that very parameter and this
 * exchange's own answer shows the id: the first request to follow a link then reads like every replay of it. A value the
 * app never spelled before the request is still no served id, whatever its own answer shows. A body parameter counts only by
 * an earlier answer: a link spells no body. No log: a send host that
 * records no facts, which attests no served id. Its state lives as long as the send host that holds it.
 */
export function servedIdParamsReader(
  factLog: Pick<HostFactLog, 'orderedExchanges' | 'size'> | null | undefined,
): ServedIdParamsOf {
  const servedIds = new Set<string>()
  const linkedPairs = new Set<string>()
  const paramsByExchange = new Map<string, readonly string[]>()
  const fold = (fact: HostExchangeFact): void => {
    const url = URL.parse(fact.pathAndQuery, fact.origin)
    const json = tryParseJson(fact.rawResponseBody ?? undefined)
    const servedUrls = url === null ? [] : servedUrlsOf(fact, url, json !== undefined)
    const answerIds = new Set([...servedObjectIdsOf(json), ...servedUrls.flatMap(pathIdsOf)])
    const isServed = (name: string, value: string): boolean =>
      servedIds.has(value) || (answerIds.has(value) && linkedPairs.has(pairOf(name, value)))
    const isServedId = (value: string): boolean => servedIds.has(value)
    const carriers = [
      ...[...(url?.searchParams ?? [])].filter(([name, value]) => isServed(name, value)),
      ...bodyParamsOf(fact, isServedId).filter(([, value]) => isServedId(value)),
    ]
    const names = carriers.map(([name]) => foldServedSteps(name, isServedId)).filter(isPrintable)
    paramsByExchange.set(fact.exchangeId, nameSetOf(names))
    for (const id of answerIds) servedIds.add(id)
    // The request's own URL is the sender's spelling, not the app's.
    for (const served of servedUrls)
      if (served !== url)
        for (const [name, value] of served.searchParams) linkedPairs.add(pairOf(name, value))
  }
  return exchangeId => {
    if (factLog && factLog.size > paramsByExchange.size)
      for (const fact of factLog.orderedExchanges())
        if (!paramsByExchange.has(fact.exchangeId)) fold(fact)
    return paramsByExchange.get(exchangeId) ?? []
  }
}

/** `op` with each served-id parameter spelled `name=:id` in its query (`op` itself when there is none). */
export function withServedIdParams(op: string, params: readonly string[]): string {
  if (params.length === 0) return op
  const { path, opId } = splitOperationSuffix(op)
  const query = params.map(name => `${encodeURIComponent(name)}=${ID_VALUE}`).join('&')
  return `${path}${path.includes('?') ? '&' : '?'}${query}${opId === '' ? '' : `#${opId}`}`
}

/** The served-id parameters an operation is spelled with: the inverse of {@link withServedIdParams}. */
export function spelledServedIdParamsOf(op: string): readonly string[] {
  const { path } = splitOperationSuffix(op)
  const at = path.indexOf('?')
  const pairs = at < 0 ? [] : [...new URLSearchParams(path.slice(at))]
  return nameSetOf(pairs.flatMap(([name, value]) => (value === ID_VALUE ? [name] : [])))
}

/** Whether two sets, each sorted and distinct, name the same parameters. */
export const isSameParams = (a: readonly string[], b: readonly string[]): boolean =>
  a.length === b.length && a.every((name, i) => name === b[i])
