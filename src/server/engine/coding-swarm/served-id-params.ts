/**
 * Which query parameters of a request carried the id of an object the app had already served: read off the run's host fact
 * log by exact value, never by a parameter's name or an id's shape. The open-work lists keep one operation apart per
 * distinct set of them (`GET /items?alpha=:id` beside `GET /items?beta=:id`); any other value (a page, a filter, an id
 * nothing served yet) names no parameter. Only names ever leave this module, never a value.
 */
import { servedObjectIdsOf } from '../../boundary/transport/run-disposable-objects.ts'
import { foldHostMarkers } from '../../core/url/host-marker-path.ts'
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

/** Reads one exchange's parameters; the names are sorted and distinct (`[]`: none carried a served id). */
export type ServedIdParamsOf = (exchangeId: string) => readonly string[]

/**
 * The reader of one run's fact log. It folds each exchange once, in host order, reading its query before its own answer
 * adds ids: an id an answer is the first to show was not served before the request that drew it. No log: a send host
 * that records no facts, which attests no served id. Its state lives as long as the send host that holds it.
 */
export function servedIdParamsReader(
  factLog: Pick<HostFactLog, 'orderedExchanges' | 'size'> | null | undefined,
): ServedIdParamsOf {
  const servedIds = new Set<string>()
  const paramsByExchange = new Map<string, readonly string[]>()
  const fold = ({ exchangeId, origin, pathAndQuery, rawResponseBody }: HostExchangeFact): void => {
    const query = URL.parse(pathAndQuery, origin)?.searchParams ?? new URLSearchParams()
    const carriers = [...query].filter(([name, value]) => servedIds.has(value) && isPrintable(name))
    paramsByExchange.set(exchangeId, nameSetOf(carriers.map(([name]) => name)))
    for (const id of servedObjectIdsOf(tryParseJson(rawResponseBody ?? undefined)))
      servedIds.add(id)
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
