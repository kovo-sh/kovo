/**
 * What a live second approved origin served each forked race twin (`layer: verify`, pure over sealed host facts). A race
 * replay reaches that origin live (`SecondOriginHops`), and no fork copies its state, so it may serve the burst twin
 * something worth more than it served the serial one: a ticket good for two redeems makes an atomic target lawfully
 * accept a whole burst its serial twin was refused. The twins compare only when they were served the same.
 *
 * Served the same: as many responses, in the same order, equal in status, headers (transport metadata aside), trailers and
 * whole raw body, up to the spelling of random (version 4) UUIDs, which name a record and state no amount. Any other
 * difference refuses, a signed or encoded token's included: the host cannot tell what it is worth. A worth the second
 * origin keeps to itself behind a bare UUID never crosses this wire, so no comparison here can see it.
 */
import { isVolatileTransportHeader } from '../../core/http/header-read.ts'
import type { HostFactLog } from '../../host-fact-log.ts'
import { isTransportResponseHeaderKey } from '../../kernel/fact-graph/transport-response-headers.ts'
import { kernelBodySourceOf, kernelWireCoreOf } from './prove-exchange-views.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { ProveCallTwins, ProveTwinRun } from './prove-sealed-round-facts.ts'
import { carriesBodyTruncatedMark } from './prove-web-response.ts'

// @syntactic-regex: wire-grammar RFC 9562 §5.4 — the version 4 (random) UUID text form
const RANDOM_UUID_RE =
  /(?<![0-9a-z])[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}(?![0-9a-z])/gi

/** One served response as the twins compare it, or `null` when the host does not hold it whole. */
function servedOf(
  ex: RecordedProveExchange,
  factLog: Pick<HostFactLog, 'getExchange'>,
): string | null {
  const fact = factLog.getExchange(ex.exchangeId)
  // An upgraded socket's frames are no response body, so what they served is unread here.
  if (fact === undefined || ex.status === 101) return null
  const wire = kernelWireCoreOf(ex, kernelBodySourceOf(fact))
  if (carriesBodyTruncatedMark(wire.responseHeaders) || wire.responseBinary?.truncated === true)
    return null
  const headers = Object.entries(wire.responseHeaders)
    .map(([name, value]) => [name.toLowerCase(), value] as const)
    .filter(([name]) => !isTransportResponseHeaderKey(name) && !isVolatileTransportHeader(name))
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
  const body = wire.responseBinary?.bodyBase64 ?? wire.responseBody
  return JSON.stringify([wire.status, headers, ex.responseTrailers ?? {}, body]).replace(
    RANDOM_UUID_RE,
    'uuid',
  )
}

/**
 * Why the forked twins of `twins` cannot be compared: a live second origin served them differently (`null`: it served
 * each the same, or none of them reached one). The twins run one after the other, so every exchange up to a twin's last
 * readback and after the previous twin's is that twin's own.
 */
export function unequalSecondOriginOf(
  twins: Extract<ProveCallTwins, { kind: 'twins' }> | null,
  exchanges: readonly RecordedProveExchange[],
  targetOrigin: string,
  factLog: Pick<HostFactLog, 'getExchange'>,
): string | null {
  if (twins === null || !twins.runs.every(r => r.universe.kind === 'fork')) return null
  const target = new URL(targetOrigin).origin
  const seqOf = (id: string): number =>
    exchanges.find(e => e.exchangeId === id)?.seq ?? Number.NaN
  const endOf = (run: ProveTwinRun): number => seqOf(run.afterConfirm ?? run.after)
  const second = exchanges.filter(e => e.origin !== target).sort((a, b) => a.seq - b.seq)
  if (second.length === 0) return null
  const ends = twins.runs.map(endOf)
  const served = ends.map((end, i) =>
    second
      .filter(e => e.seq <= end && (i === 0 || e.seq > ends[i - 1]!))
      .map(e => servedOf(e, factLog)),
  )
  const ids = second.map(e => e.exchangeId).join(', ')
  if (served.flat().length !== second.length || served.flat().includes(null))
    return `what a live second origin served the twins (${ids}) was not recorded whole for each twin: ${SAME_SERVED_FIX}`
  const [first, ...others] = served.map(s => JSON.stringify(s))
  return others.every(o => o === first)
    ? null
    : `a live second origin, which no fork copies, served the twins different values (${ids}): ${SAME_SERVED_FIX}`
}

const SAME_SERVED_FIX =
  'one twin may hold a ticket worth more than the other, so the burst proves no race: create the raced state on the ' +
  'target itself, or from second-origin values that differ only by a random UUID'
