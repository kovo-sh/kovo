/**
 * What a live second approved origin served each forked race twin (`layer: verify`, pure over sealed host facts). A race
 * replay reaches that origin live (`SecondOriginHops`), and no fork copies its state, so it may serve the burst twin
 * something worth more than it served the serial one: a ticket good for two redeems makes an atomic target lawfully
 * accept a whole burst its serial twin was refused. The twins compare only when they were served the same.
 *
 * Served the same: as many responses, each equal to the one its twin's request at the same place in host dispatch order got,
 * in status, headers (transport metadata aside), trailers and whole raw body. Two spellings state no amount and are folded:
 * a random (version 4) UUID, which names a record, and a millisecond clock reading inside the exchange's own host window,
 * which says only when the host saw it served. Any other difference refuses, a signed or encoded token's included: the
 * host cannot tell what it is worth. A worth the second origin keeps to itself behind a bare UUID never crosses this wire,
 * so no comparison here can see it.
 *
 * Parallel requests may be answered in another order in each twin. A script can keep whichever answer came first, so then
 * the twins must also have sent the same requests, each served UUID read as the place it was first served at.
 */
import { isVolatileTransportHeader } from '../../core/http/header-read.ts'
import { isUuidSegment } from '../../core/url/id-segment-shape.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import { isTransportResponseHeaderKey } from '../../kernel/fact-graph/transport-response-headers.ts'
import { kernelBodySourceOf, kernelWireCoreOf } from './prove-exchange-views.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import type { ProveCallTwins, ProveTwinRun } from './prove-sealed-round-facts.ts'
import type { HostOrderFields } from './prove-host-order.ts'
import { carriesBodyTruncatedMark } from './prove-web-response.ts'

const UUID_LENGTH = 36
const isWordChar = (ch: string | undefined): boolean =>
  ch !== undefined &&
  ((ch >= '0' && ch <= '9') || (ch.toLowerCase() >= 'a' && ch.toLowerCase() <= 'z'))

/** Whether a whole random UUID (RFC 9562 version 4, variant `10`) starts at `at`; any other version may encode a value. */
const randomUuidAt = (text: string, at: number): boolean =>
  text[at + 8] === '-' &&
  text[at + 14] === '4' &&
  '89abAB'.includes(text[at + 19] ?? ' ') &&
  !isWordChar(text[at - 1]) &&
  !isWordChar(text[at + UUID_LENGTH]) &&
  isUuidSegment(text.slice(at, at + UUID_LENGTH))

/** `text` with every random UUID spelled as `nameOf` says. */
function respellRandomUuids(text: string, nameOf: (uuid: string) => string): string {
  const kept: string[] = []
  let from = 0
  for (let at = 0; at + UUID_LENGTH <= text.length; at += 1) {
    if (!randomUuidAt(text, at)) continue
    kept.push(text.slice(from, at), nameOf(text.slice(at, at + UUID_LENGTH)))
    from = at + UUID_LENGTH
    at = from - 1
  }
  return [...kept, text.slice(from)].join('')
}

/** The digits of a millisecond epoch reading (September 2001 to 2286). */
const EPOCH_MS_DIGITS = 13
const isDigit = (ch: string | undefined): boolean => ch !== undefined && ch >= '0' && ch <= '9'
/** Whether `ch` would make the digits beside it part of a longer number or token. */
const joinsNumber = (ch: string | undefined): boolean =>
  isWordChar(ch) || (ch !== undefined && '.-+_'.includes(ch))

/** `text` with every whole number that is a millisecond reading of the exchange's own host window spelled alike. */
function withoutOwnClock(text: string, fact: Readonly<HostExchangeFact>): string {
  const { startedAt, endedAt } = fact
  if (startedAt === undefined || endedAt === undefined) return text
  const kept: string[] = []
  let from = 0
  for (let at = 0; at < text.length; at += 1) {
    if (!isDigit(text[at])) continue
    const start = at
    while (isDigit(text[at + 1])) at += 1
    const end = at + 1
    if (end - start !== EPOCH_MS_DIGITS || joinsNumber(text[start - 1]) || joinsNumber(text[end]))
      continue
    const ms = Number(text.slice(start, end))
    if (ms < startedAt || ms > endedAt) continue
    kept.push(text.slice(from, start), '<served at>')
    from = end
  }
  return [...kept, text.slice(from)].join('')
}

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
  const trailers = Object.entries(ex.responseTrailers ?? {})
  // Each string is folded before it is escaped: the `n` of an escaped newline would read as part of the UUID after it.
  return JSON.stringify([wire.status, headers, trailers, body], (_key, value: unknown) =>
    typeof value === 'string'
      ? withoutOwnClock(
          respellRandomUuids(value, () => '<uuid>'),
          fact,
        )
      : value,
  )
}

/**
 * The requests of one twin in dispatch order, each random UUID a response of that twin served spelled as the place it was
 * first served at, and any other left as sent. Two twins alike here acted on the same answers, whichever came first.
 */
function sentOf(run: readonly RecordedProveExchange[]): string {
  const servedAt = new Map<string, string>()
  const placed = (text: string): string =>
    respellRandomUuids(text, uuid => servedAt.get(uuid.toLowerCase()) ?? uuid)
  const requests = run.map((e, i) => {
    const { method, origin, pathAndQuery, requestHeaders, requestBody, wireRequestBody } = e
    const request = [method, origin, pathAndQuery, requestHeaders, requestBody, wireRequestBody]
    const sent = JSON.stringify(request, (_key, value: unknown) =>
      typeof value === 'string' ? placed(value) : value,
    )
    let nth = 0
    for (const text of [e.responseBody, ...Object.values(e.responseHeaders)])
      respellRandomUuids(text, uuid => {
        const id = uuid.toLowerCase()
        if (!servedAt.has(id)) servedAt.set(id, `<uuid ${i}.${nth}>`)
        nth += 1
        return uuid
      })
    return sent
  })
  return JSON.stringify(requests)
}

const setsCookie = (e: RecordedProveExchange): boolean =>
  Object.keys(e.responseHeaders).some(name => name.toLowerCase() === 'set-cookie')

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
  hostOrder: ReadonlyMap<string, HostOrderFields>,
): string | null {
  if (twins === null || !twins.runs.every(r => r.universe.kind === 'fork')) return null
  const target = new URL(targetOrigin).origin
  const seqOf = (id: string): number => exchanges.find(e => e.exchangeId === id)?.seq ?? Number.NaN
  const endOf = (run: ProveTwinRun): number => seqOf(run.afterConfirm ?? run.after)
  const second = exchanges.filter(e => e.origin !== target).sort((a, b) => a.seq - b.seq)
  if (second.length === 0) return null
  const ends = twins.runs.map(endOf)
  const runsOf = (xs: readonly RecordedProveExchange[]) =>
    ends.map((end, i) => xs.filter(e => e.seq <= end && (i === 0 || e.seq > ends[i - 1]!)))
  const answered = runsOf(second)
  const servedBy = new Map(second.map(e => [e, servedOf(e, factLog)]))
  const ids = second.map(e => e.exchangeId).join(', ')
  if (answered.flat().length !== second.length || [...servedBy.values()].includes(null))
    return `what a live second origin served the twins (${ids}) was not recorded whole for each twin: ${SAME_SERVED_FIX}`

  const alike = (runs: readonly string[]): boolean => runs.every(r => r === runs[0])
  const servedAlike = (runs: readonly (readonly RecordedProveExchange[])[]): boolean =>
    alike(runs.map(run => JSON.stringify(run.map(e => servedBy.get(e)))))
  const sentAt = (e: RecordedProveExchange): number | null =>
    hostOrder.get(e.exchangeId)?.sentOrder ?? null
  const bySent = (run: readonly RecordedProveExchange[]) =>
    [...run].sort((a, b) => (sentAt(a) ?? 0) - (sentAt(b) ?? 0))
  const stamped = (xs: readonly RecordedProveExchange[]) => xs.every(e => sentAt(e) !== null)
  const sameAnswerOrder = servedAlike(answered)
  // A hop the host never dispatched (Chromium's own) has no place in dispatch order: only the answer order is known.
  const same = !stamped(second)
    ? sameAnswerOrder
    : servedAlike(answered.map(bySent)) &&
      (sameAnswerOrder ||
        // A cookie jar keeps the last answer's cookie, which no recorded request need show.
        (stamped(exchanges) &&
          !second.some(setsCookie) &&
          alike(runsOf(exchanges).map(run => sentOf(bySent(run))))))
  return same
    ? null
    : `a live second origin, which no fork copies, served the twins different values (${ids}): ${SAME_SERVED_FIX}`
}

const SAME_SERVED_FIX =
  'one twin may hold a ticket worth more than the other, so the burst proves no race: create the raced state on the ' +
  'target itself, or from second-origin values that differ only by a random UUID or the millisecond they were served at'
