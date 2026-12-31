/** The recorded requests a finding cites, in the order they were sent, reduced to one round of its proof. */
import { hasMediaType } from '../../../core/http/header-read.ts'
import type { SealedStoredBody } from '../../../core/http/sealed-stored-body.ts'
import { CANONICAL_UNIVERSE } from '../../../core/ids/exchange-universe.ts'
import { type JsonPlace, placeNumbers } from '../../../core/json/json-walk.ts'
import { normalizeRouteTemplate } from '../../../core/url/route-template.ts'
import {
  decodeMultipartEnvelope,
  type MultipartPart,
} from '../../../protocol/multipart-envelope.ts'
import { decodeFormFields } from '../../../protocol/operation-ir.ts'
import type { Store } from '../../../store.ts'
import { queryPairsOfPathAndQuery } from '../../../verify/coding-prove/prove-exchange-views.ts'
import {
  isDigit,
  isWordCharacter,
  jsonLeavesOf,
  parsedJson,
  type ValueName,
} from './answer-clue.ts'

/** One value a request carries, by the name a reader finds it under. */
export interface SentValue {
  /** `text`: a body without names, as a whole. */
  readonly place: 'query' | 'form' | 'json' | 'text' | 'header'
  readonly name: ValueName
  readonly value: string
}

export interface RecordedRequest {
  readonly id: string
  /** The test account's handle; `null`: nobody is signed in. */
  readonly account: string | null
  readonly method: string
  readonly origin: string
  /** The origin at which the app's pages call the same thing in production; `null`: nothing says it is another one. */
  readonly productionOrigin: string | null
  readonly pathAndQuery: string
  readonly pathname: string
  readonly headers: Readonly<Record<string, string>>
  readonly body: string | null
  /** Every query and body value. */
  readonly sent: readonly SentValue[]
  readonly status: number
  readonly location: string | null
  readonly mediaType: string
  /** `null`: the answer is not on record in full. */
  readonly answer: string | null
  readonly answerSha: string
  readonly startedAt: number
  readonly endedAt: number
  readonly forkId: string | null
  readonly isControl: boolean
}

export type RequestLoad =
  | { readonly kind: 'loaded'; readonly requests: readonly RecordedRequest[] }
  | { readonly kind: 'unreadable' }

const headerOf = (headers: Readonly<Record<string, string>>, name: string): string | null =>
  Object.entries(headers).find(([key]) => key.toLowerCase() === name)?.[1] ?? null

export type SentBody =
  | { readonly kind: 'form' }
  | { readonly kind: 'multipart'; readonly parts: readonly MultipartPart[] }
  | { readonly kind: 'json'; readonly document: unknown }
  | { readonly kind: 'text' }

/** How a body names its values. */
export function bodyOf(headers: Readonly<Record<string, string>>, body: string): SentBody {
  if (hasMediaType(headers, 'application/x-www-form-urlencoded')) return { kind: 'form' }
  if (hasMediaType(headers, 'multipart/form-data')) {
    const envelope = decodeMultipartEnvelope(headerOf(headers, 'content-type') ?? undefined, body)
    if (envelope !== null) return { kind: 'multipart', parts: envelope.parts }
  }
  const document = parsedJson(body)
  return document === undefined ? { kind: 'text' } : { kind: 'json', document }
}

function bodyValuesOf(headers: Readonly<Record<string, string>>, text: string): SentValue[] {
  const body = bodyOf(headers, text)
  switch (body.kind) {
    case 'form':
      return Object.entries(decodeFormFields(text, null).fields).flatMap(([name, value]) =>
        [value].flat().map((v): SentValue => ({ place: 'form', name, value: String(v) })),
      )
    case 'multipart':
      return body.parts.flatMap(({ name, rawBody }): SentValue[] =>
        name === null ? [] : [{ place: 'form', name, value: rawBody }],
      )
    case 'json':
      return jsonLeavesOf(body.document).map(({ place, value }): SentValue => ({
        place: 'json',
        name: place,
        value,
      }))
    case 'text':
      return [{ place: 'text', name: 'body', value: text }]
  }
}

/** The answer as a reader can look it up. A row from before v17 may be cut, but what it holds the app did send. */
function answerOf(body: SealedStoredBody): string | null {
  if (body.kind === 'complete') return body.text
  return body.reason === 'wire_unrecorded' ? body.preview.clippedText : null
}

/** Loads the cited exchanges; `unreadable` when one of them, or the body it sent, is no longer on record. */
export function loadRequests(
  store: Store,
  runId: string,
  ids: readonly string[],
  controls: ReadonlySet<string>,
): RequestLoad {
  const requests: RecordedRequest[] = []
  try {
    const gateway = store.boundaryRows.projectLabGateway(store.run(runId).projectId)
    const inProduction = (origin: string): string | null =>
      gateway.kind === 'gateway' && gateway.origin === origin && gateway.calledAs.kind === 'other'
        ? gateway.calledAs.origin
        : null
    for (const id of new Set(ids)) {
      const x = store.getExchange(runId, id)
      const body = x.reqBodyArtifactId ? store.readBlob(x.reqBodyArtifactId, runId) : null
      const query = queryPairsOfPathAndQuery(x.pathAndQuery).map(([name, value]): SentValue => ({
        place: 'query',
        name,
        value,
      }))
      requests.push({
        id,
        account: x.personaHandle,
        method: x.method.toUpperCase(),
        origin: x.origin,
        productionOrigin: inProduction(x.origin),
        pathAndQuery: x.pathAndQuery,
        pathname: x.pathAndQuery.split('?', 1)[0] ?? '',
        headers: x.reqHeaders,
        body,
        sent: body === null ? query : [...query, ...bodyValuesOf(x.reqHeaders, body)],
        status: x.status,
        location: headerOf(x.respHeaders, 'location'),
        mediaType: x.mediaType,
        answer: answerOf(x.sealedBody),
        answerSha: x.bodySha256,
        startedAt: x.createdAt - x.durationMs,
        endedAt: x.createdAt,
        forkId: x.forkId,
        isControl: controls.has(id),
      })
    }
  } catch {
    return { kind: 'unreadable' }
  }
  return { kind: 'loaded', requests }
}

/** A value with every token that holds a digit masked: two rounds of one proof differ only in such tokens (ids, marks). */
function maskedValue(value: string): string {
  let [out, token] = ['', '']
  for (const c of `${value} `) {
    if (isWordCharacter(c) || c === '_' || c === '-') {
      token += c
      continue
    }
    out += ([...token].some(isDigit) ? '#' : token) + c
    token = ''
  }
  return out
}

/** Whether the record itself lacks a value of the address or the body: two such requests can differ where they look alike. */
export const isCutInRecord = ({ pathAndQuery, body }: RecordedRequest): boolean =>
  [pathAndQuery, body ?? ''].some(text => text.includes('[redacted'))

/** Whether a value is hidden for its name. The reader cannot see how two of them differ, so they count as they were sent. */
type Hides = (value: SentValue) => boolean

/** The name of a value for comparing it with others. Two names are the same when `numberOf` gives their places one number. */
export const nameKeyOf = (
  { name }: SentValue,
  numberOf: (place: JsonPlace) => number,
): string | number => (typeof name === 'string' ? name : numberOf(name))

const shapeOf = (
  r: RecordedRequest,
  hides: Hides,
  numberOf: (place: JsonPlace) => number,
): string =>
  JSON.stringify([
    r.account,
    r.method,
    normalizeRouteTemplate(r.pathname),
    r.sent.map(v => [v.place, nameKeyOf(v, numberOf), hides(v) ? v.value : maskedValue(v.value)]),
    r.status,
  ])

/**
 * The last round of the proof. A proof runs twice, so its second half is the second round when it repeats the first;
 * otherwise nothing is dropped. The halves are counted in requests on the live app and in lab copies when every request
 * ran on one: a round may use several copies (a race sends its requests at once on one and one by one on the next).
 * Two requests alone, each with a value the record lacks, can be two different ones, so both stay.
 * Every round holds a probe, so a half with nothing but controls is the other side of the first half, not its repetition.
 */
export function lastRoundOf(
  requests: readonly RecordedRequest[],
  hides: Hides,
): readonly RecordedRequest[] {
  if (requests.length === 2 && requests.some(isCutInRecord)) return requests
  const isLive = ({ forkId }: RecordedRequest): boolean =>
    forkId === null || forkId === CANONICAL_UNIVERSE
  const live = requests.filter(isLive).length
  if (live > 0 && live < requests.length) return requests
  const parts =
    live > 0 ? requests.map(r => [r]) : [...Map.groupBy(requests, r => r.forkId).values()]
  const half = parts.length / 2
  if (!Number.isInteger(half)) return requests
  // Requests sent at once are answered in any order, so a part is compared by which requests it holds.
  const numberOf = placeNumbers()
  const shapesOf = (part: readonly RecordedRequest[]): string =>
    JSON.stringify([...new Set(part.map(r => shapeOf(r, hides, numberOf)))].sort())
  const second = parts.slice(half)
  const isOnlyControls = (side: readonly (readonly RecordedRequest[])[]): boolean =>
    side.flat().every(r => r.isControl)
  if (isOnlyControls(second) !== isOnlyControls(parts.slice(0, half))) return requests
  return second.every((part, i) => shapesOf(part) === shapesOf(parts[i]!))
    ? second.flat()
    : requests
}
