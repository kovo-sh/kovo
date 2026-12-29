/** The recorded requests a finding cites, in the order they were sent, reduced to one round of its proof. */
import { hasMediaType } from '../../../core/http/header-read.ts'
import { CANONICAL_UNIVERSE } from '../../../core/ids/exchange-universe.ts'
import { normalizeRouteTemplate } from '../../../core/url/route-template.ts'
import { decodeMultipartEnvelope } from '../../../protocol/multipart-envelope.ts'
import { decodeFormFields } from '../../../protocol/operation-ir.ts'
import type { Store } from '../../../store.ts'
import { queryPairsOfPathAndQuery } from '../../../verify/coding-prove/prove-exchange-views.ts'
import { isDigit, isWordCharacter, jsonLeavesOf } from './answer-clue.ts'

/** One value a request carries, by the name a reader finds it under. */
export interface SentValue {
  readonly place: 'query' | 'body' | 'header'
  readonly name: string
  readonly value: string
}

export interface RecordedRequest {
  readonly id: string
  /** The test account's handle; `null`: nobody is signed in. */
  readonly account: string | null
  readonly method: string
  readonly origin: string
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

const parsedJson = (text: string): unknown => {
  try {
    return JSON.parse(text)
  } catch {
    return undefined
  }
}

function bodyValuesOf(headers: Readonly<Record<string, string>>, body: string): SentValue[] {
  const named = (name: string, value: unknown): SentValue[] =>
    (Array.isArray(value) ? value : [value]).map(v => ({ place: 'body', name, value: String(v) }))
  if (hasMediaType(headers, 'application/x-www-form-urlencoded'))
    return Object.entries(decodeFormFields(body, null).fields).flatMap(([k, v]) => named(k, v))
  if (hasMediaType(headers, 'multipart/form-data')) {
    const envelope = decodeMultipartEnvelope(headerOf(headers, 'content-type') ?? undefined, body)
    if (envelope !== null)
      return envelope.parts.flatMap(p => (p.name === null ? [] : named(p.name, p.rawBody)))
  }
  const json = parsedJson(body)
  if (json === undefined) return named('body', body)
  return jsonLeavesOf(json).map(({ place, value }) => ({ place: 'body', name: place, value }))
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
        pathAndQuery: x.pathAndQuery,
        pathname: x.pathAndQuery.split('?', 1)[0] ?? '',
        headers: x.reqHeaders,
        body,
        sent: body === null ? query : [...query, ...bodyValuesOf(x.reqHeaders, body)],
        status: x.status,
        location: headerOf(x.respHeaders, 'location'),
        mediaType: x.mediaType,
        answer: x.sealedBody.kind === 'complete' ? x.sealedBody.text : null,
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

const shapeOf = (r: RecordedRequest): string =>
  JSON.stringify([
    r.account,
    r.method,
    normalizeRouteTemplate(r.pathname),
    r.sent.map(({ place, name, value }) => [place, name, maskedValue(value)]),
    r.status,
  ])

/**
 * The last round of the proof. Each round on a lab copy of the app has a copy of its own, which its requests name. A proof
 * on the live app always ran twice: its second half is the second round when it repeats the first. Otherwise all of it.
 */
export function lastRoundOf(requests: readonly RecordedRequest[]): readonly RecordedRequest[] {
  const isLive = ({ forkId }: RecordedRequest): boolean =>
    forkId === null || forkId === CANONICAL_UNIVERSE
  const last = requests.at(-1)
  if (last === undefined) return requests
  if (!requests.some(isLive)) return requests.filter(r => r.forkId === last.forkId)
  const half = requests.length / 2
  if (!requests.every(isLive) || !Number.isInteger(half)) return requests
  const second = requests.slice(half)
  return second.every((r, i) => shapeOf(r) === shapeOf(requests[i]!)) ? second : requests
}
