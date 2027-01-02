/**
 * Serial-twin race arm request identity (BH36-RACE-TWIN-REQUEST-BINDING).
 *
 * The kernel twin guard (`twinSignature`) binds each arm's principal and `requestJson`, and `sameTarget` binds
 * origin + method + path. This module supplies the rest of the request identity from host custody, so two different
 * operations on one multiplexed path (GraphQL operations, RPC methods, header-selected actions, action parameters)
 * never pass as twins:
 *
 *   - the decoded protocol operation (`transport` + `opId` from the shared `decodeProtocolRequest` codecs, so an
 *     operation selected by a header such as `Next-Action` is bound, not just the query / body shape);
 *   - the canonical query (pairs stably sorted by key, duplicate keys and their relative order preserved; a malformed
 *     percent escape fails closed);
 *   - the request media type (parameters dropped);
 *   - the host-recorded request body, decoded once off the wire text: lossless JSON (spelled leaves; a repeated key
 *     fails closed), else a url-encoded form, else the raw text (a malformed form included; tagged, so no encoding
 *     collides with another).
 *
 * Fresh-twin custody runs each twin on its own fresh state, so a twin may carry its own host-attested fresh-state
 * token (`kovo.mint('mutationCanary')` plaintext / `kovo.adopt` value). Every occurrence of the twin's own token in a
 * decoded string value (JSON string, form / query value, path segment — e.g. a URL or `code-<token>` value carrying it)
 * is abstracted, but only at a token boundary (`\b`-like: an alphanumeric token edge never abuts an alphanumeric
 * neighbour) and only in its decoded plain spelling (a path segment is decoded first), so two twins match only where they differ exactly by their own tokens; `redeemA` vs `redeemB` stays
 * distinct. Header values and raw text bodies are never rewritten.
 *
 * Fail closed: a missing record, a stored request body whose digest differs from the recorded `bodySha256`
 * (unreadable / truncated), a JSON body that repeats a key (two readings), or a query with a malformed percent escape
 * (a lenient decode folds `%E0` and `%E1` to one U+FFFD) yields `null`, and the adapter then forwards no valid arm.
 *
 * Conserved-state readbacks use the same identity plus origin, method and path (a path segment equal to the twin's
 * own token is abstracted too), so every bracketing readback of both twins must name one resource: the twin's own
 * fresh object, or one shared resource that carries no twin token. A readback whose query has a malformed escape is named
 * by that query's verbatim text, so it only ever matches the same bytes.
 */
import { createHash } from 'node:crypto'
import { parseDecodedFormUrlEncodedPlane } from '../../core/http/decoded-param-plane.ts'
import { headerCI } from '../../core/http/header-read.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import { decodeProtocolRequest, type ProtocolTransport } from '../../protocol/operation-ir.ts'
import { requestPayloadOf } from '../../protocol/wire-payload.ts'
import { readSpelledLeaf, spelledJsonReading } from '../../core/json/wire-json.ts'
import { FRESH_STATE, freshTokenAbstraction } from '../../kernel/support/twin-state-binding.ts'
import { decodeComponentOrNull } from '../../kernel/wire-leaves.ts'
import type { VerifyTranscriptRequest, VerifyTranscriptResponse } from '../../verify-claims.ts'
import { foldWirePairs } from '../wire-key-fold.ts'

/** One host-recorded exchange as race custody reads it: host id, host `seq`, host clock span and both planes. */
export interface RaceExchangeRecord {
  readonly exchangeId: string
  readonly seq: number
  readonly startedAt: number
  readonly durationMs: number
  readonly request?: VerifyTranscriptRequest
  readonly response?: VerifyTranscriptResponse
}

/**
 * Read port over the host-recorded exchanges a race is judged on. `list()` is the write-quiescence veto's whole
 * window: an implementation holds every exchange it was given and never evicts one.
 */
export interface RaceTranscript {
  get(exchangeId: string): RaceExchangeRecord | undefined
  body(exchangeId: string): string | undefined
  requestBody(exchangeId: string): string | undefined
  list(): readonly RaceExchangeRecord[]
}

const FORM_MEDIA_TYPE = 'application/x-www-form-urlencoded'

/** The `Content-Type` media type of a request (lowercase, parameters dropped; `''` when absent). */
export function requestMediaTypeOf(headers: HeaderBag): string {
  return (headerCI(headers, 'content-type').split(';')[0] ?? '').trim().toLowerCase()
}

/**
 * A url-encoded form body as one record: a field sent more than once keeps every value, in order. `null` on a malformed
 * percent escape, which a lenient decode folds to U+FFFD (two different bodies would read as one).
 */
export function decodeFormBody(body: string): Record<string, string | string[]> | null {
  const plane = parseDecodedFormUrlEncodedPlane(body)
  return plane.kind === 'malformed_percent_encoding' ? null : foldWirePairs(plane.entries)
}

/** Decoded request body; the tag keeps JSON, form and raw text from ever colliding. */
export type RaceArmBody =
  | { readonly json: unknown }
  | { readonly form: Record<string, string | string[]> }
  | { readonly text: string }

/** One race arm's request identity, forwarded as the kernel arm's `requestJson`. */
export interface RaceArmRequestIdentity {
  readonly operation: { readonly transport: ProtocolTransport; readonly opId: string }
  readonly query: readonly (readonly [string, string])[]
  readonly mediaType: string
  readonly body: RaceArmBody
}

/** A decoded query, or its verbatim text when a percent escape is malformed or not UTF-8. */
type RaceQueryReading =
  | { readonly kind: 'decoded'; readonly pairs: RaceArmRequestIdentity['query'] }
  | { readonly kind: 'malformed'; readonly rawQuery: string }

/** One recorded request before its query is required to decode. */
interface RaceRequestReading extends Omit<RaceArmRequestIdentity, 'query'> {
  readonly query: RaceQueryReading
}

const sha256 = (s: string): string => createHash('sha256').update(s).digest('hex')

/** A spelled wire-JSON leaf (`readSpelledLeaf`) with the fresh-state token abstracted in string leaves only. */
function abstractSpelled(v: unknown, abstract: (v: string) => string): unknown {
  if (typeof v === 'string') {
    const leaf = readSpelledLeaf(v)
    return leaf?.valueType === 'json_string' ? v.slice(0, 1) + abstract(leaf.spelling) : v
  }
  if (Array.isArray(v)) return v.map(x => abstractSpelled(x, abstract))
  if (v === null || typeof v !== 'object') return v
  const out: Record<string, unknown> = {}
  for (const [k, x] of Object.entries(v))
    Object.defineProperty(out, k, {
      value: abstractSpelled(x, abstract),
      enumerable: true,
      writable: true,
    })
  return out
}

/**
 * The body decoded off the wire text (lossless): a JSON body reads as its spelled leaves (`1` and `1.0`, or two
 * numerals one double cannot carry, stay distinct), and a JSON body that repeats a key has no single reading, so the
 * arm has no request identity (`null`: a last-wins fold would twin `{"n":9,"n":1}` with `{"n":1}`).
 */
function decodeBody(
  raw: string,
  mediaType: string,
  abstract: (v: string) => string,
): RaceArmBody | null {
  if (raw === '') return { text: '' }
  const payload = requestPayloadOf(raw)
  if (payload.kind === 'json_duplicate_key') return null
  if (payload.kind === 'json_unique')
    return { json: abstractSpelled(spelledJsonReading(payload.wire), abstract) }
  const form = mediaType === FORM_MEDIA_TYPE ? decodeFormBody(raw) : null
  if (form === null) return { text: raw }
  for (const [k, v] of Object.entries(form))
    form[k] = Array.isArray(v) ? v.map(abstract) : abstract(v)
  return { form }
}

/** The query decoded as its form body is, with the token abstracted in values only. */
function readQuery(rawQuery: string, abstract: (v: string) => string): RaceQueryReading {
  const plane = parseDecodedFormUrlEncodedPlane(rawQuery)
  if (plane.kind === 'malformed_percent_encoding') return { kind: 'malformed', rawQuery }
  return { kind: 'decoded', pairs: plane.entries.map(([k, v]) => [k, abstract(v)] as const) }
}

/** The query with its pairs stably sorted by key (a malformed query keeps its verbatim text). */
function canonicalQuery(query: RaceQueryReading): RaceQueryReading {
  if (query.kind === 'malformed') return query
  return { ...query, pairs: query.pairs.toSorted(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)) }
}

/** The recorded request read off host custody, or `null` when that custody is incomplete. */
function readRaceRequest(
  transcript: RaceTranscript,
  exchangeId: string,
  freshToken: string | null,
): RaceRequestReading | null {
  const req = transcript.get(exchangeId)?.request
  if (!req) return null
  const raw = transcript.requestBody(exchangeId) ?? ''
  if (sha256(raw) !== req.bodySha256) return null
  const abstract = freshTokenAbstraction(freshToken)
  const { path, rawQuery } = splitPathAndQuery(req.pathAndQuery, freshToken)
  const query = readQuery(rawQuery, abstract)
  const mediaType = requestMediaTypeOf(req.headers)
  const body = decodeBody(raw, mediaType, abstract)
  if (body === null) return null
  // The operation decodes from the token-abstracted target, so a twin's own token never splits its opId.
  const search =
    query.kind === 'decoded'
      ? new URLSearchParams(query.pairs.map(([k, v]) => [k, v])).toString()
      : query.rawQuery
  const { transport, opId } = decodeProtocolRequest({
    origin: req.origin,
    method: req.method,
    path: `${path.join('/') || '/'}?${search}`,
    headers: req.headers,
    body: raw,
  })
  return { operation: { transport, opId }, query: canonicalQuery(query), mediaType, body }
}

/**
 * Request identity of one host-recorded race arm, or `null` when its request custody is incomplete or its query does
 * not decode. `freshToken` is the twin's own host-attested fresh-state token (`null` when the twins share one state).
 */
export function raceArmRequestIdentity(
  transcript: RaceTranscript,
  exchangeId: string,
  freshToken: string | null,
): RaceArmRequestIdentity | null {
  const reading = readRaceRequest(transcript, exchangeId, freshToken)
  if (reading === null || reading.query.kind === 'malformed') return null
  const { operation, query, mediaType, body } = reading
  return { operation, query: query.pairs, mediaType, body }
}

/**
 * One raw path segment with the token abstracted in its decoded value; every other byte is respelled canonically. A
 * segment without the token, or with a malformed escape, stays verbatim.
 */
function abstractSegment(raw: string, abstract: (v: string) => string): string {
  const decoded = decodeComponentOrNull(raw)
  if (decoded === null) return raw
  const next = abstract(decoded)
  if (next === decoded) return raw
  return next.split(FRESH_STATE).map(encodeURIComponent).join(FRESH_STATE)
}

/** Path segments (the twin's own fresh-state token abstracted) and the raw query string of a recorded target. */
function splitPathAndQuery(
  pathAndQuery: string,
  freshToken: string | null,
): { readonly path: readonly string[]; readonly rawQuery: string } {
  const q = pathAndQuery.indexOf('?')
  const abstract = freshTokenAbstraction(freshToken)
  const path = (q >= 0 ? pathAndQuery.slice(0, q) : pathAndQuery)
    .split('/')
    .map(segment => abstractSegment(segment, abstract))
  return { path, rawQuery: q >= 0 ? pathAndQuery.slice(q + 1) : '' }
}

/** {@link FRESH_STATE} as a request path spells it (a raw path never carries a NUL). */
const FRESH_STATE_IN_PATH = encodeURIComponent(FRESH_STATE)

/**
 * The target of one race arm as the kernel's same-target guard compares twins: its recorded path + query with the twin's
 * OWN fresh-state token replaced, in place, by one shared placeholder. The token's position stays bound (it is never
 * dropped): `/coupons/<own>/redeem` twins `/coupons/<own>/redeem`, never `/coupons/redeem`, `/redeem/<own>` or a path
 * naming any other object, the sibling twin's included. `null`: incomplete custody, or a path already spelling the
 * placeholder.
 */
export function raceArmTargetOf(
  transcript: RaceTranscript,
  exchangeId: string,
  freshToken: string | null,
): string | null {
  const req = transcript.get(exchangeId)?.request
  if (!req || req.pathAndQuery.includes(FRESH_STATE_IN_PATH)) return null
  const { path, rawQuery } = splitPathAndQuery(req.pathAndQuery, freshToken)
  const target = path.join('/').replaceAll(FRESH_STATE, FRESH_STATE_IN_PATH)
  return rawQuery === '' ? target : `${target}?${rawQuery}`
}

/**
 * Resource identity of one host-recorded readback (origin + method + path + request identity, the twin's own
 * fresh-state token abstracted in path segments, query and body), or `null` when its request custody is incomplete.
 */
export function raceReadbackTargetIdentity(
  transcript: RaceTranscript,
  exchangeId: string,
  freshToken: string | null,
): string | null {
  const req = transcript.get(exchangeId)?.request
  const reading = readRaceRequest(transcript, exchangeId, freshToken)
  if (!req || !reading) return null
  const { path } = splitPathAndQuery(req.pathAndQuery, freshToken)
  return JSON.stringify({ origin: req.origin, method: req.method.toUpperCase(), path, ...reading })
}
