/**
 * What a recorded answer says: its outcome, its leaves, and whether it served data, refused, or was never read. Pure
 * over recorded host facts; importers read it through `wire-facts.ts`.
 */
import { assertNever } from '../../../shared/run-status.ts'
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { statusFramesNoContent } from '../../kernel/evidence-view/wire-completeness.ts'
import { KERNEL_JSON_WALK_MAX_DEPTH } from '../../kernel/support/bounded-json-walk.ts'
import { responseLeaves, type ResponseLeaves } from '../../kernel/support/response-leaves.ts'
import { isTypedEnvelopeForbidden } from '../../kernel/support/typed-envelope-denial.ts'
import { decodeProtocolResponse, rpcEventStreamOf } from '../../protocol/operation-ir.ts'
import type { ProtocolResponseInput, TargetOutcome } from '../../protocol/operation-types.ts'
import { parseJsonSafe } from '../../protocol/json-path-helpers.ts'
import {
  authDenialOf,
  foldOutcome,
  foldStatus,
  outcomeIsAuthDenial,
  outcomeIsOk,
  outcomeIsRedirect,
  statusAdmitsOk,
  type OutcomeExchange,
} from '../../protocol/wire-outcome.ts'
import { isRecord } from '../../protocol/wire-error.ts'
import { multiplexedEnvelopeServesNoData } from '../../protocol/wire-outcome-control.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import {
  NonAuthzLeafDepthExceededError,
  scalarLeaves,
  type ScalarLeaf,
} from '../coding-prove/support/json-leaves.ts'
import { perFact } from './per-fact-memo.ts'
import { replyServingOf, type ReplyServing } from './reply-serving.ts'
import { scalarsWithinCeiling } from './settled-view.ts'
import { decodedRequestOf, isAnonymousKisFact, pathAndQueryOf } from './wire-request.ts'

/** The fact's raw recorded wire fields, as the one canonical outcome fold (`protocol/wire-outcome.ts`) reads them. */
export const outcomeExchangeOf = (f: KisFact): OutcomeExchange => ({
  status: f.status,
  origin: f.origin,
  method: f.method,
  pathAndQuery: pathAndQueryOf(f),
  requestHeaders: f.requestHeaders,
  ...(typeof f.requestBody === 'string'
    ? { requestBody: f.requestBody }
    : { requestJson: f.requestBody }),
  responseHeaders: f.responseHeaders,
  responseBody: f.responseBody,
  responseJson: f.responseJson,
})

/**
 * Veto polarity over a bare status: a write answered `2xx` or `3xx` may have landed. A login bounce stays in, since a
 * status alone cannot tell it from a Post-Redirect-Get (`isAnonymousLoginBounce` reads the whole answer).
 */
export function statusMayHaveLanded(status: number): boolean {
  const outcome = foldStatus(status)
  return outcomeIsOk(outcome) || outcomeIsRedirect(outcome)
}

/**
 * A request sent without a host credential and answered with a redirect to a login / SSO page. A signed-in write
 * answered alike is not one: it may be a Post-Redirect-Get. Some anonymous writes do land and then redirect to login (a
 * sign-up), so a caller must also hold the bounce against the operation it reviews.
 */
export const isAnonymousLoginBounce = (snapshot: KernelInputSnapshotV1, f: KisFact): boolean =>
  isAnonymousKisFact(snapshot, f) && isLoginBounce(f)

/** The answer redirects to a login / SSO page, whoever asked. */
export function isLoginBounce(f: KisFact): boolean {
  const denial = authDenialOf(foldOutcome(outcomeExchangeOf(f)))
  return denial.kind === 'denied' && denial.basis === 'auth_redirect'
}

/** The JSON value of an answer (a bracketed JSON text body is read as JSON); `undefined`: it is none. */
function answeredJsonOf(f: KisFact): unknown {
  const parsed = f.responseJson === undefined ? parseJsonSafe(f.responseBody) : null
  return parsed?.ok === true ? parsed.value : f.responseJson
}

/** A fact's response leaves, decoded once per fact. */
export const responseLeavesOf: (f: KisFact) => ResponseLeaves = perFact(f =>
  responseLeaves(
    { body: f.responseBody, json: answeredJsonOf(f), binary: f.responseBinary },
    'folded',
  ),
)

/**
 * Why part of an answer was never read, so that it may hold anything. `cut_off`: the host kept or walked only its start;
 * `undecodable`: its bytes are no text the host reads; `too_deep`: its JSON nests past the depth the host walks.
 */
export type UnreadCause = 'cut_off' | 'undecodable' | 'too_deep'

/**
 * Whether the body of `f`, kept whole, was all read as text: a binary one only through an export codec, whose leaves carry a
 * `!` key. A body of no bytes is. A text with U+FFFD in it stands for bytes that were no text.
 */
function isDecodedWhole(f: KisFact, leaves: ReadonlyMap<string, string>): boolean {
  if (f.responseBinary === undefined) return !(f.responseBody ?? '').includes('\uFFFD')
  return f.responseBinary.bodyBase64 === '' || [...leaves.keys()].some(key => key.startsWith('!'))
}

const isContainer = (value: unknown): value is object => value !== null && typeof value === 'object'

/** The kernel's walk of `root` meets an object or a list at the depth where it stops. */
function nestsTooDeep(root: unknown): boolean {
  let level = [root].filter(isContainer)
  for (let depth = 0; depth < KERNEL_JSON_WALK_MAX_DEPTH && level.length > 0; depth += 1)
    level = level.flatMap((node): unknown[] => Object.values(node)).filter(isContainer)
  return level.length > 0
}

/** Why the answer of `f` was not read whole; `null`: it was. One of no content, `[]` or `{"ok":true}` is read whole. */
export const unreadCauseOf = perFact((f): UnreadCause | null => {
  if (carriesBrokerCutMark(f.responseHeaders)) return 'cut_off'
  const answer = responseLeavesOf(f)
  switch (answer.kind) {
    case 'json':
      return null
    case 'markup':
      return isDecodedWhole(f, answer.leaves) ? null : 'undecodable'
    case 'undecodable':
      return isDecodedWhole(f, new Map()) ? null : 'undecodable'
    case 'truncated':
      return nestsTooDeep(answeredJsonOf(f)) ? 'too_deep' : 'cut_off'
    default:
      return assertNever(answer, 'ResponseLeaves')
  }
})

/**
 * The root of a complete JSON body holding no scalar, a readable empty state: `container` (`[]`, `{"items":[]}`) or
 * `null_value` (`null`, which states no collection). `null`: a cut, binary, blank or non-JSON body, or one with scalars.
 */
export function emptyJsonRootOf(f: KisFact): 'container' | 'null_value' | null {
  if (carriesBrokerCutMark(f.responseHeaders) || f.responseBinary !== undefined) return null
  if (responseLeavesOf(f).kind !== 'undecodable') return null
  const parsed =
    f.responseJson === undefined
      ? parseJsonSafe(f.responseBody)
      : { ok: true as const, value: f.responseJson }
  if (!parsed.ok) return null
  try {
    if (scalarLeaves(parsed.value).length > 0) return null
  } catch (err) {
    if (err instanceof NonAuthzLeafDepthExceededError) return null
    throw err
  }
  return parsed.value === null ? 'null_value' : 'container'
}

const protocolResponseOf = (f: KisFact): ProtocolResponseInput => ({
  status: f.status,
  ...(f.responseHeaders ? { headers: f.responseHeaders } : {}),
  ...(f.responseBody !== undefined ? { body: f.responseBody } : {}),
  ...(f.responseJson !== undefined ? { json: f.responseJson } : {}),
})

/**
 * What the fact's reply served (`replyServingOf`). `data_free` is a 2xx whose decoded protocol envelope is a refusal or
 * an error with no data beside it (GraphQL `200` + `errors[]`): nothing was served. An untyped REST error body, and a REST record beside a refusal member (`{ id, error }`), stay
 * "served" (the veto direction fails closed). The typed fold keeps no data presence for a multiplexed error, so those
 * read it off the protocol decode.
 */
export function servingOf(f: KisFact): ReplyServing {
  const decodedRequest = decodedRequestOf(f)
  const decoded = decodeProtocolResponse(decodedRequest, protocolResponseOf(f))
  const serving = replyServingOf(decoded)
  if (serving.kind !== 'data_free' || decoded.transport !== 'rest') return serving
  const refused = outcomeIsAuthDenial(foldOutcome(outcomeExchangeOf(f), { decodedRequest }))
  return refused ? serving : { kind: 'served' }
}

export const isDataFreeRefusal = (f: KisFact): boolean => servingOf(f).kind === 'data_free'

/**
 * A whole body that states a data-free refusal. A multiplexed codec also answers `error` for a body it cannot read at all
 * (an archive, a page, a CSV export), so an `error` counts only when the body has a JSON or JSON-RPC event-stream reading.
 * A cut body refuses nothing.
 */
export const statesDataFreeRefusal = (f: KisFact): boolean => refusalOutcomeOf(f) !== null

/** What a whole body that states a data-free refusal refused with (`statesDataFreeRefusal`); `null`: it states none. */
function refusalOutcomeOf(f: KisFact): Exclude<TargetOutcome, 'ok'> | null {
  if (carriesBrokerCutMark(f.responseHeaders)) return null
  if (f.responseBinary !== undefined && f.responseBinary.truncated !== false) return null
  const serving = servingOf(f)
  if (serving.kind !== 'data_free') return null
  const isRead =
    serving.outcome !== 'error' ||
    f.responseJson !== undefined ||
    parseJsonSafe(f.responseBody).ok ||
    rpcEventStreamOf(decodedRequestOf(f), protocolResponseOf(f)).kind === 'reply'
  return isRead ? serving.outcome : null
}

/** A GraphQL answer without its `extensions`, which hold neither data nor an error (GraphQL §7.1). */
const withoutExtensions = (json: unknown): unknown =>
  Array.isArray(json)
    ? json.map(withoutExtensions)
    : isRecord(json)
      ? Object.fromEntries(Object.entries(json).filter(([member]) => member !== 'extensions'))
      : json

/**
 * The answer holds only errors. A multiplexed call answered outside the envelope of its protocol (`{"entries":[...]}`)
 * decodes as an `error` as well, but its values are a record's.
 */
function statesErrorsAlone(f: KisFact): boolean {
  const outcome = refusalOutcomeOf(f)
  if (outcome === null) return false
  const json = answeredJsonOf(f)
  if (json === undefined) return true
  const { transport } = decodedRequestOf(f)
  switch (transport) {
    case 'graphql':
      return multiplexedEnvelopeServesNoData(transport, withoutExtensions(json))
    case 'trpc':
    case 'jsonrpc':
      return multiplexedEnvelopeServesNoData(transport, json)
    case 'rest':
    case 'ws':
    case 'socketio':
    case 'next-action':
      // No envelope reader tells their plain values from an error, so only a typed refusal is no state.
      return outcome !== 'error'
    default:
      return assertNever(transport, 'ProtocolTransport')
  }
}

/** What a later read shows of the state it was answered from. */
export type StateReading =
  /** The scalars it shows; `[]` is a readable empty state (`[]`, `{"items":[]}`). */
  | { readonly kind: 'state'; readonly leaves: readonly ScalarLeaf[] }
  /** A whole answer with errors and no data: its words are of the error, never of a record. */
  | { readonly kind: 'no_state' }
  /**
   * Nobody can say what it shows. `not_recorded`: no body was kept; `no_text`: a whole body that is no JSON and holds no
   * text (a blank one, a page without words).
   */
  | { readonly kind: 'unread'; readonly why: UnreadCause | 'not_recorded' | 'no_text' }

/**
 * The state the read `f` shows. A text in which only some bytes were no text still shows its other values. An untyped REST
 * error body, and data beside an error, are state (`servingOf`).
 */
export const stateLeavesOf = perFact((f): StateReading => {
  if (carriesBrokerCutMark(f.responseHeaders)) return { kind: 'unread', why: 'cut_off' }
  if (statesErrorsAlone(f)) return { kind: 'no_state' }
  if (f.responseJson !== undefined) {
    const scalars = scalarsWithinCeiling(f.responseJson)
    return scalars === null
      ? { kind: 'unread', why: 'too_deep' }
      : { kind: 'state', leaves: scalars }
  }
  const answer = responseLeavesOf(f)
  if (answer.kind === 'json' || answer.kind === 'markup')
    return {
      kind: 'state',
      leaves: [...answer.leaves].map(([path, value]): ScalarLeaf => [[path], value]),
    }
  if (emptyJsonRootOf(f) !== null) return { kind: 'state', leaves: [] }
  const why = unreadCauseOf(f)
  if (why !== null) return { kind: 'unread', why }
  return { kind: 'unread', why: f.responseBody === undefined ? 'not_recorded' : 'no_text' }
})

/** What an answer that served something shows; `null`: the read was refused, or its record is gone. */
export const servedReadingOf = (f: KisFact): StateReading | null =>
  outcomeIsOk(foldStatus(f.status)) ? stateLeavesOf(f) : null

/** The leaves of every one of `reads`; `null`: one of them shows no state, so together they show no change. */
export function allStateLeavesOf(
  reads: readonly KisFact[],
): readonly (readonly ScalarLeaf[])[] | null {
  const views = reads.map(servedReadingOf)
  return views.every(view => view?.kind === 'state') ? views.map(view => view.leaves) : null
}

/**
 * A whole-request `2xx` whose complete raw body is a clean typed GraphQL / tRPC / JSON-RPC `forbidden` envelope (the
 * kernel's own reading). A `207` / `208`, a broker-cut body, or one kept only pre-parsed (a repeated key is lost there)
 * refuses nothing.
 */
export const isTypedForbiddenFact = (f: KisFact): boolean =>
  !carriesBrokerCutMark(f.responseHeaders) &&
  statusAdmitsOk(f.status, 'credit') &&
  typeof f.responseBody === 'string' &&
  isTypedEnvelopeForbidden(f.status, f.responseBody, decodedRequestOf(f))

/**
 * A `2xx` whose recorded answer states neither data nor a refusal: a broker-cut, binary or unrecorded body, one past the
 * host's read ceiling, or a write answered with no content (it may have landed). A read answered with no content was served nothing.
 */
function isUnreadAnswer(f: KisFact): boolean {
  if (carriesBrokerCutMark(f.responseHeaders) || f.responseBinary !== undefined) return true
  const isWrite = !decodedRequestOf(f).isReadOperation
  if (statusFramesNoContent(f.status)) return isWrite
  if (f.responseJson !== undefined) return false
  if (f.responseBody === undefined || (isWrite && f.responseBody.trim() === '')) return true
  return servingOf(f).kind === 'unread'
}

/**
 * The probe's own `2xx` is a protocol envelope that refused it or errored with no data: it was granted nothing, so no
 * refusal of a peer sets the actor apart. An untyped REST body stays served, and an unread answer (`isUnreadAnswer`)
 * is no refusal.
 */
export const isRefusedProbe = (probe: KisFact): boolean =>
  outcomeIsOk(foldStatus(probe.status)) &&
  decodedRequestOf(probe).transport !== 'rest' &&
  !isUnreadAnswer(probe) &&
  isDataFreeRefusal(probe)

/** Whether the probe's decoded response carries `mint` in a leaf. */
export function leafCarries(leaves: ReadonlyMap<string, string>, mint: string): boolean {
  const wanted = mint.toLowerCase()
  return [...leaves.values()].some(value => value.includes(wanted))
}
