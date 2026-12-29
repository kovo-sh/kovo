/**
 * What a recorded answer says: its outcome, its leaves, and whether it served data, refused, or was never read. Pure
 * over recorded host facts; importers read it through `wire-facts.ts`.
 */
import { carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { statusFramesNoContent } from '../../kernel/evidence-view/wire-completeness.ts'
import { responseLeaves, type ResponseLeaves } from '../../kernel/support/response-leaves.ts'
import { isTypedEnvelopeForbidden } from '../../kernel/support/typed-envelope-denial.ts'
import { decodeProtocolResponse, rpcEventStreamOf } from '../../protocol/operation-ir.ts'
import type { ProtocolResponseInput } from '../../protocol/operation-types.ts'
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
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import {
  NonAuthzLeafDepthExceededError,
  scalarLeaves,
} from '../coding-prove/support/json-leaves.ts'
import { perFact } from './per-fact-memo.ts'
import { replyServingOf, type ReplyServing } from './reply-serving.ts'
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

/** A fact's response leaves, decoded once per fact (a bracketed JSON text body is read as JSON, never as one text leaf). */
export const responseLeavesOf: (f: KisFact) => ResponseLeaves = perFact(f => {
  const body = f.responseBody
  const parsed = f.responseJson === undefined ? parseJsonSafe(body) : null
  const json = parsed?.ok === true ? parsed.value : f.responseJson
  return responseLeaves({ body, json, binary: f.responseBinary }, 'folded')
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
 * A whole binary-custody body that states a data-free refusal: one stray octet makes a JSON envelope binary, yet it still
 * reads. A multiplexed codec also answers `error` for bytes it cannot read at all (an archive), so an `error` counts only
 * when the body has a JSON or JSON-RPC event-stream reading. A cut body refuses nothing.
 */
export function isBinaryDataFreeRefusal(f: KisFact): boolean {
  if (f.responseBinary?.truncated !== false || carriesBrokerCutMark(f.responseHeaders)) return false
  const serving = servingOf(f)
  if (serving.kind !== 'data_free') return false
  return (
    serving.outcome !== 'error' ||
    f.responseJson !== undefined ||
    parseJsonSafe(f.responseBody).ok ||
    rpcEventStreamOf(decodedRequestOf(f), protocolResponseOf(f)).kind === 'reply'
  )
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
