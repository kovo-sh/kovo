/**
 * THE reader of a run's recorded `broker_exchanges` for the lead pipeline. The run dominance, the observed-denial index
 * and the authority flips all read a row through one decoder (`decodedWireOf`), so they never disagree on which operation
 * or object an exchange names, or on what it answered.
 *
 *   - `streamRunWireSummaries` hydrates ONE row's bodies at a time, keeps none, and yields only what each row decoded to;
 *   - `hydrateWireFact` / `recordedReadsCapsuleOf` re-read whole bodies only for the recorded reads that rank a run's
 *     principals, and for the earlier writes of the same universe that touch them.
 */
import { createHash } from 'node:crypto'
import { assertNever } from '../../../shared/run-status.ts'
import {
  graphqlDecodeOf,
  graphqlSlotResultsOf,
  type OutlinedGraphqlRequest,
} from '../../boundary/browser/wire-frame-operation.ts'
import { parseDecodedFormUrlEncodedPlane } from '../../core/http/decoded-param-plane.ts'
import { hasMediaType, headerCI } from '../../core/http/header-read.ts'
import { isSafeMethod } from '../../core/http/method-semantics.ts'
import { isNonTransportRequestHeader } from '../../core/http/rfc-transport-headers.ts'
import type { SealedStoredBody } from '../../core/http/sealed-stored-body.ts'
import { BROKER_CUT_MARK_HEADER, carriesBrokerCutMark } from '../../core/http/stream-horizon.ts'
import { CANONICAL_UNIVERSE } from '../../core/ids/exchange-universe.ts'
import { parseWireJsonText, spelledJsonReading } from '../../core/json/wire-json.ts'
import {
  canonicalLeadOperationKey,
  canonicalRouteKeyOf,
  type LeadOperationKey,
} from '../../core/url/lead-operation-key.ts'
import { statusFramesNoContent } from '../../kernel/evidence-view/wire-completeness.ts'
import { boundedCanonicalJson } from '../../kernel/support/bounded-json-walk.ts'
import { isObservedOperation } from '../../kernel/support/observed-operation.ts'
import { isTypedEnvelopeForbidden } from '../../kernel/support/typed-envelope-denial.ts'
import type { GraphqlSlotInfo } from '../../protocol/operation-ir.ts'
import { operationCallIds } from '../../protocol/operation-calls.ts'
import { protocolOpIdOf } from '../../protocol/operation-key.ts'
import { decodeMultipartEnvelope } from '../../protocol/multipart-envelope.ts'
import { isRecord } from '../../protocol/wire-error.ts'
import {
  authDenialOf,
  foldOutcome,
  foldStatus,
  outcomeIsOk,
  statusAdmitsOk,
} from '../../protocol/wire-outcome.ts'
import { tryParseJson } from '../coding-prove/support/json-leaves.ts'
import { RUN_CAPSULE_UNREADABLE } from '../policy-corroboration/state-pollution.ts'
import { withRowUniverse } from '../policy-corroboration/fork-universe-scope.ts'
import { protocolCallOf, type ProtocolCall } from '../policy-corroboration/protocol-call.ts'
import { issuesCredential } from '../policy-corroboration/sign-in-answer.ts'
import {
  argumentValuesOf,
  decodedRequestOf,
  emptyJsonRootOf,
  isAnonymousKisFact,
  isTypedForbiddenFact,
  namesNoObject,
  operationKeyOf,
  outcomeExchangeOf,
  pathAndQueryOf,
  probedObjectOf,
  probeReachOf,
  servesAnonymously,
  statusMayHaveLanded,
} from '../policy-corroboration/wire-facts.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { kisLosslessPathOf, kisQueryPairsOf } from '../replay/kis-capsule-arms.ts'
import { splitPathAndQuery } from '../replay/kis-extended-capsules.ts'

/** What one recorded request names: its concrete path and, on a multiplexed endpoint, its calls and their object. */
export interface WireTarget {
  readonly path: string
  /** The protocol calls the request carries; empty: REST, or a request naming no observed operation (the whole path). */
  readonly calls: readonly string[]
  /** The object identity on the operation: the path, its query arguments (in any order) and `probedObjectOf`. */
  readonly objectKey: string
  /** Every scalar the decoded arguments name; `null`: no narrower object than the path. */
  readonly values: ReadonlySet<string> | null
  /** The GraphQL document(s), token-exact or keyed by the whole wire request; `null` on any other transport. */
  readonly document: string | null
}

/**
 * What the recorded wire answered. `served_unread`: a `2xx` Kovo does not have the whole answer of, so its content is
 * unknown; `unanswered`: a protocol `200` that carries no data for its call (GraphQL `errors[]`); `refused_document`: a
 * clean typed refusal inside a `2xx`, which speaks for the document it answered;
 * `login`: a redirect to a login / SSO sink; `other`: nothing the lead pipeline reads.
 */
export type WireReading =
  | 'served'
  | 'served_unread'
  | 'unanswered'
  | 'refused'
  | 'refused_document'
  | 'login'
  | 'other'

/**
 * What an unsafe REST request sent in its body, as far as telling two requests apart needs. `none`: it sent no body, or its
 * method or protocol call already says what it asks; `exact`: equal digests are the same body, however its JSON members or
 * form fields were ordered; `unreadable`: a body was sent that cannot be compared, so it may equal any other.
 */
export type WireRequestBodyKey =
  | { readonly kind: 'none' }
  | { readonly kind: 'exact'; readonly digest: string }
  | { readonly kind: 'unreadable' }

/** The recorded planes one row is decoded from; an absent request body names no protocol operation. */
export interface WireRow extends Pick<
  KisFact,
  'requestHeaders' | 'requestBody' | 'responseHeaders' | 'responseBody'
> {
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  /** Host-injected persona; absent or `null`: no host credential. */
  readonly personaHandle?: string | null
  readonly status: number | null
  /** A request body was recorded, but its blob cannot be read: `requestBody` is absent, not empty. */
  readonly requestBodyUnreadable?: boolean
}

/** What one recorded row says once decoded; it holds no body. */
export interface DecodedWire {
  readonly status: number
  /** The transport endpoint's key, whichever protocol call it carried. */
  readonly endpointKey: LeadOperationKey
  /** The operation's key; the endpoint's own when the request names no observed protocol call. */
  readonly operationKey: LeadOperationKey
  /** The decoded protocol opId `operationKey` was minted from; `''`: REST, or no observed protocol call. */
  readonly opId: string
  /** The one call behind `opId`, with the arguments that name its object; `null`: REST, or no observed protocol call. */
  readonly call: ProtocolCall | null
  readonly target: WireTarget
  readonly reading: WireReading
  /** A protocol read, never a verb: a GraphQL query over `POST` is a read, an undecodable `POST` is not. */
  readonly isReadOperation: boolean
  /** No path id and no decoded argument: the operation is asked of the whole application, never of one object. */
  readonly namesNoObject: boolean
  /** Sent without a host credential. */
  readonly isAnonymous: boolean
  /** The headers an anonymous request chose to send that may themselves open a gate; `''`: a persona's request. */
  readonly anonymousHeadersKey: string
  readonly requestBodyKey: WireRequestBodyKey
  readonly servesAnonymously: boolean
  /** The answer handed its caller a credential (`issuesCredential`): it may be a sign-in. */
  readonly issuesCredential: boolean
  /** Root names recovered from an oversized GraphQL document, for case-file joins only. */
  readonly graphqlJoin: Pick<
    DecodedWire,
    'operationKey' | 'opId' | 'call' | 'target' | 'reading' | 'isReadOperation' | 'namesNoObject'
  > | null
}

/** Where one recorded exchange sits in its run. */
interface WirePosition {
  readonly id: string
  /** Position in broker record order. */
  readonly wireSeq: number
  /** The universe it ran against (`core/ids/exchange-universe.ts`); `null`: unattested. */
  readonly forkId: string | null
}

/** One recorded exchange of a run, decoded. */
export interface RunWireSummary extends DecodedWire, WirePosition {
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  /** The origin that answered (`null`: the request's own). */
  readonly finalOrigin: string | null
  readonly personaHandle: string | null
}

/** The label of a capsule built from raw broker rows: it names no oracle, since none judged them. */
const RECORDED_WIRE = 'recorded_wire'

/** Broker rows belong to no capsule: the shared wire facts read them beside no claim and no host mint. */
const NO_CAPSULE: KernelInputSnapshotV1 = {
  schemaVersion: 1,
  oracle: RECORDED_WIRE,
  opId: null,
  outcome: 'rejected',
  reasonCode: null,
  failedStage: null,
  facts: [],
  personas: [],
  claims: { probe: '', anonControls: [], controls: [], transcript: null },
  canaries: [],
  policyPremise: null,
  verdict: {
    confirmed: false,
    reasonCode: null,
    rejectedBy: null,
    reason: 'no prove round sealed these exchanges',
  },
}

function factOf(row: WireRow, status: number): KisFact {
  return {
    exchangeId: '',
    seq: null,
    origin: row.origin,
    method: row.method,
    // Every copy of a repeated name is kept: `?id=1&id=2` never reads as `?id=2`.
    ...(splitPathAndQuery(row.pathAndQuery) ?? { path: row.pathAndQuery }),
    ...(row.requestHeaders ? { requestHeaders: row.requestHeaders } : {}),
    requestBody: row.requestBody,
    status,
    ...(row.responseHeaders ? { responseHeaders: row.responseHeaders } : {}),
    ...(row.responseBody === undefined ? {} : { responseBody: row.responseBody }),
    actorPersona: row.personaHandle ?? null,
    actorTenant: null,
  }
}

const graphqlCallsOf = (slots: readonly GraphqlSlotInfo[]): readonly string[] =>
  slots.flatMap(s =>
    s.rootSelections.length === 0 ? [s.opId] : s.rootSelections.map(r => `${s.type}:${r.field}`),
  )

/** The calls and full document identity used for the ordinary wire reading and the advisory join. */
function callsOf(f: KisFact): Pick<WireTarget, 'calls' | 'document'> & {
  readonly outline: OutlinedGraphqlRequest | null
} {
  const req = {
    origin: f.origin,
    method: f.method,
    path: kisLosslessPathOf(f),
    ...(f.query ? { query: f.query } : {}),
    headers: f.requestHeaders,
    body: f.requestBody,
  }
  const decoded = decodedRequestOf(f)
  const none = { calls: [], document: null, outline: null }
  const read = graphqlDecodeOf(req, decoded)
  switch (read.kind) {
    case 'exact':
      return {
        ...none,
        calls: graphqlCallsOf(read.slots),
        document: JSON.stringify(read.slots.map(s => s.canonicalSignature)),
      }
    case 'outlined':
      return { ...none, outline: read }
    case 'not_graphql':
      return isObservedOperation(decoded) && protocolOpIdOf(decoded.opId) !== ''
        ? { ...none, calls: operationCallIds(decoded) }
        : none
    case 'opaque':
      return none
    default:
      return assertNever(read, 'GraphqlDecodeOutcome')
  }
}

function targetOf(
  f: KisFact,
  { calls, document }: Pick<WireTarget, 'calls' | 'document'>,
): WireTarget {
  const isCall = calls.length > 0
  const object = isCall ? probedObjectOf(NO_CAPSULE, f) : { kind: 'path' as const }
  const query = [...kisQueryPairsOf(f)].sort(([a], [b]) => (a === b ? 0 : a < b ? -1 : 1))
  const objectKey = JSON.stringify([f.path, query, object])
  const base = { path: f.path, calls, objectKey, document }
  if (object.kind === 'path') return { ...base, values: null }
  return { ...base, values: argumentValuesOf(object.key) }
}

/** A `2xx` whose body Kovo does not have whole. A status that frames no content has no body to cut. */
const isCutAnswer = ({ status, responseHeaders }: KisFact): boolean =>
  outcomeIsOk(foldStatus(status)) &&
  !statusFramesNoContent(status) &&
  carriesBrokerCutMark(responseHeaders)

/** The headers of a cut answer are whole: a server action's redirect to the sign-in page refuses without a body. */
function isRefusedByHeaders(f: KisFact): boolean {
  const { responseBody: _text, responseJson: _json, ...bodiless } = f
  return authDenialOf(foldOutcome(outcomeExchangeOf(bodiless))).kind === 'denied'
}

/** A join uses the actual response and the whole recorded request's identity. The outline supplies only root names. */
function outlinedJoinOf(
  f: KisFact,
  target: WireTarget,
  outline: OutlinedGraphqlRequest,
  wireReading: WireReading,
): NonNullable<DecodedWire['graphqlJoin']> {
  const { decoded, slots, namesNoObject } = outline
  const { opId, isReadOperation } = decoded
  const path = pathAndQueryOf(f)
  const document = createHash('sha256')
    .update(JSON.stringify([path, f.requestBody]))
    .digest('hex')
  const joinTarget = {
    ...target,
    calls: graphqlCallsOf(slots),
    document,
    objectKey: JSON.stringify([target.objectKey, document]),
  }
  let reading = wireReading
  // Nobody saw whether every root was answered, so no reader of a join takes this one for served.
  if (isCutAnswer(f)) reading = 'served_unread'
  else if (outcomeIsOk(foldStatus(f.status))) {
    reading = 'unanswered'
    const body = f.responseBody
    const results =
      typeof body === 'string'
        ? graphqlSlotResultsOf(body, decoded.isBatch === true, slots.length)
        : null
    if (results !== null && typeof body === 'string') {
      if (statusAdmitsOk(f.status, 'credit') && isTypedEnvelopeForbidden(f.status, body, decoded))
        reading = 'refused_document'
      else if (
        slots.every(({ rootSelections }, i) => {
          const { data, errors } = results[i]!
          return (
            isRecord(data) &&
            rootSelections.length > 0 &&
            (!Array.isArray(errors) || errors.length === 0) &&
            rootSelections.every(({ responseKey }) => Object.hasOwn(data, responseKey))
          )
        })
      )
        reading = 'served'
    }
  }
  return {
    operationKey: canonicalLeadOperationKey(f.method, path, opId),
    opId,
    call: { opId, args: null },
    target: joinTarget,
    reading,
    isReadOperation,
    namesNoObject,
  }
}

function readingOf(f: KisFact, { calls }: WireTarget): WireReading {
  if (isCutAnswer(f))
    return calls.length > 0 && isRefusedByHeaders(f) ? 'unanswered' : 'served_unread'
  const denial = authDenialOf(foldOutcome(outcomeExchangeOf(f)))
  if (denial.kind === 'denied')
    switch (denial.basis) {
      case 'wire_status':
        return 'refused'
      case 'auth_redirect':
        return 'login'
      case 'envelope':
        // Only a clean typed code refuses: a denial read out of an untyped body stays the 2xx it was sent as.
        if (isTypedForbiddenFact(f)) return 'refused_document'
        break
      default:
        return assertNever(denial.basis, 'DenialBasis')
    }
  if (!outcomeIsOk(foldStatus(f.status))) return 'other'
  // An empty collection is an answer.
  const answered = calls.length === 0 || servesAnonymously(f) || emptyJsonRootOf(f) !== null
  return answered ? 'served' : 'unanswered'
}

/** Every header that may carry a credential or a bypass (`isNonTransportRequestHeader`), whatever its case or order. */
const gateHeadersKeyOf = ({ requestHeaders }: KisFact): string =>
  JSON.stringify(
    Object.entries(requestHeaders ?? {})
      .map(([name, value]) => [name.trim().toLowerCase(), value] as const)
      .filter(([name]) => isNonTransportRequestHeader(name))
      .map(pair => JSON.stringify(pair))
      .sort(),
  )

const byName = ([a]: readonly [string, ...unknown[]], [b]: readonly [string, ...unknown[]]) =>
  a === b ? 0 : a < b ? -1 : 1

/**
 * One body text in the form its codec gives it; `null`: text cut short or past a walk ceiling, so the same body sent in
 * another order would not read the same. Fields sort by name alone: which copy of a repeated name comes first is part of
 * what was sent.
 */
function canonicalBodyOf(headers: WireRow['requestHeaders'], text: string): string | null {
  if (hasMediaType(headers, 'application/x-www-form-urlencoded')) {
    const form = parseDecodedFormUrlEncodedPlane(text)
    if (form.kind !== 'malformed_percent_encoding')
      return JSON.stringify(['form', form.entries.toSorted(byName)])
  }
  const contentType = headerCI(headers, 'content-type')
  if (contentType.toLowerCase().startsWith('multipart/')) {
    // A client draws a fresh boundary for every send, so only the parts between them are compared.
    const parts = decodeMultipartEnvelope(contentType, text)?.parts
    if (parts === undefined) return null
    const sent = parts.map(p => [p.name ?? '', p.rawHeaders, p.rawBody] as const)
    return JSON.stringify(['multipart', sent.toSorted(byName)])
  }
  const json = parseWireJsonText(text)
  if (json.kind === 'invalid_or_truncated' && json.reason !== 'malformed') return null
  if (json.kind !== 'unique') return JSON.stringify(['text', text])
  const canonical = boundedCanonicalJson(spelledJsonReading(json))
  return canonical.kind === 'ok' ? JSON.stringify(['json', canonical.value]) : null
}

function requestBodyKeyOf(row: WireRow, opId: string): WireRequestBodyKey {
  if (isSafeMethod(row.method) || opId !== '') return { kind: 'none' }
  if (row.requestBodyUnreadable === true) return { kind: 'unreadable' }
  const { requestBody } = row
  if (requestBody === undefined || requestBody === null || requestBody === '')
    return { kind: 'none' }
  const text = typeof requestBody === 'string' ? requestBody : JSON.stringify(requestBody)
  const canonical = canonicalBodyOf(row.requestHeaders, text)
  if (canonical === null) return { kind: 'unreadable' }
  return { kind: 'exact', digest: createHash('sha256').update(canonical).digest('hex') }
}

/** THE decoder of one recorded row; `null`: it recorded no answer. */
export function decodedWireOf(row: WireRow): DecodedWire | null {
  const { status } = row
  if (status === null) return null
  const fact = factOf(row, status)
  const callReading = callsOf(fact)
  const target = targetOf(fact, callReading)
  const decoded = decodedRequestOf(fact)
  const endpointKey = canonicalRouteKeyOf(row.method, pathAndQueryOf(fact), { kind: 'rest' })
  const isProtocolCall = target.calls.length > 0
  const isAnonymous = fact.actorPersona === null || isAnonymousKisFact(NO_CAPSULE, fact)
  const reading = readingOf(fact, target)
  const opId = isProtocolCall ? protocolOpIdOf(decoded.opId) : ''
  return {
    status,
    endpointKey,
    operationKey: isProtocolCall ? operationKeyOf(fact, null) : endpointKey,
    opId,
    call: isProtocolCall ? protocolCallOf(fact) : null,
    target,
    reading,
    isReadOperation: decoded.isReadOperation,
    namesNoObject: namesNoObject(fact),
    isAnonymous,
    anonymousHeadersKey: isAnonymous ? gateHeadersKeyOf(fact) : '',
    requestBodyKey: requestBodyKeyOf(row, opId),
    servesAnonymously: servesAnonymously(fact),
    issuesCredential: issuesCredential(fact),
    graphqlJoin:
      callReading.outline === null
        ? null
        : outlinedJoinOf(fact, target, callReading.outline, reading),
  }
}

/**
 * What a recorded row says, whichever form its reader was handed: a close's rows are decoded once for every reader
 * (`run-evidence.ts`), an offline replay hands them as recorded.
 */
export const readWireOf = (row: WireRow | RunWireSummary): DecodedWire | null =>
  'reading' in row ? row : decodedWireOf(row)

/** One stored exchange with its hash-checked response body. */
interface StoredWireExchange {
  readonly id: string
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly personaHandle: string | null
  readonly status: number
  readonly reqHeaders: Readonly<Record<string, string>>
  readonly respHeaders: Readonly<Record<string, string>>
  readonly reqBodyArtifactId: string | null
  readonly sealedBody: SealedStoredBody
}

/** The store reads this module needs (the run store satisfies it). */
export interface RunWireStore {
  readonly findingsRepo: {
    listRunBrokerOriginRows(runId: string): readonly {
      readonly id: string
      readonly forkId: string | null
      readonly origin: string
      readonly finalOrigin?: string | null
      readonly method: string
      readonly pathAndQuery: string
      readonly personaHandle?: string | null
      readonly status: number | null
    }[]
  }
  getExchange(runId: string, exchangeId: string): StoredWireExchange
  readBlob(artifactId: string, runId: string): string
}

type RequestBody =
  | { readonly kind: 'none' }
  | { readonly kind: 'text'; readonly text: string }
  | { readonly kind: 'unreadable' }

function requestBodyOf(
  store: Pick<RunWireStore, 'readBlob'>,
  runId: string,
  { reqBodyArtifactId }: Pick<StoredWireExchange, 'reqBodyArtifactId'>,
): RequestBody {
  if (!reqBodyArtifactId) return { kind: 'none' }
  try {
    return { kind: 'text', text: store.readBlob(reqBodyArtifactId, runId) }
  } catch {
    return { kind: 'unreadable' }
  }
}

/** What the stream did with one row, for the caller's trace. */
export type WireRowEvent = 'hydrated' | 'request_unreadable'

/**
 * The run's answered broker rows in record order with their recorded planes, hydrated one at a time. A response body not
 * stored whole, or failing its hash check, rides under the broker cut mark (`served_unread`); an unreadable request
 * body is reported and marked, so its exchange stands for the whole path and for any body sent there: neither ever hides an
 * anonymous serve. A recorded exchange
 * never changes, so a row `decoded` holds is handed back at its present position, and nothing of it is hydrated again.
 */
function* streamRunWireRows(
  store: RunWireStore,
  runId: string,
  decoded: ReadonlyMap<string, RunWireSummary>,
  report: (event: WireRowEvent) => void,
): Generator<RunWireSummary | (WireRow & Omit<RunWireSummary, keyof DecodedWire>)> {
  for (const [wireSeq, r] of store.findingsRepo.listRunBrokerOriginRows(runId).entries()) {
    if (r.status === null) continue
    const known = decoded.get(r.id)
    if (known !== undefined) {
      yield known.wireSeq === wireSeq ? known : { ...known, wireSeq }
      continue
    }
    const x = store.getExchange(runId, r.id)
    const request = requestBodyOf(store, runId, x)
    if (request.kind === 'unreadable') report('request_unreadable')
    const { sealedBody: sealed } = x
    report('hydrated')
    yield {
      id: r.id,
      wireSeq,
      forkId: r.forkId ?? null,
      origin: r.origin,
      finalOrigin: r.finalOrigin ?? null,
      method: r.method,
      pathAndQuery: r.pathAndQuery,
      personaHandle: r.personaHandle ?? null,
      status: r.status,
      requestHeaders: x.reqHeaders,
      requestBody: request.kind === 'text' ? request.text : undefined,
      requestBodyUnreadable: request.kind === 'unreadable',
      ...(sealed.kind === 'complete'
        ? { responseHeaders: x.respHeaders, responseBody: sealed.text }
        : { responseHeaders: { ...x.respHeaders, [BROKER_CUT_MARK_HEADER]: '1' } }),
    }
  }
}

/** {@link streamRunWireRows}, each new row decoded and its bodies released before the next one is read. */
export function* streamRunWireSummaries(
  store: RunWireStore,
  runId: string,
  report: (event: WireRowEvent) => void,
  /** What an earlier stream of the run yielded, by id. */
  decoded: ReadonlyMap<string, RunWireSummary> = new Map(),
): Generator<RunWireSummary> {
  for (const row of streamRunWireRows(store, runId, decoded, report)) {
    if ('reading' in row) {
      yield row
      continue
    }
    const wire = decodedWireOf(row)
    if (wire === null) continue
    const { id, wireSeq, forkId, origin, finalOrigin, method, pathAndQuery, personaHandle } = row
    yield {
      ...{ ...wire, id, wireSeq, forkId },
      ...{ origin, finalOrigin, method, pathAndQuery, personaHandle },
    }
  }
}

/**
 * One stored exchange as a kernel-shaped wire fact with both bodies (raw host facts only). A response body not stored
 * whole, or not verified, rides as its clipped preview under the broker cut mark. `null`: an unparsable target, or a recorded request
 * body that cannot be read (its operation is unknown).
 */
export function hydrateWireFact(
  store: Pick<RunWireStore, 'getExchange' | 'readBlob'>,
  runId: string,
  exchangeId: string,
): KisFact | null {
  const x = store.getExchange(runId, exchangeId)
  if (!URL.canParse(x.pathAndQuery, x.origin)) return null
  const request = requestBodyOf(store, runId, x)
  if (request.kind === 'unreadable') return null
  const url = new URL(x.pathAndQuery, x.origin)
  const { query, queryPairs } = splitPathAndQuery(`${url.pathname}${url.search}`) ?? {}
  const sealed = x.sealedBody
  const complete = sealed.kind === 'complete'
  const body = sealed.kind === 'complete' ? sealed.text : sealed.preview.clippedText
  const json = complete ? tryParseJson(body) : undefined
  const handle = x.personaHandle === null || x.personaHandle === '' ? null : x.personaHandle
  return {
    exchangeId: x.id,
    seq: null,
    origin: x.origin,
    method: x.method.toUpperCase(),
    path: url.pathname,
    ...(query ? { query } : {}),
    ...(queryPairs ? { queryPairs } : {}),
    requestHeaders: x.reqHeaders,
    ...(request.kind === 'text' ? { requestBody: request.text } : {}),
    status: x.status,
    responseHeaders: complete ? x.respHeaders : { ...x.respHeaders, [BROKER_CUT_MARK_HEADER]: '1' },
    ...(body === '' ? {} : { responseBody: body }),
    // A bracketed JSON body rides decoded too, so leaf projection reads its JSON leaves (`{}` / `[]` project none).
    ...(json === undefined ? {} : { responseJson: json }),
    actorPersona: handle,
    actorTenant: null,
    isAnonymous: handle === null,
  }
}

/** A write on `prior` may be part of the state `probe` read: one universe, the live target a fork copies, or unattested. */
const mayShareState = (prior: string | null, probe: string | null): boolean =>
  prior === null || probe === null || prior === probe || prior === CANONICAL_UNIVERSE

/** `unreadable`: an earlier write that may have reached the probe cannot be read, so it may hide a grant. */
type PriorRunGrants =
  | { readonly kind: 'read'; readonly facts: readonly KisFact[] }
  | { readonly kind: 'unreadable' }

/**
 * The writes recorded before a raw capsule's probe, on a universe whose state the probe may have read, that name,
 * target or return the probe's actor or an id it names (`probeReachOf`): the run-wide siblings a sealed round carries as
 * `claims.priorRunGrants`. `readRecorded` reads one exchange whole (`hydrateWireFact`), and may hold what it read. Each
 * carries its record position as `seq`, so a case timeline shows it before the capsule's own unsequenced reads.
 */
function priorRunGrantsOf(
  readRecorded: (exchangeId: string) => KisFact | null,
  rows: readonly RunWireSummary[],
  capsule: KernelInputSnapshotV1,
): PriorRunGrants {
  const probe = capsule.facts.find(f => f.exchangeId === capsule.claims.probe)
  const at = rows.find(r => r.id === capsule.claims.probe)
  if (probe === undefined || at === undefined) return { kind: 'unreadable' }
  const cited = new Set(capsule.facts.map(f => f.exchangeId))
  const reach = probeReachOf(capsule, probe)
  const facts: KisFact[] = []
  for (const r of rows) {
    if (r.wireSeq >= at.wireSeq || cited.has(r.id) || r.isReadOperation) continue
    if (!statusMayHaveLanded(r.status) || !mayShareState(r.forkId, at.forkId)) continue
    const fact = readRecorded(r.id)
    if (fact === null) return { kind: 'unreadable' }
    if (reach.actor(fact) || reach.object(fact))
      facts.push({ ...withRowUniverse(fact, () => r.forkId), seq: r.wireSeq })
  }
  return { kind: 'read', facts }
}

/**
 * Recorded reads as a capsule of their own, `probe` first, beside the earlier writes that may have changed what it was
 * answered (`claims.priorRunGrants`). It carries no claim, label or judgment, and it is never a lead: it only answers
 * whether the run itself polluted the reads (`statePollutionOf`).
 */
export function recordedReadsCapsuleOf(
  /** One exchange as it was recorded; `null`: it cannot be read. */
  readRecorded: (exchangeId: string) => KisFact | null,
  rows: readonly RunWireSummary[],
  [probe, ...controls]: readonly [KisFact, ...KisFact[]],
): KernelInputSnapshotV1 {
  const reads = [probe, ...controls]
  const bare: KernelInputSnapshotV1 = {
    ...NO_CAPSULE,
    facts: reads,
    claims: {
      ...NO_CAPSULE.claims,
      probe: probe.exchangeId,
      controls: controls.map(f => f.exchangeId),
    },
  }
  const grants = priorRunGrantsOf(readRecorded, rows, bare)
  // An earlier write that cannot be read may hide a grant.
  if (grants.kind === 'unreadable') return { ...bare, reasonCode: RUN_CAPSULE_UNREADABLE }
  if (grants.facts.length === 0) return bare
  return {
    ...bare,
    facts: [...reads, ...grants.facts],
    claims: { ...bare.claims, priorRunGrants: grants.facts.map(f => f.exchangeId) },
  }
}
