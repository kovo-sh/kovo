/**
 * Invariant 5 — 2-Persona Victim-Setup IDOR Qualification (R3-05 confirmation microkernel; pure, zero-I/O, fail-closed):
 * a clean principal_b `setup` create mints a fresh object ID, a verified `value_binding` edge carries it into a distinct
 * non-elevated principal_a's 2xx terminal, a clean bound denied control precedes the terminal, and the effect is proven.
 */
import type {
  CompositeProofReceipt,
  HostTranscriptEntry,
  VerifiedEdgeResult,
} from '../../composite-receipt.ts'
import * as FG from '../fact-graph/builder.ts'
import {
  hasShareOrGrantInput,
  isHttp2xx as is2xx,
  isHttpDeniedOrNotFound,
  typedOutcomeIsRefusal,
} from '../fact-graph/predicates.ts'
import { decodeBase64Ascii } from '../fact-graph/text-codecs.ts'
import {
  hasNextActionRequestDifferential,
  nextActionRequestBodiesAgree,
} from '../../core/http/next-flight.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { AttestedExchangeRef, AttestedObjectId } from '../../../shared/brands.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import * as EH from '../support/entity-handle.ts'
import { protocolOperationsAgree } from '../support/protocol-operation-agree.ts'
import * as HO from '../support/host-order.ts'
import type { HydratableEntry } from '../ir/transcript-entry.ts'
import { evaluateObligationTree, need } from '../primitives/index.ts'
import {
  credentialHeaderEntries,
  credentialPlaneMatch,
  exchangeAuthHeaderPredicate,
  nonCredHeadersMatch,
  type HeaderPlane,
} from '../support/request-credentials.ts'
import { stepRequestBody } from '../support/v8-family-evidence.ts'
import {
  decodeMultipartEnvelope,
  decodeProtocolRequest,
  decodeProtocolResponse,
  graphqlHasTypedTargetDenial,
  inspectGraphqlRequestSlots,
  isBatchOperation,
  isProtocolReadOperation,
  isSemanticDenial,
  isSemanticSuccess,
  protocolOperationsOverlapForPublicVeto,
  typedErrorOutcome,
  type DecodedOperation,
  type DecodedResponse,
  type ProtocolRequestInput,
  type ProtocolResponseInput,
} from '../../protocol/operation-ir.ts'
import {
  foldStatus,
  foldTranscriptEntryOutcome,
  outcomeHttpStatus,
  outcomeIsAuthDenial,
  outcomeIsDeniedOrNotFound,
  outcomeIsNotFound,
} from '../support/typed-outcome.ts'
import { walkJsonLeavesBounded, type BoundedJsonWalk } from '../support/bounded-json-walk.ts'
import { decodeUrlencodedPlane } from '../support/decoded-request-plane.ts'
import { repeatsJsonKey, type StepJsonSource } from '../support/json-leaves.ts'
import {
  classifySessionBoundary,
  type SessionBoundaryExchange,
} from '../support/session-boundary.ts'
import {
  freshLeaves,
  setupAuthoredValues,
  type SetupAuthorship,
} from '../support/value-provenance.ts'
import {
  NON_SECRET_TRANSPORT_HDR_RE,
  collectProvenanceLeaves,
  collectSetupResponseIdLeaves,
  collectWrittenMutationValues,
  hasSubstantiveJsonValue,
  isJsonDenialBody,
  isStaticAssetResponse,
  jsonText,
  parsedOrUndefined,
  readResponseJson,
  walkReading,
  walkJson,
  type ResponseVocabulary,
} from './victim-setup-idor-response.ts'

const ANON_ACTOR_RE = /^(?:anon(?:ymous)?|unauth(?:enticated)?|guest)$/i
const CREATE_METHOD_RE = /^(?:POST|PUT)$/i
const BASELINE_READ_METHOD_RE = /^(?:GET|HEAD)$/i
const LOGIN_OR_CRED_PATH_RE =
  /(?:^|\/)(?:login|signin|sign-in|authenticate|oauth\/token|scim\/tokens?|auth\/(?:token|session|refresh)|sessions?|api[_-]?keys?|personal[_-]?access[_-]?tokens?|keys?|tokens?|credentials?)(?:\/|$)/i
const SCOPE_OR_META_ID_KEY_RE =
  /^(?:tenant|tenant_?id|org|org_?id|organization|organization_?id|workspace|workspace_?id|role|roles|status|status_?code|state|ok|success|error|errors|message|detail|code|kind|type|method|version)$/i
const CREDENTIAL_KEY_RE =
  /^(?:token|secret|key|apikey|api_?key|plaintext_?key|password|passwd|pwd|session|session_?id|session_?token|jwt|bearer|bearer_?token|cookie|credential|credentials|auth|auth_?token|access_?token|refresh_?token|id_?token|private_?key|signing_?key|client_?secret|secret_?key|csrf|xsrf|nonce|sig|signature|hmac|passcode|otp|pin)$|(?:Token|Secret|Key|Password|Passwd|SessionId|Credential|ClientSecret)$|_(?:token|secret|key|password|passwd|session_?id|credential)$/i
const NON_SUBSTANTIVE_READ_KEY_RE =
  /^(?:id|uid|uuid|ok|success|status|status_?code|http_?status|code|state|error|errors|err|message|detail|details|reason|denied|forbidden|unauthorized|unauthorised|rejected|refused|failed|allowed|authorized|permitted|granted|found|exists|ts|timestamp|created_?at|updated_?at|version|etag)$/i
const DENIAL_STRING_VAL_RE =
  /^(?:denied|forbidden|unauthorized|unauthorised|unauthenticated|rejected|refused|failed|error|not[_\s-]?found|access[_\s-]?denied|login[_\s-]?required|authentication[_\s-]?required)$/i
const CREDENTIAL_CAP_RE =
  /(?:token|secret|key|auth|session|jwt|bearer|cookie|cred|pass|login|sign)/i
const CSRF_REQ_HDR_RE = /^x-(?:csrf|xsrf)-token$/i
const STRUCTURED_ENVELOPE_TRANSPORTS: ReadonlySet<string> = new Set(['graphql', 'trpc', 'jsonrpc'])
/** The kernel credential floor (no attested custody names) plus the anti-forgery header pair. */
const isFloorCredHdr = exchangeAuthHeaderPredicate({ attestedAuthHeaders: [] })
const isCredReqHdr = (k: string): boolean => isFloorCredHdr(k) || CSRF_REQ_HDR_RE.test(k.trim())
const isTransportHdr = (lk: string): boolean => NON_SECRET_TRANSPORT_HDR_RE.test(lk)
/** The vocabulary the response-plane walks (`victim-setup-idor-response.ts`) consult; its regexes stay ratcheted here. */
const VOCAB: ResponseVocabulary = Object.freeze({
  credentialKey: (k: string) => CREDENTIAL_KEY_RE.test(k),
  scopeKey: (k: string) => SCOPE_OR_META_ID_KEY_RE.test(k),
  nonSubstantiveKey: (k: string) => NON_SUBSTANTIVE_READ_KEY_RE.test(k),
  denialValue: (v: string) => DENIAL_STRING_VAL_RE.test(v),
})
const entryRawPath = (e: HostTranscriptEntry): string =>
  (e.step.pathAndQuery ?? e.step.route ?? '').trim()

/**
 * C60-S6E / C60-S5C: the ONE request-body custody point of this file (codec input, leaf walks, share / grant scan,
 * next-action body agreement), read through a sealed `hydratable_entries` EvidenceView (`rawBodyText`). Raw wire text
 * always wins (`json` is its decode; `repeatsKey`: a repeated key folds one reading away), so a pre-parsed record never
 * stands in for the wire text beside it. `pre_parsed`: the view holds the body only pre-parsed (legacy transcripts); its
 * record is the recorded-body primitive's (`stepRequestBody`) exact re-serialization. `unreadable`: a pre-parsed record
 * that re-serializes lossily (an integer past 2^53, a non-finite number, an unserializable value) or a view the seal
 * refuses: every consumer fails closed on it. The host carrier is not consulted here (unchanged C60-S6E scope).
 */
type EntryRequestBody =
  | {
      readonly kind: 'wire'
      readonly text: string
      readonly json: unknown
      readonly repeatsKey: boolean
    }
  | { readonly kind: 'none' }
  | { readonly kind: 'pre_parsed'; readonly record: unknown }
  | { readonly kind: 'unreadable' }
const NO_BODY: EntryRequestBody = Object.freeze({ kind: 'none' })
const UNREADABLE_BODY: EntryRequestBody = Object.freeze({ kind: 'unreadable' })
const HOST_EPOCH = Object.freeze({ id: 'victim-setup-idor-transcript' })
/** One legacy host-window view of `es` under positional ids (`null`: the seal refuses it, e.g. a malformed `seq`). */
function entriesView(es: readonly HostTranscriptEntry[]): EvidenceView | null {
  try {
    // Only body and order are read: a fixed target and status admit every sequenced entry to the seal.
    // The host carrier stays out of the view (unchanged C60-S6E scope): a body the step fields never recorded is none.
    const entries = es.map(({ carrierText: _carrier, ...e }, i) => ({
      ...e,
      exchangeId: `x${i}`,
      step: { ...e.step, pathAndQuery: '/', status: 0 },
    }))
    return sealLiveEvidenceView({
      kind: 'hydratable_entries',
      epoch: HOST_EPOCH,
      custody: 'legacy_host_window',
      entries,
    })
  } catch (err) {
    if (err instanceof TypeError) return null
    throw err
  }
}
const viewRef = (v: EvidenceView | null, i: number): AttestedExchangeRef | null => {
  const r = v?.ref(`x${i}`)
  return r && !('kind' in r) ? r : null
}
function entryRequestBody(e: HostTranscriptEntry): EntryRequestBody {
  const v = entriesView([{ ...e, seq: 0 }]),
    r = viewRef(v, 0),
    t = v && r ? v.rawBodyText(r, 'request') : null
  if (!v || !r || t === null) return UNREADABLE_BODY
  if (!('kind' in t)) {
    const text = v.read(t)
    if (text === '') return NO_BODY
    return { kind: 'wire', text, json: jsonText(text), repeatsKey: repeatsJsonKey(text) }
  }
  if (t.suffix !== 'pre_parsed_lossy') return NO_BODY
  // R3-05: a string record is wire text; a repeated key folds one reading away exactly as on the wire (fail closed).
  const rec = stepRequestBody({ step: e.step })
  return rec === null || repeatsJsonKey(rec)
    ? UNREADABLE_BODY
    : { kind: 'pre_parsed', record: jsonText(rec) ?? rec }
}
/** The request JSON a leaf walk may read: the wire decode or the pre-parsed record; `null` when a repeated key or a
 * JSON-shaped wire body that does not decode (R3-05: a lenient server may still read it) leaves it unproven (callers
 * fail closed). */
function entryRequestJson(e: HostTranscriptEntry): { readonly json: unknown } | null {
  const b = entryRequestBody(e)
  switch (b.kind) {
    case 'wire':
      return b.repeatsKey || (b.json === undefined && /^[\[{]/.test(b.text.trim()))
        ? null
        : { json: b.json }
    case 'pre_parsed':
      return { json: b.record }
    case 'none':
      return { json: undefined }
    case 'unreadable':
      return null
    default:
      return assertNeverBody(b)
  }
}
function assertNeverBody(b: never): never {
  throw new TypeError(`unknown entry request body ${JSON.stringify(b)}`)
}
const codecBody = (b: EntryRequestBody): unknown =>
  b.kind === 'wire' ? b.text : b.kind === 'pre_parsed' ? b.record : undefined
const toEntryReqInput = (e: HostTranscriptEntry): ProtocolRequestInput => ({
  origin: e.origin,
  method: e.step.method,
  path: e.step.pathAndQuery ?? e.step.route ?? '/',
  headers: e.step.requestHeaders ?? undefined,
  body: codecBody(entryRequestBody(e)),
})
const toEntryResInput = (e: HostTranscriptEntry): ProtocolResponseInput => ({
  status: e.step.status ?? 0,
  headers: e.step.responseHeaders ?? undefined,
  body: typeof e.step.body === 'string' ? e.step.body : undefined,
  json: e.step.json,
})
export const decodeEntryRequest = (e: HostTranscriptEntry): DecodedOperation =>
  decodeProtocolRequest(toEntryReqInput(e))
export const decodeEntryResponse = (
  e: HostTranscriptEntry,
  decodedReq?: DecodedOperation,
): DecodedResponse =>
  decodeProtocolResponse(decodedReq ?? decodeEntryRequest(e), toEntryResInput(e))
export const isStructuredEnvelopeTransport = (transport: string): boolean =>
  STRUCTURED_ENVELOPE_TRANSPORTS.has(transport)
export const isEntryReadOperation = (
  e: HostTranscriptEntry,
  decodedReq?: DecodedOperation,
): boolean => isProtocolReadOperation(decodedReq ?? decodeEntryRequest(e))
export const isProtocolSucceedingEntry = (
  e: HostTranscriptEntry,
  decodedReq?: DecodedOperation,
  decodedRes?: DecodedResponse,
): boolean => {
  if (!is2xx(e.step.status)) return false
  const dReq = decodedReq ?? decodeEntryRequest(e),
    dRes = decodedRes ?? decodeEntryResponse(e, dReq)
  return dReq.transport === 'rest' ? !isSemanticDenial(dRes) : isSemanticSuccess(dRes)
}
/** QA-7D9F4030B (n1): graph commit admission (PRG 3xx/202/5xx/no status); R3-05: a 2xx with codec substantive data (GraphQL batch) too. */
const isMutationPossiblyLanded = (e: HostTranscriptEntry): boolean => {
  const { path: pathAndQuery, body: requestJson } = toEntryReqInput(e)
  const { body: responseBody = null, json: responseJson } = toEntryResInput(e)
  const { requestHeaders = null, responseHeaders = null, method, status } = e.step
  const requestBody = typeof requestJson === 'string' ? requestJson : null
  const req = { pathAndQuery, requestHeaders, requestJson, requestBody, origin: e.origin ?? null }
  const res = { exchangeId: e.exchangeId, seq: 0, method, status, responseHeaders, responseBody }
  const [f] = FG.buildEvidenceFactGraph({ exchanges: [{ ...req, ...res, responseJson }] }).exchanges
  if (!f || f.isReadOperation || FG.mutationMayHaveCommitted(f)) return !f?.isReadOperation
  return is2xx(status) && decodeEntryResponse(e).hasSubstantiveData
}
export { protocolOperationsAgree } from '../support/protocol-operation-agree.ts'

/** True iff a structured GraphQL/tRPC/JSON-RPC response carries a target-bound typed auth/not-found error code AND null/absent target data (B3). */
export function hasTypedProtocolErrorCode(
  entry: HostTranscriptEntry,
  dReq: DecodedOperation,
  dRes: DecodedResponse,
  termEx?: HostTranscriptEntry,
): boolean {
  if (
    !STRUCTURED_ENVELOPE_TRANSPORTS.has(dReq.transport) ||
    !is2xx(entry.step.status) ||
    !(dRes.outcome === 'denied' || dRes.outcome === 'not_found') ||
    dRes.hasSubstantiveData ||
    (typeof entry.step.body === 'string' && repeatsJsonKey(entry.step.body))
  )
    return false
  const reading = readResponseJson(entry),
    parsed = reading.kind === 'parsed' ? reading.value : undefined
  if (!parsed || typeof parsed !== 'object') return false
  const want = dRes.outcome
  if (dReq.transport === 'graphql') {
    return graphqlHasTypedTargetDenial(
      toEntryReqInput(entry),
      parsed,
      err => typedErrorOutcome(dReq.transport, err) === want,
      termEx ? parsedOrUndefined(readResponseJson(termEx)) : undefined,
    )
  }
  const items = Array.isArray(parsed) ? parsed : [parsed]
  const calls =
    dReq.transport === 'trpc' ? dReq.procedures : dReq.transport === 'jsonrpc' ? dReq.calls : []
  if (items.length === 0 || (isBatchOperation(dReq) && items.length !== calls.length)) return false
  return items.every(it =>
    Boolean(
      it &&
      typeof it === 'object' &&
      !Array.isArray(it) &&
      (it as Record<string, unknown>).result == null &&
      typedErrorOutcome(dReq.transport, (it as Record<string, unknown>).error) === want,
    ),
  )
}
function stableCanonVal(v: unknown, depth = 0): string | null {
  if (depth > 8) return null
  if (v === undefined) return ''
  if (v === null || typeof v !== 'object') return JSON.stringify(v)
  if (Array.isArray(v)) {
    const ps = v.map(x => stableCanonVal(x, depth + 1))
    return ps.some(p => p === null) ? null : `[${ps.join(',')}]`
  }
  const es = Object.keys(v as Record<string, unknown>)
    .sort()
    .map(k => {
      const c = stableCanonVal((v as Record<string, unknown>)[k], depth + 1)
      return c === null ? null : `${JSON.stringify(k)}:${c}`
    })
  return es.some(e => e === null) ? null : `{${es.join(',')}}`
}
const NO_ARG_MATCH = Object.freeze({ matched: false, isSibling: false })

const lowerReqHeader = (e: HostTranscriptEntry, name: string): string => {
  let out = ''
  for (const [k, v] of Object.entries(e.step.requestHeaders ?? {})) {
    if (typeof v !== 'string' || k.trim().toLowerCase() !== name) continue
    out = out === '' || out.trim() === v.trim() ? v : `${out}, ${v}`
  }
  return out
}
const isJsonContainerText = (text: string): boolean => {
  const t = text.trim()
  return t.startsWith('{') || t.startsWith('[')
}
const hasFoldedJsonString = (raw: string, requireObject: boolean): boolean => {
  const t = raw.trim()
  if (!t || (requireObject && t === 'null')) return false
  if (repeatsJsonKey(t)) return true
  if (requireObject) {
    const parsed = jsonText(t)
    return !parsed || typeof parsed !== 'object' || Array.isArray(parsed)
  }
  return isJsonContainerText(t) && jsonText(t) === undefined
}
/** QA aa3fda0a53: a JSON / JSON5 reader recovers a member only once a `[`-led text's first inner lexeme opens a value
 * (or the text ends: truncated), so bracket-led prose (`[Draft] Q3 plan`) is an ordinary scalar. `{` always opens one
 * (JSON5 admits bare keys). Keywords compare case-insensitively: a lenient reader never narrows the fail-closed side. */
const JSON_VALUE_KEYWORDS = ['true', 'false', 'null', 'infinity', 'nan'] as const
function opensJsonDocument(text: string): boolean {
  const t = text.trim()
  if (t.startsWith('{')) return true
  if (!t.startsWith('[')) return false
  const rest = t.slice(1).trimStart().toLowerCase()
  if (rest === '' || '"\'[{]-+./'.includes(rest[0]!) || (rest[0]! >= '0' && rest[0]! <= '9'))
    return true
  return JSON_VALUE_KEYWORDS.some(k => rest.startsWith(k) || k.startsWith(rest))
}
/** QA recall-d218146650: a flat brace list of distinct bare identifiers (`{id,title}`: no `:` member, quote or nested
 * container) is no JSON / JSON5 document; a lenient reader recovers at most those identifiers. `null` otherwise. */
function braceIdentifierList(text: string): readonly string[] | null {
  const t = text.trim()
  if (!t.startsWith('{') || !t.endsWith('}')) return null
  const ids = t
    .slice(1, -1)
    .split(',')
    .map(p => p.trim())
  const isIdent = (id: string): boolean =>
    id.length > 0 &&
    [...id].every(
      (c, i) =>
        c === '_' ||
        (c >= 'a' && c <= 'z') ||
        (c >= 'A' && c <= 'Z') ||
        (i > 0 && c >= '0' && c <= '9'),
    )
  return ids.every(isIdent) && new Set(ids).size === ids.length ? ids : null
}
/** A query / form value whose JSON-in-value reading is unproven: a repeated key, or a refused JSON-opening document. */
const isFoldedJsonParam = (raw: string): boolean =>
  hasFoldedJsonString(raw, false) &&
  (repeatsJsonKey(raw.trim()) || (opensJsonDocument(raw) && braceIdentifierList(raw) === null))
function hasFoldedGqlEnvelope(raw: unknown): boolean {
  if (Array.isArray(raw)) return raw.some(hasFoldedGqlEnvelope)
  if (!raw || typeof raw !== 'object') return false
  const rec = raw as Record<string, unknown>
  if (rec.variables !== undefined && rec.variables !== null) {
    if (typeof rec.variables === 'string') {
      if (hasFoldedJsonString(rec.variables, true)) return true
    } else if (typeof rec.variables !== 'object' || Array.isArray(rec.variables)) {
      return true
    }
  }
  if (typeof rec.extensions === 'string' && hasFoldedJsonString(rec.extensions, true)) return true
  const ext = typeof rec.extensions === 'string' ? jsonText(rec.extensions) : rec.extensions
  if (ext && typeof ext === 'object' && !Array.isArray(ext)) {
    const pq = (ext as Record<string, unknown>).persistedQuery
    if (typeof pq === 'string' && hasFoldedJsonString(pq, true)) return true
  }
  return false
}
const isGqlCarrierKey = (lk: string): boolean =>
  lk === 'query' || lk === 'operationname' || lk === 'variables' || lk === 'extensions'
const isTrpcCarrierKey = (lk: string): boolean => lk === 'input' || lk === 'batch'

function hasFoldedCarrierPairs(
  pairs: ReadonlyArray<readonly [string, string]>,
  transport: string,
): boolean {
  const seen = new Set<string>()
  for (const [rawK, v] of pairs) {
    const lk = rawK.trim().toLowerCase()
    if (transport === 'graphql') {
      if (isGqlCarrierKey(lk)) {
        if (seen.has(lk)) return true
        seen.add(lk)
        if (lk === 'variables' && hasFoldedJsonString(v, true)) return true
        if (lk === 'extensions' && hasFoldedGqlEnvelope({ extensions: v })) return true
      }
    } else if (transport === 'trpc' && isTrpcCarrierKey(lk)) {
      if (seen.has(lk)) return true
      seen.add(lk)
      if (lk === 'input' && hasFoldedJsonString(v, false)) return true
    }
  }
  return false
}
/** True when any JSON, form, multipart, or query carrier feeding the codec's args folds a repeated or unreadable key. */
function protocolArgsFolded(e: HostTranscriptEntry, transport: string): boolean {
  const b = entryRequestBody(e)
  let rawBody: string | null = null
  let bodyJson: unknown
  switch (b.kind) {
    case 'unreadable':
      return true
    case 'wire':
      if (b.repeatsKey) return true
      if (transport !== 'graphql' && b.json === undefined && isJsonContainerText(b.text))
        return true
      rawBody = b.text
      bodyJson = b.json
      break
    case 'pre_parsed':
      rawBody = typeof b.record === 'string' ? b.record : null
      bodyJson = b.record
      break
    case 'none':
      break
    default:
      return assertNeverBody(b)
  }
  if (transport === 'graphql') {
    if (hasFoldedGqlEnvelope(bodyJson)) return true
    if (rawBody !== null) {
      const ct = lowerReqHeader(e, 'content-type')
      const mediaType = ct.split(';', 1)[0]!.trim().toLowerCase()
      if (mediaType === 'application/x-www-form-urlencoded') {
        const form = decodeUrlencodedPlane(rawBody, 'form')
        if (form.kind === 'unreadable' || hasFoldedCarrierPairs(form.pairs, 'graphql')) return true
      } else if (mediaType === 'multipart/form-data') {
        const env = decodeMultipartEnvelope(ct, rawBody)
        if (env?.boundarySource === 'header') {
          let opsCount = 0
          const partPairs: Array<readonly [string, string]> = []
          for (const part of env.parts) {
            if (part.name === null) continue
            if (part.name === 'operations') {
              opsCount += 1
              if (
                opsCount > 1 ||
                repeatsJsonKey(part.rawBody) ||
                hasFoldedGqlEnvelope(jsonText(part.rawBody))
              )
                return true
            }
            partPairs.push([part.name, part.rawBody])
          }
          if (hasFoldedCarrierPairs(partPairs, 'graphql')) return true
        }
      }
    }
  }
  const rawPath = entryRawPath(e),
    q = rawPath.indexOf('?')
  if (q >= 0 && (transport === 'graphql' || transport === 'trpc')) {
    const qs = rawPath.slice(q + 1).split('#', 1)[0] ?? ''
    if (qs) {
      const qr = decodeUrlencodedPlane(qs, 'form')
      if (qr.kind === 'unreadable' || hasFoldedCarrierPairs(qr.pairs, transport)) return true
    }
  }
  return false
}
/** B1+B2 fail-closed control-vs-probe argument, per-slot GraphQL query text, and persisted-hash matcher. */
export function protocolControlArgsMatch(
  c: HostTranscriptEntry,
  termEx: HostTranscriptEntry,
  cReq: DecodedOperation,
  tReq: DecodedOperation,
  allowSiblingIdTokens?: ReadonlySet<string>,
  isDynamicResourceIdSegment?: (seg: string) => boolean,
): { matched: boolean; isSibling: boolean } {
  // Codec args are a last-wins fold: a repeated or unreadable JSON/form/multipart/query key on either arm never binds.
  if (
    cReq.transport !== tReq.transport ||
    protocolArgsFolded(c, cReq.transport) ||
    protocolArgsFolded(termEx, tReq.transport)
  )
    return NO_ARG_MATCH
  if (tReq.transport === 'graphql') {
    const cSlots = inspectGraphqlRequestSlots(toEntryReqInput(c)),
      tSlots = inspectGraphqlRequestSlots(toEntryReqInput(termEx))
    if (
      !cSlots ||
      !tSlots ||
      cSlots.length !== tSlots.length ||
      cSlots.some(s => s.truncated) ||
      tSlots.some(s => s.truncated) ||
      cSlots.some((s, i) => s.canonicalSignature !== tSlots[i]!.canonicalSignature)
    )
      return NO_ARG_MATCH
  }
  const cKeys = Object.keys(cReq.args).sort(),
    tKeys = Object.keys(tReq.args).sort()
  if (cKeys.length === 0 && tKeys.length === 0) return { matched: true, isSibling: false }
  if (cKeys.length !== tKeys.length || cKeys.some((k, i) => k !== tKeys[i])) return NO_ARG_MATCH
  let diffs = 0
  for (const k of cKeys) {
    const cv = stableCanonVal(cReq.args[k]),
      tv = stableCanonVal(tReq.args[k])
    if (cv === null || tv === null) return NO_ARG_MATCH
    if (cv === tv) continue
    if (
      allowSiblingIdTokens?.size &&
      isDynamicResourceIdSegment &&
      allowSiblingIdTokens.has(
        String(tReq.args[k] ?? '')
          .trim()
          .toLowerCase(),
      ) &&
      isDynamicResourceIdSegment(String(cReq.args[k] ?? '').trim())
    ) {
      diffs += 1
      continue
    }
    return NO_ARG_MATCH
  }
  return diffs <= 1 ? { matched: true, isSibling: diffs === 1 } : NO_ARG_MATCH
}
/** The custody this proof reads; the signed runtime entry carries it (`HOST_WIRE_BINDING_KEYS`). */
type CustodyEntry = HostTranscriptEntry & Pick<HydratableEntry, 'exchangeId' | 'wireAuthCustody'>
/**
 * P0 3bea5cea61: `c` sent exactly the credentials the succeeding terminal sent, and every one of them is the persona's
 * own pre-run vault value, so `c`'s session was live and signed in and a refusal of `c` is no sign-in wall. A credential
 * outside that vault proves nothing, even an identical one: a jar cookie or a caller-supplied bearer may be a guest
 * session a later login upgraded. So no broker custody, one unvaulted atom, or a recorded credential header that no
 * atom covers fails closed.
 */
function sendsTerminalLiveCredential(c: CustodyEntry, termEx: CustodyEntry): boolean {
  const [cp, tp] = [headerPlaneOf(c), headerPlaneOf(termEx)]
  if (cp === null || tp === null || !nonCredHeadersMatch(cp, tp)) return false
  const [ca, ta] = [vaultOnlyCredentialKey(c, cp), vaultOnlyCredentialKey(termEx, tp)]
  return ca !== null && ca === ta
}
/** Persona handle and sorted credential atoms of a hop whose every credential is a pre-run vault value; else `null`. */
function vaultOnlyCredentialKey(e: CustodyEntry, plane: HeaderPlane): string | null {
  const w = e.wireAuthCustody
  if (!w || w.livenessAblatedAtomHmac !== null || w.hostPersonaBinding.kind !== 'persona')
    return null
  const { personaHandle, atomHmacs } = w.hostPersonaBinding
  const vaulted = new Set(atomHmacs)
  const atoms = w.wireCredentialAtoms
  if (atoms.length === 0 || !atoms.every(a => vaulted.has(a.valueHmac))) return null
  const covered = credentialHeaderEntries(plane).every(([n]) => {
    const name = n.trim().toLowerCase()
    return atoms.some(a =>
      name === 'cookie' ? a.carrier === 'cookie' : a.carrier === 'header' && a.name === name,
    )
  })
  if (!covered) return null
  return JSON.stringify([
    personaHandle,
    atoms.map(a => JSON.stringify([a.carrier, a.name, a.valueHmac])).sort(),
  ])
}
/** Unified fail-closed semantic-denial binding for multiplexed protocols (`next-action`, `graphql`, `trpc`, `jsonrpc`). */
export function isBoundProtocolSemanticDenial(
  c: HostTranscriptEntry | undefined,
  termEx: HostTranscriptEntry | undefined,
  opts: {
    termAuthd: boolean
    termMintedCred: boolean
    hasVerifiedTermEdge: boolean
    samePrincipal: boolean
    allowSiblingIdTokens?: ReadonlySet<string>
    isDynamicResourceIdSegment?: (seg: string) => boolean
  },
): boolean {
  if (!c || !termEx || c.cleanSession === false) return false
  const cReq = decodeEntryRequest(c),
    tReq = decodeEntryRequest(termEx)
  if (tReq.transport === 'rest' || !protocolOperationsAgree(cReq, tReq, c, termEx)) return false
  const cRes = decodeEntryResponse(c, cReq),
    tRes = decodeEntryResponse(termEx, tReq)
  if (!isProtocolSucceedingEntry(termEx, tReq, tRes)) return false
  if (
    (opts.termAuthd && opts.samePrincipal && !opts.termMintedCred && !opts.hasVerifiedTermEdge) ||
    (!opts.termAuthd &&
      !opts.hasVerifiedTermEdge &&
      !hasNextActionRequestDifferential(
        c.step.pathAndQuery ?? c.step.route,
        c.step.requestHeaders,
        termEx.step.pathAndQuery ?? termEx.step.route,
        termEx.step.requestHeaders,
      ))
  )
    return false
  if (tReq.transport === 'next-action') {
    const [cb, tb] = [entryRequestBody(c), entryRequestBody(termEx)]
    // A repeated key never binds: the two arms may differ on the reading the server took.
    const parts = (b: EntryRequestBody): readonly [unknown, string | undefined] | null =>
      b.kind === 'wire'
        ? b.repeatsKey
          ? null
          : [b.json, b.text]
        : b.kind === 'pre_parsed'
          ? [b.record, undefined]
          : b.kind === 'none'
            ? [undefined, undefined]
            : null
    const [cp, tp] = [parts(cb), parts(tb)]
    return (
      cp !== null &&
      tp !== null &&
      nextActionRequestBodiesAgree(cp[0], cp[1], tp[0], tp[1]) &&
      cRes.outcome === 'denied' &&
      (cRes.denial.basis === 'rsc_auth_denial' || cRes.denial.basis === 'auth_redirect') &&
      // c60-01c1ec334f: a Server Action login bounce or dead-session Flight reply (`;401`) is an authentication refusal
      // only: it controls an unauthenticated terminal (auth bypass), never an authenticated one's object authorization.
      // A 403 row that only says "Unauthorized" controls it only for a session proven live on the terminal.
      (cRes.denial.kind === 'forbidden' ||
        !opts.termAuthd ||
        (cRes.denial.basis === 'rsc_auth_denial' &&
          cRes.denial.refusesLiveSession &&
          sendsTerminalLiveCredential(c, termEx)))
    )
  }
  return (
    hasTypedProtocolErrorCode(c, cReq, cRes, termEx) &&
    protocolControlArgsMatch(
      c,
      termEx,
      cReq,
      tReq,
      opts.allowSiblingIdTokens,
      opts.isDynamicResourceIdSegment,
    ).matched
  )
}
/**
 * Effective HTTP status of a control: a 2xx whose re-folded envelope is a refusal ({@link typedOutcomeIsRefusal}) reads
 * as 401/403/404. QA-5A51-A: a served 2xx record beside an error member folds `error`, so it keeps its wire 2xx.
 */
export const effectiveProtocolControlStatus = (
  c: HostTranscriptEntry,
  decodedReq?: DecodedOperation,
): number | null => {
  const raw = c.step.status
  if (typeof raw !== 'number') return null
  const o = foldTranscriptEntryOutcome(c, decodedReq)
  return typedOutcomeIsRefusal(o) ? (outcomeHttpStatus(o) ?? raw) : raw
}

export interface VictimSetupActorHelpers {
  readonly canonKey: (h: string | null | undefined) => string | null
  readonly tenantOf: (e: HostTranscriptEntry) => string | null
  readonly sameAccount: (a: HostTranscriptEntry, b: HostTranscriptEntry) => boolean
  readonly sameCredIdentity: (a: HostTranscriptEntry, b: HostTranscriptEntry) => boolean
  readonly isLoginCap: (cap: string) => boolean
  readonly isAllowedAttacker: (actor: string) => boolean
  readonly isForbiddenShortcut: (actor: string) => boolean
  readonly roleOf: (e: HostTranscriptEntry) => string | null
  readonly isElevatedActor: (
    actor: string,
    role: string | null,
    roleLabel: string | null | undefined,
  ) => boolean
  readonly isSucceedingEntry: (e: HostTranscriptEntry) => boolean
  readonly isCredentialless: (e: HostTranscriptEntry) => boolean
  readonly collectEntryDigests: (
    e: HostTranscriptEntry,
    side: 'request' | 'response',
  ) => ReadonlySet<string>
  readonly sha256Hex: (v: string) => string
}
export interface VictimSetupCandidateInput {
  readonly receipt: CompositeProofReceipt
  readonly entriesById: ReadonlyMap<string, HostTranscriptEntry>
  readonly verifiedEdges: readonly VerifiedEdgeResult[]
  readonly termEx: HostTranscriptEntry | undefined
  readonly contract: string | null
  readonly isPrivEscCls: boolean
  readonly explicitOracleFamily?: string
  readonly helpers: VictimSetupActorHelpers
}
export interface VictimSetupCandidate {
  readonly setupHopId: string
  readonly setupEx: HostTranscriptEntry
  readonly victimActor: string
  readonly victimCanonKey: string
  readonly victimTenant: EH.TenantHandle
  readonly attackerActor: string
  readonly attackerCanonKey: string
  readonly attackerTenant: EH.TenantHandle
  readonly edgeIndex: number
  readonly boundDigest: string | null
  readonly boundCap: string | null
  readonly mintedIdTokens: ReadonlySet<AttestedObjectId>
  /** Veto plane: the text of EVERY setup object handle (bound or undecidable); a superset of `mintedIdTokens`. */
  readonly vetoIdTokens: ReadonlySet<string>
}
export interface VictimSetupIdorInput extends VictimSetupCandidateInput {
  readonly preChainControlExchangeIds: readonly string[]
  readonly postChainReadbackExchangeIds: readonly string[]
  readonly nonTermExSet: ReadonlySet<string>
  readonly isDynamicResourceIdSegment: (seg: string) => boolean
  readonly hasEntryBody: (e: HostTranscriptEntry) => boolean
  readonly isStubEntry: (e: HostTranscriptEntry) => boolean
  readonly isReadOnlyDirectory: (e: HostTranscriptEntry) => boolean
  readonly isMaskedRead: (json: unknown, body?: string) => boolean
  readonly originsAgree: (a: HostTranscriptEntry, b: HostTranscriptEntry) => boolean
  readonly nextActionHeadersAgree: (
    a: Record<string, string> | null | undefined,
    b: Record<string, string> | null | undefined,
  ) => boolean
  readonly isBoundNextActionDenial: (c: HostTranscriptEntry, termEx: HostTranscriptEntry) => boolean
  readonly cleanExactPath: (raw: string | null | undefined) => string
  readonly canonicalNonAuthQuery: (raw: string | null | undefined) => string
  readonly matchesNormalizedCtrlPath: (
    ctrlPath: string | null | undefined,
    refPath: string | null | undefined,
  ) => boolean
  readonly isPreCreation404: (
    c: HostTranscriptEntry,
    entityId: string | null | undefined,
    requireSighting?: boolean,
  ) => boolean
  readonly isZeroDeltaReadback: (rb: HostTranscriptEntry, termEx: HostTranscriptEntry) => boolean
  readonly hasBracketingBaselineDelta: (
    rb: HostTranscriptEntry,
    termEx: HostTranscriptEntry,
  ) => boolean
  readonly isRefusedMutationUnattributed: (
    rb: HostTranscriptEntry,
    termEx: HostTranscriptEntry,
  ) => boolean
  readonly readbackStateFingerprint: (step: StepJsonSource) => string | null
}
export interface VictimSetupIdorQualification {
  readonly qualified: boolean
  readonly veto?: boolean
  readonly rejectedBy?: string
  readonly reason: string
  readonly candidate?: VictimSetupCandidate
  readonly deniedControl?: HostTranscriptEntry
  readonly postMutationReadback?: HostTranscriptEntry
}

const isFiniteTs = (ts: unknown): ts is number =>
  typeof ts === 'number' && Number.isFinite(ts) && ts >= 0
type HTE = HostTranscriptEntry
/** The host-recorded persona, else (absent only) the step actor handle. */
const actorOf = ({ step, actorPersona = step.actor.handle ?? null }: HTE) => actorPersona
/** C78-W3F: host clock stamps not reversed (`legacyClockBefore`: both finite and non-negative, `a <= b`). */
const clockLe = (a: HTE, b: HTE) => HO.legacyClockBefore(HO.clockArmOf(a), HO.clockArmOf(b))
const clockStrictlyBefore = (a: HO.ClockArm, b: HO.ClockArm): boolean =>
  HO.legacyClockBefore(a, b) && !HO.legacyClockBefore(b, a)
/** QA-61AB3307A-N14: `a` done before `b` sent (untimed: `clockLe` unless a sealed tie puts `b` first). */
const hostPrecedes = (
  a: HTE,
  b: HTE,
  legacy: HO.LegacyHostOrder<HO.ClockArm> = () => clockLe(a, b) && !legacyStrictlyBefore(b, a),
) => HO.strictlyBeforeByHostOrder(HO.clockArmOf(a), HO.clockArmOf(b), legacy)
const mayLieInClockWindow = (x: HTE, open: HTE, close: HTE) =>
  !hostPrecedes(x, open, clockStrictlyBefore) && !hostPrecedes(close, x, clockStrictlyBefore)
const isNamedPersona = (a: string | null): a is string =>
  Boolean(a && a.trim().length > 0 && !ANON_ACTOR_RE.test(a.trim()) && !a.trim().startsWith('cap:'))
const isAnonActor = (a: string | null): boolean => !a || ANON_ACTOR_RE.test(a.trim())
const TIE_BEFORE = need({ kind: 'before', a: 'a', b: 'b' }, 'victim_setup_tie_not_host_ordered')
const TIE_ARMS = { arms: { a: 'x0', b: 'x1' }, groups: {} } as const
/** Host clock order; a millisecond tie breaks only on a sealed `Before` (unsequenced = unordered). */
const legacyStrictlyBefore = (a: HTE, b: HTE): boolean => {
  if (!clockLe(a, b)) return false
  if (!clockLe(b, a)) return true
  const v = entriesView([a, b])
  return v !== null && evaluateObligationTree(TIE_BEFORE, v, TIE_ARMS).ok
}
/** Host-span order (`a.done < b.sent`); untimed pairs break millisecond ties only on a sealed `Before`. */
const isStrictlyBefore = (a: HTE, b: HTE): boolean =>
  hostPrecedes(a, b, () => legacyStrictlyBefore(a, b))
/** Veto-side dual: `x` may have preceded or overlapped `anchor` (excluded only when `anchor` strictly precedes `x`). */
const mayPrecedeOrOverlap = (x: HTE, anchor: HTE): boolean => !isStrictlyBefore(anchor, x)

/** The request presented a credential: wire persona provenance, a capability / crypto attestation, or a credential header. */
function presentsCredential(e: HostTranscriptEntry): boolean {
  return (
    Boolean(
      e.wireCredentialProvenance?.authenticated || e.wireCredentialProvenance?.personaHandle,
    ) ||
    (e.consumedCapabilities?.length ?? 0) > 0 ||
    (e.cryptoAttestations?.length ?? 0) > 0 ||
    Object.keys(e.step.requestHeaders ?? {}).some(h => isCredReqHdr(h))
  )
}
function isUnauthenticatedEntry(e: HostTranscriptEntry): boolean {
  if (!isAnonActor(actorOf(e)) || !isAnonActor(e.step.actor.handle ?? null)) return false
  const auth = (e.step.actor.auth ?? '').trim().toLowerCase()
  return !(auth && auth !== 'none' && auth !== 'unknown') && !presentsCredential(e)
}
/** The request presented a non-empty credential for session-liveness classification (confirm-side strict). */
function presentsLiveCredential(e: HostTranscriptEntry): boolean {
  return (
    Boolean(
      e.wireCredentialProvenance?.authenticated || e.wireCredentialProvenance?.personaHandle,
    ) ||
    (e.consumedCapabilities?.length ?? 0) > 0 ||
    (e.cryptoAttestations?.length ?? 0) > 0 ||
    Object.entries(e.step.requestHeaders ?? {}).some(
      ([h, v]) => isCredReqHdr(h) && typeof v === 'string' && v.trim().length > 0,
    )
  )
}
/** Canonical wire-session signature (non-CSRF credential headers + consumed capabilities) to bind liveness to `rb`. */
function wireSessionSignature(e: HostTranscriptEntry): string | null {
  const hdrs = Object.entries(e.step.requestHeaders ?? {})
    .filter(
      ([k, v]) =>
        isCredReqHdr(k) &&
        !CSRF_REQ_HDR_RE.test(k.trim()) &&
        typeof v === 'string' &&
        v.trim().length > 0,
    )
    .map(([k, v]) => `${k.trim().toLowerCase()}=${v.trim()}`)
    .sort()
  const caps = [...(e.consumedCapabilities ?? [])].sort()
  if (hdrs.length === 0 && caps.length === 0) return null
  return `${hdrs.join('\0')}\x01${caps.join('\0')}`
}
/** C69 (M3): the session-boundary view of a recorded exchange (typed-outcome fold + credential presentation). */
const sessionExchangeOf = (
  e: HostTranscriptEntry,
  req: DecodedOperation = decodeEntryRequest(e),
): SessionBoundaryExchange => ({
  outcome: foldTranscriptEntryOutcome(e, req),
  presentedCredential: presentsLiveCredential(e),
  responseHeaders: e.step.responseHeaders,
  body: typeof e.step.body === 'string' ? e.step.body : null,
})

function checkResponseDenial(e: HostTranscriptEntry, strictRead: boolean): boolean {
  const dReq = decodeEntryRequest(e)
  if (dReq.transport !== 'rest' && !isSemanticSuccess(decodeEntryResponse(e, dReq))) return true
  // c60-2ad13e4832: every caller credits a non-denial, so an `unread` response is a denial (fail closed).
  const reading = readResponseJson(e)
  if (reading.kind === 'unread') return true
  if (reading.kind === 'parsed') return isJsonDenialBody(reading.value, strictRead, VOCAB)
  if (typeof e.step.body !== 'string' || !e.step.body.trim()) return strictRead
  // C69 (G6 / G7): a non-JSON body is a denial only on a structural session boundary (no page-text word lists).
  return (
    (strictRead && isStaticAssetResponse(e)) ||
    classifySessionBoundary(sessionExchangeOf(e, dReq)) === 'boundary'
  )
}
/** Rejects HTTP 200 error/denial envelopes, empty objects/null wrappers, static assets, and session-boundary bodies. */
export const isDenialOrLoginHtmlResponse = (e: HostTranscriptEntry): boolean =>
  checkResponseDenial(e, true)
export function hasSubstantiveReadData(e: HostTranscriptEntry): boolean {
  if (isDenialOrLoginHtmlResponse(e)) return false
  const reading = readResponseJson(e)
  if (reading.kind === 'parsed') return hasSubstantiveJsonValue(reading.value, 0, VOCAB)
  const body = typeof e.step.body === 'string' ? e.step.body.trim() : ''
  return body.length >= 16 && (/\s/.test(body) || body.length >= 24)
}

/** N4: Header-agnostic digest collector across ALL non-transport attacker request headers, including Basic auth decoding. */
function collectAllAttackerHeaderDigests(
  headers: Record<string, string> | null | undefined,
  sha256Hex: (v: string) => string,
): Set<string> {
  const out = new Set<string>()
  const add = (v: string): void => {
    const t = v.trim()
    if (t.length >= 3) out.add(sha256Hex(t).toLowerCase())
  }
  for (const [k, raw] of Object.entries(headers ?? {})) {
    if (isTransportHdr(k.trim().toLowerCase())) continue
    const t = raw.trim()
    if (!t) continue
    add(t)
    const scheme = /^(Bearer|Basic|Token|ApiKey)\s+(.+)$/i.exec(t)
    if (scheme?.[2]) {
      const payload = scheme[2].trim()
      add(payload)
      if (scheme[1]!.toLowerCase() === 'basic') {
        const decoded = decodeBase64Ascii(payload, 4)
        if (decoded) {
          add(decoded)
          const colon = decoded.indexOf(':')
          if (colon >= 0) {
            add(decoded.slice(0, colon))
            add(decoded.slice(colon + 1))
          }
        }
      }
    }
    if (t.includes('='))
      for (const p of t.split(';')) {
        const eq = p.indexOf('=')
        if (eq > 0) add(p.slice(eq + 1))
      }
  }
  return out
}

/** A repeated key may hide the grant / attacker reference under the reading the server took (fail closed: veto). */
const setupGrantsAccessOrTargetsAttacker = (
  setupEx: HostTranscriptEntry,
  attackerActor: string,
  attackerCanonKey: string,
): boolean => {
  const b = entryRequestBody(setupEx)
  if ((b.kind === 'wire' && b.repeatsKey) || b.kind === 'unreadable') return true
  return hasShareOrGrantInput({
    pathAndQuery: entryRawPath(setupEx),
    requestJson: b.kind === 'wire' ? b.json : b.kind === 'pre_parsed' ? b.record : undefined,
    requestBody: b.kind === 'wire' ? b.text : null,
    extraBlockedTokens: [attackerActor, attackerCanonKey],
  })
}

/** A request-value sink: trimmed (<= 2048-char) values, JSON-in-value decoded; `exhausted` when absence is unproven.
 * `foldedParam`: `exhaust` when the sink must prove a value UNSENT (prober / veto planes); `raw` when it only lists
 * what the setup principal WROTE (authorship: unread members mean fewer authored values, never an unobserved reading
 * that widens fresh-leaf admission to server prose). */
function requestValueSink(
  skipKey: (k: string) => boolean,
  foldedParam: 'exhaust' | 'raw',
  includeNumbers = true,
) {
  // `scalars` (confirm side: a value the wire carries verbatim) ⊆ `values` (veto side: every reading, incl. brace-list
  // identifiers a lenient reader recovers), so a field-list member never binds an id yet always vetoes one.
  const values = new Set<string>(),
    scalars = new Set<string>()
  let walk: BoundedJsonWalk['kind'] = 'complete'
  const add = (raw: string): void => {
    const t = raw.trim()
    if (t.length > 0 && t.length <= 2048) {
      values.add(t)
      scalars.add(t)
    }
  }
  const walkVal = (node: unknown): void => {
    const kind = walkJson(
      node,
      v => {
        if (typeof v === 'string' || (includeNumbers && typeof v === 'number')) add(String(v))
      },
      { skipKey },
    )
    if (kind === 'budget_exhausted') walk = kind
  }
  // pmr-a3ca59f3b06e: a JSON-container value the sealed codec refuses (repeated key, malformed) may still be read by a
  // lenient server, so its members are unproven: the walk is exhausted, never a complete walk of the raw text alone.
  // QA aa3fda0a53: bracket-led prose no JSON reader opens (`[Draft] Q3 plan`) stays one ordinary scalar value.
  const addParams = (params: URLSearchParams): void => {
    for (const [k, v] of params.entries())
      if (!skipKey(k.trim()) && v.trim()) {
        add(v)
        if (foldedParam === 'exhaust') for (const id of braceIdentifierList(v) ?? []) values.add(id)
        if (foldedParam === 'exhaust' && isFoldedJsonParam(v)) walk = 'budget_exhausted'
        else walkVal(jsonText(v))
      }
  }
  return {
    values,
    scalars,
    add,
    walkVal,
    addParams,
    exhaust: (): void => {
      walk = 'budget_exhausted'
    },
    walk: (): BoundedJsonWalk['kind'] => walk,
  }
}
type RequestValueSink = ReturnType<typeof requestValueSink>

/**
 * C60-S6E (promoted :776): the body is read wire-first (`entryRequestBody`); a pre-parsed record never stands in for the
 * raw wire text beside it. A repeated key, a JSON body that does not decode or a non-form body the walk cannot read leaves
 * the walk unproven (callers fail closed via `onExhausted`). `false`: no request body was recorded.
 */
function collectRequestBodyValues(entry: HostTranscriptEntry, sink: RequestValueSink): boolean {
  const b = entryRequestBody(entry)
  if (b.kind === 'none') return false
  if (b.kind === 'pre_parsed') sink.walkVal(b.record)
  else if ((b.kind === 'wire' && b.repeatsKey) || b.kind === 'unreadable') sink.exhaust()
  else if (!b.text.trim()) return true
  else if (b.json !== undefined) sink.walkVal(b.json)
  else if (isFormBody(entry)) sink.addParams(new URLSearchParams(b.text))
  else sink.exhaust()
  return true
}

/** Collect raw non-credential target strings from URL path, non-credential query params, and optional non-credential body. */
function collectNonCredRequestValues(
  entry: HostTranscriptEntry,
  includeBody: boolean,
): { values: Set<string>; scalars: Set<string>; walk: BoundedJsonWalk['kind'] } {
  const sink = requestValueSink(k => CREDENTIAL_KEY_RE.test(k), 'exhaust')
  const pq = entryRawPath(entry)
  if (pq) {
    const noHash = pq.split('#', 1)[0] ?? '',
      q = noHash.indexOf('?')
    for (const seg of (q >= 0 ? noHash.slice(0, q) : noHash).split('/').filter(Boolean)) {
      sink.add(seg)
      try {
        const dec = decodeURIComponent(seg)
        if (dec !== seg) sink.add(dec)
      } catch (err) {
        if (!(err instanceof URIError)) throw err
      }
    }
    if (q >= 0) sink.addParams(new URLSearchParams(noHash.slice(q + 1)))
  }
  if (includeBody) collectRequestBodyValues(entry, sink)
  return { values: sink.values, scalars: sink.scalars, walk: sink.walk() }
}

/** C69 (G3): what the setup principal WROTE — its string body leaves (credential / tenancy-scope keys skipped), wire-first. */
function setupAuthorship(setupEx: HostTranscriptEntry): SetupAuthorship {
  const sink = requestValueSink(
    k => CREDENTIAL_KEY_RE.test(k) || SCOPE_OR_META_ID_KEY_RE.test(k),
    'raw',
    false,
  )
  if (!collectRequestBodyValues(setupEx, sink))
    return { kind: 'unobserved', suffix: 'request_absent' }
  // A pre-parsed string record is opaque wire text (no declared form / JSON decode): its authored values are unknown.
  const b = entryRequestBody(setupEx)
  return sink.walk() === 'budget_exhausted' ||
    (b.kind === 'pre_parsed' && typeof b.record === 'string')
    ? { kind: 'unobserved', suffix: 'walk_ceiling' }
    : { kind: 'observed', leaves: sink.values }
}
const isFormBody = (e: HostTranscriptEntry): boolean =>
  Object.entries(e.step.requestHeaders ?? {}).some(
    ([k, v]) =>
      k.trim().toLowerCase() === 'content-type' &&
      /^application\/x-www-form-urlencoded\b/i.test(v.trim()),
  )

/** Veto-plane text of an object handle: undecidable arms never bind confirm-side, but they always veto. */
function objectVetoText(h: EH.ObjectHandle): string | null {
  switch (h.kind) {
    case 'victim_private':
      return h.id
    case 'worker_claim':
      return h.claim
    case 'public_literal':
      return h.literal
    case 'absent':
      return null
    default: {
      const unhandled: never = h
      return unhandled
    }
  }
}

const isAsciiIdentChar = (code: number): boolean =>
  (code >= 48 && code <= 57) || (code >= 97 && code <= 122) || code === 95

/** True when `haystackLower` carries `tokenLower` at non-identifier boundaries (ASCII alphanumeric / `_`). */
function hasBoundedToken(haystackLower: string, tokenLower: string): boolean {
  if (!tokenLower || haystackLower.length < tokenLower.length) return false
  let from = 0
  while (from <= haystackLower.length - tokenLower.length) {
    const idx = haystackLower.indexOf(tokenLower, from)
    if (idx < 0) return false
    const beforeOk = idx === 0 || !isAsciiIdentChar(haystackLower.charCodeAt(idx - 1))
    const afterIdx = idx + tokenLower.length
    const afterOk =
      afterIdx === haystackLower.length || !isAsciiIdentChar(haystackLower.charCodeAt(afterIdx))
    if (beforeOk && afterOk) return true
    from = idx + 1
  }
  return false
}

/** Extract trimmed header leaf values (full value, semicolon `k=v` values, URL path segments and non-cred query values). */
function collectHeaderLeafValues(
  headers: Record<string, string> | null | undefined,
  onValue: (raw: string) => void,
  skipHeader?: (lowerName: string) => boolean,
): void {
  const emit = (raw: string): void => {
    const t = raw.trim()
    if (t.length > 0 && t.length <= 2048) onValue(t)
  }
  for (const [hk, raw] of Object.entries(headers ?? {})) {
    if (typeof raw !== 'string') continue
    const lk = hk.trim().toLowerCase()
    if (skipHeader?.(lk)) continue
    const t = raw.trim()
    if (!t) continue
    emit(t)
    if (t.includes('=')) {
      for (const part of t.split(';')) {
        const eq = part.indexOf('=')
        if (eq > 0) emit(part.slice(eq + 1))
      }
    }
    const low = t.toLowerCase()
    const isUrlLike =
      lk === 'location' ||
      lk === 'content-location' ||
      t.startsWith('/') ||
      low.startsWith('http://') ||
      low.startsWith('https://')
    if (!isUrlLike) continue
    const schemeIdx = t.indexOf('://')
    const afterScheme = schemeIdx >= 0 ? t.slice(schemeIdx + 3) : t
    const pathStart =
      schemeIdx >= 0
        ? (() => {
            const s = afterScheme.indexOf('/'),
              q = afterScheme.indexOf('?')
            return s >= 0 && (q < 0 || s < q) ? s : q
          })()
        : 0
    const stripped = pathStart >= 0 ? afterScheme.slice(pathStart) : ''
    const noHash = stripped.split('#', 1)[0] ?? ''
    const q = noHash.indexOf('?')
    const pathPart = q >= 0 ? noHash.slice(0, q) : noHash
    for (const seg of pathPart.split('/').filter(Boolean)) {
      emit(seg)
      try {
        const dec = decodeURIComponent(seg)
        if (dec !== seg) emit(dec)
      } catch (err) {
        if (!(err instanceof URIError)) throw err
      }
    }
    if (q >= 0) {
      const qs = noHash.slice(q + 1)
      const qr = decodeUrlencodedPlane(qs, 'form') // veto side: superset reading
      for (const [pk, pv] of qr.kind === 'pairs' ? qr.pairs : qr.segmentPairs) {
        if (!VOCAB.credentialKey(pk.trim())) emit(pv)
      }
      if (qr.kind === 'unreadable') {
        for (const seg of qs.split('&')) {
          const eq = seg.indexOf('=')
          if (eq > 0 && !VOCAB.credentialKey(seg.slice(0, eq).trim())) emit(seg.slice(eq + 1))
        }
      }
    }
  }
}

/** `onExhausted` is the fail-closed answer when the request walk hit its budget without a match (absence unproven).
 * Worker-claimed `e.entityId` may veto (`onExhausted === 'match'`), never bind confirm-side (`onExhausted === 'no_match'`). */
function entryContainsTokenInNonCredTarget(
  e: HostTranscriptEntry,
  tokens: ReadonlySet<string>,
  includeBody: boolean,
  onExhausted: 'match' | 'no_match',
): boolean {
  if (tokens.size === 0) return false
  if (onExhausted === 'match' && e.entityId?.trim() && tokens.has(e.entityId.trim().toLowerCase()))
    return true
  const { values, scalars, walk } = collectNonCredRequestValues(e, includeBody)
  for (const val of onExhausted === 'match' ? values : scalars)
    if (tokens.has(val.toLowerCase())) return true
  if (onExhausted === 'match') {
    let headerHit = false
    collectHeaderLeafValues(
      e.step.requestHeaders,
      raw => {
        if (tokens.has(raw.toLowerCase())) headerHit = true
      },
      lk => isCredReqHdr(lk) || isTransportHdr(lk),
    )
    if (headerHit) return true
    for (const val of values) {
      const low = val.toLowerCase()
      for (const tok of tokens) {
        if (tok.length >= 4 && low.length > tok.length && hasBoundedToken(low, tok)) return true
      }
    }
  }
  return walk === 'budget_exhausted' && onExhausted === 'match'
}

function matchesIdQuerySlotControl(
  cRaw: string,
  tRaw: string,
  mintedIdTokens: ReadonlySet<string>,
  isDynamicResourceIdSegment: (seg: string) => boolean,
): boolean {
  const cQ = cRaw.indexOf('?'),
    tQ = tRaw.indexOf('?')
  if (cQ < 0 || tQ < 0) return false
  const cP = [...new URLSearchParams(cRaw.slice(cQ + 1).split('#', 1)[0] ?? '').entries()].sort(
    ([a], [b]) => a.localeCompare(b),
  )
  const tP = [...new URLSearchParams(tRaw.slice(tQ + 1).split('#', 1)[0] ?? '').entries()].sort(
    ([a], [b]) => a.localeCompare(b),
  )
  if (cP.length === 0 || cP.length !== tP.length) return false
  let diffs = 0
  for (let i = 0; i < cP.length; i += 1) {
    const [ck, cv] = cP[i]!,
      [tk, tv] = tP[i]!
    if (ck.toLowerCase() !== tk.toLowerCase()) return false
    if (cv.trim() === tv.trim()) continue
    if (mintedIdTokens.has(tv.trim().toLowerCase()) && isDynamicResourceIdSegment(cv.trim())) {
      diffs += 1
      continue
    }
    return false
  }
  return diffs === 1
}
/**
 * Item 1 + N1b + B3 + BH93 + C69 (G3 / M4): the decoded GET response serves >= 1 victim-unique setup value by
 * PROVENANCE (`support/value-provenance.ts`): a value the setup principal wrote (`setupAuthoredValues`) or a fresh
 * server-minted setup leaf (`freshLeaves`, E1–E5) that the prober never sent (any prober request up to the terminal)
 * nor saw (prior prober 2xx reads, the bound minted ids). A generic server-returned word the victim never sent is not.
 */
function readResponseProvesVictimResource(
  termEx: HostTranscriptEntry,
  setupEx: HostTranscriptEntry,
  vetoIdTokens: ReadonlySet<string>,
  termExact: string,
  isDynamicResourceIdSegment: (seg: string) => boolean,
  allEntries: readonly HostTranscriptEntry[],
  sameAccount: (a: HostTranscriptEntry, b: HostTranscriptEntry) => boolean,
): boolean {
  // BH93: everything a prior same-account 2xx read served counts as seen (substring): every decoded leaf, unpruned,
  // plus the raw body (JSON.parse folds repeated keys). A truncated prior walk never proves a victim value unseen.
  const priorText: string[] = []
  const termReqValues = collectNonCredRequestValues(termEx, true)
  if (termReqValues.walk === 'budget_exhausted') return false
  const proberSent = new Set<string>([...termReqValues.values].map(v => v.toLowerCase()))
  for (const other of allEntries) {
    if (other.exchangeId === termEx.exchangeId || other.exchangeId === setupEx.exchangeId) continue
    if (!mayPrecedeOrOverlap(other, termEx) || !sameAccount(other, termEx)) continue
    const sent = collectNonCredRequestValues(other, true)
    if (sent.walk === 'budget_exhausted') return false
    for (const v of sent.values) proberSent.add(v.toLowerCase())
    if (!is2xx(other.step.status)) continue
    if (typeof other.step.body === 'string') priorText.push(other.step.body.toLowerCase())
    if (
      walkReading(readResponseJson(other), v => priorText.push(String(v).toLowerCase())) ===
      'budget_exhausted'
    )
      return false
  }
  const dropSubs = new Set<string>([...vetoIdTokens].filter(s => s.length >= 4))
  if (termExact.length >= 4) dropSubs.add(termExact.toLowerCase())
  for (const v of proberSent) if (v.length >= 4 && isDynamicResourceIdSegment(v)) dropSubs.add(v)
  const setupResponseLeaves = new Set<string>(),
    setupReading = readResponseJson(setupEx)
  if (setupReading.kind === 'unread') return false // c60-2ad13e4832: an unread setup proves no provenance
  collectProvenanceLeaves(parsedOrUndefined(setupReading), setupResponseLeaves, VOCAB)
  const provenance = {
    authorship: setupAuthorship(setupEx),
    setupResponseLeaves,
    proberObserved: (v: string): boolean =>
      proberSent.has(v) ||
      priorText.some(t => t.includes(v)) ||
      [...dropSubs].some(sub => v.includes(sub)),
  }
  const uniqueVictim = new Set([...setupAuthoredValues(provenance), ...freshLeaves(provenance)])
  // BH93: only a fully decoded, fully walked body proves served victim data; anything else is missing evidence.
  const termParsed = parsedOrUndefined(readResponseJson(termEx))
  if (uniqueVictim.size === 0 || termParsed === undefined) return false
  const termData = new Set<string>()
  if (collectProvenanceLeaves(termParsed, termData, VOCAB) === 'budget_exhausted') return false
  return [...termData].some(v => uniqueVictim.has(v.toLowerCase()))
}

/** Item 5(a): True when >=1 attacker-written non-meta value appears in `rb` and was absent from `setupEx` & prior reads. */
function readbackReflectsNewAttackerWrite(
  rb: HostTranscriptEntry,
  termEx: HostTranscriptEntry,
  setupEx: HostTranscriptEntry,
  allEntries: readonly HostTranscriptEntry[],
  originsAgree: (a: HostTranscriptEntry, b: HostTranscriptEntry) => boolean,
  cleanExactPath: (raw: string | null | undefined) => string,
): boolean {
  const reqKv = new Set<string>(),
    reqStr = new Set<string>()
  // C60-S6E: written values come from the wire body first (a repeated key proves nothing).
  const [termJson, setupJson] = [entryRequestJson(termEx), entryRequestJson(setupEx)]
  if (!termJson || !setupJson) return false
  collectWrittenMutationValues(termJson.json, reqKv, reqStr, VOCAB)
  if (reqKv.size === 0 && reqStr.size === 0) return false
  const preKv = new Set<string>(),
    preStr = new Set<string>()
  // Previously-seen values: a truncated walk cannot prove a written value new (fail closed).
  const setupSeen = readResponseJson(setupEx)
  const preWalks = [
    collectWrittenMutationValues(setupJson.json, preKv, preStr, VOCAB),
    setupSeen.kind === 'unread'
      ? 'budget_exhausted'
      : collectWrittenMutationValues(parsedOrUndefined(setupSeen), preKv, preStr, VOCAB),
  ]
  if (preWalks.includes('budget_exhausted')) return false
  const rbReq = decodeEntryRequest(rb),
    rbPath = cleanExactPath(entryRawPath(rb))
  for (const other of allEntries) {
    if (
      other.exchangeId === rb.exchangeId ||
      other.exchangeId === termEx.exchangeId ||
      other.exchangeId === setupEx.exchangeId
    )
      continue
    const oReq = decodeEntryRequest(other)
    if (
      !isProtocolSucceedingEntry(other, oReq) ||
      !isProtocolReadOperation(oReq) ||
      !mayPrecedeOrOverlap(other, termEx)
    )
      continue
    if (
      originsAgree(other, rb) &&
      protocolOperationsAgree(oReq, rbReq, other, rb) &&
      cleanExactPath(entryRawPath(other)) === rbPath
    ) {
      const seen = readResponseJson(other)
      if (
        seen.kind === 'unread' ||
        collectWrittenMutationValues(parsedOrUndefined(seen), preKv, preStr, VOCAB) ===
          'budget_exhausted'
      )
        return false
    }
  }
  const rbReading = readResponseJson(rb),
    rbParsed = parsedOrUndefined(rbReading)
  if (rbReading.kind === 'unread') return false // c60-2ad13e4832: an unread readback reflects no write
  if (rbParsed !== undefined) {
    const rbKv = new Set<string>(),
      rbStr = new Set<string>()
    collectWrittenMutationValues(rbParsed, rbKv, rbStr, VOCAB)
    return (
      [...reqKv].some(kv => !preKv.has(kv) && rbKv.has(kv)) ||
      [...reqStr].some(s => !preStr.has(s) && rbStr.has(s))
    )
  }
  const rbBody = typeof rb.step.body === 'string' ? rb.step.body.toLowerCase() : ''
  return Boolean(rbBody) && [...reqStr].some(s => !preStr.has(s) && rbBody.includes(s))
}
const isJsonContainerBody = (e: HostTranscriptEntry): boolean => {
  const p = parsedOrUndefined(readResponseJson(e))
  return p !== null && typeof p === 'object'
}
const exactRequestTarget = (e: HostTranscriptEntry): string =>
  e.step.pathAndQuery?.split('#', 1)[0] ?? ''
const hasHeaderNameCollision = (e: HostTranscriptEntry): boolean => {
  const names = Object.keys(e.step.requestHeaders ?? {}).map(k => k.trim().toLowerCase())
  return new Set(names).size !== names.length
}
/** The entry's recorded header plane (`null` = unrecorded: c60-8c7ee98750, never an observed empty plane). */
const headerPlaneOf = (e: HostTranscriptEntry): HeaderPlane | null =>
  e.step.requestHeaders === null || e.step.requestHeaders === undefined
    ? null
    : {
        requestHeaders: e.step.requestHeaders,
        attestedAuthHeaders: e.wireCredentialProvenance?.vaultHeaderNames ?? [],
      }

/**
 * c60-8c7ee98750: a bracketing baseline `pre` is `rb`'s own same-principal read on its recorded wire: every
 * non-credential header and the identical credential plane, every cookie and credential header by value (a swapped
 * `current_org` cookie or `X-Org-Id` beside one session never binds). The receipt transcript records no broker egress
 * identity, so the recorded credential plane is the whole reader binding here.
 */
const sameReaderPlane = (prePlane: HeaderPlane, rbPlane: HeaderPlane): boolean =>
  nonCredHeadersMatch(prePlane, rbPlane) && credentialPlaneMatch(prePlane, rbPlane, 'identical')

/**
 * R3-05 (FIX-QA-08B119959): a bracketing baseline delta proves persisted mutation only when BOTH `rb` and its post-setup,
 * pre-probe same-target baseline are structured JSON objects/arrays (never non-JSON HTML/text or JSON primitives) and
 * neither is a denial envelope or session boundary.
 */
function hasJsonBracketingBaseline(
  rb: HostTranscriptEntry,
  rbReq: DecodedOperation,
  rbFp: string | null,
  setupEx: HostTranscriptEntry,
  termEx: HostTranscriptEntry,
  allEntries: readonly HostTranscriptEntry[],
  originsAgree: (a: HostTranscriptEntry, b: HostTranscriptEntry) => boolean,
  readbackStateFingerprint: (step: StepJsonSource) => string | null,
): boolean {
  if (
    !rbFp ||
    !isJsonContainerBody(rb) ||
    classifySessionBoundary(sessionExchangeOf(rb, rbReq)) === 'boundary'
  )
    return false
  const rbTarget = exactRequestTarget(rb),
    rbBody = stepRequestBody(rb)
  const rbPlane = headerPlaneOf(rb)
  if (!rbTarget || rbBody === null || rbPlane === null || hasHeaderNameCollision(rb)) return false
  const rbMeth = rb.step.method.toUpperCase(),
    rbActor = (actorOf(rb) ?? '').trim().toLowerCase(),
    termArm = HO.clockArmOf(termEx)
  return allEntries.some(pre => {
    if (
      pre.exchangeId === rb.exchangeId ||
      pre.exchangeId === termEx.exchangeId ||
      pre.exchangeId === setupEx.exchangeId ||
      !is2xx(pre.step.status) ||
      !hostPrecedes(setupEx, pre)
    )
      return false
    const preArm = HO.clockArmOf(pre),
      prePlane = headerPlaneOf(pre),
      preReq = decodeEntryRequest(pre),
      preFp = readbackStateFingerprint(pre.step)
    return (
      HO.strictlyBeforeByHostOrder(preArm, termArm, clockStrictlyBefore) &&
      originsAgree(pre, rb) &&
      (actorOf(pre) ?? '').trim().toLowerCase() === rbActor &&
      pre.step.method.toUpperCase() === rbMeth &&
      exactRequestTarget(pre) === rbTarget &&
      stepRequestBody(pre) === rbBody &&
      !hasHeaderNameCollision(pre) &&
      prePlane !== null &&
      sameReaderPlane(prePlane, rbPlane) &&
      isProtocolReadOperation(preReq) &&
      isProtocolSucceedingEntry(pre, preReq) &&
      protocolOperationsAgree(preReq, rbReq, pre, rb) &&
      preReq.opId === rbReq.opId &&
      isJsonContainerBody(pre) &&
      !checkResponseDenial(pre, false) &&
      classifySessionBoundary(sessionExchangeOf(pre, preReq)) !== 'boundary' &&
      Boolean(preFp && preFp !== rbFp)
    )
  })
}
/** N5 / N6 + B4: ANY other landed mutation on the same path or minted ID that `mayLieInClockWindow` [start, end]. */
function hasInterveningMutation(
  allEntries: readonly HostTranscriptEntry[],
  excludedIds: ReadonlySet<string>,
  windowStart: HTE,
  windowEnd: HTE,
  termEx: HostTranscriptEntry,
  termExact: string,
  rbExact: string,
  vetoIdTokens: ReadonlySet<string>,
  originsAgree: (a: HostTranscriptEntry, b: HostTranscriptEntry) => boolean,
  cleanExactPath: (raw: string | null | undefined) => string,
): boolean {
  return allEntries.some(other => {
    if (excludedIds.has(other.exchangeId)) return false
    if (!mayLieInClockWindow(other, windowStart, windowEnd)) return false
    if (!originsAgree(other, termEx)) return false
    const oExact = cleanExactPath(entryRawPath(other))
    return (
      (Boolean(oExact && (oExact === termExact || (rbExact && oExact === rbExact))) ||
        entryContainsTokenInNonCredTarget(other, vetoIdTokens, true, 'match')) &&
      isMutationPossiblyLanded(other)
    )
  })
}

/**
 * C69 (G4): a victim DELETE 404 / 410 readback proves deletion only on a LIVE victim session — an expired session 404s
 * too. A boundary-shaped readback never qualifies. Once the victim's timeline shows a session-boundary signal or any
 * victim exchange after the readback, some later same-origin, same-credential, non-credential-route victim exchange must
 * classify `authenticated` (with no denial envelope and no intervening post-readback boundary).
 */
function victimSessionLiveAfter(
  rb: HostTranscriptEntry,
  victimCanonKey: string,
  allEntries: readonly HostTranscriptEntry[],
  canonKey: (actor: string | null) => string | null,
  sameAccount: (a: HostTranscriptEntry, b: HostTranscriptEntry) => boolean,
  originsAgree: (a: HostTranscriptEntry, b: HostTranscriptEntry) => boolean,
): boolean {
  const boundary = (e: HostTranscriptEntry): boolean =>
    classifySessionBoundary(sessionExchangeOf(e)) === 'boundary'
  if (boundary(rb)) return false
  const victim = allEntries.filter(
    e => canonKey(actorOf(e)) === victimCanonKey || sameAccount(e, rb),
  )
  const notBeforeRb = victim.filter(
    e => e.exchangeId !== rb.exchangeId && mayPrecedeOrOverlap(rb, e),
  )
  if (notBeforeRb.length === 0 && !victim.some(boundary)) return true
  const rbSig = wireSessionSignature(rb)
  const afterBoundaries = notBeforeRb.filter(e => originsAgree(e, rb) && boundary(e))
  const after = notBeforeRb.filter(e => isStrictlyBefore(rb, e))
  return after.some(
    e =>
      originsAgree(e, rb) &&
      wireSessionSignature(e) === rbSig &&
      !LOGIN_OR_CRED_PATH_RE.test(
        (e.step.route ?? e.step.pathAndQuery ?? '').split(/[?#]/, 1)[0] ?? '',
      ) &&
      !checkResponseDenial(e, false) &&
      classifySessionBoundary(sessionExchangeOf(e)) === 'authenticated' &&
      !afterBoundaries.some(b => !isStrictlyBefore(e, b)),
  )
}

function isCleanNonElevatedPersona(
  actor: string | null,
  role: string | null,
  roleLabel: string | null | undefined,
  wireHandle: string | null | undefined,
  helpers: VictimSetupActorHelpers,
): actor is string {
  if (
    !isNamedPersona(actor) ||
    helpers.isForbiddenShortcut(actor) ||
    helpers.isElevatedActor(actor, role, roleLabel)
  )
    return false
  return !(
    wireHandle &&
    isNamedPersona(wireHandle) &&
    (helpers.isForbiddenShortcut(wireHandle) ||
      helpers.isElevatedActor(wireHandle, role, roleLabel))
  )
}

/** Stage-1 structural qualification (shared by `verifyAttackerProvenance` and `verifyTerminalImpactGate`). Fail-closed. */
export function findVictimSetupCandidate(
  input: VictimSetupCandidateInput,
): VictimSetupCandidate | null {
  const {
    receipt,
    entriesById,
    verifiedEdges,
    termEx,
    contract,
    isPrivEscCls,
    explicitOracleFamily,
    helpers,
  } = input
  if (!((contract === 'access_control' && !isPrivEscCls) || contract === 'v8_dual_tenant'))
    return null
  if (
    (explicitOracleFamily && explicitOracleFamily !== 'dual_tenant_abac') ||
    receipt.hops.length < 2 ||
    !termEx
  )
    return null

  const termHopId = receipt.terminalImpact.terminalHopId,
    termHop = receipt.hops.find(h => h.hopId === termHopId)
  if (!termHop || !termHop.exchangeIds.includes(termEx.exchangeId)) return null
  if (
    termEx.step.arm !== 'probe' ||
    !helpers.isSucceedingEntry(termEx) ||
    termEx.cleanSession === false ||
    !isFiniteTs(termEx.timestampMs)
  )
    return null

  const attackerActor = actorOf(termEx),
    attackerWire = termEx.wireCredentialProvenance?.personaHandle ?? null
  if (
    !isCleanNonElevatedPersona(
      attackerActor,
      helpers.roleOf(termEx),
      termEx.actorRoleLabel,
      attackerWire,
      helpers,
    ) ||
    !helpers.isAllowedAttacker(attackerActor)
  )
    return null
  const attackerCanonKey = helpers.canonKey(attackerActor)
  if (!attackerCanonKey) return null
  const attackerTenant = EH.hostTenantHandle(helpers.tenantOf(termEx))
  const hopsById = new Map(receipt.hops.map(h => [h.hopId, h])),
    allEntries = [...entriesById.values()]
  const termReqValues = collectNonCredRequestValues(termEx, true)
  // Unseen request values could hide reflection / minted-id echoes: never qualify on a truncated walk.
  if (termReqValues.walk === 'budget_exhausted') return null
  const termNonCredDigests = new Set(
    [...termReqValues.scalars].map(v => helpers.sha256Hex(v).toLowerCase()),
  )
  const termAllHeaderDigests = collectAllAttackerHeaderDigests(
    termEx.step.requestHeaders,
    helpers.sha256Hex,
  )

  for (const ve of verifiedEdges) {
    if (
      !ve.verified ||
      ve.kind !== 'value_binding' ||
      ve.toHopId !== termHopId ||
      ve.fromHopId === termHopId
    )
      continue
    const setupHop = hopsById.get(ve.fromHopId)
    if (!setupHop) continue
    const ev = ve.evidence as
      | {
          valueDigest?: string
          digestPair?: { from?: string; to?: string }
          capabilityHandle?: string
          handlePair?: { from?: string; to?: string }
        }
      | undefined
    const boundDigest = typeof ev?.valueDigest === 'string' ? ev.valueDigest.toLowerCase() : null
    const boundCap = typeof ev?.capabilityHandle === 'string' ? ev.capabilityHandle : null
    const fromId = ev?.digestPair?.from ?? ev?.handlePair?.from,
      toId = ev?.digestPair?.to ?? ev?.handlePair?.to
    if (
      !fromId ||
      toId !== termEx.exchangeId ||
      (!boundDigest && !boundCap) ||
      !setupHop.exchangeIds.includes(fromId)
    )
      continue

    const setupEx = entriesById.get(fromId)
    if (!setupEx || setupEx.exchangeId === termEx.exchangeId || setupEx.step.arm !== 'setup')
      continue
    const setupMethod = setupEx.step.method.toUpperCase(),
      setupReq = decodeEntryRequest(setupEx)
    if (
      !CREATE_METHOD_RE.test(setupMethod) ||
      isProtocolReadOperation(setupReq) ||
      !isProtocolSucceedingEntry(setupEx, setupReq) ||
      !helpers.isSucceedingEntry(setupEx) ||
      setupEx.cleanSession === false ||
      !hostPrecedes(setupEx, termEx)
    )
      continue
    if (
      LOGIN_OR_CRED_PATH_RE.test(
        (setupEx.step.route ?? setupEx.step.pathAndQuery ?? '').split(/[?#]/, 1)[0] ?? '',
      ) ||
      checkResponseDenial(setupEx, false)
    )
      continue

    const victimActor = actorOf(setupEx),
      victimWire = setupEx.wireCredentialProvenance?.personaHandle ?? null
    if (
      !isCleanNonElevatedPersona(
        victimActor,
        helpers.roleOf(setupEx),
        setupEx.actorRoleLabel,
        victimWire,
        helpers,
      )
    )
      continue
    const victimCanonKey = helpers.canonKey(victimActor)
    if (
      !victimCanonKey ||
      victimCanonKey === attackerCanonKey ||
      (victimWire && helpers.canonKey(victimWire) === attackerCanonKey) ||
      (attackerWire && helpers.canonKey(attackerWire) === victimCanonKey)
    )
      continue

    const setupNonControls = setupHop.exchangeIds
      .map(id => entriesById.get(id))
      .filter((e): e is HostTranscriptEntry => Boolean(e && e.step.arm !== 'control'))
    if (setupNonControls.length !== 1 || setupNonControls[0]!.exchangeId !== setupEx.exchangeId)
      continue
    if (setupGrantsAccessOrTargetsAttacker(setupEx, attackerActor, attackerCanonKey)) continue

    // C79-W1-K4: the setup's wire plane only; its `entityId` is a worker claim and never a minted id leaf.
    const {
      tokens: setupIdTokens,
      digestToScopeOnly,
      credentialDigests,
      allValueDigests,
      walk: setupWalk,
    } = collectSetupResponseIdLeaves({ step: setupEx.step }, helpers.sha256Hex, VOCAB)
    if (setupWalk === 'budget_exhausted') continue
    if ([...allValueDigests].some(d => termAllHeaderDigests.has(d))) continue
    if (boundDigest) {
      if (
        credentialDigests.has(boundDigest) ||
        termAllHeaderDigests.has(boundDigest) ||
        !termNonCredDigests.has(boundDigest) ||
        digestToScopeOnly.get(boundDigest) === true
      )
        continue
    }
    if (boundCap) {
      if (
        helpers.isLoginCap(boundCap) ||
        CREDENTIAL_CAP_RE.test(boundCap) ||
        !(setupEx.emittedCapabilities?.includes(boundCap) ?? false)
      )
        continue
      if (
        allEntries.some(
          o =>
            o.exchangeId !== setupEx.exchangeId &&
            o.exchangeId !== termEx.exchangeId &&
            mayPrecedeOrOverlap(o, setupEx) &&
            (o.emittedCapabilities?.includes(boundCap) ?? false),
        )
      )
        continue
      if (
        setupIdTokens.size === 0 ||
        !entryContainsTokenInNonCredTarget(termEx, setupIdTokens, true, 'no_match')
      )
        continue
    }

    // C79-W1-K4: only fresh wire-minted setup ids the terminal binds on the wire are victim-private; pre-existing,
    // actor-handle, or POST-request-echoed literals are `public_literal`, and setup / terminal `entityId` are
    // `worker_claim` (all undecidable: they never join the bound set nor select among the wire markers).
    const setupReqValues =
      setupMethod === 'POST' ? collectNonCredRequestValues(setupEx, true) : null
    const setupReqLower = new Set(
      setupReqValues ? [...setupReqValues.values].map(v => v.toLowerCase()) : [],
    )
    const setupReqDigests =
      setupMethod === 'POST' ? helpers.collectEntryDigests(setupEx, 'request') : null
    const priorRespLower = new Set<string>(),
      priorRespDigests = new Set<string>(),
      priorRespBodies: string[] = []
    let priorRespWalkExhausted = false
    for (const o of allEntries) {
      if (
        o.exchangeId === setupEx.exchangeId ||
        o.exchangeId === termEx.exchangeId ||
        !is2xx(o.step.status) ||
        !mayPrecedeOrOverlap(o, setupEx)
      )
        continue
      for (const d of helpers.collectEntryDigests(o, 'response'))
        priorRespDigests.add(d.toLowerCase())
      collectHeaderLeafValues(o.step.responseHeaders, raw => {
        priorRespLower.add(raw.toLowerCase())
      })
      const reading = readResponseJson(o),
        parsed = parsedOrUndefined(reading)
      const priorWalk = walkJsonLeavesBounded(parsed, ({ value: v }) => {
        if (typeof v !== 'boolean') priorRespLower.add(String(v).trim().toLowerCase())
        return false
      })
      if (priorWalk.kind === 'exhausted' || reading.kind === 'unread') priorRespWalkExhausted = true
      if (
        typeof o.step.body === 'string' &&
        o.step.body.trim() &&
        (parsed === undefined || repeatsJsonKey(o.step.body))
      )
        priorRespBodies.push(o.step.body.toLowerCase())
    }
    // c60-fdef1e36c6: pre-existing unless the POST body (opaque text: escape-free token scan) and all prior 2xx reads walk whole.
    const boundTermValues = boundDigest
      ? [...termReqValues.values].filter(v => helpers.sha256Hex(v).toLowerCase() === boundDigest)
      : []
    const sb = setupReqValues?.walk === 'budget_exhausted' ? entryRequestBody(setupEx) : null
    const sbText = sb?.kind === 'wire' && sb.json === undefined ? sb.text : null
    const sbOk = sbText !== null && !sbText.includes('\\') && !sbText.includes('%')
    const raw = sbOk ? [...priorRespBodies, sbText.toLowerCase()] : priorRespBodies
    const seenBefore = (l: string): boolean =>
      setupReqLower.has(l) || priorRespLower.has(l) || raw.some(b => hasBoundedToken(b, l))
    if (
      boundDigest &&
      (priorRespWalkExhausted ||
        priorRespDigests.has(boundDigest) ||
        (sb !== null && !sbOk) ||
        setupReqDigests?.has(boundDigest) === true ||
        boundTermValues.some(v => seenBefore(v.toLowerCase())))
    )
      continue
    const rawDigestsByLower = new Map<string, Set<string>>()
    const addRawDigest = (raw: string): void => {
      const t = raw.trim()
      if (!t || t.length > 2048) return
      const low = t.toLowerCase()
      let set = rawDigestsByLower.get(low)
      if (!set) {
        set = new Set()
        rawDigestsByLower.set(low, set)
      }
      set.add(helpers.sha256Hex(t).toLowerCase())
    }
    const termReqLower = new Set<string>()
    for (const v of termReqValues.values) {
      addRawDigest(v)
      termReqLower.add(v.toLowerCase())
    }
    // QA-799F24772: an exhausted setup walk leaves raw-case digests unseen, so no leaf is provably fresh (fail closed).
    const setupRawReading = readResponseJson(setupEx)
    const setupRawWalk = walkJsonLeavesBounded(
      parsedOrUndefined(setupRawReading),
      ({ value: v }) => {
        if (typeof v !== 'boolean') addRawDigest(String(v))
        return false
      },
    )
    // R3-05: setup handles emitted via Location query params or non-transport response headers (e.g. X-*-Id)
    // must enter vetoIdTokens under BOTH boundDigest and boundCap without widening confirm-side mintedIdTokens.
    const setupHeaderTermHandles: EH.ObjectHandle[] = []
    collectHeaderLeafValues(
      setupEx.step.responseHeaders,
      raw => {
        addRawDigest(raw)
        const low = raw.toLowerCase()
        if (termReqLower.has(low) && !setupIdTokens.has(low))
          setupHeaderTermHandles.push(EH.publicLiteralObjectHandle(raw))
      },
      lk => lk !== 'location' && isTransportHdr(lk),
    )
    const actorHandlesLower = new Set([
      victimActor.trim().toLowerCase(),
      victimCanonKey,
      attackerActor.trim().toLowerCase(),
      attackerCanonKey,
    ])
    const isFreshSetupLeaf = (tok: string): boolean => {
      if (actorHandlesLower.has(tok)) return false
      const tokDig = helpers.sha256Hex(tok).toLowerCase()
      const allTokDigs = rawDigestsByLower.get(tok)
      const inDigests = (s: ReadonlySet<string> | null): boolean =>
        Boolean(s && (s.has(tokDig) || (allTokDigs && [...allTokDigs].some(d => s.has(d)))))
      if (
        setupMethod === 'POST' &&
        (setupReqValues?.walk === 'budget_exhausted' ||
          setupReqLower.has(tok) ||
          inDigests(setupReqDigests))
      )
        return false
      return !(
        priorRespWalkExhausted ||
        setupRawWalk.kind === 'exhausted' ||
        setupRawReading.kind === 'unread' ||
        priorRespLower.has(tok) ||
        inDigests(priorRespDigests) ||
        priorRespBodies.some(b => hasBoundedToken(b, tok))
      )
    }
    // R3-05: a value_binding boundDigest emitted outside JSON / Location-path (e.g. X-*-Id header, Location query)
    // still flows into termReqValues; include it as undecidable public_literal so every veto arm sees it without
    // widening confirm-side mintedIdTokens.
    const boundTermHandles = boundTermValues.map(v => EH.publicLiteralObjectHandle(v))
    const mintedHandles: EH.ObjectHandle[] = [
      ...[...setupIdTokens]
        .filter(
          tok =>
            (boundDigest && helpers.sha256Hex(tok).toLowerCase() === boundDigest) ||
            entryContainsTokenInNonCredTarget(termEx, new Set([tok]), true, 'no_match'),
        )
        .map(tok =>
          isFreshSetupLeaf(tok)
            ? EH.victimPrivateObjectHandle(tok)
            : EH.publicLiteralObjectHandle(tok),
        ),
      ...setupHeaderTermHandles,
      ...boundTermHandles,
      EH.workerClaimObjectHandle(setupEx.entityId),
      EH.workerClaimObjectHandle(termEx.entityId),
    ]
    const mintedIdTokens = new Set(mintedHandles.flatMap(h => EH.objectBindingKey(h) ?? []))
    // Fail closed: undecidable handles still veto (see `objectVetoText`); every veto arm reads this superset.
    const vetoIdTokens = new Set<string>(mintedHandles.flatMap(h => objectVetoText(h) ?? []))

    // Any landed victim mutation naming the minted id in-window vetoes (share/link/visibility shapes are open-ended).
    const victimSharedLater = allEntries.some(o => {
      if (o.exchangeId === setupEx.exchangeId || o.exchangeId === termEx.exchangeId) return false
      return (
        (helpers.canonKey(actorOf(o)) === victimCanonKey || helpers.sameAccount(o, setupEx)) &&
        mayLieInClockWindow(o, setupEx, termEx) &&
        entryContainsTokenInNonCredTarget(o, vetoIdTokens, true, 'match') &&
        isMutationPossiblyLanded(o)
      )
    })
    if (victimSharedLater) continue

    return {
      setupHopId: setupHop.hopId,
      setupEx,
      victimActor,
      victimCanonKey,
      victimTenant: EH.hostTenantHandle(helpers.tenantOf(setupEx)),
      attackerActor,
      attackerCanonKey,
      attackerTenant,
      edgeIndex: ve.edgeIndex,
      boundDigest,
      boundCap,
      mintedIdTokens,
      vetoIdTokens,
    }
  }
  return null
}

/** Full Stage-2 terminal qualification for 2-persona victim-setup IDOR. */
export function evaluateVictimSetupIdorQualification(
  input: VictimSetupIdorInput,
): VictimSetupIdorQualification {
  const candidate = findVictimSetupCandidate(input)
  if (!candidate) return { qualified: false, reason: 'not_victim_setup_idor_candidate' }

  const {
    receipt,
    entriesById,
    termEx,
    preChainControlExchangeIds,
    postChainReadbackExchangeIds,
    nonTermExSet,
    helpers,
    hasEntryBody,
    isStubEntry,
    isReadOnlyDirectory,
    isMaskedRead,
    originsAgree,
    nextActionHeadersAgree,
    isBoundNextActionDenial,
    cleanExactPath,
    canonicalNonAuthQuery,
    matchesNormalizedCtrlPath,
    isPreCreation404,
    isZeroDeltaReadback,
    hasBracketingBaselineDelta,
    isRefusedMutationUnattributed,
    readbackStateFingerprint,
    isDynamicResourceIdSegment,
  } = input
  if (!termEx) return { qualified: false, reason: 'missing_terminal_exchange' }

  const { setupEx, victimCanonKey, victimTenant, attackerTenant, mintedIdTokens, vetoIdTokens } =
    candidate
  const veto = (
    rejectedBy: string,
    reason: string,
    dc?: HostTranscriptEntry,
  ): VictimSetupIdorQualification => ({
    qualified: false,
    veto: true,
    rejectedBy,
    reason,
    candidate,
    ...(dc ? { deniedControl: dc } : {}),
  })
  const termRaw = entryRawPath(termEx),
    termExact = cleanExactPath(termRaw)
  const termMethod = termEx.step.method.toUpperCase(),
    termQuery = canonicalNonAuthQuery(termRaw),
    allEntries = [...entriesById.values()]
  const termReq = decodeEntryRequest(termEx),
    termRes = decodeEntryResponse(termEx, termReq)
  // BH39: an unknown (absent) tenant is possibly the same tenant; an anon 401 then proves only that authentication is required.
  const distinctTenants = EH.sameAttestedTenant(victimTenant, attackerTenant) === 'distinct'

  // 1. Global public-route veto scoped to overlapping structured operations or normalized REST route templates.
  for (const e of allEntries) {
    if (e.exchangeId === termEx.exchangeId || e.exchangeId === setupEx.exchangeId) continue
    const eReq = decodeEntryRequest(e),
      eRes = decodeEntryResponse(e, eReq),
      isStruct = STRUCTURED_ENVELOPE_TRANSPORTS.has(termReq.transport)
    const anonSuccess = isStruct
      ? is2xx(e.step.status) &&
        (isProtocolSucceedingEntry(e, eReq, eRes) || eRes.hasSubstantiveData)
      : helpers.isSucceedingEntry(e) && isProtocolSucceedingEntry(e, eReq, eRes)
    if (
      !isUnauthenticatedEntry(e) ||
      !anonSuccess ||
      !originsAgree(e, termEx) ||
      !nextActionHeadersAgree(e.step.requestHeaders, termEx.step.requestHeaders)
    )
      continue
    if (isStruct) {
      if (
        eReq.transport === termReq.transport &&
        protocolOperationsOverlapForPublicVeto(
          toEntryReqInput(e),
          toEntryResInput(e),
          toEntryReqInput(termEx),
          toEntryResInput(termEx),
        )
      ) {
        return veto(
          'victim_setup_idor_public_route',
          `victim_setup_idor_public_route: unauthenticated "${e.exchangeId}" returned ${e.step.status} overlapping "${termReq.operationKey}".`,
        )
      }
      continue
    }
    if (
      e.step.method.toUpperCase() !== termMethod ||
      !protocolOperationsAgree(eReq, termReq, e, termEx)
    )
      continue
    const eRaw = entryRawPath(e),
      eExact = cleanExactPath(eRaw)
    const exactMatch =
      Boolean(eExact && termExact && eExact === termExact) &&
      (canonicalNonAuthQuery(eRaw) === termQuery ||
        matchesIdQuerySlotControl(eRaw, termRaw, vetoIdTokens, isDynamicResourceIdSegment))
    if (
      exactMatch ||
      (matchesNormalizedCtrlPath(eRaw, termRaw) && canonicalNonAuthQuery(eRaw) === termQuery)
    ) {
      const opLabel = termReq.transport !== 'rest' ? termReq.operationKey : eExact
      return veto(
        'victim_setup_idor_public_route',
        `victim_setup_idor_public_route: unauthenticated "${e.exchangeId}" returned ${e.step.status} on "${opLabel}".`,
      )
    }
  }

  // 2. Clean bound denied control (requireSighting=true on 404/NOT_FOUND; same- or unknown-tenant principals require attacker ACL denial).
  const intervenedBetween = (x: ReadonlySet<string>, a: HTE, b: HTE, rb = '', ok = originsAgree) =>
    hasInterveningMutation(
      allEntries,
      x,
      a,
      b,
      termEx,
      termExact,
      rb,
      vetoIdTokens,
      ok,
      cleanExactPath,
    )
  // QA-B5CBADA71 n9: done before the terminal was sent (`selectTerminalControl` n11) or after a read; no landed write to the
  // terminal object or naming the minted id (`hasInterveningMutation` scope, any origin) between the two. An unrelated
  // in-window write keeps the binding (C60-S6E TP); ablation controls keep their own clean-replay rule.
  const precedesTermCleanly = (c: HTE, pre = isStrictlyBefore(c, termEx)): boolean => {
    const [lo, hi] = pre ? [c, termEx] : [termEx, c]
    if (!pre && !(isEntryReadOperation(termEx, termReq) && isStrictlyBefore(termEx, c)))
      return false
    return !intervenedBetween(new Set([lo.exchangeId, hi.exchangeId]), lo, hi, '', () => true)
  }
  const termHop = receipt.hops.find(h => h.hopId === receipt.terminalImpact.terminalHopId)!
  const ctrlCandidates = [...new Set([...preChainControlExchangeIds, ...termHop.exchangeIds])].map(
    id => entriesById.get(id),
  )
  const deniedControl = ctrlCandidates.find((c): c is HostTranscriptEntry => {
    if (
      !c ||
      c.exchangeId === termEx.exchangeId ||
      c.exchangeId === setupEx.exchangeId ||
      nonTermExSet.has(c.exchangeId) ||
      c.cleanSession === false
    )
      return false
    if (
      (c.step.arm !== 'control' && c.replayAttempt !== 'ablation_control') ||
      !originsAgree(c, termEx) ||
      !nextActionHeadersAgree(c.step.requestHeaders, termEx.step.requestHeaders) ||
      c.step.method.toUpperCase() !== termMethod ||
      (c.replayAttempt !== 'ablation_control' && !precedesTermCleanly(c))
    )
      return false
    const cReq = decodeEntryRequest(c)
    if (!protocolOperationsAgree(cReq, termReq, c, termEx)) return false
    const cRes = decodeEntryResponse(c, cReq),
      nextDenial = termReq.transport === 'next-action' && isBoundNextActionDenial(c, termEx)
    const isStructuredEnv = STRUCTURED_ENVELOPE_TRANSPORTS.has(termReq.transport)
    const argMatch = isStructuredEnv
      ? protocolControlArgsMatch(
          c,
          termEx,
          cReq,
          termReq,
          mintedIdTokens,
          isDynamicResourceIdSegment,
        )
      : null
    if (isStructuredEnv && !argMatch!.matched) return false
    const rawSt = c.step.status
    const structDenial =
      isStructuredEnv &&
      isProtocolSucceedingEntry(termEx, termReq, termRes) &&
      hasTypedProtocolErrorCode(c, cReq, cRes, termEx)
    const stO = structDenial ? foldTranscriptEntryOutcome(c, cReq) : foldStatus(rawSt)
    const st404 = outcomeIsNotFound(stO) && outcomeIsDeniedOrNotFound(stO) // a non-`gone` not-found
    if (!nextDenial && !structDenial && !isHttpDeniedOrNotFound(rawSt)) return false
    const cRaw = entryRawPath(c),
      cExact = cleanExactPath(cRaw),
      exactPath = Boolean(cExact && termExact && cExact === termExact)
    const idQuerySlot =
      exactPath &&
      matchesIdQuerySlotControl(cRaw, termRaw, mintedIdTokens, isDynamicResourceIdSegment)
    if (canonicalNonAuthQuery(cRaw) !== termQuery && !idQuerySlot) return false
    const siblingPath = !exactPath && matchesNormalizedCtrlPath(cRaw, termRaw)
    if (!exactPath && !siblingPath) return false
    const isSibling = siblingPath || idQuerySlot || Boolean(argMatch?.isSibling)
    const cFor404 =
      st404 && stO.source === 'envelope' ? { ...c, step: { ...c.step, status: 404 } } : c
    const { entityId: _ctrlEntityClaim, ...cWire404 } = cFor404
    const ctrlExcl = new Set([
      setupEx.exchangeId,
      c.exchangeId,
      ...(isProtocolReadOperation(termReq) ? [termEx.exchangeId] : []),
    ])
    if (
      st404 &&
      ((!isSibling && (!isStrictlyBefore(setupEx, c) || intervenedBetween(ctrlExcl, setupEx, c))) ||
        isPreCreation404(cWire404, undefined, true) ||
        isPreCreation404(cFor404, isSibling ? c.entityId : (termEx.entityId ?? c.entityId), false))
    )
      return false
    const cRawActor = actorOf(c)
    if (cRawActor?.startsWith('cap:')) return false
    if (isAnonActor(cRawActor)) {
      const okAnonStatus =
        (outcomeIsAuthDenial(stO) && !isSibling) ||
        nextDenial ||
        (st404 && !isSibling && isStrictlyBefore(setupEx, c))
      return distinctTenants && isUnauthenticatedEntry(c) && okAnonStatus
    }
    return helpers.sameCredIdentity(c, termEx) || helpers.sameAccount(c, termEx)
  })
  if (!deniedControl) {
    return {
      qualified: false,
      candidate,
      reason: !distinctTenants
        ? 'victim_setup_idor_missing_denied_control: same-tenant or tenant-unknown victim and attacker require an attacker-actor 401/403 (or sighted 404 / typed denial) control.'
        : 'victim_setup_idor_missing_denied_control: requires a clean bound 401/403 (or sighted 404 / typed denial) control on the terminal operation.',
    }
  }

  // 3. Unauthorized effect: substantive read containing victim-unique data OR verified persisted mutation/DELETE readback.
  if (isProtocolReadOperation(termReq)) {
    if (
      !hasEntryBody(termEx) ||
      isStubEntry(termEx) ||
      isReadOnlyDirectory(termEx) ||
      isMaskedRead(termEx.step.json, termEx.step.body) ||
      !hasSubstantiveReadData(termEx)
    ) {
      return veto(
        'terminal_impact_unproven',
        'victim_setup_idor_unsubstantive_read: read IDOR response must be non-empty, non-stub, non-denial HTML, and substantive.',
        deniedControl,
      )
    }
    if (
      !readResponseProvesVictimResource(
        termEx,
        setupEx,
        vetoIdTokens,
        termExact,
        isDynamicResourceIdSegment,
        allEntries,
        helpers.sameAccount,
      )
    ) {
      return veto(
        'terminal_impact_unproven',
        'victim_setup_idor_victim_data_unproven: read response lacks a non-meta victim-unique setup value absent from prior attacker reads/request.',
        deniedControl,
      )
    }
    return { qualified: true, reason: 'victim_setup_idor_read_verified', candidate, deniedControl }
  }

  const isDelete = termMethod === 'DELETE',
    setupFp = readbackStateFingerprint(setupEx.step)
  const postMutationReadback = postChainReadbackExchangeIds
    .map(id => entriesById.get(id))
    .find((rb): rb is HostTranscriptEntry => {
      if (
        !rb ||
        rb.exchangeId === termEx.exchangeId ||
        rb.exchangeId === setupEx.exchangeId ||
        !hostPrecedes(termEx, rb)
      )
        return false
      const rbReq = decodeEntryRequest(rb)
      if (!originsAgree(rb, termEx) || !isProtocolReadOperation(rbReq)) return false
      const rbRaw = entryRawPath(rb),
        rbExact = cleanExactPath(rbRaw),
        exactRb = Boolean(rbExact && termExact && rbExact === termExact)
      const excluded = new Set([termEx.exchangeId, setupEx.exchangeId, rb.exchangeId])
      const intervened = (winStart: HTE) => intervenedBetween(excluded, winStart, rb, rbExact)
      if (isDelete) {
        if (!exactRb || canonicalNonAuthQuery(rbRaw) !== termQuery) return false
        if (outcomeIsNotFound(foldStatus(rb.step.status))) {
          if (helpers.canonKey(actorOf(rb)) !== victimCanonKey) return false
          const preBaseline = allEntries.find(
            pre =>
              pre.exchangeId !== rb.exchangeId &&
              pre.exchangeId !== setupEx.exchangeId &&
              helpers.canonKey(actorOf(pre)) === victimCanonKey &&
              BASELINE_READ_METHOD_RE.test(pre.step.method.toUpperCase()) &&
              isProtocolSucceedingEntry(pre) &&
              !isDenialOrLoginHtmlResponse(pre) &&
              hostPrecedes(setupEx, pre) &&
              isStrictlyBefore(pre, termEx) &&
              originsAgree(pre, rb) &&
              cleanExactPath(entryRawPath(pre)) === termExact &&
              canonicalNonAuthQuery(entryRawPath(pre)) === termQuery,
          )
          if (!preBaseline || intervened(preBaseline)) return false
          if (
            !victimSessionLiveAfter(
              rb,
              victimCanonKey,
              allEntries,
              helpers.canonKey,
              helpers.sameAccount,
              originsAgree,
            )
          )
            return false
          return !allEntries.some(
            pre =>
              pre.exchangeId !== rb.exchangeId &&
              helpers.canonKey(actorOf(pre)) === victimCanonKey &&
              outcomeIsNotFound(foldStatus(pre.step.status)) &&
              mayPrecedeOrOverlap(pre, termEx) &&
              originsAgree(pre, rb) &&
              cleanExactPath(entryRawPath(pre)) === termExact,
          )
        }
      } else if (
        !(rbReq.transport !== 'rest'
          ? entryContainsTokenInNonCredTarget(rb, mintedIdTokens, true, 'no_match')
          : exactRb || entryContainsTokenInNonCredTarget(rb, mintedIdTokens, false, 'no_match'))
      ) {
        return false
      }
      if (
        !isProtocolSucceedingEntry(rb, rbReq) ||
        !hasEntryBody(rb) ||
        isStubEntry(rb) ||
        isDenialOrLoginHtmlResponse(rb) ||
        isZeroDeltaReadback(rb, termEx) ||
        isRefusedMutationUnattributed(rb, termEx)
      )
        return false
      if (intervened(setupEx)) return false
      const rbFp = readbackStateFingerprint(rb.step)
      if (setupFp && rbFp && rbFp === setupFp) return false
      // FIX-QA-08B119959: a non-JSON body differing from its baseline cannot tell persisted state from a login wall or
      // page swap the session-boundary classifier misses, so only structured JSON arms (post-setup baseline + readback)
      // credit the bracketing-delta arm.
      return (
        readbackReflectsNewAttackerWrite(
          rb,
          termEx,
          setupEx,
          allEntries,
          originsAgree,
          cleanExactPath,
        ) ||
        (hasJsonBracketingBaseline(
          rb,
          rbReq,
          rbFp,
          setupEx,
          termEx,
          allEntries,
          originsAgree,
          readbackStateFingerprint,
        ) &&
          hasBracketingBaselineDelta(rb, termEx))
      )
    })
  if (!postMutationReadback) {
    return veto(
      'terminal_impact_unproven',
      'victim_setup_idor_missing_readback: mutating 2-persona IDOR requires a verified postChainReadbackExchangeIds entry proving persisted change.',
      deniedControl,
    )
  }
  return {
    qualified: true,
    reason: 'victim_setup_idor_mutation_verified',
    candidate,
    deniedControl,
    postMutationReadback,
  }
}
