/**
 * Protocol entry codec (pure, zero-I/O): one host transcript entry's request body custody, its decoded protocol request
 * and response, and the control-vs-probe semantic-denial binding of the multiplexed transports. Extracted verbatim from
 * `invariants/victim-setup-idor.ts`, which re-exports the public helpers for its importers.
 */
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import { parseDecodedQueryPlane } from '../../core/http/decoded-param-plane.ts'
import {
  hasNextActionRequestDifferential,
  nextActionRequestBodiesAgree,
} from '../../core/http/next-flight.ts'
import {
  decodeMultipartEnvelope,
  decodeProtocolRequest,
  decodeProtocolResponse,
  decodeRequestArgsMeta,
  graphqlHasTypedTargetDenial,
  inspectGraphqlRequestSlots,
  isBatchOperation,
  isProtocolReadOperation,
  isSemanticDenial,
  isSemanticSuccess,
  typedErrorOutcome,
  type DecodedOperation,
  type DecodedResponse,
  type ProtocolRequestInput,
  type ProtocolResponseInput,
} from '../../protocol/operation-ir.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { EvidenceView } from '../evidence-view/types.ts'
import * as FG from '../fact-graph/builder.ts'
import { isHttp2xx as is2xx, typedOutcomeIsRefusal } from '../fact-graph/predicates.ts'
import {
  jsonText,
  parsedOrUndefined,
  readResponseJson,
} from '../invariants/victim-setup-idor-response.ts'
import type { ReceiptTranscriptEntry } from '../ir/proof-receipt-types.ts'
import type { HydratableEntry } from '../ir/transcript-entry.ts'
import { decodeUrlencodedPlane } from './decoded-request-plane.ts'
import { repeatsJsonKey } from './json-leaves.ts'
import { protocolOperationsAgree } from './protocol-operation-agree.ts'
import {
  credentialHeaderEntries,
  nonCredHeadersMatch,
  type HeaderPlane,
} from './request-credentials.ts'
import { foldTranscriptEntryOutcome, outcomeHttpStatus } from './typed-outcome.ts'
import { stepRequestBody } from './v8-family-evidence.ts'

/** The host entry this codec reads, on the k0 types (a composite-receipt `HostTranscriptEntry` is assignable). */
type HostTranscriptEntry = ReceiptTranscriptEntry &
  HydratableEntry & { readonly cleanSession?: boolean }

export const STRUCTURED_ENVELOPE_TRANSPORTS: ReadonlySet<string> = new Set([
  'graphql',
  'trpc',
  'jsonrpc',
])
/** The entry's recorded header plane (`null` = unrecorded: c60-8c7ee98750, never an observed empty plane). */
export const headerPlaneOf = (e: HostTranscriptEntry): HeaderPlane | null =>
  e.step.requestHeaders === null || e.step.requestHeaders === undefined
    ? null
    : {
        requestHeaders: e.step.requestHeaders,
        attestedAuthHeaders: e.wireCredentialProvenance?.vaultHeaderNames ?? [],
      }
export const entryRawPath = (e: HostTranscriptEntry): string =>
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
export function entriesView(es: readonly HostTranscriptEntry[]): EvidenceView | null {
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
export function entryRequestBody(e: HostTranscriptEntry): EntryRequestBody {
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
export function entryRequestJson(e: HostTranscriptEntry): { readonly json: unknown } | null {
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
export const toEntryReqInput = (e: HostTranscriptEntry): ProtocolRequestInput => ({
  origin: e.origin,
  method: e.step.method,
  path: e.step.pathAndQuery ?? e.step.route ?? '/',
  headers: e.step.requestHeaders ?? undefined,
  body: codecBody(entryRequestBody(e)),
})
export const toEntryResInput = (e: HostTranscriptEntry): ProtocolResponseInput => ({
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
export const isMutationPossiblyLanded = (e: HostTranscriptEntry): boolean => {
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
export function braceIdentifierList(text: string): readonly string[] | null {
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
export const isFoldedJsonParam = (raw: string): boolean =>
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
/** The URL query text of a hop, from its first `?` (`''`: none). */
const rawQueryOf = (e: HostTranscriptEntry): string => {
  const rawPath = entryRawPath(e),
    q = rawPath.indexOf('?')
  return q < 0 ? '' : rawPath.slice(q + 1)
}
/** Whether a query has one reading, as the address planes read it: it decodes, and repeats no case-folded key. */
const hasOneReading = (query: string): boolean =>
  !query.includes('?') &&
  !query.includes('#') &&
  parseDecodedQueryPlane(query, { caseFoldKeys: true }).kind === 'unique'
/**
 * The one reading of a call's arguments, for the control binding and the owner-planted core alike: a call one of them can
 * read and the other cannot would bind a control outside that core's refusals. JSON-RPC decodes no query pair into `args`,
 * so its body alone is asked beside a query with one reading; the caller compares or scans that query itself.
 */
export function decodeEntryCallArgs(
  e: HostTranscriptEntry,
  req: DecodedOperation,
): ReturnType<typeof decodeRequestArgsMeta> {
  const input = toEntryReqInput(e)
  if (req.transport !== 'jsonrpc') return decodeRequestArgsMeta(input, req)
  const call = decodeRequestArgsMeta({ ...input, path: input.path.split('?', 1)[0]! }, req)
  return { ...call, decodeSucceeded: call.decodeSucceeded && hasOneReading(rawQueryOf(e)) }
}
/**
 * c60-99eabd3ad7: the codec read every argument the tRPC / JSON-RPC request carries. A dropped or cut argument list
 * (multipart tRPC, scalar JSON-RPC params, positional params past the decode bound) leaves `args` empty or a prefix, equal
 * across calls on different objects; a call that carries no argument decodes. GraphQL binds on its per-slot signature.
 */
const protocolArgsDecoded = (e: HostTranscriptEntry, req: DecodedOperation): boolean =>
  decodeEntryCallArgs(e, req).decodeSucceeded
/**
 * recall-e86cac805e: a JSON-RPC endpoint may take its scope from the URL (`/rpc?workspace=w1`), which the call's `args`
 * never hold. Both arms must send the same query text: another value, spelling or order may address another object.
 */
const jsonRpcQueriesAgree = (c: HostTranscriptEntry, termEx: HostTranscriptEntry): boolean =>
  rawQueryOf(c) === rawQueryOf(termEx)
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
  } else if (
    !protocolArgsDecoded(c, cReq) ||
    !protocolArgsDecoded(termEx, tReq) ||
    (tReq.transport === 'jsonrpc' && !jsonRpcQueriesAgree(c, termEx))
  ) {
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
