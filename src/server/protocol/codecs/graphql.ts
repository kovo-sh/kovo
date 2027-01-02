/**
 * V10-P1 GraphQL codec — decodes `{ operationName, query, variables }` envelopes (POST JSON, GET query
 * params, `application/graphql` bodies, batched arrays, persisted-query hashes) into a canonical
 * `gql:<query|mutation|subscription>:<sorted root fields | opName>` operation id (position-preserving
 * for batches; full hash for persisted queries; root fragment spreads resolved), and classifies the
 * classic `200 + errors[]` response so an authorization denial is never counted as a succeeding read.
 *
 * Pure, synchronous, zero I/O; documents go through the ONE spec lexer/parser (`core/graphql/lexer.ts`), never a path
 * guess: invalid documents are not GraphQL, over-budget or ambiguous ones fail closed as truncated mutation slots.
 */
import { createHash } from 'node:crypto'

import type {
  ArgSlot,
  CodecRequestMatch,
  CodecResponseDecode,
  OperationFidelity,
  OutcomeFacts,
  ProtocolRequestView,
  ProtocolResponseView,
  TargetResponseDecode,
} from '../operation-types.ts'
import { hasMediaType, headerCI } from '../../core/http/header-read.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import {
  authRedirectDecode,
  classifyErrorCode,
  classifyErrorObject,
  codeFacts,
  hitFacts,
  hostCeilingDecode,
  isRecord,
  statusFacts,
  statusFailureFacts,
  worstFacts,
} from '../wire-error.ts'
import {
  bodyJsonOf,
  bodyTextOf,
  jsonReadingsOf,
  jsonValueOf,
  lastQueryCopies,
  PROTOCOL_DECODE_BUDGETS,
  queryIsAmbiguous,
  type QueryPlane,
  queryValueOf,
} from '../wire-payload.ts'
import {
  decodeFormFields,
  isSubstantive,
  multipartJsonField,
  oversizedMultipartFields,
  parseMultipartFields,
  slotsFromRecord,
} from './rest.ts'
import { parseGraphqlExecutableDocument } from '../../core/graphql/lexer.ts'
import { graphqlTokenSignature, setOwn } from '../../core/graphql/selection-tree.ts'

export {
  parseGraphqlDocument,
  parseGraphqlOperationSelection,
} from '../../core/graphql/selection-tree.ts'

type GqlOpType = 'query' | 'mutation' | 'subscription'
export interface GraphqlSlotSelection {
  readonly field: string
  readonly responseKey: string
}
export interface GraphqlSlotInfo {
  readonly opId: string
  readonly type: GqlOpType | 'persisted'
  readonly rootSelections: readonly GraphqlSlotSelection[]
  /** Injective persisted-id token (the opId segment, never a raw client id); `null` without a persisted extension. */
  readonly persistedHash: string | null
  /**
   * Persisted named operation's spec `Name` (`{ operationName, variables }`, no document, no hash); `null` otherwise.
   * It has no root selections and no `persistedHash`, so the public-route veto keys its overlap token on this name.
   */
  readonly persistedName: string | null
  /**
   * The sha256 an automatic persisted query registration sends beside its document, when it is the hash of that document
   * and the document holds one operation: only then does the hash alone name what ran. `null` otherwise.
   */
  readonly registeredHash: string | null
  readonly canonicalSignature: string
  /** {@link canonicalSignature} of the document without its field aliases: equal to it exactly when no field has one. */
  readonly aliasFreeSignature: string
  readonly operationName: string | null
  /** Over-budget document, ambiguous operation selection, or batch overflow (fail-closed). */
  readonly truncated: boolean
}
interface GqlOperation {
  readonly type: GqlOpType
  readonly name?: string
  readonly rootFields: string[]
  readonly rootSelections: GraphqlSlotSelection[]
  readonly truncated: boolean
}
interface GqlEnvelope {
  readonly query?: string
  readonly operationName?: string
  readonly variables?: Record<string, unknown>
  readonly persisted: PersistedId
}
/**
 * The envelope's persisted-query identity. A client id is classified once (`persistedIdOf`), so codec sentinels
 * never share a value space with client ids, and only a `text` id (proven well-formed UTF-16) reaches
 * `encodeURIComponent`. A lone surrogate from `JSON.parse` lands in `ill_formed` and never throws.
 */
type PersistedId =
  | { readonly kind: 'none' }
  | { readonly kind: 'hashless' }
  | { readonly kind: 'sha256'; readonly id: string }
  | { readonly kind: 'text'; readonly id: string }
  | { readonly kind: 'ill_formed'; readonly id: string }
  /**
   * FL-PERSISTED-GQL-CODEC: a persisted named operation `{ operationName, variables }` (no `query`, no
   * `persistedQuery`): the server picks its stored document by `name`, so the name IS the persisted id (like a `text`
   * id). It keys the opId under its own `name:` segment (a spec `Name`: no opId separator), never the `gql:<type>:`
   * root-field space an inline document's cosmetic `operationName` could alias (BH37); `persistedHash` stays null.
   */
  | { readonly kind: 'named'; readonly name: string }

const { maxBatchItems } = PROTOCOL_DECODE_BUDGETS
const sha256Hex = (text: string): string => createHash('sha256').update(text, 'utf8').digest('hex')
const SHA256_RE = /^[0-9a-f]{64}$/

/** A record given inline or as a JSON-encoded string (GET query params); `undefined` otherwise. */
function recordOrJson(v: unknown): Record<string, unknown> | undefined {
  if (isRecord(v)) return v
  const parsed = typeof v === 'string' ? jsonValueOf(v) : undefined
  return isRecord(parsed) ? parsed : undefined
}

// @syntactic-regex: lexer GraphQL spec §2.1.9 Names — the only spelling a persisted named operation may carry
const GRAPHQL_NAME_RE = /^[_A-Za-z][_0-9A-Za-z]*$/
// @syntactic-regex: wire-grammar GraphQL-over-HTTP §5 request parameters — envelope member names, not a semantic wordlist
const NAMED_ENVELOPE_KEYS: ReadonlySet<string> = new Set([
  'operationName',
  'variables',
  'extensions',
])

/**
 * A query-less, `persistedQuery`-less envelope is GraphQL only as a strict persisted named operation: every top-level
 * key one of `operationName` / `variables` / `extensions`, `operationName` a verbatim spec `Name`, `variables` (required)
 * and `extensions` (optional) inline JSON objects. Any extra REST key (`id`, `action`, `data`, ...) stays REST.
 */
function namedOperationOf(raw: Record<string, unknown>): PersistedId {
  const name = raw.operationName
  const strict =
    Object.keys(raw).every(k => NAMED_ENVELOPE_KEYS.has(k)) &&
    typeof name === 'string' &&
    // @syntactic-regex: lexer GraphQL spec §2.1.9 Names — verbatim `Name` token, no vocabulary
    GRAPHQL_NAME_RE.test(name) &&
    isRecord(raw.variables) &&
    (!Object.hasOwn(raw, 'extensions') || isRecord(raw.extensions))
  return strict ? { kind: 'named', name } : { kind: 'none' }
}

function envelopeOf(raw: unknown): GqlEnvelope | null {
  if (!isRecord(raw)) return null
  const variables = recordOrJson(raw.variables)
  const ext = recordOrJson(raw.extensions)
  const pq = recordOrJson(ext?.persistedQuery)
  const query = typeof raw.query === 'string' ? raw.query : undefined
  const hashed = persistedIdOf(pq, pq?.sha256Hash)
  const persisted = query === undefined && hashed.kind === 'none' ? namedOperationOf(raw) : hashed
  if (query === undefined && persisted.kind === 'none') return null
  return {
    ...(query !== undefined ? { query } : {}),
    ...(typeof raw.operationName === 'string' && raw.operationName.trim()
      ? { operationName: raw.operationName.trim() }
      : {}),
    ...(variables ? { variables } : {}),
    persisted,
  }
}

function persistedIdOf(pq: Record<string, unknown> | undefined, hash: unknown): PersistedId {
  if (pq === undefined) return { kind: 'none' }
  // Verbatim: a server keys a persisted id by its exact spelling, so case-folding or trimming would alias distinct ids.
  const id = typeof hash === 'string' ? hash : ''
  if (id.trim().length === 0) return { kind: 'hashless' }
  if (SHA256_RE.test(id)) return { kind: 'sha256', id }
  return id.isWellFormed() ? { kind: 'text', id } : { kind: 'ill_formed', id }
}

/** Fixed-width UTF-16 code-unit hex: injective over every JS string, never throws, carries no opId separator. */
function codeUnitHex(s: string): string {
  let out = ''
  for (let i = 0; i < s.length; i += 1) out += s.charCodeAt(i).toString(16).padStart(4, '0')
  return out
}

const TRUNCATED_OP: GqlOperation = {
  type: 'mutation',
  rootFields: [],
  rootSelections: [],
  truncated: true,
}

interface SelectedOperation {
  readonly op: GqlOperation | null
  readonly multiOp: boolean
  readonly truncated: boolean
  /** Token signature of the parsed document; `null` when there is no query or it did not lex + parse. */
  readonly querySignature: string | null
  /** `querySignature` without the field aliases. */
  readonly aliasFreeQuery: string | null
}

function selectOperation(env: GqlEnvelope): SelectedOperation {
  const none = {
    op: null,
    multiOp: false,
    truncated: false,
    querySignature: null,
    aliasFreeQuery: null,
  } as const
  if (env.query === undefined) return none
  const doc = parseGraphqlExecutableDocument(env.query, env.operationName ?? null)
  // Over-budget: a synthetic truncated slot so the request fails closed (never REST); invalid documents are not GraphQL.
  if (!doc.ok) return doc.truncated ? { ...none, op: TRUNCATED_OP, truncated: true } : none
  const multiOp = doc.operations.length > 1
  const querySignature = graphqlTokenSignature(doc.tokens)
  const aliasFreeQuery = graphqlTokenSignature(doc.aliasFreeTokens)
  // Multi-op without `operationName` (or an unknown name) is a spec error: never assume an operation ran.
  if (doc.selected.kind === 'ambiguous')
    return { op: TRUNCATED_OP, multiOp, truncated: true, querySignature, aliasFreeQuery }
  const chosen = doc.operations[doc.selected.index]!
  const rootSelections = chosen.rootSelections.filter(sel => sel.field !== '__typename')
  const op: GqlOperation = {
    type: chosen.type,
    ...(chosen.name !== null ? { name: chosen.name } : {}),
    rootSelections,
    rootFields: rootSelections.map(sel => sel.field),
    truncated: false,
  }
  return { op, multiOp, truncated: false, querySignature, aliasFreeQuery }
}

/**
 * Persisted-query opId segment, injective over distinct client ids and total (never throws): a sha256 digest
 * verbatim; a well-formed id percent-encoded under `raw:`; an ill-formed id (lone surrogate) as code-unit hex under
 * `utf16:`; a persisted named operation's spec `Name` under `name:`; no opId separator `|` `,` `:` `]` survives, so no
 * id forges another slot or marker. Only the codec states `none` / `hashless` map to the opaque markers, so a client id never equals a sentinel.
 */
function persistedSegment(p: PersistedId): string {
  switch (p.kind) {
    case 'none':
      return 'unknown'
    case 'named':
      return `name:${p.name}`
    case 'hashless':
      return 'invalid'
    case 'sha256':
      return p.id
    case 'text':
      return `raw:${encodeURIComponent(p.id)}`
    case 'ill_formed':
      return `utf16:${codeUnitHex(p.id)}`
    default: {
      const unreachable: never = p
      return unreachable
    }
  }
}

/**
 * Canonical opId: an inline document never keys on its client-chosen name (root fields; meta-only -> `__typename`, BH37);
 * a document-less envelope keys on its persisted id (`sha256Hash` / raw id / persisted named operation).
 */
function opIdOf(env: GqlEnvelope, op: GqlOperation | null): string {
  if (!op) return `gql:persisted:${persistedSegment(env.persisted)}`
  if (op.truncated && op.rootFields.length === 0) return 'gql:truncated'
  const fields = [...new Set(op.rootFields)].sort()
  return `gql:${op.type}:${fields.length > 0 ? fields.join(',') : '__typename'}`
}

interface ParsedGqlRequest {
  readonly isBatch: boolean
  readonly pairs: ReadonlyArray<SelectedOperation & { readonly env: GqlEnvelope }>
  readonly overflow: boolean
  /** A URL document / operation selector conflicts with the body (or another copy of itself). */
  readonly conflict: boolean
}

const GQL_CARRIER_KEYS = ['query', 'extensions'] as const
/** A URL key a GET GraphQL envelope reads: a differing repeat of one changes which document / operation runs. */
const isUrlEnvelopeKey = (k: string): boolean => k === 'query' || NAMED_ENVELOPE_KEYS.has(k)
/** Multipart-upload `operations` part that did not decode as the sole JSON envelope (repeated / non-envelope). */
const UPLOAD_CARRIER_KEY = 'operations'

/** URL-encoded / multipart form fields when they carry a GraphQL `query` / `extensions` field (`null` otherwise). */
function formBodyEnvelope(req: ProtocolRequestView): Record<string, unknown> | null {
  const text = bodyTextOf(req.body)
  const form =
    text !== undefined && hasMediaType(req.headers, 'application/x-www-form-urlencoded')
      ? text
      : parseMultipartFields(req)
  if (form === null) return null
  const { fields } = decodeFormFields(form, null)
  return GQL_CARRIER_KEYS.some(k => Object.hasOwn(fields, k)) ? fields : null
}

/**
 * Servers disagree on URL `?query=` vs body precedence, so a URL GraphQL carrier beside a body envelope is ambiguous
 * unless it repeats the sole body document byte-for-byte (`merged`: URL params already folded into an `application/graphql` raw).
 * c60-0b80f552b8: a repeated URL key (`?query=a&query=b`) has no single reading, so it always conflicts.
 */
function urlCarrierConflicts(req: ProtocolRequestView, raws: unknown[], merged: boolean): boolean {
  if (queryIsAmbiguous(req.query)) return true
  const q = queryValueOf(req.query, 'query')
  const only = raws.length === 1 && isRecord(raws[0]) ? raws[0] : null
  if (typeof q === 'string' && only?.query !== q) return true
  // A URL `?extensions=` (persisted-query hash) beside a body document is a second document carrier.
  if (queryValueOf(req.query, 'extensions') !== undefined) return true
  // URL-first servers pick the operation by the URL `?operationName=`: it must repeat the body's own selector. A raw
  // `application/graphql` body has no selector of its own (`merged` copied the URL one in), and servers disagree on
  // whether URL params apply to a POST body at all, so any URL selector beside it fails closed (c60-c0c7d377c8).
  const name = queryValueOf(req.query, 'operationName')
  return typeof name === 'string' && (merged || only?.operationName !== name)
}

/** The URL query as one raw envelope (last copy of each key; a differing repeat is judged by its own conflict rule). */
const urlEnvelope = (q: QueryPlane): Record<string, unknown> =>
  Object.fromEntries(lastQueryCopies(q))

/** The raw envelope runs a GraphQL document or persisted operation (never a REST search `query` term). */
function carriesGraphql(raw: unknown): boolean {
  const env = envelopeOf(raw)
  return env !== null && (selectOperation(env).op !== null || env.persisted.kind !== 'none')
}

/**
 * systemic-41b575aac9: a sole JSON / form body whose `query` is a REST search term has no document for a URL key to
 * conflict with, so a repeated facet key never relabels it. Every copy is judged on its own, in the URL and under a
 * repeated JSON body key (a first-wins server runs the earlier one), and a target that was never recorded may hold a
 * document, so it still counts as one.
 */
function someCarrierRunsGraphql(req: ProtocolRequestView, raws: unknown[]): boolean {
  return (
    req.query.kind === 'unseen_target' ||
    [...raws, ...jsonReadingsOf(req.body)].some(carriesGraphql) ||
    req.query.pairs.some(([k, v]) => carriesGraphql({ [k]: v }))
  )
}

/**
 * P0 2aa44d85ac: a URL-only conflict fails closed only when a GraphQL envelope key itself repeats with differing
 * copies AND some copy decodes to a document. A REST read whose `?query=` copies are no GraphQL document (or whose
 * repeated key is a facet / paging key) keeps its REST decode and its read polarity. R3-05: every copy is judged, never
 * only the last-wins fold (`?query=mutation{..}&query=<term>`: a first-wins server runs the mutation).
 */
function urlOnlyCarrierConflicts(req: ProtocolRequestView): boolean {
  const url = urlEnvelope(req.query)
  return [...req.query.conflictingKeys].some(
    ([k, copies]) => isUrlEnvelopeKey(k) && copies.some(v => carriesGraphql({ ...url, [k]: v })),
  )
}

const TRUNCATED_PAIR = {
  env: { persisted: { kind: 'none' } },
  op: TRUNCATED_OP,
  multiOp: false,
  truncated: true,
  querySignature: null,
  aliasFreeQuery: null,
} as const

export function parseGraphqlRequestView(req: ProtocolRequestView): ParsedGqlRequest | null {
  const ct = headerCI(req.headers, 'content-type').toLowerCase()
  const bodyJson = multipartJsonField(req, 'operations') ?? bodyJsonOf(req.body) // multipart upload
  const bodyText = bodyTextOf(req.body)
  let raws: unknown[]
  // `application/graphql` raw documents fold URL params (operationName/variables) under the body document.
  // `application/graphql+json` / `-response+json` JSON bodies are envelopes; any other graphql-typed body is a raw document.
  const jsonEnv =
    ct.split(';')[0]!.trim() !== 'application/graphql' &&
    (isRecord(bodyJson) || Array.isArray(bodyJson))
  const merged = ct.includes('application/graphql') && !jsonEnv && bodyText !== undefined
  const form = merged || jsonEnv ? null : formBodyEnvelope(req)
  if (merged) raws = [{ ...urlEnvelope(req.query), query: bodyText }]
  else if (Array.isArray(bodyJson)) raws = bodyJson.slice(0, maxBatchItems)
  else if (isRecord(bodyJson)) raws = [bodyJson]
  // QA-78BB41BA2: a form/multipart body document is the body carrier; URL `?query=` never relabels it.
  else if (form) raws = [form]
  else
    raws =
      queryValueOf(req.query, 'query') !== undefined ||
      queryValueOf(req.query, 'extensions') !== undefined
        ? [urlEnvelope(req.query)]
        : []
  const bodyCarrier = merged || jsonEnv || form !== null
  // A repeated or nested form carrier field, or an undecodable upload `operations` part beside one, never resolves to one document.
  const ambiguousForm =
    form &&
    (Object.hasOwn(form, UPLOAD_CARRIER_KEY) ||
      GQL_CARRIER_KEYS.some(k => Object.hasOwn(form, k) && typeof form[k] !== 'string'))
  if (ambiguousForm)
    return { isBatch: false, pairs: [TRUNCATED_PAIR], overflow: false, conflict: false }
  const envs = raws.map(envelopeOf)
  if (envs.length === 0) return null
  const isBatch = Array.isArray(bodyJson)
  // Oversized batches (> maxBatchItems) are never sliced as if complete: every slot fails closed.
  const overflow = Array.isArray(bodyJson) && bodyJson.length > maxBatchItems
  // Body + differing URL carrier: every slot is truncated and no slot stays a read (a body mutation keeps its opId).
  // c60-7b04425a97: a URL-only document under a repeated URL key (`?query=mutation{..}&query={..}`) was folded
  // last-wins while first-wins servers run the other copy: it never decodes to one document either. A byte-identical
  // repeat has one reading on every server, so it still decodes (QA-0B992CAB0 n9 binds it).
  const conflict = bodyCarrier
    ? urlCarrierConflicts(req, raws, merged) &&
      (merged || isBatch || someCarrierRunsGraphql(req, raws))
    : urlOnlyCarrierConflicts(req)
  const slots = envs.map(env => {
    if (env === null) return null
    const s = selectOperation(env)
    // Judged before the conflict relabel: a URL conflict never turns a REST array item into the batch's GraphQL anchor.
    const runsGraphql = s.op !== null || env.persisted.kind !== 'none'
    const op = conflict && (!s.op || s.op.type === 'query') ? TRUNCATED_OP : s.op
    const pair = { env, ...s, op, truncated: s.truncated || overflow || conflict }
    return { pair, runsGraphql, decoded: op !== null || env.persisted.kind !== 'none' }
  })
  if (slots.every(s => s?.decoded === true))
    return { isBatch, pairs: slots.map(s => s!.pair), overflow, conflict }
  // c60-0a57c490b7: a JSON batch beside >= 1 real GraphQL member is the GraphQL endpoint's batch, never a REST body; each
  // non-envelope / undecodable member becomes a fail-closed truncated slot. A batch with no GraphQL member stays REST.
  if (!isBatch || !slots.some(s => s?.runsGraphql === true)) return null
  const pairs = slots.map(s => (s?.decoded === true ? s.pair : TRUNCATED_PAIR))
  return { isBatch, pairs, overflow, conflict }
}

/** Per-slot GraphQL inspection for kernel binding (query/hash signature + resolved root fields). */
export function inspectGraphqlRequestView(req: ProtocolRequestView): GraphqlSlotInfo[] | null {
  const parsed = parseGraphqlRequestView(req)
  if (!parsed) return null
  return parsed.pairs.map(({ env, op, multiOp, truncated, querySignature, aliasFreeQuery }) => {
    const p = env.persisted
    const persistedHash = p.kind === 'none' || p.kind === 'named' ? null : persistedSegment(p)
    const opPart = multiOp ? `|op:${op?.name ?? ''}` : ''
    // Token-exact (never whitespace-collapsed: string literals keep their bytes); an unparsed query keys on its raw text.
    const unparsed = env.query !== undefined ? `raw:${JSON.stringify(env.query)}` : null
    const signatureOf = (querySig: string | null): string =>
      querySig !== null
        ? `q:${querySig}${opPart}${persistedHash ? `|p:${persistedHash}` : ''}`
        : `p:${p.kind === 'named' ? persistedSegment(p) : (persistedHash ?? 'unknown')}`
    return {
      opId: opIdOf(env, op),
      type: op ? op.type : 'persisted',
      rootSelections: op ? op.rootSelections : [],
      persistedHash,
      persistedName: p.kind === 'named' ? p.name : null,
      registeredHash:
        p.kind === 'sha256' &&
        op !== null &&
        op.rootSelections.length > 0 &&
        !multiOp &&
        !truncated &&
        env.query !== undefined &&
        sha256Hex(env.query) === p.id
          ? p.id
          : null,
      canonicalSignature: signatureOf(querySignature ?? unparsed),
      aliasFreeSignature: signatureOf(aliasFreeQuery ?? unparsed),
      truncated,
      operationName: op?.name ?? null,
    }
  })
}

/**
 * Injective persisted overlap token: the persisted-id segment (`sha256Hash` / raw / utf16 / `invalid`), or a persisted
 * named operation's `name:<Name>` segment. A named slot carries no root selections, so without this token an anon
 * data-bearing call on the same named operation would never overlap the probe and the B4 public veto would fall through.
 */
function persistedOverlapToken(slot: GraphqlSlotInfo): string | null {
  if (slot.persistedHash !== null) return slot.persistedHash
  return slot.persistedName !== null
    ? persistedSegment({ kind: 'named', name: slot.persistedName })
    : null
}

/** The `typed` token of a whole document by its hash: never a `<operation type>:<field>` token, so it meets only itself. */
const documentToken = (hash: string): string => `persisted:${hash}`

/** Own-property substantive check so prototype keys (`toString`, `valueOf`, `constructor`) omitted from `data` stay absent. */
const hasSubstantiveKey = (data: Record<string, unknown>, key: string): boolean =>
  Object.hasOwn(data, key) && isSubstantive(data[key])

/** Extract canonical GraphQL root-field / persisted-id overlap tokens for public-route veto checks. */
export function graphqlOverlapSets(
  slots: readonly GraphqlSlotInfo[],
  resJson: unknown,
  side: 'public_candidate' | 'probe',
): { typed: Set<string>; anyField: Set<string>; persisted: Set<string> } {
  const typed = new Set<string>(),
    anyField = new Set<string>(),
    persisted = new Set<string>()
  const items = Array.isArray(resJson) ? resJson : [resJson]
  for (let i = 0; i < slots.length; i += 1) {
    const slot = slots[i]!
    const persistedToken = persistedOverlapToken(slot)
    const item =
      i < items.length && isRecord(items[i]) ? (items[i] as Record<string, unknown>) : undefined
    const data = item && isRecord(item.data) ? item.data : undefined
    const dataSubsKeys = data
      ? Object.keys(data).filter(k => k !== '__typename' && isSubstantive(data[k]))
      : []
    if (side === 'public_candidate') {
      if (dataSubsKeys.length === 0) continue
      for (const sel of slot.rootSelections) {
        if (hasSubstantiveKey(data!, sel.responseKey)) {
          typed.add(`${slot.type}:${sel.field}`)
          anyField.add(sel.field)
        }
      }
      if (slot.rootSelections.length === 0) {
        for (const k of dataSubsKeys) anyField.add(k)
        if (persistedToken !== null) persisted.add(persistedToken)
      }
      // systemic-24cc60a9db: a hash-only probe runs the document an anonymous caller registered. It is public only when
      // that caller was served every root field. Never a `persisted` token: one there also matches fields by bare name.
      if (
        slot.registeredHash !== null &&
        slot.rootSelections.every(sel => hasSubstantiveKey(data!, sel.responseKey))
      )
        typed.add(documentToken(slot.registeredHash))
    } else {
      let addedData = false
      if (data) {
        for (const sel of slot.rootSelections) {
          if (hasSubstantiveKey(data, sel.responseKey)) {
            typed.add(`${slot.type}:${sel.field}`)
            anyField.add(sel.field)
            addedData = true
          }
        }
        if (!addedData)
          for (const k of dataSubsKeys) {
            anyField.add(k)
            addedData = true
          }
      }
      if (!addedData)
        for (const sel of slot.rootSelections) {
          typed.add(`${slot.type}:${sel.field}`)
          anyField.add(sel.field)
        }
      if (persistedToken !== null) persisted.add(persistedToken)
      if (slot.type === 'persisted' && slot.persistedHash !== null)
        typed.add(documentToken(slot.persistedHash))
    }
  }
  return { typed, anyField, persisted }
}

/** True iff every target slot/root field carries a typed denial bound to it (`path[0]`, or pathless ONLY for a sole root field). */
export function graphqlResponseHasTypedTargetDenial(
  slots: readonly GraphqlSlotInfo[] | null,
  ctrlResJson: unknown,
  isTypedError: (err: unknown) => boolean,
  probeResJson?: unknown,
): boolean {
  if (!slots || slots.length === 0 || slots.some(s => s.truncated)) return false
  const items = Array.isArray(ctrlResJson) ? ctrlResJson : [ctrlResJson]
  if (items.length !== slots.length) return false
  const pItems =
    probeResJson !== undefined
      ? Array.isArray(probeResJson)
        ? probeResJson
        : [probeResJson]
      : null
  const dataSubsIndices =
    pItems && pItems.length === slots.length
      ? slots
          .map((_, i) => i)
          .filter(i => {
            const pi = pItems[i]
            const pd = isRecord(pi) && isRecord(pi.data) ? pi.data : undefined
            return Boolean(
              pd && Object.entries(pd).some(([k, v]) => k !== '__typename' && isSubstantive(v)),
            )
          })
      : []
  const targetSlots = dataSubsIndices.length > 0 ? dataSubsIndices : slots.map((_, i) => i)
  for (const i of targetSlots) {
    const it = items[i],
      slot = slots[i]!
    if (!isRecord(it) || !Array.isArray(it.errors)) return false
    const typedErrs = it.errors.filter(isTypedError)
    if (typedErrs.length === 0) return false
    const pData =
      pItems && isRecord(pItems[i]) && isRecord((pItems[i] as Record<string, unknown>).data)
        ? ((pItems[i] as Record<string, unknown>).data as Record<string, unknown>)
        : undefined
    const probeSubsKeys = pData
      ? Object.keys(pData).filter(k => k !== '__typename' && isSubstantive(pData[k]))
      : []
    const cData = isRecord(it.data) ? (it.data as Record<string, unknown>) : undefined
    const cDataKeys = cData ? Object.keys(cData).filter(k => k !== '__typename') : []
    const selKeys = [...new Set(slot.rootSelections.map(s => s.responseKey))]
    const targetKeys =
      probeSubsKeys.length > 0 ? probeSubsKeys : selKeys.length > 0 ? selKeys : cDataKeys
    const soleRootField =
      slot.rootSelections.length === 1 ||
      (slot.rootSelections.length === 0 && targetKeys.length <= 1 && cDataKeys.length <= 1)
    if (targetKeys.length === 0) {
      if (
        !typedErrs.some(err => !isRecord(err) || !Array.isArray(err.path) || err.path.length === 0)
      )
        return false
      continue
    }
    for (const tk of targetKeys) {
      const canonField = slot.rootSelections.find(s => s.responseKey === tk)?.field ?? tk
      const bound = typedErrs.some(err => {
        const p = isRecord(err) && Array.isArray(err.path) ? err.path : []
        return p.length > 0
          ? typeof p[0] === 'string' && (p[0] === tk || p[0] === canonField)
          : soleRootField
      })
      if (!bound) return false
    }
  }
  return true
}

/** Why the decoded slots are no exact reading of the request (`exact` when they are). */
function fidelityOf({ pairs, overflow, conflict }: ParsedGqlRequest): OperationFidelity {
  if (overflow) return { kind: 'opaque', reason: 'batch_overflow' }
  if (conflict) return { kind: 'opaque', reason: 'url_body_carrier_conflict' }
  if (pairs.some(p => p.truncated)) return { kind: 'opaque', reason: 'graphql_truncated' }
  const unidentified = pairs.some(
    ({ op, env: { persisted: p } }) => op === null && (p.kind === 'none' || p.kind === 'hashless'),
  )
  return unidentified
    ? { kind: 'opaque', reason: 'graphql_persisted_unidentified' }
    : { kind: 'exact' }
}

/**
 * c60-2046d38526: the GraphQL operation the fields of a multipart upload past the parse bound carry: its sole
 * `operations` part, else its `query` / `extensions` fields. `null`: none, or no single reading. It names the operation
 * (and whether it only reads); a URL document alone is not what the upload carries.
 */
export function oversizedGraphqlUpload(
  req: ProtocolRequestView,
): CodecRequestMatch<'graphql'> | null {
  const fields = oversizedMultipartFields(req)
  if (fields === null) return null
  const operations = fields.filter(([name]) => name === UPLOAD_CARRIER_KEY)
  if (operations.length > 1) return null
  const whole = operations.length === 1 ? parseWireJsonText(operations[0]![1].trim()) : null
  if (whole !== null && whole.kind !== 'unique') return null
  const value = whole === null ? decodeFormFields(fields, null).fields : whole.value
  // A scalar carries no envelope, and the URL document beside it would be read instead.
  if (!isRecord(value) && !Array.isArray(value)) return null
  return decodeGraphqlRequest({ ...req, body: { kind: 'pre_parsed_lossy', value } })
}

/** Decode a GraphQL request; `null` when the request is not GraphQL-shaped. */
export function decodeGraphqlRequest(
  req: ProtocolRequestView,
): CodecRequestMatch<'graphql'> | null {
  const parsed = parseGraphqlRequestView(req)
  if (!parsed) return null
  const { isBatch, pairs, overflow } = parsed
  const location: ArgSlot['location'] = req.method === 'GET' ? 'query' : 'body'
  const subOperations = pairs.map(p => opIdOf(p.env, p.op))
  const args: Record<string, unknown> = {}
  const argSlots: ArgSlot[] = []
  pairs.forEach((p, i) => {
    const vars = p.env.variables ?? {}
    const prefix = isBatch ? `${i}.` : ''
    for (const [k, v] of Object.entries(vars)) setOwn(args, `${prefix}${k}`, v)
    argSlots.push(...slotsFromRecord(vars, location, prefix))
  })
  // Overflow is never a read (tail may hide a write; cf. jsonrpc), slots fail closed via `truncated`; hashed reads need GET + sha256.
  const isReadOperation =
    !overflow &&
    pairs.every(p =>
      p.op ? p.op.type === 'query' : req.method === 'GET' && p.env.persisted.kind === 'sha256',
    )
  // Position-preserving batch opId so slot swaps (`[a, b]` vs `[b, a]`) never collide.
  const opId = isBatch
    ? `gql:batch:[${subOperations.join('|')}]${overflow ? ':overflow' : ''}`
    : subOperations[0]!
  return {
    transport: 'graphql',
    isBatch,
    subOperations,
    overflow,
    fidelity: fidelityOf(parsed),
    opId,
    isReadOperation,
    args,
    argSlots,
  }
}

interface OneDecode {
  readonly facts: OutcomeFacts
  readonly substantive: boolean
  readonly data?: unknown
}

function decodeOne(result: unknown, status: number): OneDecode {
  if (!isRecord(result)) return { facts: statusFailureFacts(status), substantive: false }
  const wire = statusFacts(status)
  const data = isRecord(result.data) ? result.data : undefined
  const substantive = data !== undefined && Object.values(data).some(isSubstantive)
  const errors = Array.isArray(result.errors) ? result.errors : []
  if (wire.outcome === 'denied') return { facts: wire, substantive }
  const hits: OutcomeFacts[] = []
  for (const err of errors) {
    // Spring GraphQL / graphql-java `extensions.classification` (`UNAUTHORIZED`/`FORBIDDEN`/...) is a structured code.
    const cls =
      isRecord(err) && isRecord(err.extensions) ? err.extensions.classification : undefined
    const coded = typeof cls === 'string' || typeof cls === 'number' ? classifyErrorCode(cls) : null
    if (coded !== null) {
      hits.push(codeFacts(coded, cls as string | number))
      continue
    }
    const hit = classifyErrorObject(err)
    if (!hit) continue
    if (hit.basis === 'text') {
      const root =
        isRecord(err) && Array.isArray(err.path) && typeof err.path[0] === 'string'
          ? err.path[0]
          : undefined
      // Dismiss a message-only denial only when it names a root field with substantive data; pathless denials fail closed.
      const targetEmpty =
        data === undefined || (root !== undefined ? !hasSubstantiveKey(data, root) : true)
      if (!targetEmpty) continue
    }
    hits.push(hitFacts(hit))
  }
  if (hits.length > 0) return { facts: worstFacts(hits), substantive, ...(data ? { data } : {}) }
  if (wire.outcome !== 'ok') return { facts: wire, substantive }
  // Unclassified errors over an empty result, and a result without `data`, are no answer.
  if ((errors.length > 0 && !substantive) || data === undefined)
    return { facts: { outcome: 'error' }, substantive }
  return { facts: wire, substantive, data }
}

/** Classify a GraphQL response (single or batched), fail-closed: unparseable 2xx bodies are `error`, never `ok`. */
export function decodeGraphqlResponse(res: ProtocolResponseView): CodecResponseDecode {
  return authRedirectDecode(res) ?? hostCeilingDecode(res) ?? decodeGraphqlResults(res)
}

/** The execution results of a reply the host read (an HTTP body, or one GraphQL-over-WS frame payload). */
export function decodeGraphqlResults(
  res: Pick<ProtocolResponseView, 'status' | 'json'>,
): TargetResponseDecode {
  const results = Array.isArray(res.json) ? res.json.slice(0, maxBatchItems) : [res.json]
  const decoded = results.map(r => decodeOne(r, res.status))
  const payload = Array.isArray(res.json) ? decoded.map(d => d.data ?? null) : decoded[0]?.data
  // An oversized batch response floors at `error` (never `ok`): the tail went unclassified.
  if (results.length < (Array.isArray(res.json) ? res.json.length : 1))
    decoded.push({ facts: { outcome: 'error' }, substantive: false })
  return {
    ...worstFacts(decoded.map(d => d.facts)),
    hasSubstantiveData: decoded.some(d => d.substantive),
    ...(payload !== undefined ? { dataPayload: payload } : {}),
  }
}
