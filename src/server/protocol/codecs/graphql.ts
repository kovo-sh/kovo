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
import type {
  ArgSlot,
  CodecRequestMatch,
  CodecResponseDecode,
  ProtocolRequestView,
  ProtocolResponseView,
  SemanticOutcome,
} from '../operation-ir.ts'
import {
  classifyErrorCode,
  classifyErrorObject,
  headerCI,
  isRecord,
  isSubstantive,
  outcomeFromHttpStatus,
  parseJsonLoose,
} from './rest.ts'
import { multipartJsonField, slotsFromRecord, worstOutcome } from './rest.ts'
import { parseGraphqlExecutableDocument } from '../../core/graphql/lexer.ts'
import type { GraphqlToken } from '../../core/graphql/lexer.ts'

type GqlOpType = 'query' | 'mutation' | 'subscription'
export interface GraphqlSlotSelection {
  readonly field: string
  readonly responseKey: string
}
export interface GraphqlSlotInfo {
  readonly opId: string
  readonly type: GqlOpType | 'persisted'
  readonly rootSelections: readonly GraphqlSlotSelection[]
  readonly normalizedQuery: string | null
  readonly persistedHash: string | null
  readonly canonicalSignature: string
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
  readonly persistedHash?: string
}

const MAX_TOKENS = 8_192
const MAX_BATCH = 32
const MAX_FRAG_DEPTH = 8
const SHA256_RE = /^[0-9a-f]{64}$/
/** Own-property write that never mutates a prototype on a `__proto__` key. */
const setOwn = (o: Record<string, unknown>, k: string, value: unknown): void => {
  Object.defineProperty(o, k, { value, enumerable: true, writable: true, configurable: true })
}

/** A record given inline or as a JSON-encoded string (GET query params); `undefined` otherwise. */
function recordOrJson(v: unknown): Record<string, unknown> | undefined {
  if (isRecord(v)) return v
  const parsed = typeof v === 'string' ? parseJsonLoose(v) : undefined
  return isRecord(parsed) ? parsed : undefined
}

function envelopeOf(raw: unknown): GqlEnvelope | null {
  if (!isRecord(raw)) return null
  const variables = recordOrJson(raw.variables)
  const ext = recordOrJson(raw.extensions)
  const pq = recordOrJson(ext?.persistedQuery)
  const rawHash = typeof pq?.sha256Hash === 'string' ? pq.sha256Hash.trim().toLowerCase() : ''
  const persistedHash = rawHash.length > 0 ? rawHash : pq ? 'invalid' : undefined
  const query = typeof raw.query === 'string' ? raw.query : undefined
  if (query === undefined && persistedHash === undefined) return null
  return {
    ...(query !== undefined ? { query } : {}),
    ...(typeof raw.operationName === 'string' && raw.operationName.trim()
      ? { operationName: raw.operationName.trim() }
      : {}),
    ...(variables ? { variables } : {}),
    ...(persistedHash ? { persistedHash } : {}),
  }
}

const TRUNCATED_OP: GqlOperation = {
  type: 'mutation',
  rootFields: [],
  rootSelections: [],
  truncated: true,
}

function selectOperation(env: GqlEnvelope): {
  op: GqlOperation | null
  multiOp: boolean
  truncated: boolean
} {
  if (env.query === undefined) return { op: null, multiOp: false, truncated: false }
  const doc = parseGraphqlExecutableDocument(env.query, env.operationName ?? null)
  // Over-budget: a synthetic truncated slot so the request fails closed (never REST); invalid documents are not GraphQL.
  if (!doc.ok)
    return doc.truncated
      ? { op: TRUNCATED_OP, multiOp: false, truncated: true }
      : { op: null, multiOp: false, truncated: false }
  const multiOp = doc.operations.length > 1
  // Multi-op without `operationName` (or an unknown name) is a spec error: never assume an operation ran.
  if (doc.selected.kind === 'ambiguous') return { op: TRUNCATED_OP, multiOp, truncated: true }
  const chosen = doc.operations[doc.selected.index]!
  const rootSelections = chosen.rootSelections.filter(sel => sel.field !== '__typename')
  const op: GqlOperation = {
    type: chosen.type,
    ...(chosen.name !== null ? { name: chosen.name } : {}),
    rootSelections,
    rootFields: rootSelections.map(sel => sel.field),
    truncated: false,
  }
  return { op, multiOp, truncated: false }
}

/** Canonical opId: persisted queries ALWAYS key on full `sha256Hash` (never client-chosen `operationName`). */
function opIdOf(env: GqlEnvelope, op: GqlOperation | null): string {
  if (!op) return `gql:persisted:${env.persistedHash ?? 'unknown'}`
  if (op.truncated && op.rootFields.length === 0) return 'gql:truncated'
  const fields = [...new Set(op.rootFields)].sort()
  return `gql:${op.type}:${fields.length > 0 ? fields.join(',') : (op.name ?? env.operationName ?? 'anonymous')}`
}

interface ParsedGqlRequest {
  readonly isBatch: boolean
  readonly pairs: ReadonlyArray<{
    readonly env: GqlEnvelope
    readonly op: GqlOperation | null
    readonly multiOp: boolean
    readonly truncated: boolean
  }>
  readonly overflow: boolean
}

function parseGraphqlRequestView(req: ProtocolRequestView): ParsedGqlRequest | null {
  const ct = headerCI(req.headers, 'content-type').toLowerCase()
  const bodyJson = multipartJsonField(req, 'operations') ?? req.bodyJson // multipart upload
  let raws: unknown[]
  // For `application/graphql`, body ALWAYS wins over URL `?query=` so a query param cannot spoof a mutation as a read.
  // `application/graphql+json` / `-response+json` JSON bodies are envelopes; any other graphql-typed body is a raw document.
  const jsonEnv =
    ct.split(';')[0]!.trim() !== 'application/graphql' &&
    (isRecord(bodyJson) || Array.isArray(bodyJson))
  if (ct.includes('application/graphql') && !jsonEnv && typeof req.bodyText === 'string')
    raws = [{ ...req.query, query: req.bodyText }]
  else if (Array.isArray(bodyJson)) raws = bodyJson.slice(0, MAX_BATCH)
  else if (isRecord(bodyJson)) raws = [bodyJson]
  else
    raws =
      typeof req.query.query === 'string' || typeof req.query.extensions === 'string'
        ? [req.query]
        : []
  const envs = raws.map(envelopeOf)
  if (envs.length === 0 || envs.some(e => e === null)) return null
  // Oversized batches (> MAX_BATCH) are never sliced as if complete: every slot fails closed.
  const overflow = Array.isArray(bodyJson) && bodyJson.length > MAX_BATCH
  const pairs = (envs as GqlEnvelope[]).map(env => {
    const s = selectOperation(env)
    return { env, ...s, truncated: s.truncated || overflow }
  })
  if (pairs.some(p => p.op === null && p.env.persistedHash === undefined)) return null
  return { isBatch: Array.isArray(bodyJson), pairs, overflow }
}

/** Per-slot GraphQL inspection for kernel binding (query/hash signature + resolved root fields). */
export function inspectGraphqlRequestView(req: ProtocolRequestView): GraphqlSlotInfo[] | null {
  const parsed = parseGraphqlRequestView(req)
  if (!parsed) return null
  return parsed.pairs.map(({ env, op, multiOp, truncated }) => {
    const normalizedQuery =
      typeof env.query === 'string' ? env.query.replace(/\s+/g, ' ').trim() : null
    const persistedHash = env.persistedHash ?? null
    const opPart = multiOp ? `|op:${op?.name ?? ''}` : ''
    const canonicalSignature =
      normalizedQuery !== null
        ? `q:${normalizedQuery}${opPart}${persistedHash ? `|p:${persistedHash}` : ''}`
        : `p:${persistedHash ?? 'unknown'}`
    return {
      opId: opIdOf(env, op),
      type: op ? op.type : 'persisted',
      rootSelections: op ? op.rootSelections : [],
      normalizedQuery,
      persistedHash,
      canonicalSignature,
      truncated,
      operationName: op?.name ?? null,
    }
  })
}

/** Extract canonical GraphQL root-field / persisted-hash overlap tokens for public-route veto checks. */
export function graphqlOverlapSets(
  slots: readonly GraphqlSlotInfo[],
  resJson: unknown,
  side: 'anon' | 'probe',
): { typed: Set<string>; anyField: Set<string>; persisted: Set<string> } {
  const typed = new Set<string>(),
    anyField = new Set<string>(),
    persisted = new Set<string>()
  const items = Array.isArray(resJson) ? resJson : [resJson]
  for (let i = 0; i < slots.length; i += 1) {
    const slot = slots[i]!
    const item =
      i < items.length && isRecord(items[i]) ? (items[i] as Record<string, unknown>) : undefined
    const data = item && isRecord(item.data) ? item.data : undefined
    const dataSubsKeys = data
      ? Object.keys(data).filter(k => k !== '__typename' && isSubstantive(data[k]))
      : []
    if (side === 'anon') {
      if (dataSubsKeys.length === 0) continue
      for (const sel of slot.rootSelections) {
        if (isSubstantive(data![sel.responseKey])) {
          typed.add(`${slot.type}:${sel.field}`)
          anyField.add(sel.field)
        }
      }
      if (slot.rootSelections.length === 0) {
        for (const k of dataSubsKeys) anyField.add(k)
        if (slot.persistedHash) persisted.add(slot.persistedHash)
      }
    } else {
      let addedData = false
      if (data) {
        for (const sel of slot.rootSelections) {
          if (isSubstantive(data[sel.responseKey])) {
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
      if (slot.persistedHash) persisted.add(slot.persistedHash)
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

/** Decode a GraphQL request; `null` when the request is not GraphQL-shaped. */
export function decodeGraphqlRequest(req: ProtocolRequestView): CodecRequestMatch | null {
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
  // Overflow is never a read (tail may hide a write; cf. jsonrpc-ws), slots fail closed via `truncated`; hashed reads need GET + sha256.
  const isReadOperation =
    !overflow &&
    pairs.every(p =>
      p.op
        ? p.op.type === 'query'
        : req.method === 'GET' && SHA256_RE.test(p.env.persistedHash ?? ''),
    )
  // Position-preserving batch opId so slot swaps (`[a, b]` vs `[b, a]`) never collide.
  const opId = isBatch
    ? `gql:batch:[${subOperations.join('|')}]${overflow ? ':overflow' : ''}`
    : subOperations[0]!
  return {
    opId,
    isReadOperation,
    ...(isBatch ? { isBatch: true, subOperations } : {}),
    args,
    argSlots,
  }
}

interface OneDecode {
  readonly outcome: SemanticOutcome
  readonly reason?: string
  readonly substantive: boolean
  readonly data?: unknown
}

function decodeOne(result: unknown, status: number): OneDecode {
  const httpBase = outcomeFromHttpStatus(status)
  if (!isRecord(result))
    return { outcome: httpBase === 'ok' ? 'error' : httpBase, substantive: false }
  const data = isRecord(result.data) ? result.data : undefined
  const substantive = data !== undefined && Object.values(data).some(isSubstantive)
  const errors = Array.isArray(result.errors) ? result.errors : []
  if (httpBase === 'denied') return { outcome: 'denied', reason: `http_${status}`, substantive }
  const hits: Array<{ outcome: SemanticOutcome; reason: string }> = []
  for (const err of errors) {
    // Spring GraphQL / graphql-java `extensions.classification` (`UNAUTHORIZED`/`FORBIDDEN`/...) is a structured code.
    const cls =
      isRecord(err) && isRecord(err.extensions)
        ? classifyErrorCode(err.extensions.classification)
        : null
    const hit = cls
      ? { outcome: cls, reason: String(err.extensions.classification).toUpperCase() }
      : classifyErrorObject(err)
    if (!hit) continue
    if (hit.reason === 'message') {
      const root =
        isRecord(err) && Array.isArray(err.path) && typeof err.path[0] === 'string'
          ? err.path[0]
          : undefined
      // Dismiss a message-only denial only when it names a root field with substantive data; pathless denials fail closed.
      const targetEmpty =
        data === undefined || (root !== undefined ? !isSubstantive(data[root]) : true)
      if (!targetEmpty) continue
    }
    hits.push(hit)
  }
  if (hits.length > 0) {
    const outcome = worstOutcome(hits.map(h => h.outcome))
    return {
      outcome,
      reason: hits.find(h => h.outcome === outcome)!.reason,
      substantive,
      ...(data ? { data } : {}),
    }
  }
  if (httpBase !== 'ok') return { outcome: httpBase, substantive }
  if (errors.length > 0 && !substantive)
    return { outcome: 'error', reason: 'unclassified_errors', substantive }
  if (data === undefined) return { outcome: 'error', reason: 'missing_data', substantive: false }
  return { outcome: 'ok', substantive, data }
}

/** Classify a GraphQL response (single or batched), fail-closed: unparseable 2xx bodies are `error`, never `ok`. */
export function decodeGraphqlResponse(res: ProtocolResponseView): CodecResponseDecode {
  const results = Array.isArray(res.json) ? res.json.slice(0, MAX_BATCH) : [res.json]
  const decoded = results.map(r => decodeOne(r, res.status))
  const payload = Array.isArray(res.json) ? decoded.map(d => d.data ?? null) : decoded[0]?.data
  // An oversized batch response floors at `error` (never `ok`): the tail went unclassified.
  if (results.length < (Array.isArray(res.json) ? res.json.length : 1))
    decoded.push({ outcome: 'error', reason: 'batch_overflow', substantive: false })
  const outcome = worstOutcome(decoded.map(d => d.outcome))
  const reason = decoded.find(d => d.outcome === outcome)?.reason
  return {
    outcome,
    ...(outcome === 'denied' ? { denialReason: reason ?? 'graphql_error' } : {}),
    hasSubstantiveData: decoded.some(d => d.substantive),
    ...(payload !== undefined ? { dataPayload: payload } : {}),
  }
}

const hasOwn = Object.prototype.hasOwnProperty
const GQL_ID_LEAVES: ReadonlySet<string> = new Set(
  'id uuid resourceid objectid recordid entityid itemid'.split(' '),
)
const GQL_LIST_WRAPPERS: ReadonlySet<string> = new Set(
  'edges node nodes items records entries results data'.split(' '),
)
const MAX_GQL_ARG_DEPTH = 6

interface GqlTok {
  readonly k: 'n' | 's' | 'd' | 'p'
  readonly v: string
}
interface GqlSelNode {
  readonly out: string
  readonly f: string
  readonly dirs: readonly string[]
  readonly argAt?: number
  readonly ch: readonly GqlSelNode[]
}
const GQL_TOK_KIND: Readonly<Record<GraphqlToken['kind'], GqlTok['k']>> = {
  name: 'n',
  string: 's',
  int: 'd',
  float: 'd',
  punct: 'p',
}
const isP = (tk: GqlTok | undefined, v: string): boolean => tk?.k === 'p' && tk.v === v
const isCondDir = (ds: readonly string[]): boolean =>
  ds.some(d => /^@(?:skip|include|defer|stream|on\()/.test(d))

type LitR = { ok: boolean; has: boolean; val?: unknown; next: number }
function parseGqlLit(
  t: readonly GqlTok[],
  i: number,
  d: number,
  vars: Readonly<Record<string, unknown>>,
): LitR {
  const no = (nx: number): LitR => ({ ok: false, has: false, next: nx }),
    tk = t[i]
  if (d > MAX_GQL_ARG_DEPTH || !tk) return no(i)
  if (isP(tk, '$')) {
    if (t[i + 1]?.k !== 'n') return no(i + 1)
    const nm = t[i + 1]!.v,
      has = hasOwn.call(vars, nm) && vars[nm] !== undefined
    return { ok: true, has, ...(has ? { val: vars[nm] } : {}), next: i + 2 }
  }
  if (tk.k === 's') return { ok: true, has: true, val: tk.v, next: i + 1 }
  if (tk.k === 'd') return { ok: true, has: true, val: Number(tk.v), next: i + 1 }
  if (tk.k === 'n')
    return {
      ok: true,
      has: true,
      val: tk.v === 'true' ? true : tk.v === 'false' ? false : tk.v === 'null' ? null : tk.v,
      next: i + 1,
    }
  if (isP(tk, '[')) {
    const arr: unknown[] = []
    let j = i + 1
    while (j < t.length && !isP(t[j], ']')) {
      const r = parseGqlLit(t, j, d + 1, vars)
      if (!r.ok) return r
      if (r.has) arr.push(r.val)
      j = r.next
    }
    return j < t.length ? { ok: true, has: true, val: arr, next: j + 1 } : no(j)
  }
  if (isP(tk, '{')) {
    const obj: Record<string, unknown> = {}
    let j = i + 1
    while (j < t.length && !isP(t[j], '}')) {
      if (t[j]?.k !== 'n' || !isP(t[j + 1], ':')) return no(j)
      const r = parseGqlLit(t, j + 2, d + 1, vars)
      if (!r.ok) return r
      if (r.has) setOwn(obj, t[j]!.v, r.val)
      j = r.next
    }
    return j < t.length ? { ok: true, has: true, val: obj, next: j + 1 } : no(j)
  }
  return no(i)
}
function skipParens(t: readonly GqlTok[], i: number): number {
  let d = 0,
    j = i
  while (j < t.length) {
    if (isP(t[j], '(')) d += 1
    else if (isP(t[j], ')') && --d === 0) return j + 1
    j += 1
  }
  return t.length
}
function readDirs(t: readonly GqlTok[], i: number): [string[], number] {
  const dirs: string[] = []
  let j = i
  while (isP(t[j], '@') && t[j + 1]?.k === 'n') {
    const nm = t[j + 1]!.v.toLowerCase()
    j += 2
    let a = ''
    if (isP(t[j], '(')) {
      const e = skipParens(t, j)
      a = t
        .slice(j, e)
        .map(x => x.v)
        .join('')
      j = e
    }
    dirs.push(`@${nm}${a}`)
  }
  return [dirs, j]
}
function parseOpVars(
  t: readonly GqlTok[],
  start: number,
  raw: Readonly<Record<string, unknown>>,
): Record<string, unknown> | null {
  const eff: Record<string, unknown> = {},
    adv = (x: number): number => (isP(t[x], '(') ? skipParens(t, x) : x + 1)
  let j = start + 1
  while (j < t.length && !isP(t[j], ')')) {
    if (isP(t[j], '$') && t[j + 1]?.k === 'n') {
      const vn = t[j + 1]!.v
      j += 2
      if (hasOwn.call(raw, vn) && raw[vn] !== undefined) setOwn(eff, vn, raw[vn])
      while (j < t.length && !isP(t[j], '=') && !isP(t[j], ')') && !isP(t[j], '$')) j = adv(j)
      if (isP(t[j], '=')) {
        const dr = parseGqlLit(t, j + 1, 1, eff)
        if (!dr.ok) return null
        if (dr.has && !hasOwn.call(eff, vn)) setOwn(eff, vn, dr.val)
        j = dr.next
      }
      while (j < t.length && !isP(t[j], ')') && !isP(t[j], '$')) j = adv(j)
      continue
    }
    j = adv(j)
  }
  return j < t.length ? eff : null
}
function parseSelSet(
  t: readonly GqlTok[],
  start: number,
  d: number,
): [GqlSelNode[], number] | null {
  if (d > MAX_GQL_ARG_DEPTH + 2 || !isP(t[start], '{')) return null
  const nodes: GqlSelNode[] = []
  let j = start + 1
  while (j < t.length && !isP(t[j], '}')) {
    if (isP(t[j], '...')) {
      j += 1
      const ex: string[] = []
      if (t[j]?.k === 'n' && t[j]!.v === 'on') {
        if (t[j + 1]?.k !== 'n') return null
        ex.push(`@on(${t[j + 1]!.v})`)
        j += 2
      } else if (t[j]?.k === 'n') {
        const sp = `...${t[j]!.v}`,
          [dr, nx] = readDirs(t, j + 1)
        j = nx
        nodes.push({ out: sp, f: sp, dirs: dr, ch: [] })
        continue
      }
      const [dr, nx] = readDirs(t, j),
        inner = parseSelSet(t, nx, d + 1)
      if (!inner) return null
      for (const n of inner[0]) nodes.push({ ...n, dirs: [...ex, ...dr, ...n.dirs] })
      j = inner[1]
      continue
    }
    if (t[j]?.k !== 'n') {
      j += 1
      continue
    }
    const out = t[j]!.v.toLowerCase()
    let f = out
    j += 1
    if (isP(t[j], ':') && t[j + 1]?.k === 'n') {
      f = t[j + 1]!.v.toLowerCase()
      j += 2
    }
    let argAt: number | undefined
    if (isP(t[j], '(')) {
      argAt = j
      j = skipParens(t, j)
    }
    const [dr, nx] = readDirs(t, j)
    j = nx
    let ch: GqlSelNode[] = []
    if (isP(t[j], '{')) {
      const sub = parseSelSet(t, j, d + 1)
      if (!sub) return null
      ch = sub[0]
      j = sub[1]
    }
    if (f !== '__typename')
      nodes.push({ out, f, dirs: dr, ...(argAt !== undefined ? { argAt } : {}), ch })
  }
  return j < t.length ? [nodes, j + 1] : null
}
function resolveTree(
  nodes: readonly GqlSelNode[],
  frags: ReadonlyMap<
    string,
    { onType: string; dirs: readonly string[]; nodes: readonly GqlSelNode[] }
  >,
  seen: ReadonlySet<string>,
  d: number,
  b = { n: 0 },
): GqlSelNode[] | null {
  if (d > MAX_FRAG_DEPTH) return null
  const out: GqlSelNode[] = []
  for (const n of nodes) {
    if ((b.n += 1) > MAX_TOKENS) return null // diamond fragment DAG visit budget (fail-closed, never exponential)
    if (n.f.startsWith('...')) {
      const fn = n.f.slice(3),
        tgt = frags.get(fn)
      if (!tgt || seen.has(fn)) return null
      const ns = new Set(seen)
      ns.add(fn)
      const exp = resolveTree(tgt.nodes, frags, ns, d + 1, b)
      if (!exp) return null
      for (const e of exp)
        out.push({ ...e, dirs: [`@on(${tgt.onType})`, ...tgt.dirs, ...n.dirs, ...e.dirs] })
    } else {
      const ch = resolveTree(n.ch, frags, seen, d + 1, b)
      if (!ch) return null
      out.push({ ...n, ch })
    }
  }
  return out
}
function collectPathArgs(
  t: readonly GqlTok[],
  nodes: readonly GqlSelNode[],
  pfx: string,
  vars: Readonly<Record<string, unknown>>,
  out: Record<string, unknown>,
): boolean {
  for (const n of nodes) {
    const path = pfx ? `${pfx}.${n.out}` : n.out
    if (n.argAt !== undefined) {
      let j = n.argAt + 1
      while (j < t.length && !isP(t[j], ')')) {
        if (t[j]?.k !== 'n' || !isP(t[j + 1], ':')) return false
        const vr = parseGqlLit(t, j + 2, 1, vars)
        if (!vr.ok) return false
        if (vr.has) {
          const key = `${path}.${t[j]!.v}`
          if (hasOwn.call(out, key) && JSON.stringify(out[key]) !== JSON.stringify(vr.val))
            return false
          setOwn(out, key, vr.val)
        }
        j = vr.next
      }
      if (j >= t.length) return false
    }
    if (!collectPathArgs(t, n.ch, path, vars, out)) return false
  }
  return true
}
function itemHasDirectId(nodes: readonly GqlSelNode[], wrap: number): boolean {
  let found = false
  for (const n of nodes) {
    if (n.ch.length === 0 && GQL_ID_LEAVES.has(n.f)) {
      if (isCondDir(n.dirs) || !GQL_ID_LEAVES.has(n.out)) return false
      found = true
    } else if (
      wrap < 2 &&
      n.ch.length > 0 &&
      GQL_LIST_WRAPPERS.has(n.f) &&
      !isCondDir(n.dirs) &&
      itemHasDirectId(n.ch, wrap + 1)
    )
      found = true
  }
  return found
}
const sigTree = (ns: readonly GqlSelNode[]): string =>
  ns
    .map(
      n =>
        `${n.out === n.f ? n.f : `${n.out}:${n.f}`}${[...n.dirs].sort().join('')}${n.ch.length ? `{${sigTree(n.ch)}}` : ''}`,
    )
    .sort()
    .join(',')

/** Fail-closed tree parse over the spec-valid token stream of the single lexer; shorthand `{...}` is a `query`. */
export function parseGraphqlDocument(query: string) {
  const doc = parseGraphqlExecutableDocument(query, null)
  if (!doc.ok) return null
  const t: GqlTok[] = doc.tokens.map(tk => ({ k: GQL_TOK_KIND[tk.kind], v: tk.value }))
  const frags = new Map<string, { onType: string; dirs: string[]; nodes: GqlSelNode[] }>()
  const ops: Array<{
    kind: GqlOpType
    name?: string
    varAt?: number
    dirs: string[]
    nodes: GqlSelNode[]
  }> = []
  let i = 0
  while (i < t.length) {
    const tk = t[i]!
    if (isP(tk, '{')) {
      const s = parseSelSet(t, i, 0)
      if (!s) return null
      ops.push({ kind: 'query', dirs: [], nodes: s[0] })
      i = s[1]
      continue
    }
    if (tk.k === 'n' && tk.v === 'fragment' && t[i + 1]?.k === 'n') {
      const fn = t[i + 1]!.v
      i += 2
      if (!(t[i]?.k === 'n' && t[i]!.v === 'on' && t[i + 1]?.k === 'n')) return null
      const onType = t[i + 1]!.v
      const [dirs, nx] = readDirs(t, i + 2)
      i = nx
      if (!isP(t[i], '{')) return null
      const s = parseSelSet(t, i, 0)
      if (!s) return null
      frags.set(fn, { onType, dirs, nodes: s[0] })
      i = s[1]
      continue
    }
    if (tk.k === 'n' && (tk.v === 'query' || tk.v === 'mutation' || tk.v === 'subscription')) {
      const kind: GqlOpType = tk.v
      i += 1
      const name = t[i]?.k === 'n' ? t[i++]!.v : undefined
      const varAt = isP(t[i], '(') ? i : undefined
      if (varAt !== undefined) i = skipParens(t, i)
      const [dirs, nx] = readDirs(t, i)
      i = nx
      if (!isP(t[i], '{')) return null
      const s = parseSelSet(t, i, 0)
      if (!s) return null
      ops.push({
        kind,
        ...(name ? { name } : {}),
        ...(varAt !== undefined ? { varAt } : {}),
        dirs,
        nodes: s[0],
      })
      i = s[1]
      continue
    }
    return null
  }
  return { t, frags, ops }
}

/** Fail-closed GraphQL operation selection signature, unconditional direct-`id` check, and path-keyed inline arg extraction. */
export function parseGraphqlOperationSelection(
  query: string,
  opName?: string,
  rawVars?: Readonly<Record<string, unknown>>,
): { sig: string; hasDirectId: boolean; inlineArgs: Record<string, unknown> } | null {
  const doc = parseGraphqlDocument(query)
  if (!doc) return null
  const { t, frags, ops } = doc
  const ch = opName ? ops.find(o => o.name === opName) : ops.length === 1 ? ops[0] : undefined
  if (!ch?.nodes.length) return null
  // Operation directives ride every root node (signature + direct-`id` gate).
  const tree = resolveTree(ch.nodes, frags, new Set(), 0)
  if (!tree?.length) return null
  const res = ch.dirs.length ? tree.map(r => ({ ...r, dirs: [...ch.dirs, ...r.dirs] })) : tree
  const inlineArgs: Record<string, unknown> = {}
  // R6-BYPASS-3: opaque definition directives may filter invisibly; the arg view fails closed.
  const defDirs = ch.dirs.length > 0 || [...frags.values()].some(f => f.dirs.length > 0)
  if (rawVars !== undefined && defDirs) return null
  if (rawVars !== undefined) {
    const eff = ch.varAt !== undefined ? parseOpVars(t, ch.varAt, rawVars) : {}
    if (!eff || !collectPathArgs(t, res, '', eff, inlineArgs)) return null
  }
  return {
    sig: sigTree(res),
    hasDirectId: res.every(r => !isCondDir(r.dirs) && itemHasDirectId(r.ch, 0)),
    inlineArgs,
  }
}
