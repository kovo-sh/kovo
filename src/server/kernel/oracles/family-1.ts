import type { RecordedRequest } from '../support/evidence-binding.ts'
import { parseDelimitedTable } from '../../core/http/csv-wire-codec.ts'
import { isReadMethod, routeFamily } from '../../oracle-invariants.ts'
import type { HydratableEntry } from '../../v8-oracle-hydrate.ts'
import { SENSITIVE_DATA_KEY_RE, SESSION_TOK_RE } from './effect-typing.ts'
import { evaluateOriginParity, type OriginBearing } from '../support/v8-family-evidence.ts'
import {
  B_ERR,
  B_FALSE,
  B_TRUE,
  hasOwnSafe,
  isErrorOrDeniedBatchObj,
  isObj,
  isOk,
  normKey,
  normStr,
  ownEntries,
  ownVal,
  PROTO_KEY_RE,
  splitPq,
  stepPq,
  tryDecodeSeg,
  uwords,
} from '../support/hydrated-entry-primitives.ts'
import { readBodyJson, type StepJsonSource } from '../support/json-leaves.ts'
import {
  KERNEL_JSON_WALK_MAX_DEPTH,
  leafVisitor,
  walkJsonBounded,
  type BoundedJsonResult,
  type BoundedJsonWalk,
  type JsonEntryDecision,
} from '../support/bounded-json-walk.ts'

export {
  hasOwnSafe,
  isErrorOrDeniedBatchObj,
  isObj,
  isOk,
  normKey,
  normStr,
  ownEntries,
  ownVal,
  PROTO_KEY_RE,
  splitPq,
  stepPq,
  tryDecodeSeg,
} from '../support/hydrated-entry-primitives.ts'

export type V8OracleFamily =
  | 'dual_tenant_abac'
  | 'temporal_revocation'
  | 'economic_conservation'
  | 'cryptographic_scope_replay'
  | 'parser_cache_differential'
  | 'cross_surface_pivot'
export type V8SurfaceKind =
  | 'http'
  | 'graphql'
  | 'ws'
  | 'sse'
  | 'browser'
  | 'webhook'
  | 'async_job'
  | 'idp'
  | 'cdn'
  | 'storage'
export type CausalBindingKind =
  | 'value_binding'
  | 'derived_crypto_binding'
  | 'state_transition_binding'
  | 'async_pivot_binding'
export type SignatureVerifier = (record: HostSignedRecord) => boolean
export type StrMap = Readonly<Record<string, string>>
export type HEntry = HydratableEntry
export type HRec = HostSignedRecord

export interface HostSignedRecord {
  id: string
  hostSignature: string
  timestampMs: number
  /**
   * QA-799F24772 residual: the exchange's raw host clock span (ms; `host-order.ts` `clockSpanOf` picks entry, else step).
   * Absent when untimed; copied raw so a one-sided / malformed span stays malformed for the host-order comparator.
   */
  startedAt?: number
  endedAt?: number
  status?: number | null
  method?: string
  route?: string
  pathAndQuery?: string
  surface?: V8SurfaceKind
  actorId?: string | null
  tenantId?: string | null
  entityId?: string | null
  body?: string
  json?: unknown
  requestHeaders?: StrMap | null
  responseHeaders?: StrMap | null
  requestBody?: string | null
  capabilityHandle?: string | null
  artifactDigest?: string | null
  derivedFromCapabilityId?: string | null
  origin?: string
}

export interface WithVerifier {
  verifySignature?: SignatureVerifier
}
export const words = (s: string): ReadonlySet<string> => new Set(s.split(' '))
export const hwords = (s: string): ReadonlySet<string> =>
  new Set(s.split(' ').flatMap(w => (w.includes('_') ? [w, w.replaceAll('_', '-')] : [w])))
export const rmap = (s: string): StrMap =>
  Object.fromEntries(
    s
      .split(' ')
      .filter(Boolean)
      .map(p => p.split(':') as [string, string]),
  )
export const normRoute = (r: string | null | undefined): string =>
  (normStr(r).split('?')[0] ?? '').replace(/\/+$/, '').toLowerCase()
export const isRedirect = (s: number | null | undefined): boolean =>
  s === 301 || s === 302 || s === 303 || s === 307 || s === 308
export const isReadVerb = (m: string | null | undefined): boolean => isReadMethod(normStr(m))
export const allPos = (...vs: number[]): boolean => vs.every(v => Number.isFinite(v) && v >= 0)
export const round6 = (n: number): number => Number(n.toFixed(6))
export const cmpStr = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)
export const ownStr = (m: StrMap | undefined, k: string | null | undefined): string | undefined =>
  m && k && hasOwnSafe(m, k) && typeof m[k] === 'string' ? m[k] : undefined
export const mapReason = (m: StrMap, k: string): string => (hasOwnSafe(m, k) ? m[k]! : k)
export const diffBoth = (a: string, b: string): boolean => Boolean(a && b && a !== b)
/** Fail closed: true unless both records name the same non-blank actor (a blank actor is unattested, never a
 * wildcard that matches any principal). */
export const actorUnbound = (a: HRec, b: HRec): boolean => {
  const ka = normKey(a.actorId)
  return !ka || ka !== normKey(b.actorId)
}
export const routeMismatch = (a: HRec, b: HRec): boolean =>
  diffBoth(normRoute(a.route), normRoute(b.route))

const hasProtoKey = (o: Record<string, unknown>): boolean =>
  Object.keys(o).some(k => PROTO_KEY_RE.test(k))
export const unwrap1 = (root: Record<string, unknown>): Record<string, unknown> | null => {
  if (hasProtoKey(root)) return null
  const es = Object.entries(root),
    v = es.length === 1 ? es[0]![1] : null
  return isObj(v) ? (hasProtoKey(v) ? null : v) : root
}
export const lbls = (control: string, variant: string, readback?: string, prime?: string) => ({
  control,
  variant,
  ...(readback ? { readback } : {}),
  ...(prime ? { prime } : {}),
})
export const stepRt = (e: HEntry): string => e.step.route ?? e.step.pathAndQuery ?? ''
export const entryFam = (e: HEntry): string => routeFamily(stepRt(e))
/** The `ownEntries` key rule for a bounded walk: a prototype-named key is never read. */
export const isPlainKey = (k: string): boolean => hasOwnSafe({ [k]: 0 }, k)
/** What a search does at one object or entry: a hit ends it, else the value is walked or pruned. */
export type JsonSearchStep<R> = { readonly hit: R } | 'descend' | 'skip'
/**
 * L7-02: first hit of a pre-order object search over the registered kernel walk budget (every array element, no private
 * depth or prefix cage). `onObject` sees each object before its entries. `ok(null)` only after a whole walk; past a
 * ceiling with no hit it is `exhausted`, never "absent".
 */
export function findInJson<R>(
  root: unknown,
  onObject: (es: [string, unknown][], obj: Record<string, unknown>) => JsonSearchStep<R>,
  onEntry: (key: string, value: unknown) => JsonSearchStep<R>,
): BoundedJsonResult<R | null> {
  let found: { readonly hit: R } | null = null
  const walk = walkJsonBounded(
    root,
    leafVisitor(() => undefined, {
      skipObject: obj => {
        if (found !== null) return true
        const next = onObject(ownEntries(obj), obj)
        if (typeof next !== 'string') found = next
        return next !== 'descend'
      },
      onEntry: (k, v): JsonEntryDecision => {
        if (found !== null) return 'halt'
        if (!isPlainKey(k)) return 'skip'
        const next = onEntry(k, v)
        if (typeof next === 'string') return next
        found = next
        return 'halt'
      },
    }),
  )
  const got = found as { readonly hit: R } | null
  if (got !== null) return { kind: 'ok', value: got.hit }
  return walk.kind === 'budget_exhausted'
    ? { kind: 'exhausted', reason: walk.ceiling }
    : { kind: 'ok', value: null }
}
export const originErr = (
  a: OriginBearing | null | undefined,
  b: OriginBearing | null | undefined,
  pfx = '',
): string | null => {
  const r = evaluateOriginParity(a, b)
  return r.ok ? null : `${pfx}${r.rejectedBy}`
}
export const MIN_SIG_LEN = 8,
  DEFAULT_TOL = 1e-6
export const FINALIZED_STATES = words(
  'fulfilled completed captured released settled paid shipped delivered disbursed',
)
export const ERROR_ONLY_KEYS = words(
  'error errors message detail code status statusCode ok success',
)
export const TENANT_MARKER_KEYS = uwords(
  'tenant tenant_id org org_id organization_id workspace_id ownertenant owner_tenant_id merchant_id',
)
const TEXT_TENANT_PAIR_RE =
  /^\s*["']?([A-Za-z][\w-]{1,40})["']?\s*[,:=\t]\s*["']?([\w.@-]{2,64})["']?\s*$/
const TEXT_TENANT_NOISE_RE =
  /^(?:tenant(?:_?id)?|org(?:_?id)?|organization|workspace|unknown|none|null|n\/a|na|true|false)$/
export const BATCH_DENIAL_KEYS = uwords(
  `${B_ERR} errors ${B_TRUE} unauthorised refused failures blocked disallowed skipped missing not_found ` +
    'inaccessible unaccessible invalid requested_id requested_ids input_id input_ids',
)
const BATCH_NON_DATA_KEYS = uwords(
  `${B_FALSE} id record_id item_id entity_id object_id secret_id resource_id message detail details ` +
    'reason code status status_code status_text http_status found exists index idx',
)
// Identifier-shaped keys only (tested on the raw and lower-cased key): an exact identity key, a snake `_id` suffix,
// or a camel `Id` suffix. Never a bare `id` tail (`paid`, `valid`, `void`).
const BATCH_ID_KEY_RE = /^(?:(id|key|slug|ref|uuid|guid)|.*_(?:id|uuid|guid)|.*[a-z0-9]I[dD])$/
const idKeyMatch = (k: string): RegExpExecArray | null =>
  BATCH_ID_KEY_RE.exec(k) ?? BATCH_ID_KEY_RE.exec(k.toLowerCase())
// An identity key in any spelling (`id`, `ID`, `_id`, `uuid`, `slug`, `ref`): the exact arm after case fold.
const unscored = (k: string): string => {
  const lk = k.trim().toLowerCase()
  return lk.startsWith('_') ? lk.slice(1) : lk
}
const isAliasIdKey = (k: string): boolean => idKeyMatch(unscored(k))?.[1] !== undefined
// The row's own identity: its exact `id` / `_id` (any case) when it carries one, so sibling aliases (`slug`, `uuid`,
// `key`, `ref`) are plain attributes; only a row without one falls back to every alias spelling.
const ownIdentityVals = (obj: Record<string, unknown>): unknown[] => {
  const es = ownEntries(obj).filter(([, v]) => v != null)
  const ids = es.filter(([k]) => unscored(k) === 'id')
  return (ids.length > 0 ? ids : es.filter(([k]) => isAliasIdKey(k))).map(([, v]) => v)
}
// A denial echo key (`requested_id`) never names the returned record, and no key (`postId`, `ref`) names it when the
// row's own identity names a different record (an own row referencing the target).
const bindsBatchId = (obj: Record<string, unknown>, k: string, needle: string): boolean =>
  !BATCH_DENIAL_KEYS.has(k.trim().toLowerCase()) &&
  idKeyMatch(k) !== null &&
  ownIdentityVals(obj).every(v => String(v).trim() === needle)
export const URL_OR_PATH_VAL_RE =
  /^(?:https?:\/\/\S+|\/[A-Za-z0-9._~/%?&=:@+-]+|[A-Za-z0-9._-]+\/[A-Za-z0-9._~/%-]*)$/
const HANDLE_EXACT_KEYS = uwords(
  'code signature hmac mac nonce redirect location etag checksum hash digest prefix cursor cache_key artifact_key file_key object_key storage_key',
)
const HANDLE_SUFFIX_RE = /(?:token|handle|url|uri|href|link|path|sig)$/i
export const isHandleKey = (k: string): boolean =>
  HANDLE_EXACT_KEYS.has(k.toLowerCase()) || HANDLE_SUFFIX_RE.test(k)
export const ID_KEY_RE = /^(?:id|key|ref|trace)$|(?:^|[a-z0-9_])(?:_id|Id)$/
export const SCOPE_KEY_RE =
  /^(?:tenant|org|organization|workspace|owner|user|actor|merchant|account|roles?|email(?:_?raw)?|origin|via|mode|source|reason)(?:_?id|_?slug)?$/i
// Metadata-key tokens feed fail-closed vetoes (masked read, job / handle stub): dropping one turns a veto into a
// confirmation, so locale spellings (`horodatage`, `creado_en`, `statut`) are never pruned as dead weight.
const META_NUM_WORDS =
  'ts ttl eta exp iat nbf age retries attempts progress priority count size bytes length horodatage timestamp expires expiry'
const META_NUM_EXACT = words(META_NUM_WORDS)
const META_EXACT = uwords(
  `${META_NUM_WORDS} ok success status status_code state kind type format scope scopes queued pending accepted ` +
    'created updated processed verified revoked linked cached primed active redeemed redacted',
)
const META_SFX_RE = /(?:_(?:en|am)|at|ms|sec|in|ts|status|state|kind|type|slug|key)$/i,
  META_NUM_SFX_RE = /(?:_(?:en|am)|at|ms|sec|in|ts)$/i
export const isMetaKey = (k: string): boolean =>
  META_EXACT.has(k.toLowerCase()) || META_SFX_RE.test(k)
const HTTP_ST_KEY_RE = /^(?:status|status_?code|code|estado|statut)$/i
export const S_SUB = 1,
  S_URL = 2,
  S_TOK = 4,
  S_HID = 8,
  S_TS = 16,
  S_BOOL = 32,
  S_ST = 64
export const S_LOG = 128,
  S_BY = 256,
  S_AT = 512,
  S_TEN = 1024,
  S_WRAP = 2048,
  S_PEND = 4096
export const S_ANCHOR = S_HID | S_URL | S_TOK | S_LOG,
  S_SIGNAL = S_URL | S_TOK | S_TS | S_ST | S_LOG | S_BOOL | S_PEND
/** `walk` is shared by nested scans: one registered node budget per payload; `clipped` once anything went unread. */
export type StubScan = {
  n: number
  dom: number
  f: number
  readonly walk: { nodes: number; clipped: boolean }
}
export const isHttpSt = (k: string, v: number): boolean =>
  Number.isInteger(v) && v >= 100 && v <= 599 && HTTP_ST_KEY_RE.test(k)
export const isEpochMs = (v: number): boolean => v >= 1_000_000_000 && v <= 9_999_999_999_999
export const isMetaNum = (k: string, v: number): boolean =>
  isHttpSt(k, v) || isEpochMs(v) || META_NUM_EXACT.has(k.toLowerCase()) || META_NUM_SFX_RE.test(k)
export function isStatusLogTuple(obj: Record<string, unknown>): boolean {
  const es = ownEntries(obj).filter(([, v]) => v !== null && v !== undefined && v !== '')
  if (es.length < 3 || es.length > 6) return false
  let f = 0,
    prose = 0
  for (const [k, v] of es) {
    if (typeof v === 'object' || SENSITIVE_DATA_KEY_RE.test(k)) return false
    if (typeof v === 'number') {
      if (isHttpSt(k, v)) f |= 1
      else if (isMetaNum(k, v)) f |= 2
      else return false
    } else if (typeof v === 'string') {
      if (ID_KEY_RE.test(k) && !/\s/.test(v.trim())) f |= 4
      else if (/\s/.test(v.trim())) prose += 1
    }
  }
  return f === 7 && prose <= 1
}

const isBatchDataKey = (k: string): boolean => {
  const lk = k.trim().toLowerCase()
  return !BATCH_DENIAL_KEYS.has(lk) && !BATCH_NON_DATA_KEYS.has(lk)
}
/** Positive witness: a data leaf outside every error / denied sub-object (one past a walk ceiling is never credited). */
function hasNonErrorDataVal(root: unknown): boolean {
  let seen = false
  walkJsonBounded(
    root,
    leafVisitor(
      v => {
        if (typeof v !== 'string' || v.trim().length > 0) seen = true
      },
      {
        skipObject: o => seen || isErrorOrDeniedBatchObj(o),
        onEntry: k => (seen ? 'halt' : isPlainKey(k) && isBatchDataKey(k) ? 'descend' : 'skip'),
      },
    ),
  )
  return seen
}
const hasDataField = (obj: Record<string, unknown>, idKey?: string): boolean =>
  ownEntries(obj).some(([k, v]) => k !== idKey && isBatchDataKey(k) && hasNonErrorDataVal(v))
export function findNonErrorBatchRecord(
  json: unknown,
  body: string | undefined,
  targetId: string,
): Record<string, unknown> | null {
  // c60-f7910c6032: only the one sealed reading binds a record; an `unread` body binds none (fail closed).
  const reading = readBodyJson({ json, body }),
    needle = targetId.trim(),
    root = reading.kind === 'parsed' ? reading.value : undefined
  if (!needle || !root) return null
  const found = findInJson<Record<string, unknown>>(
    root,
    (es, obj) => {
      if (isErrorOrDeniedBatchObj(obj)) return 'skip'
      for (const [k, v] of es) {
        const sv = typeof v === 'string' || typeof v === 'number' ? String(v).trim() : null
        if (sv === needle && bindsBatchId(obj, k, needle) && hasDataField(obj, k))
          return { hit: obj }
      }
      return 'descend'
    },
    (k, v) => {
      if (BATCH_DENIAL_KEYS.has(k.trim().toLowerCase())) return 'skip'
      return k.trim() === needle && isObj(v) && !isErrorOrDeniedBatchObj(v) && hasDataField(v)
        ? { hit: v }
        : 'descend'
    },
  )
  // Positive witness: a record past a walk ceiling is never bound.
  return found.kind === 'ok' ? found.value : null
}
/**
 * `walk` tells an own-tenant-only veto whether the markers are all of them (`budget_exhausted`: some may be unseen, a
 * text marker past the body / line ceilings included).
 */
export interface TenantMarkerScan {
  readonly markers: Set<string>
  readonly walk: BoundedJsonWalk
}
export const extractTenantMarkers = (
  json: unknown,
  body?: string,
  skipDenied = false,
  known?: ReadonlySet<string>,
): Set<string> => scanTenantMarkers(json, body, skipDenied, known).markers
/**
 * Own-tenant-only veto over a marker scan: a foreign marker seen lifts it; past a walk ceiling an own marker may be
 * unseen, so a clipped walk that saw no foreign marker holds it (pmr-9d3674fd7605).
 */
export const holdsOwnTenantOnlyVeto = (
  { markers, walk }: TenantMarkerScan,
  isOwn: (tenant: string) => boolean,
): boolean => (markers.size > 0 || walk.kind === 'budget_exhausted') && [...markers].every(isOwn)
export function scanTenantMarkers(
  json: unknown,
  body?: string,
  skipDenied = false,
  known?: ReadonlySet<string>,
): TenantMarkerScan {
  // c60-f7910c6032: an `unread` body yields no markers and never falls through to the text-marker scan below.
  const out = new Set<string>(),
    reading = readBodyJson({ json, body }),
    val = reading.kind === 'parsed' ? reading.value : undefined
  let walk = walkJsonBounded(
    val,
    leafVisitor(() => undefined, {
      skipObject: obj => skipDenied && isErrorOrDeniedBatchObj(obj),
      onEntry: (k, x) => {
        if (!isPlainKey(k)) return 'skip'
        if (skipDenied && BATCH_DENIAL_KEYS.has(k.trim().toLowerCase())) return 'skip'
        if (typeof x === 'string' && x.trim() && TENANT_MARKER_KEYS.has(k.toLowerCase()))
          out.add(x.trim().toLowerCase())
        return 'descend'
      },
    }),
  )
  if (reading.kind === 'absent' && known?.size && typeof body === 'string') {
    const kn = new Set([...known].map(normKey)),
      cand = new Set<string>()
    const cleanV = (s: string): string =>
      s
        .trim()
        .replace(/^["']|["']$/g, '')
        .toLowerCase()
    const isTKey = (k: string): boolean => TENANT_MARKER_KEYS.has(cleanV(k).replace(/-/g, '_'))
    const add = (v: string): void => {
      if (/^[\w.@-]{2,64}$/.test(v) && !TEXT_TENANT_NOISE_RE.test(v)) cand.add(v)
    }
    const segsOf = (l: string): string[] => l.split(/[=:]/.test(l) ? /[;&,]/ : /[;&]/)
    const pairOf = (seg: string): (readonly [key: string, value: string])[] => {
      const m = TEXT_TENANT_PAIR_RE.exec(seg)
      return m && isTKey(m[1]!) ? [[cleanV(m[1]!), m[2]!.toLowerCase()]] : []
    }
    // Tenant cells of a body that is one whole RFC 4180 table, by column. A quoted cell may hold newlines, so no raw line
    // is a row. A blank row, a repeated header cell, a word in a numeric column (a footer, a second header) or a
    // single-quoted cell may mean another section or dialect: no cells.
    const tableCells = (text: string, delim: string): (readonly [key: string, value: string])[] => {
      const type = delim === '\t' ? 'text/tab-separated-values' : 'text/csv',
        table = parseDelimitedTable(type, text),
        unquoted = text.split('"').filter((_, i) => i % 2 === 0)
      if (
        !table ||
        unquoted
          .join('')
          .trimEnd()
          .split('\n')
          .some(l => !l.trim())
      )
        return []
      const { header, rows } = table,
        isNum = (c: string | undefined): boolean => !!c?.trim() && !Number.isNaN(Number(c)),
        torn = (r: readonly string[]): boolean =>
          r.every(c => !c.trim()) ||
          r.some(
            (c, i) =>
              c === header[i] ||
              c.trimStart().startsWith("'") ||
              (isNum(rows[0]?.[i]) && !!c.trim() && !isNum(c)),
          )
      if (rows.some(torn)) return []
      const at = header.flatMap((c, i) => (isTKey(c) ? [i] : []))
      return rows.flatMap(r => at.map(i => [`${i}`, cleanV(r[i]!)] as const))
    }
    // Tenant pairs of the lines made only of pairs. An indented line may continue the value above it, and a quote left
    // open or a trailing backslash on any line may run over the next ones: the first is not read, the others read nothing.
    // A separator inside quotes or in a URL query separates no pairs.
    const pairCells = (text: string): (readonly [key: string, value: string])[] => {
      const lines = text
          .split('\n')
          .map(l => l.trimEnd().replaceAll('\\"', '').replaceAll("\\'", '')),
        odd = (l: string, q: string): boolean => l.split(q).length % 2 === 0,
        fuse = (l: string, q: string): string =>
          l
            .split(q)
            .map((p, i) => (i % 2 === 0 ? p : segsOf(`=${p}`).join(' ').slice(1)))
            .join(q)
      if (lines.some(l => odd(l, '"') || odd(l, "'") || l.endsWith('\\'))) return []
      return lines
        .filter(l => l !== '' && l === l.trimStart())
        .map(l => fuse(fuse(l, '"'), "'"))
        .filter(l => !(l.includes('?') && l.includes('&')))
        .map(segsOf)
        .filter(segs => segs.every(seg => seg.includes('=') || seg.includes(':')))
        .flatMap(segs => segs.flatMap(pairOf))
    }
    const linesOf = (s: string): string[] =>
      s
        .split(/\r?\n/)
        .map(l => l.trim())
        .filter(Boolean)
    const ls = linesOf(body.slice(0, 65536)).slice(0, 256)
    for (const l of ls) for (const seg of segsOf(l)) for (const [, v] of pairOf(seg)) add(v)
    const sep = ls[0]?.includes('\t') ? '\t' : ',',
      hdr = ls[0] ? ls[0].split(sep).map(cleanV) : [],
      pairHdr = cand.size > 0 && hdr.length === 2 && isTKey(hdr[0]!)
    const cols = !pairHdr ? hdr.flatMap((c, i) => (isTKey(c) ? [i] : [])) : []
    if (cols.length > 0 && ls.length >= 2)
      for (const r of ls.slice(1, 128)) {
        const cs = r.split(sep).map(cleanV)
        for (const i of cols) add(cs[i] ?? '')
      }
    if ([...cand].some(v => kn.has(v))) for (const v of cand) out.add(v)
    // Past a text ceiling, a host-known tenant on a tenant-keyed line (or under a tenant column) that was not read as a
    // marker is unseen: report the scan clipped, never complete. An unread line credits no marker.
    const all = linesOf(body)
    if (body.length > 65536 || all.length > 128) {
      // recall-80119e89b4: a known tenant past the ceiling opens the `known` gate for the markers already read under the
      // same key, as it does in a short export. Both sides must be whole tenant cells, never a line of a quoted note.
      if (out.size === 0 && cand.size > 0 && !pairHdr) {
        const cells = cols.length > 0 ? tableCells(body, sep) : pairCells(body),
          lateKeys = new Set(cells.flatMap(([k, v]) => (kn.has(v) ? [k] : [])))
        for (const [k, v] of cells) if (lateKeys.has(k) && cand.has(v)) out.add(v)
      }
      const unseen = all.some(l => {
        // @syntactic-regex: lexer `TEXT_TENANT_PAIR_RE` — splits on every char outside its value class
        const toks = l.toLowerCase().split(/[^\w.@-]+/)
        return (
          (cols.length > 0 || toks.some(isTKey)) &&
          toks.some(t => kn.has(t) && !cand.has(t) && !isTKey(t))
        )
      })
      if (unseen)
        walk = { kind: 'budget_exhausted', nodesVisited: walk.nodesVisited, ceiling: 'nodes' }
    }
  }
  return { markers: out, walk }
}
const SIGNED_AUTH_QUERY_KEYS: ReadonlySet<string> = new Set([
  ...'sig signature hmac mac token access_token code state nonce ts timestamp expires exp googleaccessid x-amz-security-token'.split(
    ' ',
  ),
  ...'signature credential date expires signedheaders algorithm'
    .split(' ')
    .flatMap(k => [`x-amz-${k}`, `x-goog-${k}`]),
])
const SIGNED_URL_PRIMARY_KEYS = uwords(
  'signed_url presigned_url download_url share_url export_url verify_url invite_url redemption_url',
)
const SIGNED_URL_FALLBACK_KEYS = words('url href link uri location')
const SIGNED_URL_SIG_QUERY_RE =
  /[?&](?:sig|signature|hmac|mac|token|x-amz-signature|x-goog-signature)=/i
export function canonicalSignedResource(rawPathOrUrl: string | null | undefined): string {
  const raw = normStr(rawPathOrUrl)
  if (!raw) return ''
  let [p, q] = splitPq(raw)
  if (/^https?:\/\//i.test(raw)) {
    try {
      const u = new URL(raw)
      p = u.pathname
      q = u.search.slice(1)
    } catch {
      return ''
    }
  }
  const clean = p.replace(/\/+$/, '').toLowerCase() || (p.startsWith('/') ? '/' : '')
  if (!clean || !q) return clean
  const ps = [...new URLSearchParams(q).entries()]
    .map(([k, v]) => [k.trim().toLowerCase(), v.trim()] as [string, string])
    .filter(([k]) => !SIGNED_AUTH_QUERY_KEYS.has(k))
    .sort(([a, av], [b, bv]) => cmpStr(a, b) || cmpStr(av, bv))
  return ps.length > 0 ? `${clean}?${ps.map(([k, v]) => `${k}=${v}`).join('&')}` : clean
}
export function extractIssuedSignedUrl(rec: StepJsonSource): string {
  const reading = readBodyJson(rec), // an `unread` (a cut too) body issues no signed URL (fail closed)
    root = reading.kind === 'parsed' ? reading.value : undefined
  let fb = ''
  const found = findInJson<string>(
    root,
    (es, obj) => {
      if (isErrorOrDeniedBatchObj(obj)) return 'skip'
      for (const [k, x] of es) {
        const lk = k.trim().toLowerCase(),
          s = typeof x === 'string' ? x.trim() : ''
        if (!s || BATCH_DENIAL_KEYS.has(lk) || !/^(?:https?:\/\/|\/)/i.test(s)) continue
        if (SIGNED_URL_PRIMARY_KEYS.has(lk)) return { hit: s }
        if (!fb && SIGNED_URL_FALLBACK_KEYS.has(lk) && SIGNED_URL_SIG_QUERY_RE.test(s)) fb = s
      }
      return 'descend'
    },
    k => (BATCH_DENIAL_KEYS.has(k.trim().toLowerCase()) ? 'skip' : 'descend'),
  )
  // Past a ceiling a primary URL may be unseen, so the fallback guess is not the issued URL (fail closed).
  return found.kind === 'ok' ? found.value || fb : ''
}
export interface HostAuthzDimension {
  tenant: string
  responseTenants: Set<string>
  personaTenant: string
  responseScope: string
  issuedSignedResource: string
  requestSignedResource: string
}
export function deriveRecordAuthzDimension(
  rec:
    | Pick<HRec, 'route' | 'pathAndQuery' | 'json' | 'body' | 'responseHeaders' | 'tenantId'>
    | undefined,
  opts?: {
    personaTenant?: string | null
    preferredTenant?: string | null
    stripUrlTokens?: boolean
  },
): HostAuthzDimension {
  if (!rec)
    return {
      tenant: '',
      responseTenants: new Set(),
      personaTenant: '',
      responseScope: '',
      issuedSignedResource: '',
      requestSignedResource: '',
    }
  let responseTenants = extractTenantMarkers(rec.json, rec.body, true)
  const rawPq = rec.pathAndQuery ?? rec.route ?? ''
  if (opts?.stripUrlTokens && responseTenants.size > 0 && rawPq) {
    const [p, q] = splitPq(rawPq),
      u = new Set<string>()
    for (const s of p.split('/'))
      if (s) {
        u.add(s.toLowerCase())
        u.add(tryDecodeSeg(s).toLowerCase())
      }
    if (q)
      for (const v of new URLSearchParams(q).values()) if (v.trim()) u.add(v.trim().toLowerCase())
    responseTenants = new Set([...responseTenants].filter(t => !u.has(t)))
  }
  const personaTenant = normKey(opts?.personaTenant ?? rec.tenantId),
    pref = normKey(opts?.preferredTenant)
  const tenant =
    (pref && responseTenants.has(pref) ? pref : [...responseTenants][0]) || personaTenant
  return {
    tenant,
    responseTenants,
    personaTenant,
    responseScope: extractResponseScope(rec),
    issuedSignedResource: canonicalSignedResource(extractIssuedSignedUrl(rec)),
    requestSignedResource: canonicalSignedResource(rawPq),
  }
}
export function extractResponseScope(rec: StepJsonSource): string {
  const reading = readBodyJson(rec), // an `unread` (a cut too) body grants no scope (fail closed)
    root = reading.kind === 'parsed' ? reading.value : undefined
  const found = findInJson<string>(
    root,
    es => {
      for (const [k, x] of es)
        if (k.toLowerCase() === 'scope' && typeof x === 'string' && x.trim())
          return { hit: x.trim().toLowerCase() }
      return 'descend'
    },
    () => 'descend',
  )
  return found.kind === 'ok' ? (found.value ?? '') : '' // past a ceiling: no scope is granted (fail closed)
}
/** No difference between `a` and `b` (key order aside): a subtree past the walk depth is an unproven difference. */
export function shapeEqual(a: unknown, b: unknown, d = 0): boolean {
  if (a === b) return true
  if (a == null || b == null || typeof a !== 'object' || typeof b !== 'object') return false
  if (d >= KERNEL_JSON_WALK_MAX_DEPTH) return true
  if (Array.isArray(a) !== Array.isArray(b)) return false
  if (Array.isArray(a) && Array.isArray(b))
    return a.length === b.length && a.every((x, i) => shapeEqual(x, b[i], d + 1))
  const ao = a as Record<string, unknown>,
    bo = b as Record<string, unknown>,
    ak = Object.keys(ao).sort(),
    bk = Object.keys(bo).sort()
  return (
    ak.length === bk.length && ak.every((k, i) => k === bk[i] && shapeEqual(ao[k], bo[k], d + 1))
  )
}
const SESSION_AUTH_RE = /^(?:roles?|permissions|(?:tenant|org|organization|user|actor)(?:_?id)?)$/i
const SESSION_DISQ_RE =
  /^(?:(?:job|export|task|upload|delivery|webhook|pat)_?id|(?:signed|presigned|download|share|export)_?url|url|href|link|redirect(?:_?uri)?|location)$/i
const NON_FINAL_GRANT_RE =
  /^(?:queued|pending|processing|accepted|unverified|denied|failed|error|rejected)$/i
export const hasSessionTokenEntry = (es: [string, unknown][]): boolean =>
  es.some(
    ([k, v]) => SESSION_TOK_RE.test(k.trim()) && typeof v === 'string' && v.trim().length >= 4,
  )
export function isVerifiedSessionGrant(
  val: unknown,
  status?: number | null,
  method?: string,
): boolean {
  if (!method || !/^(?:POST|PUT)$/i.test(method) || status === 202 || !isObj(val)) return false
  if (typeof status === 'number' && !isOk(status)) return false
  const raw = unwrap1(val)
  if (!raw) return false
  const es = ownEntries(raw)
  if (!hasSessionTokenEntry(es)) return false
  let hasAuth = false
  for (const [k, v] of es) {
    const lk = k.trim().toLowerCase()
    const disqBool =
      ((lk === 'verified' || lk === 'active' || lk === 'ok' || lk === 'success') && v === false) ||
      ((lk === 'revoked' || lk === 'pending' || lk === 'queued') && v === true)
    const disqState =
      (lk === 'status' || lk === 'state') &&
      typeof v === 'string' &&
      NON_FINAL_GRANT_RE.test(v.trim())
    if (SESSION_DISQ_RE.test(lk) || disqBool || disqState) return false
    if (
      SESSION_AUTH_RE.test(lk) &&
      ((typeof v === 'string' && v.trim().length > 0) || (Array.isArray(v) && v.length > 0))
    )
      hasAuth = true
  }
  return hasAuth
}
