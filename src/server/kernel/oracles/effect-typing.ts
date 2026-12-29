/**
 * Universal Precision Primitive 1 (R4-H-6): `CapabilityMint ≠ ProtectedEffect` structural effect typing.
 * Pure, synchronous, fail-closed confirmation-kernel module. A 2xx response that only issues/activates a
 * capability (token, session, invite, PAT, OAuth code, grant, policy template, automation, signed URL) or only
 * acknowledges the caller's own request is NOT a protected terminal effect; disclosure of non-echoed principal_b or
 * sensitive data is. K4: a durable state delta is proven only by the host's own readback oracles, never credited from a
 * caller-asserted flag. Classification is structural (leaf keys, value provenance, envelope shape), never wrapper-name
 * allowlists, so novel wrappers type the same way.
 * Defensive QA framing: every rule is a precision falsifier over host-observed response records.
 */
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { sealLiveEvidenceView } from '../evidence-view/seal.ts'
import type { OutcomeOracleSealExchange, TimelineEpoch } from '../evidence-view/types.ts'
import { asJson, readStepJson, type StepJsonReading } from '../support/json-leaves.ts'
import { foldStatus, isWholeOkStatus, outcomeIsOk } from '../support/typed-outcome.ts'
import {
  isTimeDescriptorKey,
  isVolatileStateKey,
  snakeKey,
} from '../support/volatile-state-keys.ts'

/** Type-only: the reject codes `leads/reject-codes/universal-impact.ts` must classify (it fails `tsc` on a gap). */
export type UniversalImpactRejectCode =
  | 'allowlisted_grant_metadata'
  | 'attacker_already_entitled'
  | 'cited_capability_mint_readback'
  | 'economic_conservation'
  | 'empty_or_ack_only_body'
  | 'header_contract'
  | 'minted_capability_without_protected_payload'
  | 'non_2xx_response'
  | 'structure_rejected_fail_closed'
  | 'temporal_revocation'
  | 'unstructured_body_not_provably_benign'
  | 'verified_session_grant_with_denied_control'

export type TerminalEffectKind =
  | 'capability_mint_only'
  | 'self_scoped_ack'
  | 'protected_data_exfiltration'
  | 'unread_response'

export interface EffectClassification {
  readonly kind: TerminalEffectKind
  readonly isProtectedEffect: boolean
  readonly reason: string
  readonly signals: {
    readonly mintSurfaceCount: number
    readonly protectedPayloadCount: number
    readonly wrappedMintUnwrapped: boolean
    /** Strict allowlisted grant-metadata shape (`isCapabilityOrGrantMintResponse`): the conservative, context-free subset of `capability_mint_only`. */
    readonly allowlistedGrantShape: boolean
  }
}

export interface EffectClassificationInput {
  readonly json?: unknown
  readonly body?: string | null | undefined
  readonly status?: number | null | undefined
  readonly method?: string | null | undefined
  readonly route?: string | null | undefined
  /** The caller's request (raw wire text wins over the pre-parsed record), read only through a sealed view. */
  readonly requestBody?: OutcomeOracleSealExchange['requestBody']
  readonly requestJson?: unknown
  readonly callerActorId?: string | null
  readonly callerEmail?: string | null
  readonly callerTenantId?: string | null
  readonly hasVerifiedSessionGrantWithDeniedControl?: boolean
  readonly mintRecords?: Iterable<MintRecordLike | undefined>
}

export type MintRecordLike = {
  json?: unknown
  body?: string | null | undefined
  status?: number | null | undefined
  method?: string | null | undefined
  route?: string | null | undefined
  pathAndQuery?: string | null | undefined
  /** Who sent it: grants minted by different principals never add up to one principal's own listing. */
  actor?: { readonly handle?: string | null | undefined } | null | undefined
}

/* --- Shared structural helpers --- */

const SENSITIVE_TOKEN_RE =
  /(?:^|_)(?:secrets?|passw(?:or)?ds?|private|credentials?|api_?keys?|ssns?|cards?|ibans?|balances?|amounts?|salary|salaries|prices?|credits?|debits?|ledgers?|cents|vaults?|payouts?|settlements?)\d*(?:_|$)/
/** Sensitive-data key: whole snake-case token match after camel/kebab normalization (`cardNumber` yes, `discard_reason` no). */
export const SENSITIVE_DATA_KEY_RE: Pick<RegExp, 'test'> = {
  test: k => SENSITIVE_TOKEN_RE.test(snakeKey(k)),
}
export const SESSION_TOK_RE =
  /^(?:token|access_?token|session_?token|id_?token|jwt|bearer_?token|auth_?token)$/i
const normStr = (v: string | null | undefined): string => (typeof v === 'string' ? v.trim() : '')
const normRoute = (r: string | null | undefined): string =>
  (normStr(r).split('?')[0] ?? '').replace(/\/+$/, '').toLowerCase()
/**
 * Any 2xx: a per-item `207` / `208` may still have minted (mint typing only suppresses); `classifyTerminalEffect` credit
 * also asks `isWholeOkStatus`. `Math.floor` keeps the raw `200..299` range reading of a fractional recording.
 */
const isOk = (s: number | null | undefined): boolean =>
  typeof s === 'number' && outcomeIsOk(foldStatus(Math.floor(s)))
/** c60-6de1f3a4fb: `readStepJson`, a single-reading body without a `json` decoded once (`asJson`), never last-wins. */
const readingOf = (r: Pick<MintRecordLike, 'json' | 'body'>): StepJsonReading =>
  readStepJson({ json: r.json !== undefined ? r.json : asJson(r.body), body: r.body })
const isPlainObj = (v: unknown): v is Record<string, unknown> => {
  if (v === null || typeof v !== 'object' || Array.isArray(v)) return false
  const p = Object.getPrototypeOf(v)
  return p === Object.prototype || p === null
}
const PROTO_KEY_RE = /^(?:__proto__|constructor|prototype)$/
const isProtoKey = (k: string): boolean => PROTO_KEY_RE.test(k) || PROTO_KEY_RE.test(snakeKey(k))

/** Explicit-stack walk frame: a node to visit, or the marker that closes a container (`open` then holds only ancestors). */
type Frame<T> =
  | { readonly up: object }
  | ({ readonly n: unknown; readonly k: string; readonly d: number } & T)

/* --- Allowlisted grant-metadata mint detector (M2/M3 contract) --- */

/**
 * Domain-entity nouns shared by the mint record-key veto (`isMintDomainKey`) and the readback domain-record classifier
 * (`isDomainRecordKey`); each ORs in its own purpose-specific nouns under the same `(?:^|_)…(?:_|$)` frame.
 */
const DOMAIN_ENTITY_NOUN_RE =
  /(?:^|_)(?:members?|memberships?|accounts?|customers?|clients?|profiles?|employees?|staff|patients?|persons?|people|contacts?|admins?|secrets?|payouts?|payments?|invoices?|orders?|billing|bills?|transactions?|transfers?|charges?|refunds?|subscriptions?|wallets?|cards?|banks?|documents?|docs?|files?|attachments?|messages?|notes?|comments?|tickets?|audit_logs?|audits?|logs?|events?|reports?|exports?|tenants?|orgs?|organi[sz]ations?|workspaces?|projects?|teams?|groups?|addresses|deployments?|releases?|artifacts?|environments?|clusters?|repositor(?:y|ies)|datasets?|backups?|snapshots?|buckets?|databases?|certificates?|incidents?|issues?|contracts?|products?|shipments?|inventory)(?:_|$)/
/** Listing / status envelope leaf keys shared by `isMintMetaKey` and `isEnvMetaLeaf`. */
const ENVELOPE_META_LEAF_RE =
  /^(?:ok|success|status|status_code|http_status|total|total_count|count|page|limit|offset|has_more|cursor|next_cursor|prev_cursor|timestamp|ts)$/

const MINT_STRONG_KEY_RE =
    /(?:^|_)(?:templates?|grants?|polic(?:y|ies)|delegations?|capabilit(?:y|ies)|inherited|auto_release|token_id|(?:grant|cap(?:ability)?|delegation|policy|template|token)_handles?)(?:_|$)/,
  MINT_PROSE_KEY_RE = /^(?:name|label)$/,
  MINT_GRANT_ATTR_RE = /^(?:scopes?|permissions?|expires|expiry|exp|ttl|expires_at)$/,
  AUTH_ROUTE_SEG_RE = /(?:^|\/)(?:login|logout|sessions?|oauth|auth|signin|signup|register)(?:\/|$)/
const MINT_META_KEY_RE =
    /^(?:id|key|ref|uid|uuid|name|label|slug|description|kind|type|state|handles?|roles?|scopes?|permissions?|level|tier|tenant|org|workspace|owner|principal|subject|actor|user|expires|expiry|exp|ttl|enabled|active|items|data|meta|payload|pagination|result|results|records|entries)$|_(?:id|ids|at|by|slug|key)$/,
  isMintMetaKey = (nk: string): boolean =>
    ENVELOPE_META_LEAF_RE.test(nk) || MINT_META_KEY_RE.test(nk),
  MINT_DOMAIN_KEY_RE =
    /(?:^|_)(?:users?|owners?|identit(?:y|ies)|credentials?|records?|sessions?|emails?|phones?)(?:_|$)/,
  isMintDomainKey = (nk: string): boolean =>
    DOMAIN_ENTITY_NOUN_RE.test(nk) || MINT_DOMAIN_KEY_RE.test(nk),
  MINT_ENVELOPE_KEY_RE = /^(?:data|payload|result|results|items|records|entries)$/,
  isRealRecordKey = (k: string, nk: string): boolean =>
    PROTO_KEY_RE.test(nk) ||
    SENSITIVE_DATA_KEY_RE.test(nk) ||
    SESSION_TOK_RE.test(k.trim()) ||
    (isMintDomainKey(nk) && !MINT_ENVELOPE_KEY_RE.test(nk))
/** Bitmask: 0 = invalid (sensitive/session-token/free-form/unlisted/domain-record/overflow/non-plain), 1 = meta, 2 = bare handle, 4 = grant attr, 8 = strong mint key. A lone non-sensitive, non-domain-entity object or listing array wrapper (`{ automation: {...} }`, `{ ok, automation: {...} }`, `{ automations: [...] }`) at root, top-level array, or inside a data/listing envelope unwraps once all benign envelope-meta siblings pass; domain-entity & prototype keys never unwrap nor carry nested objects. A `write` response is walked whole at any array length and depth (c60-cba005b22f, c60-dc2064212d); a read keeps the 64-item and depth refusals; a cycle is always invalid. */
function grantMintShape(root: unknown, write: boolean): number {
  const open = new Set<object>(),
    // `counts: false`: an envelope sibling of an unwrapped record must be valid but adds no mint bits.
    stack: Frame<{ readonly counts: boolean }>[] = [{ n: root, k: '', d: 0, counts: true }]
  let mask = 1
  for (let at = stack.pop(); at; at = stack.pop()) {
    if ('up' in at) {
      open.delete(at.up)
      continue
    }
    const { n: node, k: key, d, counts } = at
    if (
      node === null ||
      node === undefined ||
      typeof node === 'boolean' ||
      typeof node === 'number'
    )
      continue
    if (typeof node === 'string') {
      if (/\s/.test(node.trim()) && !MINT_PROSE_KEY_RE.test(key)) return 0
      continue
    }
    if (typeof node !== 'object' || open.has(node) || (!write && d >= MAX_UNWRAP_DEPTH)) return 0
    open.add(node)
    stack.push({ up: node })
    if (Array.isArray(node)) {
      if (!write && node.length > MAX_ARRAY_ITEMS) return 0
      for (const n of node) stack.push({ n, k: key, d: d + 1, counts })
      continue
    }
    if (!isPlainObj(node)) return 0
    const es = Object.entries(node)
    if (es.some(([k]) => isProtoKey(k))) return 0
    const unwraps = d === 0 || (d === 1 && !key) || MINT_ENVELOPE_KEY_RE.test(key),
      wr = unwraps ? es.filter(([k]) => !isEnvMetaKey(snakeKey(k))) : [],
      [wk, wv] = wr.length === 1 ? wr[0]! : ['', null],
      wnk = snakeKey(wk),
      wrapper =
        wv !== null &&
        typeof wv === 'object' &&
        (Array.isArray(wv) || isPlainObj(wv)) &&
        !MINT_STRONG_KEY_RE.test(wnk) &&
        !isMintMetaKey(wnk) &&
        !isRealRecordKey(wk, wnk)
    for (const [k, v] of es) {
      const nk = snakeKey(k)
      if (wrapper) {
        stack.push({ n: v, k: nk, d: d + 1, counts: counts && k === wk })
        continue
      }
      const own = MINT_STRONG_KEY_RE.test(nk)
      if (
        SENSITIVE_DATA_KEY_RE.test(nk) ||
        SESSION_TOK_RE.test(k.trim()) ||
        !(own || isMintMetaKey(nk)) ||
        (!own && v !== null && typeof v === 'object' && isRealRecordKey(k, nk))
      )
        return 0
      stack.push({ n: v, k: nk, d: d + 1, counts })
      if (counts)
        mask |=
          (own ? 8 : 0) | (/^handles?$/.test(nk) ? 2 : 0) | (MINT_GRANT_ATTR_RE.test(nk) ? 4 : 0)
    }
  }
  return mask
}
/** Intermediate role/scope/grant/policy-handle mint (or its readback/listing): 2xx POST/PUT/GET/HEAD whose wire body is allowlisted grant metadata only. Terminal only when a DIFFERENT exchange consumes the grant. */
export function isCapabilityOrGrantMintResponse(
  json: unknown,
  body?: string | null,
  status?: number | null,
  method?: string | null,
  route?: string | null,
): boolean {
  const reading =
    isOk(status) &&
    /^(?:POST|PUT|GET|HEAD)$/i.test(normStr(method)) &&
    !AUTH_ROUTE_SEG_RE.test(normRoute(route))
      ? readingOf({ json, body })
      : null
  const val = reading?.kind === 'parsed' ? reading.value : undefined
  const m = val && typeof val === 'object' ? grantMintShape(val, isWriteShape(method, route)) : 0
  return Boolean(m & 8) || (m & 6) === 6
}
/**
 * Leaf pairs of one record: each object listed by an outermost array is one `items` entry (never split further), every
 * other leaf is `envelope`. `rows` is the longest array of nested (object / array) rows.
 */
interface MintLeaves {
  readonly envelope: Set<string>
  readonly items: Set<string>[]
  rows: number
}
const noLeaves = (): MintLeaves => ({ envelope: new Set(), items: [], rows: 0 })
/** Walks every leaf (no count or depth cap: c60-cba005b22f, c60-474d56f69e); `false` = cyclic, non-plain or prototype-keyed. */
const mintLeaves = (root: unknown, out: MintLeaves): boolean => {
    const open = new Set<object>(),
      stack: Frame<{ readonly item: Set<string> | null }>[] = [{ n: root, k: '', d: 0, item: null }]
    for (let at = stack.pop(); at; at = stack.pop()) {
      if ('up' in at) {
        open.delete(at.up)
        continue
      }
      const { n, k, d, item } = at
      if (n === null || n === undefined) continue
      if (typeof n === 'function' || typeof n === 'symbol') return false
      if (typeof n !== 'object') {
        const nk = k ? snakeKey(k) : ''
        if (
          nk &&
          (CONTENT_KEY_RE.test(nk) || IDENTITY_KEY_RE.test(nk) || !isVolatileStateKey(k)) &&
          !(nk !== 'status' && isEnvMetaLeaf(nk)) &&
          !(d === 1 && nk === 'status' && /^(?:ok|success|created)$/i.test(String(n).trim()))
        )
          (item ?? out.envelope).add(`${nk}=${String(n)}`)
        continue
      }
      const arr = Array.isArray(n)
      if (open.has(n) || (!arr && !isPlainObj(n))) return false
      open.add(n)
      stack.push({ up: n })
      if (arr && n.some(x => x !== null && typeof x === 'object'))
        out.rows = Math.max(out.rows, n.length)
      for (const [ck, v] of arr ? n.map(x => [k, x] as const) : Object.entries(n)) {
        if (!arr && isProtoKey(ck)) return false
        const listed = item === null && arr && isPlainObj(v) ? new Set<string>() : null
        if (listed) out.items.push(listed)
        stack.push({ n: v, k: ck, d: d + 1, item: item ?? listed })
      }
    }
    return true
  },
  /** A record's mint leaf pairs; `null` when its body is `unread` (never re-parsed last-wins). */
  mintLeafPairs = (r: MintRecordLike): MintLeaves | null => {
    const reading = readingOf(r),
      out = noLeaves()
    if (reading.kind === 'unread') return null
    return reading.kind === 'absent' || mintLeaves(reading.value, out) ? out : noLeaves()
  }
const isCitedMint = (m: MintRecordLike): boolean =>
  MINT_METHOD_RE.test(normStr(m.method)) &&
  (isCapabilityOrGrantMintResponse(m.json, m.body, m.status, m.method, m.route ?? m.pathAndQuery) ||
    (!AUTH_ROUTE_SEG_RE.test(normRoute(m.route ?? m.pathAndQuery)) &&
      classifyEffectShape(
        {
          json: m.json,
          body: m.body,
          status: m.status,
          method: m.method,
          route: m.route ?? m.pathAndQuery,
        },
        'whole',
      ).kind === 'capability_mint_only'))
/** Principal a mint is attributed to; `''` = none (no recorded handle, or a bare capability reference). */
const minterOf = (m: MintRecordLike): string => {
  const handle = normStr(m.actor?.handle).toLowerCase()
  return handle.startsWith('cap:') ? '' : handle
}
/**
 * 2xx read whose every non-volatile, non-wrapper leaf re-exposes DIFFERENT cited capability/grant mints' own records
 * (readback or listing of the minted handles themselves — no new data). Each listed item, read together with the
 * envelope around it, must be covered by ONE mint, so leaves of two mints never vouch for a mixed record. One mint that
 * covers the whole read vetoes whoever sent it; several add up when one principal sent them (c60-7c0bdc919f): grants a
 * colleague addressed to the reader are the reader's to list. Only `refusedSinceForeignWrites` (the host saw the reader
 * refused this same request after every other principal's write) limits that to the reader's own mints
 * (recall-5e09fa9366). More than 64 rows are a readback only of mints that carried as many rows.
 */
export function isCapabilityMintReadback(
  rb: MintRecordLike,
  mints: Iterable<MintRecordLike | undefined>,
  refusedSinceForeignWrites = false,
): boolean {
  if (!isOk(rb.status) || !isReplaySafeReadMethod(rb.method)) return false
  const read = mintLeafPairs(rb)
  // c60-6de1f3a4fb: an unread readback, or an unread 2xx mint record it may re-expose, is a stub (fail closed).
  if (read === null) return true
  if (read.envelope.size === 0 && read.items.every(i => i.size === 0)) return false
  const envelope = [...read.envelope],
    groups = read.items.length > 0 ? read.items.map(i => [...i]) : [[]],
    own: { readonly by: string; readonly rows: number; readonly covers: ReadonlySet<number> }[] = []
  for (const m of mints) {
    if (!m || m === rb) continue
    const minted = mintLeafPairs(m)
    if (minted === null) {
      if (MINT_METHOD_RE.test(normStr(m.method)) && isOk(m.status)) return true
      continue
    }
    const pairs = new Set([minted.envelope, ...minted.items].flatMap(s => [...s]))
    if (!envelope.every(p => pairs.has(p))) continue
    const covers = new Set(groups.flatMap((g, i) => (g.every(p => pairs.has(p)) ? [i] : [])))
    if (covers.size > 0 && isCitedMint(m))
      own.push({ by: minterOf(m), rows: Math.max(1, minted.rows), covers })
  }
  const vouch = (pool: typeof own): boolean =>
    read.rows <=
      Math.max(
        MAX_ARRAY_ITEMS,
        pool.reduce((sum, m) => sum + m.rows, 0),
      ) && groups.every((_, i) => pool.some(m => m.covers.has(i)))
  const reader = minterOf(rb),
    minters = reader && refusedSinceForeignWrites ? [reader] : [...new Set(own.map(m => m.by))]
  return (
    own.some(m => vouch([m])) ||
    minters.some(by => vouch(own.filter(m => m.by === by || m.by === '')))
  )
}

/* --- Structural terminal-effect classifier (Primitive 1) --- */

const MAX_UNWRAP_DEPTH = 6
const MAX_ARRAY_ITEMS = 64
const MAX_MINT_LEAVES = 256
const MINT_METHOD_RE = /^(?:POST|PUT|PATCH)$/i
const READ_RPC_ROUTE_RE = /(?:^|\/)(?:graphql|query|search|lookup|fetch|read|dump)(?:\/|$)/
const isWriteShape = (
  method: string | null | undefined,
  route: string | null | undefined,
): boolean => MINT_METHOD_RE.test(normStr(method)) && !READ_RPC_ROUTE_RE.test(normRoute(route))
/** Bearer capability material newly issued by a mint (secret on reads, minted on writes). */
const CARRIER_KEY_RE =
  /(?:^|_)(?:token|jwt|pat|api_?key|apikey|access_?key|secret|secret_key|otp|passcode|passphrase|signed_url|presigned_url|magic_link|(?:invite|invitation|activation|enrollment|join|accept|redeem|claim|setup|onboarding|verification|reset|recovery)_(?:url|link)|(?:enrollment|provisioning|activation|registration|bootstrap|auth|bearer|client|service|app|integration|automation|webhook|signing|recovery|pairing|device|session|deploy|master|encryption|decryption|private|shared|hmac)_(?:key|token|secret|code|material)|(?:token|secret|key|pat|credential)_(?:value|material|plaintext|raw)|(?:raw|plain|plaintext)_(?:token|secret|key|pat))$|^(?:(?:invite|invitation|activation|enrollment|verification|redemption|authorization|auth|oauth|reset|recovery|pairing|device|access|user|login|one_time|otp|join|redeem|claim|setup|enroll)_)?code$/
/** Non-secret capability/grant anchors (grant records, policy templates, handles). */
const ANCHOR_KEY_RE =
  /(?:^|_)(?:templates?|grants?|polic(?:y|ies)|delegations?|capabilit(?:y|ies)|inherited|auto_release|handles?)(?:_|$)|^token_id$/
const GRANT_ATTR_KEY_RE =
  /^(?:scopes?|permissions?|expires|expiry|exp|ttl|expires_at|expires_in|token_type)$/
const GRANT_DESC_KEY_RE =
  /^(?:issuer|iss|audience|aud|sub|jti|alg|kid|provider|channel|method|grant_type|used|consumed|max_uses|uses_remaining|remaining_uses|usage_count|url|uri|href|endpoint|redirect_uri|callback_url|webhook_url|target_url|label|name)$/
const ID_KEY_RE = /^(?:id|ids|uid|uuid|ref|slug|key|schemas?)$|_(?:id|ids|uuid|ref|slug|key)$/
const ENUM_KEY_RE =
  /^(?:roles?|kind|type|level|tier|plan|mode|state|active|enabled|verified|redeemed|revoked|accepted|locale|timezone|resource_type|version)$|_(?:status|state|kind|type)$/
const TIME_VAL_RE = /^\d{4}-\d{2}-\d{2}[ t]\d{2}:\d{2}/i
const ENV_META_CONTAINER_RE = /^(?:meta|pagination)$/
const ENV_META_LEAF_RE = /^(?:created_at|updated_at|request_id|trace_id|correlation_id)$/
const isEnvMetaLeaf = (nk: string): boolean =>
  ENVELOPE_META_LEAF_RE.test(nk) || ENV_META_LEAF_RE.test(nk)
const isEnvMetaKey = (nk: string): boolean => isEnvMetaLeaf(nk) || ENV_META_CONTAINER_RE.test(nk)
const SUBJECT_WRAPPER_KEY_RE =
  /^(?:user|current_user|session_user|actor|principal|subject|identity|assignee|invitee|recipient)$/
const SUBJECT_ID_KEY_RE =
  /^(?:email|email_address|user_name|username|login|display_name|name|user|owner|principal|subject|actor)$/
const DOMAIN_RECORD_KEY_RE = /(?:^|_)(?:users|victims?|sessions|vaults?)(?:_|$)/
const isDomainRecordKey = (nk: string): boolean =>
  DOMAIN_ENTITY_NOUN_RE.test(nk) || DOMAIN_RECORD_KEY_RE.test(nk)
const IDENTITY_KEY_RE =
  /^(?:email|email_address|phone|name|label|title|display_name|full_name|given_name|family_name|first_name|last_name|user_name|username|login|description|user|owner|principal|subject|actor)$|_by$/
const CONTENT_KEY_RE =
  /(?:^|_)(?:notes?|memo|messages?|content|body|text|comments?|documents?|transcript|diagnosis|dob|birth_?date|address)$/
const TENANT_KEY_RE =
  /^(?:tenant|tenant_id|org|org_id|organization_id|workspace_id|owner_tenant_id|merchant_id|account_tenant_id)$/
const ACK_TEXT_RE =
  /^(?:ok|okay|true|false|null|created|accepted|updated|success|done|noop|no content)$/i

/**
 * `bounded`: past the array / leaf / depth budget the shape fails closed as protected (the public classifier). `whole`: a cited
 * write is walked to its last leaf at any depth, so a >64-scope or deeply nested mint stays a mint for the readback veto
 * (c60-cba005b22f, c60-dc2064212d).
 */
type ScanWalk = 'bounded' | 'whole'
interface ScanCtx {
  readonly walk: ScanWalk
  readonly write: boolean
  readonly echoPairs: ReadonlySet<string>
  readonly echoVals: ReadonlySet<string>
  readonly self: ReadonlySet<string>
  readonly tenant: string
}
interface Scope {
  readonly grant: boolean
  readonly subject: boolean
  readonly domain: boolean
  readonly envMeta: boolean
}
interface Scan {
  anchors: number
  attrs: number
  prot: number
  echo: number
  leaves: number
  subjectIdentities: number
  subjectWrappers: number
  wrapped: boolean
  /** Past the array / leaf budget: a `whole` walk goes on, but only ever types a mint. */
  oversize: boolean
  invalid: boolean
}
const ROOT_SCOPE: Scope = Object.freeze({
  grant: false,
  subject: false,
  domain: false,
  envMeta: false,
})

const lowerVal = (v: unknown): string => String(v).trim().toLowerCase()
/** Caller-supplied request values (object, JSON string, or form-encoded), bounded and cycle-safe; unparseable / hostile shapes contribute nothing. */
function collectEcho(
  node: unknown,
  key: string,
  depth: number,
  seen: WeakSet<object>,
  pairs: Set<string>,
  vals: Set<string>,
): void {
  if (
    node === null ||
    node === undefined ||
    depth > MAX_UNWRAP_DEPTH ||
    pairs.size >= MAX_MINT_LEAVES ||
    typeof node === 'function' ||
    typeof node === 'symbol'
  )
    return
  if (typeof node !== 'object') {
    const v = lowerVal(node)
    if (!v) return
    if (key) pairs.add(`${key}=${v}`)
    if (typeof node === 'string' && v.length >= 6) vals.add(v)
    return
  }
  if (seen.has(node) || (Array.isArray(node) ? node.length > MAX_ARRAY_ITEMS : !isPlainObj(node)))
    return
  seen.add(node)
  if (!Array.isArray(node)) {
    const obj = node as Record<string, unknown>
    if (
      typeof obj.path === 'string' &&
      obj.value !== undefined &&
      obj.value !== null &&
      typeof obj.value !== 'object' &&
      typeof obj.value !== 'function' &&
      typeof obj.value !== 'symbol'
    ) {
      const seg =
          obj.path
            .trim()
            .replace(/\[[^\]]*\]/g, '')
            .split(/[./]/)
            .filter(Boolean)
            .pop() ?? '',
        v = lowerVal(obj.value)
      if (seg && v) pairs.add(`${snakeKey(seg)}=${v}`)
    }
  }
  for (const [k, v] of Array.isArray(node)
    ? node.map(x => [key, x] as const)
    : Object.entries(node))
    if (Array.isArray(node) || !isProtoKey(k))
      collectEcho(v, Array.isArray(node) ? k : snakeKey(k), depth + 1, seen, pairs, vals)
  seen.delete(node)
}
const ECHO_EPOCH: TimelineEpoch = Object.freeze({ id: 'effect-typing-echo' })
type EchoArm = Pick<OutcomeOracleSealExchange, 'requestBody' | 'requestJson'>
/**
 * C60: echo pairs come only from the request plane of a one-exchange sealed view (raw wire text wins over the
 * pre-parsed record). An absent, lossy or truncated body, or one that repeats a JSON key (a last-wins fold hides
 * a reading), echoes nothing, so it can never suppress a response leaf. Non-JSON text (form bodies) still decodes.
 */
function collectSealedEcho(arm: EchoArm, pairs: Set<string>, vals: Set<string>): void {
  const view = sealLiveEvidenceView({
    kind: 'outcome_oracle_exchanges',
    epoch: ECHO_EPOCH,
    custody: 'legacy_host_window',
    exchanges: [
      { ...arm, exchangeId: 'echo', seq: 0, method: 'POST', pathAndQuery: '/', status: 0 },
    ],
  })
  const ref = view.ref('echo')
  if ('kind' in ref) return
  const text = view.rawBodyText(ref, 'request')
  if ('kind' in text) return
  const walk = view.walkPayload(ref, 'request', null)
  if (walk.kind === 'unwalked' && walk.fact.suffix !== 'json_malformed') return
  collectEchoText(view.read(text), pairs, vals)
}
function collectEchoText(raw: string, pairs: Set<string>, vals: Set<string>): void {
  const reading = readingOf({ body: raw }) // c60-6de1f3a4fb: an `unread` request echoes nothing
  if (reading.kind === 'unread') return
  if (reading.kind === 'parsed') {
    collectEcho(reading.value, '', 0, new WeakSet(), pairs, vals)
    return
  }
  if (!raw.includes('=')) return
  for (const [k, v] of new URLSearchParams(raw).entries()) {
    if (pairs.size >= MAX_MINT_LEAVES) break
    if (!isProtoKey(k)) collectEcho(v, snakeKey(k), 1, new WeakSet(), pairs, vals)
  }
}
const isEchoed = (ctx: ScanCtx, nk: string, v: string): boolean =>
  ctx.echoPairs.has(`${nk}=${v}`) || ctx.echoVals.has(v)

/** Classify one scalar leaf: mint carrier / grant attribute / neutral descriptor / protected payload. */
function scanLeaf(
  nk: string,
  raw: unknown,
  scope: Scope,
  depth: number,
  ctx: ScanCtx,
  acc: Scan,
): void {
  if (raw === null || raw === undefined || raw === '') return
  if (typeof raw === 'function' || typeof raw === 'symbol') {
    acc.invalid = true
    return
  }
  if ((acc.leaves += 1) > MAX_MINT_LEAVES) {
    acc.oversize = true
    acc.invalid = ctx.walk === 'bounded'
    if (acc.invalid) return
  }
  const v = lowerVal(raw),
    isStr = typeof raw === 'string',
    prose = isStr && /\s/.test(v),
    compact = !prose && (!isStr || v.length <= 64),
    descriptor =
      typeof raw === 'boolean' ||
      (isTimeDescriptorKey(nk) && (!prose || TIME_VAL_RE.test(v)) && (!isStr || v.length <= 64)) ||
      (compact && (isEnvMetaLeaf(nk) || ID_KEY_RE.test(nk) || ENUM_KEY_RE.test(nk)))
  if (ctx.self.has(v) || isEchoed(ctx, nk, v)) {
    acc.echo += 1
    return
  }
  if (scope.envMeta) {
    if (
      CARRIER_KEY_RE.test(nk) ||
      SENSITIVE_DATA_KEY_RE.test(nk) ||
      CONTENT_KEY_RE.test(nk) ||
      IDENTITY_KEY_RE.test(nk)
    ) {
      acc.prot += 1
      return
    }
    if (!descriptor) acc.prot += 1
    return
  }
  if (CARRIER_KEY_RE.test(nk)) {
    if (!ctx.write || scope.domain) {
      if (typeof raw !== 'boolean') acc.prot += 1
      return
    }
    if ((isStr && (!prose || /^bearer\s+\S+$/i.test(v))) || typeof raw === 'number') {
      acc.anchors += 1
      if (depth > 1) acc.wrapped = true
    } else acc.prot += 1
    return
  }
  if (SENSITIVE_DATA_KEY_RE.test(nk) || CONTENT_KEY_RE.test(nk)) {
    if (typeof raw !== 'boolean') acc.prot += 1
    return
  }
  if (ANCHOR_KEY_RE.test(nk)) {
    if (!compact) {
      acc.prot += 1
      return
    }
    if (ctx.write && !scope.domain) {
      acc.anchors += 1
      if (depth > 1) acc.wrapped = true
    }
    return
  }
  if (GRANT_ATTR_KEY_RE.test(nk)) {
    if (!compact) {
      acc.prot += 1
      return
    }
    if (ctx.write && !scope.domain) acc.attrs += 1
    return
  }
  if (TENANT_KEY_RE.test(nk)) {
    if (!compact || (!scope.grant && ctx.tenant && v !== ctx.tenant)) acc.prot += 1
    return
  }
  if (descriptor) return
  if (SUBJECT_ID_KEY_RE.test(nk)) {
    if (ctx.write && !scope.domain && (scope.grant || scope.subject) && compact)
      acc.subjectIdentities += 1
    else acc.prot += 1
    return
  }
  if (IDENTITY_KEY_RE.test(nk)) {
    acc.prot += 1
    return
  }
  if (GRANT_DESC_KEY_RE.test(nk) && ctx.write && scope.grant && compact) return
  acc.prot += 1
}

/** Cycle-safe structural walk in document order, depth-bounded unless `whole`; any non-domain wrapper unwraps (structure decides, not names). Hostile shapes set `invalid`. */
function scanEffect(root: unknown, ctx: ScanCtx, acc: Scan): void {
  const open = new Set<object>(),
    stack: Frame<{ readonly scope: Scope }>[] = [{ n: root, k: '', d: 0, scope: ROOT_SCOPE }]
  for (let at = stack.pop(); at && !acc.invalid; at = stack.pop()) {
    if ('up' in at) {
      open.delete(at.up)
      continue
    }
    const { n: node, k: key, d: depth, scope } = at
    if (node === null || typeof node !== 'object') {
      scanLeaf(key, node, scope, depth, ctx, acc)
      continue
    }
    const arr = Array.isArray(node)
    if (arr && node.length > MAX_ARRAY_ITEMS) acc.oversize = true
    if (
      open.has(node) ||
      (ctx.walk === 'bounded' &&
        (depth > MAX_UNWRAP_DEPTH || (arr && node.length > MAX_ARRAY_ITEMS))) ||
      (!arr && (!isPlainObj(node) || Object.keys(node).some(isProtoKey)))
    ) {
      acc.invalid = true
      return
    }
    open.add(node)
    stack.push({ up: node })
    const children = arr
      ? node.map(n => ({
          n,
          k: key,
          scope:
            n !== null && typeof n === 'object'
              ? { ...scope, grant: false, subject: false }
              : scope,
        }))
      : scanMembers(Object.entries(node), depth, scope, ctx, acc)
    for (const c of children.reverse()) stack.push({ ...c, d: depth + 1 })
  }
}
/** The members of one object, each with the scope it is read in. */
function scanMembers(
  es: readonly (readonly [string, unknown])[],
  depth: number,
  scope: Scope,
  ctx: ScanCtx,
  acc: Scan,
): { readonly n: unknown; readonly k: string; readonly scope: Scope }[] {
  const canMintHere = ctx.write && !scope.domain && !scope.envMeta
  const ownGrant =
    canMintHere &&
    es.some(([k, v]) => {
      const nk = snakeKey(k)
      return (
        v !== null &&
        v !== undefined &&
        v !== '' &&
        typeof v !== 'object' &&
        ((CARRIER_KEY_RE.test(nk) && (typeof v === 'string' || typeof v === 'number')) ||
          ANCHOR_KEY_RE.test(nk))
      )
    })
  const leafScope: Scope = { ...scope, grant: (scope.grant || ownGrant) && canMintHere }
  return es.map(([k, v]) => {
    const nk = snakeKey(k)
    if (v === null || typeof v !== 'object') return { n: v, k: nk, scope: leafScope }
    let childScope: Scope
    if (ENV_META_CONTAINER_RE.test(nk))
      childScope = { grant: false, subject: false, domain: scope.domain, envMeta: true }
    else if (!Array.isArray(v) && canMintHere && SUBJECT_WRAPPER_KEY_RE.test(nk)) {
      acc.subjectWrappers += 1
      childScope = { grant: false, subject: true, domain: false, envMeta: false }
    } else if (isDomainRecordKey(nk))
      childScope = { grant: false, subject: false, domain: true, envMeta: false }
    else if (canMintHere && ANCHOR_KEY_RE.test(nk)) {
      acc.anchors += 1
      if (depth > 0) acc.wrapped = true
      childScope = { grant: true, subject: false, domain: false, envMeta: false }
    } else
      childScope = {
        grant: Array.isArray(v) && leafScope.grant,
        subject: false,
        domain: scope.domain,
        envMeta: scope.envMeta,
      }
    return { n: v, k: nk, scope: childScope }
  })
}

const result = (
  kind: TerminalEffectKind,
  reason: string,
  mint: number,
  prot: number,
  wrapped: boolean,
  allowlisted: boolean,
): EffectClassification =>
  Object.freeze({
    kind,
    isProtectedEffect: kind === 'protected_data_exfiltration',
    reason,
    signals: Object.freeze({
      mintSurfaceCount: mint,
      protectedPayloadCount: prot,
      wrappedMintUnwrapped: wrapped,
      allowlistedGrantShape: allowlisted,
    }),
  })

/**
 * Universal Primitive 1: structural terminal-effect type of one host-observed response. Precedence:
 * non-2xx → self_scoped_ack; cited-mint readback → capability_mint_only; hostile structure → fail closed as a protected
 * payload (never suppressed); allowlisted grant metadata with zero protected leaves → capability_mint_only (a protected leaf always wins
 * over the allowlist); non-echoed sensitive/victim data → protected_data_exfiltration; minted capability
 * material without protected payload → capability_mint_only (a verified session grant against a denied control stays
 * protected); otherwise caller-echo / descriptor-only acks → self_scoped_ack. A protected typing of a per-item `207` /
 * `208` multi-status demotes to self_scoped_ack (`multi_status_response`).
 */
export function classifyTerminalEffect(raw: EffectClassificationInput): EffectClassification {
  const c = classifyEffectShape(raw ?? {}, 'bounded')
  // c60-5f5dd12640: a per-item `207` / `208` multi-status keeps its mint typing (it may have minted), but its 2xx
  // attests no whole-request effect, so it never types as a protected effect.
  if (!c.isProtectedEffect || isWholeOkStatus(raw?.status)) return c
  const { mintSurfaceCount, wrappedMintUnwrapped } = c.signals
  return result(
    'self_scoped_ack',
    'multi_status_response',
    mintSurfaceCount,
    0,
    wrappedMintUnwrapped,
    false,
  )
}
function classifyEffectShape(
  input: EffectClassificationInput,
  walk: ScanWalk,
): EffectClassification {
  const rec: MintRecordLike = {
    json: input.json,
    body: input.body,
    status: input.status,
    method: input.method,
    route: input.route,
  }
  if (!isOk(input.status)) return result('self_scoped_ack', 'non_2xx_response', 0, 0, false, false)
  // c60-6de1f3a4fb / c60-9115017b76: an `unread` body is never an ack, a mint nor exfiltration credit: its own kind.
  const reading = readingOf(input)
  if (reading.kind === 'unread')
    return result('unread_response', 'unread_json_body_fail_closed', 0, 0, false, false)
  const mints = input.mintRecords ? [...input.mintRecords] : [],
    readback = mints.length > 0 && isCapabilityMintReadback(rec, mints)
  const val = reading.kind === 'parsed' ? reading.value : undefined,
    text = normStr(input.body)
  if (val === undefined || val === null || typeof val !== 'object') {
    const scalar = val === undefined ? text : lowerVal(val)
    return !scalar || ACK_TEXT_RE.test(scalar)
      ? result('self_scoped_ack', 'empty_or_ack_only_body', 0, 0, false, false)
      : result(
          'protected_data_exfiltration',
          'unstructured_body_not_provably_benign',
          0,
          1,
          false,
          false,
        )
  }
  if (readback)
    return result('capability_mint_only', 'cited_capability_mint_readback', 1, 0, false, false)
  const echoPairs = new Set<string>(),
    echoVals = new Set<string>()
  collectSealedEcho(input, echoPairs, echoVals)
  const self = new Set(
    [input.callerActorId, input.callerEmail, input.callerTenantId]
      .map(v => normStr(v).toLowerCase())
      .filter(Boolean),
  )
  const ctx: ScanCtx = {
    walk,
    write: isWriteShape(input.method, input.route),
    echoPairs,
    echoVals,
    self,
    tenant: normStr(input.callerTenantId).toLowerCase(),
  }
  const acc: Scan = {
    anchors: 0,
    attrs: 0,
    prot: 0,
    echo: 0,
    leaves: 0,
    subjectIdentities: 0,
    subjectWrappers: 0,
    wrapped: false,
    oversize: false,
    invalid: false,
  }
  scanEffect(val, ctx, acc)
  const mint = ctx.write && acc.anchors > 0 ? acc.anchors + acc.attrs : 0
  if (acc.invalid || (acc.oversize && mint === 0))
    return result(
      'protected_data_exfiltration',
      'structure_rejected_fail_closed',
      mint,
      Math.max(acc.prot, 1),
      false,
      false,
    )
  if (
    acc.prot === 0 &&
    isCapabilityOrGrantMintResponse(val, undefined, input.status, input.method, input.route)
  )
    return result(
      'capability_mint_only',
      'allowlisted_grant_metadata',
      Math.max(mint, 1),
      0,
      acc.wrapped,
      true,
    )
  const effectiveProt =
    acc.prot +
    (acc.subjectIdentities > 0 && (mint === 0 || !ctx.write || acc.subjectWrappers > 1)
      ? acc.subjectIdentities
      : 0)
  if (effectiveProt > 0)
    return result(
      'protected_data_exfiltration',
      mint > 0 ? 'mint_with_non_echoed_protected_payload' : 'non_echoed_protected_payload',
      mint,
      effectiveProt,
      false,
      false,
    )
  if (mint > 0)
    return input.hasVerifiedSessionGrantWithDeniedControl === true
      ? result(
          'protected_data_exfiltration',
          'verified_session_grant_with_denied_control',
          mint,
          acc.anchors,
          acc.wrapped,
          false,
        )
      : result(
          'capability_mint_only',
          'minted_capability_without_protected_payload',
          mint,
          0,
          acc.wrapped,
          false,
        )
  return result(
    'self_scoped_ack',
    ctx.write && acc.echo > 0 ? 'request_echo_or_caller_self_only' : 'no_protected_payload',
    0,
    0,
    false,
    false,
  )
}
