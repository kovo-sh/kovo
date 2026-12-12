/**
 * Same-tenant live role-denial ledger (`layer: engine`, run-scoped defensive differential record). Indexes principal
 * exchanges by (origin, METHOD, pathAndQuery, canonical body) and pairs an owner control (2xx, decoded `ok`, substantive)
 * with a member variant denial (403, typed `denied` 2xx envelope, JSON GET 401/403 operation denial, or GET page denial:
 * 401/403/non-self redirect vs owner 200) by a DIFFERENT principal of the SAME non-empty tenant under non-credential
 * (incl. broker-attested custody header) parity. Anonymous / cross-tenant never pair; expiry-classified 401 / redirect
 * denials are dropped; `memberAlive` is a custody-anchored self read (shared C50 owner) of the denial's own session
 * generation. Unsafe-method denials also pass a host-observed anti-forgery control (`antiForgeryAdmitted`). Bodies are
 * decoded once and dropped (only ids, statuses, hashed keys kept). `LIVE_ROLE_DENIAL_LEDGER_BUDGETS`.
 */
import { createHash } from 'node:crypto'
import { LIVE_ROLE_DENIAL_LEDGER_BUDGETS } from '../core/budgets/run-safety-budgets-witness.ts'
import { BROKER_OWNED_HEADERS, CREDENTIAL_HEADERS } from '../core/http/credential-headers.ts'
import {
  decodeProtocolResponse,
  isSemanticDenial,
  isSemanticSuccess,
} from '../protocol/operation-ir.ts'
import { isPlainObj, parseJsonSafe } from '../protocol/slot-codec-framings.ts'
import type { RecordedRequestExchange } from '../core/ports/recorded-exchange.ts'
import {
  attestedAuthHeaderNames,
  isCustodyAnchoredRead,
  recordedResponseTemplate,
  type LiveDynamicDenialWitness,
} from '../verify/inline/live-dynamic-role-premises.ts'
import { CSRF_HEADER_NAMES, scrubAttestedAuthHeaders } from './captured-wire-vault.ts'
import { PersonaLoginIdentities } from './live-persona-login-identity.ts'

export { personaCustodyIdentifiers } from './live-persona-login-identity.ts'

export const LIVE_DENIAL_LEDGER_PAIRS_RECORDED = 'rbac.live_denial_ledger.pairs_recorded'
export const LIVE_DENIAL_LEDGER_TRUNCATED = 'rbac.live_denial_ledger.truncated'

export interface LiveRoleDenialExchange {
  readonly exchangeId: string
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  /** `credKey`: persona / principal id (`null` or anonymous => never recorded); `tenant`: its tenant (empty => never paired). */
  readonly status: number
  readonly credKey: string | null
  readonly tenant: string | null
  /**
   * n14 host dispatch order: `dispatchOrder()` read synchronously as the host handed this request to the transport
   * (ledger completions recorded by then). Completion `seq` never proves "sent after"; out of range => 0 (fail closed).
   */
  readonly dispatchedAfter: number
  readonly requestHeaders?: Readonly<Record<string, string>>
  readonly requestBody?: string | null
  readonly responseHeaders?: Readonly<Record<string, string>>
  readonly responseBody?: string | null
  readonly routeModuleId?: string
  readonly routeExclusiveVerified?: boolean
  readonly sharedScopeIds?: readonly string[]
  /** C49 Move 1: broker/vault-attested custody header names of this exchange (shaping names dropped fail-closed). */
  readonly attestedAuthHeaders?: readonly string[]
  /** Audit #1 P0-2: broker-attested credential generation of the sent hop (absent = unknown: never bridges a 401). */
  readonly sessionGeneration?: string | null
  /** Audit #1 P0-2: session-liveness expiry verdict (login redirect, auth challenge, superseded generation). */
  readonly sessionExpired?: boolean
}
export type LiveRoleDenialKind = 'operation_denial' | 'page_denial'
export interface LiveRoleDenialPair {
  readonly kind: LiveRoleDenialKind
  readonly origin: string
  readonly method: string
  readonly pathAndQuery: string
  readonly tenant: string
  readonly ownerCredKey: string
  readonly memberCredKey: string
  readonly ownerExchangeId: string
  readonly memberExchangeId: string
  readonly memberStatus: number
  /** First custody-anchored GET 2xx by the member AFTER its denial (same session generation when known), else `null`. */
  readonly memberAliveExchangeId: string | null
}
export type LiveRoleDenialCounter =
  | typeof LIVE_DENIAL_LEDGER_PAIRS_RECORDED
  | typeof LIVE_DENIAL_LEDGER_TRUNCATED
export interface LiveRoleDenialLedgerOptions {
  readonly count?: (counter: LiveRoleDenialCounter) => void
  readonly maxPairs?: number
  /**
   * C50: broker/vault custody identifiers of a principal `credKey` (`personaCustodyIdentifiers` of the run persona).
   * The one custody source for every recording path (required: every host wiring states its custody source); an empty
   * list => that principal never has a `memberAlive`.
   */
  readonly custodyOf: (credKey: string) => readonly string[]
}

/**
 * `soft_2xx`: a 2xx that is neither a substantive success nor a typed denial (never a typed pair; P0-1 only).
 * `other_status`: any other unsafe-method status (never paired; anti-forgery control evidence only).
 */
type MemberClass =
  | 'typed_denied'
  | 'forbidden'
  | 'unauth'
  | 'redirect_away'
  | 'soft_2xx'
  | 'other_status'
interface Classified {
  readonly seq: number
  readonly sentAfter: number
  readonly key: string
  readonly parity: string
  readonly exchangeId: string
  readonly pathAndQuery: string
  readonly status: number
  readonly origin: string
  readonly method: string
  readonly credKey: string
  readonly tenant: string
  readonly member: MemberClass | null
  readonly snapshot: RecordedRequestExchange
  readonly generation: string | null
  readonly attested: readonly string[]
  /** Unsafe methods: sorted anti-forgery carrier names sent with a value (`antiForgeryCarriage`); safe methods: `''`. */
  readonly carriage: string
  readonly jsonResponse: boolean
  /** P0-1: response template identity of an untyped 2xx (`null` = typed / non-2xx / undecodable). */
  readonly template: string | null
  readonly routeModuleId?: string
  readonly routeExclusiveVerified?: boolean
  readonly sharedScopeIds?: readonly string[]
}
/** P0-1 rank-free soft-200 candidate: two principals' untyped 2xx on one request whose templates differ. */
interface SoftCandidate {
  readonly a: Classified
  readonly b: Classified
}
interface AliveEvent {
  readonly seq: number
  /** Ledger completions observed at dispatch: post-denial iff `sentAfter >= denial.seq` (never completion order). */
  readonly sentAfter: number
  readonly exchangeId: string
  readonly snapshot: RecordedRequestExchange
  readonly generation: string | null
}
interface LedgerRecord {
  readonly pair: LiveRoleDenialPair
  readonly key: string
  readonly parity: string
  readonly ownerCarriage: string
  readonly memberCarriage: string
  readonly memberSeq: number
  readonly memberClass: MemberClass
  readonly memberGeneration: string | null
  readonly aliveSameGeneration: boolean
  readonly attestedAuthHeaders: readonly string[]
  readonly ownerSnapshot: RecordedRequestExchange
  readonly memberSnapshot: RecordedRequestExchange
  readonly aliveSnapshot: RecordedRequestExchange | null
  readonly routeModuleId?: string
  readonly routeExclusiveVerified?: boolean
  readonly sharedScopeIds?: readonly string[]
}
/** Anti-forgery carriers (incl. broker-injected `Origin`, cookie-session personas on unsafe methods only). */
const ANTI_FORGERY_CARRIERS: ReadonlySet<string> = new Set([
  ...CSRF_HEADER_NAMES,
  'x-antiforgery-token',
  'origin',
])
/** Credential-carrying + anti-forgery + broker-owned framing headers: excluded from the request-header parity check. */
const PARITY_EXCLUDED: ReadonlySet<string> = new Set([
  ...CREDENTIAL_HEADERS,
  ...BROKER_OWNED_HEADERS,
  ...ANTI_FORGERY_CARRIERS,
  'connection',
  'transfer-encoding',
  'keep-alive',
  'te',
  'upgrade',
  'accept-encoding',
])
const B = LIVE_ROLE_DENIAL_LEDGER_BUDGETS
const ANON_CRED_KEYS: ReadonlySet<string> = new Set([
  'anon',
  'anonymous',
  'unauthenticated',
  'none',
])
const PAGE_DENIAL_CLASSES: ReadonlySet<MemberClass> = new Set([
  'forbidden',
  'unauth',
  'redirect_away',
])
const OPERATION_DENIAL_CLASSES: ReadonlySet<MemberClass> = new Set(['forbidden', 'typed_denied'])
/** RFC 9110 safe methods: no anti-forgery enforcement, so the carriage control below never applies to them. */
const SAFE_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS', 'TRACE'])
const sha = (s: string): string => createHash('sha256').update(s).digest('hex')
const is2xx = (s: number): boolean => s >= 200 && s < 300
/** Key-sorted JSON text; `null` past `maxCanonicalBodyDepth` (the caller then keys on the verbatim trimmed body). */
function stable(v: unknown, depth: number): string | null {
  if (depth > B.maxCanonicalBodyDepth) return null
  if (!Array.isArray(v) && !isPlainObj(v)) return JSON.stringify(v) ?? 'null'
  const arr = Array.isArray(v),
    parts: string[] = []
  for (const k of arr ? [...v.keys()] : Object.keys(v).sort()) {
    const inner = stable((v as Record<string | number, unknown>)[k], depth + 1)
    if (inner === null) return null
    parts.push(arr ? inner : `${JSON.stringify(k)}:${inner}`)
  }
  return arr ? `[${parts.join(',')}]` : `{${parts.join(',')}}`
}
function canonicalBody(body: string | null | undefined): string {
  if (typeof body !== 'string' || body.trim().length === 0) return ''
  const parsed = parseJsonSafe(body)
  return (parsed.ok ? stable(parsed.value, 0) : null) ?? body.trim()
}
function parityOf(
  headers: Readonly<Record<string, string>> | undefined,
  attested: ReadonlySet<string>,
): string {
  const rows = Object.entries(headers ?? {}).map(
    ([k, v]) => [k.trim().toLowerCase(), String(v).trim()] as const,
  )
  return sha(
    rows
      .filter(([k]) => !PARITY_EXCLUDED.has(k) && !attested.has(k))
      .map(([k, v]) => `${k}:${v}`)
      .sort()
      .join('\n'),
  )
}
/** Anti-forgery carrier names this request sent with a non-empty value (values never kept: per-session tokens). */
function antiForgeryCarriage(headers: Readonly<Record<string, string>> | undefined): string {
  const names = new Set<string>()
  for (const [k, v] of Object.entries(headers ?? {})) {
    const name = k.trim().toLowerCase()
    if (ANTI_FORGERY_CARRIERS.has(name) && String(v).trim()) names.add(name)
  }
  return [...names].sort().join(',')
}
/** `true` when the member variant omitted an anti-forgery carrier the owner control sent. */
function lacksCarrier(ownerCarriage: string, memberCarriage: string): boolean {
  const sent = new Set(memberCarriage.split(','))
  return ownerCarriage.split(',').some(name => name !== '' && !sent.has(name))
}
/**
 * Audit #1 P0-2 `memberAlive` admission: a known generation must match the denial's; a 401 denial needs a known one.
 * `same` = both generations known and equal (the only bridge a 401 / redirect role witness accepts downstream).
 */
function aliveAdmission(
  memberClass: MemberClass,
  memberGen: string | null,
  aliveGen: string | null,
): { readonly ok: boolean; readonly same: boolean } {
  const same = memberGen !== null && aliveGen === memberGen
  if (memberClass === 'unauth') return { ok: same, same }
  return { ok: same || memberGen === null || aliveGen === null, same }
}
const REDIRECT_HEADERS: ReadonlySet<string> = new Set([
  'location',
  'x-nextjs-redirect',
  'x-action-redirect',
])
function redirectHeaderOf(headers: Readonly<Record<string, string>> | undefined): string {
  for (const [k, v] of Object.entries(headers ?? {})) {
    if (REDIRECT_HEADERS.has(k.toLowerCase()) && v.trim()) return v.trim()
  }
  return ''
}
function isNonSelfRedirect(ex: LiveRoleDenialExchange): boolean {
  const base = `${ex.origin}${ex.pathAndQuery}`
  const rawLoc = redirectHeaderOf(ex.responseHeaders)
  const low = rawLoc.toLowerCase()
  const loc = low.endsWith(';replace')
    ? rawLoc.slice(0, -8).trim()
    : low.endsWith(';push')
      ? rawLoc.slice(0, -5).trim()
      : rawLoc
  if (!loc || !URL.canParse(base) || !URL.canParse(loc, base)) return false
  const from = new URL(base),
    to = new URL(loc, base)
  return to.origin !== from.origin || to.pathname !== from.pathname
}
const SNAPSHOT_STRIPPED_HEADERS: ReadonlySet<string> = new Set([
  ...BROKER_OWNED_HEADERS,
  ...CSRF_HEADER_NAMES,
  'x-antiforgery-token',
])
function toWitnessSnapshot(
  ex: LiveRoleDenialExchange,
  origin: string,
  method: string,
  credKey: string,
  seq: number,
  attested: readonly string[],
): RecordedRequestExchange {
  const kept: Record<string, string> = {}
  for (const [k, v] of Object.entries(ex.requestHeaders ?? {})) {
    if (!SNAPSHOT_STRIPPED_HEADERS.has(k.trim().toLowerCase())) kept[k] = v
  }
  const reqHeaders = scrubAttestedAuthHeaders(kept, attested)
  const reqParsed = parseJsonSafe(ex.requestBody ?? undefined)
  const resParsed = parseJsonSafe(ex.responseBody ?? undefined)
  return {
    exchangeId: ex.exchangeId,
    origin,
    method,
    pathAndQuery: ex.pathAndQuery,
    persona: credKey,
    status: ex.status,
    requestHeaders: reqHeaders,
    ...(typeof ex.requestBody === 'string' ? { requestBody: ex.requestBody } : {}),
    ...(reqParsed.ok ? { requestJson: reqParsed.value } : {}),
    responseHeaders: { ...(ex.responseHeaders ?? {}) },
    ...(typeof ex.responseBody === 'string' ? { responseBody: ex.responseBody } : {}),
    ...(resParsed.ok ? { responseJson: resParsed.value } : {}),
    timestampMs: seq,
  }
}

export class LiveRoleDenialLedger {
  private readonly count: (counter: LiveRoleDenialCounter) => void
  private readonly maxPairs: number
  private readonly index = new Map<string, Classified[]>()
  private readonly entryKeys = new Set<string>()
  private readonly pairKeys = new Set<string>()
  private readonly records: LedgerRecord[] = []
  private readonly lastDenialSeq = new Map<string, number>()
  private readonly alive = new Map<string, AliveEvent[]>()
  private readonly aliveTargets = new Map<string, string>()
  /** C50 per-principal login identity: vault custody plus learned caller-relative ids (cookie-session usernames). */
  private readonly identities: PersonaLoginIdentities<AliveEvent>
  private readonly softCandidates: SoftCandidate[] = []
  private readonly softKeys = new Set<string>()
  private seq = 0

  constructor(opts: LiveRoleDenialLedgerOptions) {
    this.count = opts.count ?? (() => undefined)
    this.maxPairs = Math.min(opts.maxPairs ?? B.maxPairs, B.maxPairs)
    this.identities = new PersonaLoginIdentities(opts.custodyOf, () =>
      this.count(LIVE_DENIAL_LEDGER_TRUNCATED),
    )
  }

  /** Host order stamp: read synchronously when a request is handed to the transport (feeds `dispatchedAfter`). */
  dispatchOrder(): number {
    return this.seq
  }

  get pairsRecorded(): number {
    return this.admittedRecords().length
  }
  pairs(): readonly LiveRoleDenialPair[] {
    return Object.freeze(this.admittedRecords().map(r => r.pair))
  }

  /** Observed custody-anchored GET endpoint for `(credKey, origin)` (re-checks session liveness post-denial). */
  aliveProbeTarget(credKey: string, origin: string): string | null {
    const key = `${credKey.trim()}|${origin.trim().toLowerCase().replace(/\/+$/, '')}`
    return this.aliveTargets.get(key) ?? null
  }

  /** Plain-data denial witnesses (`owner`, `member`, `memberAlive` exchanges) for dynamic kernel premise resolution. */
  witnesses(filter?: {
    readonly origin?: string
    readonly tenant?: string
    readonly memberCredKey?: string
  }): readonly LiveDynamicDenialWitness[] {
    const wantOrigin = filter?.origin?.trim().toLowerCase().replace(/\/+$/, '')
    const wantTenant = filter?.tenant?.trim().toLowerCase()
    const wantMember = filter?.memberCredKey?.trim().toLowerCase()
    const out: LiveDynamicDenialWitness[] = []
    for (const r of this.admittedRecords()) {
      if (wantOrigin && r.pair.origin !== wantOrigin) continue
      if (wantTenant && r.pair.tenant !== wantTenant) continue
      if (wantMember && r.pair.memberCredKey.toLowerCase() !== wantMember) continue
      out.push(
        Object.freeze({
          kind: r.pair.kind,
          origin: r.pair.origin,
          method: r.pair.method,
          pathAndQuery: r.pair.pathAndQuery,
          tenant: r.pair.tenant,
          ownerExchange: r.ownerSnapshot,
          memberExchange: r.memberSnapshot,
          memberAliveExchange: r.aliveSnapshot,
          memberCustody: this.identities.custodyFor(r.pair.memberCredKey),
          attestedAuthHeaders: r.attestedAuthHeaders,
          aliveSameGeneration: r.aliveSameGeneration,
          ...(r.routeModuleId ? { routeModuleId: r.routeModuleId } : {}),
          ...(r.routeExclusiveVerified !== undefined
            ? { routeExclusiveVerified: r.routeExclusiveVerified }
            : {}),
          ...(r.sharedScopeIds?.length ? { sharedScopeIds: r.sharedScopeIds } : {}),
        }),
      )
    }
    for (const cand of this.softCandidates) {
      for (const [o, m] of [
        [cand.a, cand.b],
        [cand.b, cand.a],
      ] as const) {
        if (o.member !== null || (wantOrigin && o.origin !== wantOrigin)) continue
        if (
          (wantTenant && o.tenant !== wantTenant) ||
          (wantMember && m.credKey.toLowerCase() !== wantMember)
        )
          continue
        // Rank-free prefilter: the member's template recurs on another recorded request; rank + invariants downstream.
        const corr = this.softCandidates.filter(
          x =>
            x !== cand &&
            x.a.key !== cand.a.key &&
            [x.a, x.b].some(s => s.credKey === m.credKey && s.template === m.template),
        )
        if (corr.length === 0) continue
        // Every other principal's receipt of the same template (rank decides downstream: an owner receipt refutes).
        const peers = [...this.index.values()].flatMap(slot =>
          slot.filter(
            c => c.credKey !== m.credKey && c.tenant === m.tenant && c.template === m.template,
          ),
        )
        out.push(
          Object.freeze({
            kind: m.method === 'GET' && !o.jsonResponse ? 'page_denial' : 'operation_denial',
            origin: o.origin,
            method: o.method,
            pathAndQuery: o.pathAndQuery,
            tenant: o.tenant,
            ownerExchange: o.snapshot,
            memberExchange: m.snapshot,
            memberAliveExchange: null,
            memberCustody: this.identities.custodyFor(m.credKey),
            attestedAuthHeaders: Object.freeze([...new Set([...o.attested, ...m.attested])].sort()),
            aliveSameGeneration: false,
            ...(o.routeModuleId ? { routeModuleId: o.routeModuleId } : {}),
            ...(o.routeExclusiveVerified !== undefined
              ? { routeExclusiveVerified: o.routeExclusiveVerified }
              : {}),
            ...(o.sharedScopeIds?.length ? { sharedScopeIds: o.sharedScopeIds } : {}),
            softCorroboration: Object.freeze([
              ...corr.flatMap(x => [x.a.snapshot, x.b.snapshot]),
              ...peers.map(c => c.snapshot),
            ]),
          } satisfies LiveDynamicDenialWitness),
        )
      }
    }
    return Object.freeze(out)
  }

  recordExchange(ex: LiveRoleDenialExchange): void {
    const c = this.classify(ex)
    if (!c) return
    const slot = this.index.get(c.key) ?? []
    for (const prior of slot) {
      if (c.member === null && prior.member !== null) this.tryPair(c, prior)
      else if (c.member !== null && prior.member === null) this.tryPair(prior, c)
      this.noteSoftCandidate(prior, c)
    }
    const entryKey = `${c.key}|${c.credKey}|${c.member ?? 'owner'}|${c.parity}|${c.carriage}`
    if (this.entryKeys.has(entryKey)) return
    const full =
      (!this.index.has(c.key) && this.index.size >= B.maxIndexedKeys) ||
      slot.length >= B.maxEntriesPerKey
    if (full) return this.count(LIVE_DENIAL_LEDGER_TRUNCATED)
    this.entryKeys.add(entryKey)
    this.index.set(c.key, [...slot, c])
  }

  /** Explicit owner-control vs member-variant pair (same rules as auto-pairing); `true` when recorded. */
  recordPair(owner: LiveRoleDenialExchange, member: LiveRoleDenialExchange): boolean {
    const o = this.classify(owner),
      m = this.classify(member)
    return Boolean(o && m && o.member === null && m.member !== null && this.tryPair(o, m))
  }

  dispose(): void {
    for (const m of [
      this.index,
      this.lastDenialSeq,
      this.alive,
      this.aliveTargets,
      this.entryKeys,
      this.pairKeys,
      this.softKeys,
    ])
      m.clear()
    this.records.length = 0
    this.softCandidates.length = 0
    this.identities.dispose()
  }

  /** Decode once (bodies dropped after this call); `null` = never indexable (anonymous, tenantless, or no differential side). */
  private classify(ex: LiveRoleDenialExchange): Classified | null {
    const credKey = (ex.credKey ?? '').trim()
    if (!credKey || ANON_CRED_KEYS.has(credKey.toLowerCase())) return null
    const seq = (this.seq += 1),
      method = ex.method.trim().toUpperCase(),
      origin = ex.origin.trim().toLowerCase().replace(/\/+$/, '')
    const attested = attestedAuthHeaderNames(ex.attestedAuthHeaders),
      generation = ex.sessionGeneration?.trim() || null,
      snapshot = toWitnessSnapshot(ex, origin, method, credKey, seq, attested),
      d = ex.dispatchedAfter,
      sentAfter = Number.isSafeInteger(d) && d >= 0 && d < seq ? d : 0
    const tenant = (ex.tenant ?? '').trim().toLowerCase()
    const read = method === 'GET' && is2xx(ex.status) && !ex.sessionExpired
    const json = read ? parseJsonSafe(ex.responseBody ?? undefined) : null
    if (json?.ok) {
      const ev: AliveEvent = { seq, sentAfter, exchangeId: ex.exchangeId, snapshot, generation }
      const { pathAndQuery } = ex
      const grown = this.identities.observe({
        credKey,
        tenant,
        origin,
        pathAndQuery,
        responseJson: json.value,
        payload: ev,
      })
      // Back-fill: a peer's later read can attest an earlier post-denial (host dispatch order) self read.
      for (const g of grown.filter(r => r.payload !== ev)) {
        if (
          g.payload.sentAfter >= (this.lastDenialSeq.get(g.credKey) ?? Infinity) &&
          this.anchored(g.credKey, g.responseJson, g.tenant)
        )
          this.admitAlive(g.credKey, g.origin, g.pathAndQuery, g.payload)
      }
      if (this.anchored(credKey, json.value, tenant))
        this.admitAlive(credKey, origin, pathAndQuery, ev)
    }
    if (!tenant) return null
    const body = ex.responseBody ?? ''
    const dRes = decodeProtocolResponse(
      {
        origin: ex.origin,
        method,
        path: ex.pathAndQuery,
        headers: ex.requestHeaders,
        body: ex.requestBody ?? undefined,
      },
      { status: ex.status, headers: ex.responseHeaders, body },
    )
    let member: MemberClass | null
    if (
      (ex.status >= 300 && ex.status < 400 && isNonSelfRedirect(ex)) ||
      (is2xx(ex.status) && redirectHeaderOf(ex.responseHeaders) !== '' && isNonSelfRedirect(ex))
    )
      member = 'redirect_away'
    else if (
      is2xx(ex.status) &&
      isSemanticSuccess(dRes) &&
      dRes.hasSubstantiveData &&
      body.trim().length > 0
    )
      member = null
    else if (is2xx(ex.status) && isSemanticDenial(dRes)) member = 'typed_denied'
    else if (ex.status === 403) member = 'forbidden'
    else if (ex.status === 401) member = 'unauth'
    else if (is2xx(ex.status)) member = 'soft_2xx'
    else if (!SAFE_METHODS.has(method)) member = 'other_status'
    else return null
    // Audit #1 P0-2: an expiry-classified exchange (401 teardown, login redirect / shell) is session loss, never a pair.
    if (ex.sessionExpired) return null
    if (member !== null && member !== 'soft_2xx' && member !== 'other_status')
      this.noteDenial(credKey, seq)
    const key = `${origin}|${method}|${ex.pathAndQuery}|${sha(canonicalBody(ex.requestBody))}`
    const { exchangeId, pathAndQuery, status } = ex,
      parity = parityOf(ex.requestHeaders, new Set(attested)),
      parsedBody = parseJsonSafe(body || undefined),
      jsonResponse =
        parsedBody.ok && (isPlainObj(parsedBody.value) || Array.isArray(parsedBody.value))
    return {
      seq,
      sentAfter,
      key,
      parity,
      exchangeId,
      pathAndQuery,
      status,
      origin,
      method,
      credKey,
      tenant,
      member,
      snapshot,
      generation,
      attested,
      carriage: SAFE_METHODS.has(method) ? '' : antiForgeryCarriage(ex.requestHeaders),
      jsonResponse,
      template:
        is2xx(status) && (member === null || member === 'soft_2xx')
          ? recordedResponseTemplate(snapshot)
          : null,
      ...(ex.routeModuleId ? { routeModuleId: ex.routeModuleId } : {}),
      ...(ex.routeExclusiveVerified !== undefined
        ? { routeExclusiveVerified: ex.routeExclusiveVerified }
        : {}),
      ...(ex.sharedScopeIds?.length ? { sharedScopeIds: ex.sharedScopeIds } : {}),
    }
  }

  private tryPair(o: Classified, m: Classified): boolean {
    if (
      o.key !== m.key ||
      o.tenant !== m.tenant ||
      o.parity !== m.parity ||
      o.credKey === m.credKey ||
      !m.member
    )
      return false
    // A REST JSON GET 401/403 against an owner JSON 200 is an operation denial (Tier 2), never a page denial.
    const jsonGetDenial =
      m.method === 'GET' &&
      o.status === 200 &&
      o.jsonResponse &&
      (m.member === 'forbidden' || m.member === 'unauth')
    const kind: LiveRoleDenialKind | null = jsonGetDenial
      ? 'operation_denial'
      : m.method === 'GET' && o.status === 200 && PAGE_DENIAL_CLASSES.has(m.member)
        ? 'page_denial'
        : OPERATION_DENIAL_CLASSES.has(m.member)
          ? 'operation_denial'
          : null
    if (!kind) return false
    const pairKey = `${o.key}|${o.credKey}|${m.credKey}|${kind}|${o.carriage}>${m.carriage}`
    if (this.pairKeys.has(pairKey)) return false
    if (this.records.length >= this.maxPairs) {
      this.count(LIVE_DENIAL_LEDGER_TRUNCATED)
      return false
    }
    this.pairKeys.add(pairKey)
    const memberClass = m.member
    const aliveHit =
      (this.alive.get(m.credKey) ?? []).find(
        a => a.sentAfter >= m.seq && aliveAdmission(memberClass, m.generation, a.generation).ok,
      ) ?? null
    const routeModuleId = m.routeModuleId ?? o.routeModuleId
    const routeExclusiveVerified = m.routeExclusiveVerified ?? o.routeExclusiveVerified
    const sharedScopeIds = m.sharedScopeIds ?? o.sharedScopeIds
    this.records.push({
      key: o.key,
      parity: o.parity,
      ownerCarriage: o.carriage,
      memberCarriage: m.carriage,
      memberSeq: m.seq,
      memberClass,
      memberGeneration: m.generation,
      aliveSameGeneration:
        aliveHit !== null && aliveAdmission(memberClass, m.generation, aliveHit.generation).same,
      attestedAuthHeaders: Object.freeze([...new Set([...o.attested, ...m.attested])].sort()),
      ownerSnapshot: o.snapshot,
      memberSnapshot: m.snapshot,
      aliveSnapshot: aliveHit?.snapshot ?? null,
      ...(routeModuleId ? { routeModuleId } : {}),
      ...(routeExclusiveVerified !== undefined ? { routeExclusiveVerified } : {}),
      ...(sharedScopeIds?.length ? { sharedScopeIds } : {}),
      pair: Object.freeze({
        kind,
        origin: o.origin,
        method: o.method,
        pathAndQuery: o.pathAndQuery,
        tenant: o.tenant,
        ownerCredKey: o.credKey,
        memberCredKey: m.credKey,
        ownerExchangeId: o.exchangeId,
        memberExchangeId: m.exchangeId,
        memberStatus: m.status,
        memberAliveExchangeId: aliveHit?.exchangeId ?? null,
      }),
    })
    this.count(LIVE_DENIAL_LEDGER_PAIRS_RECORDED)
    return true
  }

  private admittedRecords(): readonly LedgerRecord[] {
    return this.records.filter(r => this.antiForgeryAdmitted(r))
  }

  /**
   * batch-5apps P0-2: anti-forgery control admission of an unsafe-method denial, judged lazily (later exchanges count)
   * from host-observed exchanges of the same request (key + parity) only — never response wording. Refuted when the
   * member itself got a non-denied 2xx on it; when the paired owner, sent with the member's anti-forgery carriage, got
   * the same denial class (the denial tracks the carriage, not the role); or when the member omitted a carrier the
   * owner sent and no owner exchange with the member's carriage came out differently (unexplained gap: fail closed).
   */
  private antiForgeryAdmitted(r: LedgerRecord): boolean {
    if (SAFE_METHODS.has(r.pair.method)) return true
    let controlled = false
    for (const c of this.index.get(r.key) ?? []) {
      if (c.parity !== r.parity) continue
      if (c.credKey === r.pair.memberCredKey) {
        if (c.member === null || c.member === 'soft_2xx') return false
      } else if (c.credKey === r.pair.ownerCredKey && c.carriage === r.memberCarriage) {
        if (c.member === r.memberClass) return false
        controlled = true
      }
    }
    return controlled || !lacksCarrier(r.ownerCarriage, r.memberCarriage)
  }

  /** P0-1: record a rank-free soft candidate (one per request per principal pair; `maxPairs` budget, telemetered). */
  private noteSoftCandidate(x: Classified, y: Classified): void {
    if (
      x.template === null ||
      y.template === null ||
      x.template === y.template ||
      x.credKey === y.credKey ||
      x.tenant !== y.tenant ||
      x.parity !== y.parity ||
      (x.member !== null && y.member !== null)
    )
      return
    const softKey = `${x.key}|${[x.credKey, y.credKey].sort().join('|')}`
    if (this.softKeys.has(softKey)) return
    if (this.softCandidates.length >= this.maxPairs) return this.count(LIVE_DENIAL_LEDGER_TRUNCATED)
    this.softKeys.add(softKey)
    this.softCandidates.push({ a: x, b: y })
  }

  private noteDenial(credKey: string, seq: number): void {
    if (this.lastDenialSeq.has(credKey) || this.lastDenialSeq.size < B.maxIndexedKeys)
      this.lastDenialSeq.set(credKey, seq)
    else this.count(LIVE_DENIAL_LEDGER_TRUNCATED)
  }

  /** C50: GET 2xx body anchored by `credKey`'s attested custody (shared wordlist-free owner; no peers needed here). */
  private anchored(credKey: string, responseJson: unknown, tenant: string): boolean {
    const custody = this.identities.custodyFor(credKey)
    return custody.length > 0 && isCustodyAnchoredRead(responseJson, custody, tenant)
  }

  /** Anchored self read of `credKey`: its alive-probe target plus a denial-window `memberAlive` candidate. */
  private admitAlive(credKey: string, origin: string, pathAndQuery: string, ev: AliveEvent): void {
    const targetKey = `${credKey}|${origin}`
    if (this.aliveTargets.has(targetKey) || this.aliveTargets.size < B.maxIndexedKeys)
      this.aliveTargets.set(targetKey, pathAndQuery)
    this.noteAlive(credKey, ev)
  }

  /**
   * First custody-anchored GET 2xx DISPATCHED after the latest denial of `credKey` closes its window; back-fills only
   * alive-less pairs whose denial completed before that read was sent (an in-flight straddle never bridges).
   */
  private noteAlive(credKey: string, ev: AliveEvent): void {
    const { exchangeId, snapshot, generation } = ev
    const denied = this.lastDenialSeq.get(credKey),
      events = this.alive.get(credKey) ?? []
    if (denied === undefined || (events.at(-1)?.sentAfter ?? -1) >= denied) return
    const full =
      (events.length === 0 && this.alive.size >= B.maxIndexedKeys) ||
      events.length >= B.maxEntriesPerKey
    if (full) return this.count(LIVE_DENIAL_LEDGER_TRUNCATED)
    this.alive.set(credKey, [...events, ev])
    for (const [i, r] of this.records.entries()) {
      const admit = aliveAdmission(r.memberClass, r.memberGeneration, generation)
      if (
        r.pair.memberCredKey !== credKey ||
        r.pair.memberAliveExchangeId !== null ||
        r.memberSeq > ev.sentAfter ||
        !admit.ok
      )
        continue
      this.records[i] = {
        ...r,
        aliveSnapshot: snapshot,
        aliveSameGeneration: admit.same,
        pair: Object.freeze({ ...r.pair, memberAliveExchangeId: exchangeId }),
      }
    }
  }
}
