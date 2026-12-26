// @closed-union
/**
 * Same-tenant live role-denial ledger (`layer: engine`, run-scoped). Indexes principal exchanges by (origin, METHOD,
 * pathAndQuery, canonical body) and pairs an owner control (2xx, decoded `ok`, substantive) with a member denial (403,
 * typed `denied` 2xx, JSON GET 401/403 operation denial, or GET page denial: 401/403/non-self redirect vs owner 200) by a
 * DIFFERENT principal of the SAME non-empty tenant under non-credential (incl. attested custody header) parity. Anonymous
 * / cross-tenant / batched (C68) exchanges never pair; expiry-classified denials are dropped; `memberAlive` is a custody-
 * anchored JSON self read (C50) or 2-read differential markup self read (C68) of the denial's own session generation and
 * pair round. Unsafe-method denials pass a host-observed anti-forgery control. `LIVE_ROLE_DENIAL_LEDGER_BUDGETS`.
 */
import { isUnauthenticatedPersonaId } from '../core/auth/unauthenticated-persona.ts'
import { LIVE_ROLE_DENIAL_LEDGER_BUDGETS } from '../core/budgets/run-safety-budgets-witness.ts'
import { isStrictSafeMethod } from '../core/http/crud-methods.ts'
import { assertNever } from '../run-status.ts'
import { operationIsBatch } from '../protocol/operation-calls.ts'
import { decodeProtocolRequest } from '../protocol/operation-ir.ts'
import { parseJsonSafe } from '../protocol/json-path-helpers.ts'
import type { RecordedRequestExchange } from '../core/ports/recorded-exchange.ts'
import {
  attestedAuthHeaderNames,
  isCustodyAnchoredRead,
  type LiveDynamicDenialWitness,
} from '../verify/inline/live-dynamic-role-premises.ts'
import { isRoleDenialWitness } from '../verify/inline/live-dynamic-role-premises-helpers.ts'
import { ForkRoleDenialLedgers } from './live-role-denial-forks.ts'
import { PersonaLoginIdentities } from './live-persona-login-identity.ts'
import {
  aliveAdmission,
  LiveDenialAliveWindows,
  type AliveEvent,
  type MemberClass,
} from './live-role-denial-alive.ts'
import {
  classifyExchange,
  entryIdentity,
  isMemberOfClass,
  isServedSide,
  lacksCarrier,
  routeFacts,
  softShape,
  softWindow,
  toWitnessSnapshot,
  type Classified,
  type RouteFacts,
  type SoftCandidate,
} from './live-role-denial-classify.ts'
import { MarkupAliveObserver } from './live-role-denial-markup-alive.ts'
import { SameOriginTranscriptLog } from './live-role-denial-transcript.ts'
import type { SameOriginTranscript } from '../verify/coding-prove/prove-host-ports.ts'

export { personaCustodyIdentifiers } from '../boundary/auth/vault-auth-custody-facts.ts'

export const LIVE_DENIAL_LEDGER_PAIRS_RECORDED = 'rbac.live_denial_ledger.pairs_recorded'
export const LIVE_DENIAL_LEDGER_TRUNCATED = 'rbac.live_denial_ledger.truncated'

/**
 * Host order of a fed exchange. `fact_log`: the host fact log sequenced it (every live feed). `unsequenced`: a Phase-0
 * backfill the round's fact log never held; it orders by arrival and reads `backfilled` in the veto transcript.
 */
export type LedgerHostOrder =
  | { readonly kind: 'fact_log'; readonly seq: number }
  | { readonly kind: 'unsequenced' }
/**
 * Session custody of a fed exchange (Audit #1 P0-2). `attested`: the broker-attested credential generation of the sent
 * hop. `unattested`: no generation is known, so it never bridges a 401. `expired`: the liveness verdict read session loss
 * (login redirect, auth challenge, superseded generation), so the exchange is never a pair nor a self read.
 */
export type LedgerSession =
  | { readonly kind: 'attested'; readonly generation: string }
  | { readonly kind: 'unattested' }
  | { readonly kind: 'expired' }
/** What the same-origin veto transcript records: it never pairs, so it reads neither host order nor session. */
export type VetoTranscriptExchange = Omit<LiveRoleDenialExchange, 'hostOrder' | 'session'>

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
  readonly session: LedgerSession
  /** C62: the host order this exchange is indexed under. */
  readonly hostOrder: LedgerHostOrder
}
/** `visibility_not_found` (DJ-VIS S1): a member `GET` 404 vs an owner 2xx; it feeds only the visibility premise. */
export type LiveRoleDenialKind = 'operation_denial' | 'page_denial' | 'visibility_not_found'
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

interface LedgerRecord {
  readonly pair: LiveRoleDenialPair
  /** Pair identity: every re-witness of one pair shares it (`pairs()` reports its latest record). */
  readonly pairKey: string
  /** C68: 1-based re-witness round of `pairKey`; a read sent after a later round's denial never back-fills this one. */
  readonly round: number
  readonly key: string
  readonly parity: string
  readonly ownerCarriage: string
  readonly memberCarriage: string
  readonly memberSeq: number
  /** Host order where the kernel's witness->probe window opens: the earlier of the owner / member `seq`. */
  readonly windowStart: number
  readonly memberClass: MemberClass
  readonly memberGeneration: string | null
  readonly aliveSameGeneration: boolean
  readonly attestedAuthHeaders: readonly string[]
  readonly ownerSnapshot: RecordedRequestExchange
  readonly memberSnapshot: RecordedRequestExchange
  readonly aliveSnapshot: RecordedRequestExchange | null
  readonly route: RouteFacts
}
const B = LIVE_ROLE_DENIAL_LEDGER_BUDGETS
/** Member classes whose exchange opens a post-denial liveness window (exhaustive: a new class must pick a side). */
const OPENS_DENIAL_WINDOW: Readonly<Record<MemberClass, boolean>> = {
  forbidden: true,
  unauth: true,
  redirect_away: true,
  typed_denied: true,
  soft_2xx: false,
  other_status: false,
  not_found: false,
}

/** The denial a member variant of `memberClass` witnesses against owner control `o`; `null`: none. */
function denialKindOf(o: Classified, memberClass: MemberClass): LiveRoleDenialKind | null {
  const get = o.method === 'GET'
  const page = get && o.status === 200
  switch (memberClass) {
    // A REST JSON GET 401/403 against an owner JSON 200 is an operation denial (Tier 2), never a page denial.
    case 'forbidden':
      return page && !o.jsonResponse ? 'page_denial' : 'operation_denial'
    case 'unauth':
      if (!page) return null
      return o.jsonResponse ? 'operation_denial' : 'page_denial'
    case 'redirect_away':
      return page ? 'page_denial' : null
    case 'typed_denied':
      return 'operation_denial'
    // DJ-VIS S1: a GET 404 is a visibility witness only (never an operation / page denial).
    case 'not_found':
      return get && o.status >= 200 && o.status < 300 ? 'visibility_not_found' : null
    case 'soft_2xx':
    case 'other_status':
      return null
    default:
      return assertNever(memberClass, 'MemberClass')
  }
}

export class LiveRoleDenialLedger {
  private readonly count: (counter: LiveRoleDenialCounter) => void
  private readonly maxPairs: number
  private readonly index = new Map<string, Classified[]>()
  /** Pair identity -> its LATEST `records` index (re-witnesses append; earlier windows stay recorded verbatim). */
  private readonly pairAt = new Map<string, number>()
  private readonly records: LedgerRecord[] = []
  private readonly windows: LiveDenialAliveWindows
  private readonly markup: MarkupAliveObserver
  /** C50 per-principal login identity: vault custody plus learned caller-relative ids (cookie-session usernames). */
  private readonly identities: PersonaLoginIdentities<AliveEvent>
  private readonly softCandidates: SoftCandidate[] = []
  /** Soft identity -> its LATEST `softCandidates` index (same-shape re-witnesses append; a shape change never does). */
  private readonly softAt = new Map<string, number>()
  /** DJ-SDR S2: every fed exchange per origin (anonymous / tenantless included): the soft-200 veto transcript. */
  private readonly transcript: SameOriginTranscriptLog
  /** n14 host order of every witness snapshot this ledger minted (dies with the snapshot). */
  private readonly snapshotOrder = new WeakMap<
    RecordedRequestExchange,
    { readonly seq: number; readonly sentAfter: number }
  >()
  private seq = 0
  /** The ledgers of the forks this run's proof rounds dial: never merged into this (canonical) one. */
  readonly forks: ForkRoleDenialLedgers

  /** `canonical`: the login identities a proof fork's ledger starts from (`null`: this is the run's canonical ledger). */
  constructor(
    opts: LiveRoleDenialLedgerOptions,
    canonical: PersonaLoginIdentities<AliveEvent> | null = null,
  ) {
    this.count = opts.count ?? (() => undefined)
    this.maxPairs = Math.min(opts.maxPairs ?? B.maxPairs, B.maxPairs)
    const truncated = () => this.count(LIVE_DENIAL_LEDGER_TRUNCATED)
    this.identities = new PersonaLoginIdentities(opts.custodyOf, truncated, canonical)
    this.windows = new LiveDenialAliveWindows(truncated)
    this.markup = new MarkupAliveObserver(k => this.identities.custodyFor(k), truncated)
    this.transcript = new SameOriginTranscriptLog(truncated)
    this.forks = new ForkRoleDenialLedgers(() => new LiveRoleDenialLedger(opts, this.identities))
  }

  /** Host order stamp: read synchronously when a request is handed to the transport (feeds `dispatchedAfter`). */
  dispatchOrder(): number {
    return this.seq
  }

  /**
   * Ledger host order of a witness snapshot this ledger minted: completion `seq` and the ledger completions observed when
   * it was dispatched (`sentAfter`); `null` for any other object (a copy never inherits an order: fail closed).
   */
  dispatchOrderOf(
    snapshot: RecordedRequestExchange,
  ): { readonly seq: number; readonly sentAfter: number } | null {
    return this.snapshotOrder.get(snapshot) ?? null
  }

  /** Role-plane pairs only: a `visibility_not_found` pair is never counted as a role denial. */
  get pairsRecorded(): number {
    return this.latestRolePairs().length
  }
  /**
   * One ROLE pair per identity (its latest re-witness); `witnesses()` keeps every recorded window of both planes. A
   * `visibility_not_found` pair feeds only the visibility premise, never the run's role-denial surface or counters.
   */
  pairs(): readonly LiveRoleDenialPair[] {
    return Object.freeze(this.latestRolePairs())
  }

  /** DJ-SDR S2: every exchange fed on `origin` in host order, or `truncated` (a cut body / dropped hop: fail closed). */
  sameOriginExchanges(origin: string): SameOriginTranscript {
    return this.transcript.transcript(origin)
  }

  /** A feeder dropped or truncated a hop of `origin` before `recordExchange`: its veto transcript reads `truncated`. */
  markOriginTruncated(origin: string): void {
    this.transcript.markOriginTruncated(origin)
  }

  /**
   * Record a hop into the same-origin veto transcript ONLY (never classified, paired, or observed for identity /
   * liveness) and without a fact-log `seq`, so it reads `backfilled`: it vetoes a soft-200 template, never credits.
   */
  recordVetoOnly(ex: VetoTranscriptExchange): void {
    this.transcript.record(ex, { kind: 'unsequenced' })
  }

  /** Observed custody-anchored GET endpoint for `(credKey, origin)` (re-checks session liveness post-denial). */
  aliveProbeTarget(credKey: string, origin: string): string | null {
    return this.windows.target(credKey.trim(), origin.trim().toLowerCase().replace(/\/+$/, ''))
  }

  /**
   * Plain-data denial witnesses (`owner`, `member`, `memberAlive` exchanges) for dynamic kernel premise resolution: the
   * full re-witness history in record order (the prove host keeps those before its probe, then the freshest leads).
   */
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
          ...r.route,
        }),
      )
    }
    const softHeads = new Set([...this.softAt.values()].map(i => this.softCandidates[i]))
    for (const cand of this.softCandidates) {
      for (const [o, m] of [
        [cand.a, cand.b],
        [cand.b, cand.a],
      ] as const) {
        if (o.side.kind !== 'owner' || (wantOrigin && o.origin !== wantOrigin)) continue
        if (
          (wantTenant && o.tenant !== wantTenant) ||
          (wantMember && m.credKey.toLowerCase() !== wantMember)
        )
          continue
        // Rank-free prefilter: the member's template recurs on another recorded request; rank + invariants downstream.
        // One corroborating candidate (its latest re-witness) per other request: history never multiplies corroboration.
        const corr = this.softCandidates.filter(
          x =>
            softHeads.has(x) &&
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
            ...o.route,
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
    this.transcript.record(ex, ex.hostOrder)
    const c = this.classify(ex)
    if (!c) return
    const slot = this.index.get(c.key) ?? []
    for (const prior of slot) {
      if (c.side.kind === 'owner' && prior.side.kind === 'member') this.tryPair(c, prior)
      else if (c.side.kind === 'member' && prior.side.kind === 'owner') this.tryPair(prior, c)
      this.noteSoftCandidate(prior, c)
    }
    // Fresh re-witness: an entry of the same identity (every refutation-relevant field: principal, class, parity,
    // carriage, template) is refreshed to the latest host `seq`; a differing observation is its own entry, so a
    // refuting observation is never overwritten.
    const id = entryIdentity(c)
    const at = slot.findIndex(p => entryIdentity(p) === id)
    if (at >= 0) {
      if (slot[at]!.seq < c.seq) this.index.set(c.key, slot.with(at, c))
      return
    }
    const full =
      (!this.index.has(c.key) && this.index.size >= B.maxIndexedKeys) ||
      slot.length >= B.maxEntriesPerKey
    if (full) return this.count(LIVE_DENIAL_LEDGER_TRUNCATED)
    this.index.set(c.key, [...slot, c])
  }

  /** Explicit owner-control vs member-variant pair (same rules as auto-pairing); `true` when recorded or refreshed. */
  recordPair(owner: LiveRoleDenialExchange, member: LiveRoleDenialExchange): boolean {
    const o = this.classify(owner),
      m = this.classify(member)
    return Boolean(o && m && o.side.kind === 'owner' && this.tryPair(o, m))
  }

  dispose(): void {
    this.forks.dispose()
    for (const m of [this.index, this.pairAt, this.softAt]) m.clear()
    this.records.length = 0
    this.softCandidates.length = 0
    this.identities.dispose()
    this.windows.dispose()
    this.markup.dispose()
    this.transcript.dispose()
  }

  /** Decode once (bodies dropped after this call); `null` = never indexable (anonymous, tenantless, or no differential side). */
  private classify(ex: LiveRoleDenialExchange): Classified | null {
    const credKey = (ex.credKey ?? '').trim()
    // `none` is a ledger-local unauthenticated spelling: rejected here, never widened into the shared alias table.
    if (isUnauthenticatedPersonaId(credKey) || credKey.toLowerCase() === 'none') return null
    const seq = ex.hostOrder.kind === 'fact_log' ? ex.hostOrder.seq : this.seq + 1
    this.seq = Math.max(this.seq, seq)
    const method = ex.method.trim().toUpperCase(),
      origin = ex.origin.trim().toLowerCase().replace(/\/+$/, '')
    const attested = attestedAuthHeaderNames(ex.attestedAuthHeaders),
      generation = ex.session.kind === 'attested' ? ex.session.generation.trim() || null : null,
      snapshot = toWitnessSnapshot(ex, origin, method, credKey, seq, attested),
      d = ex.dispatchedAfter,
      sentAfter = Number.isSafeInteger(d) && d >= 0 && d < seq ? d : 0
    this.snapshotOrder.set(snapshot, Object.freeze({ seq, sentAfter }))
    const tenant = (ex.tenant ?? '').trim().toLowerCase()
    const dReq = decodeProtocolRequest({
      origin: ex.origin,
      method,
      path: ex.pathAndQuery,
      headers: ex.requestHeaders,
      body: ex.requestBody ?? undefined,
    })
    // C68: a batched GraphQL / RPC exchange is never one operation's witness (nor a self read).
    if (operationIsBatch(dReq)) return null
    this.identities.notePlane(credKey, ex.pathAndQuery, ex.requestHeaders, ex.requestBody)
    const read =
      method === 'GET' && ex.status >= 200 && ex.status < 300 && ex.session.kind !== 'expired'
    const json = read ? parseJsonSafe(ex.responseBody ?? undefined) : null
    const event: AliveEvent = { seq, sentAfter, exchangeId: ex.exchangeId, snapshot, generation }
    if (json?.ok) {
      const { pathAndQuery } = ex
      const grown = this.identities.observe({
        credKey,
        tenant,
        origin,
        pathAndQuery,
        responseJson: json.value,
        payload: event,
      })
      // Back-fill: a peer's later read can attest an earlier post-denial (host dispatch order) self read.
      for (const g of grown.filter(r => r.payload !== event)) {
        if (this.anchored(g.credKey, g.responseJson, g.tenant))
          this.admitAlive(g.credKey, g.origin, g.pathAndQuery, g.payload)
      }
      if (this.anchored(credKey, json.value, tenant))
        this.admitAlive(credKey, origin, pathAndQuery, event)
    } else if (read && typeof ex.responseBody === 'string') {
      const { pathAndQuery, responseBody: body } = ex
      for (const a of this.markup.observe({ credKey, tenant, origin, pathAndQuery, body, event }))
        this.admitAlive(a.credKey, a.origin, a.pathAndQuery, a.event)
    }
    if (!tenant) return null
    const c = classifyExchange({
      ex,
      dReq,
      seq,
      sentAfter,
      origin,
      method,
      credKey,
      tenant,
      snapshot,
      generation,
      attested,
    })
    if (c?.side.kind === 'member' && OPENS_DENIAL_WINDOW[c.side.memberClass])
      this.windows.noteDenial(credKey, generation, seq)
    return c
  }

  private tryPair(o: Classified, m: Classified): boolean {
    if (
      o.key !== m.key ||
      o.tenant !== m.tenant ||
      o.parity !== m.parity ||
      o.credKey === m.credKey ||
      m.side.kind !== 'member'
    )
      return false
    const { memberClass } = m.side
    const kind = denialKindOf(o, memberClass)
    if (!kind) return false
    const pairKey = `${o.key}|${o.credKey}|${m.credKey}|${kind}|${o.carriage}>${m.carriage}`
    const at = this.pairAt.get(pairKey)
    // Fresh re-witness: a same-shape pair (same member class) whose window opens later is APPENDED, never written over
    // the earlier one: a post-probe re-hit must not erase the pre-probe window the kernel orders against (the prove host
    // keeps witnesses before its probe and leads with the freshest). Admission stays lazy (`antiForgeryAdmitted` over
    // every indexed observation), so nothing refuting is dropped.
    const prev = at === undefined ? null : this.records[at]!
    if (prev && (prev.memberClass !== memberClass || prev.windowStart >= Math.min(o.seq, m.seq)))
      return false
    if (this.records.length >= this.maxPairs) {
      this.count(LIVE_DENIAL_LEDGER_TRUNCATED)
      return false
    }
    this.pairAt.set(pairKey, this.records.length)
    this.records.push(this.buildRecord(pairKey, (prev?.round ?? 0) + 1, o, m, memberClass, kind))
    if (!prev) this.count(LIVE_DENIAL_LEDGER_PAIRS_RECORDED)
    return true
  }

  private buildRecord(
    pairKey: string,
    round: number,
    o: Classified,
    m: Classified,
    memberClass: MemberClass,
    kind: LiveRoleDenialKind,
  ): LedgerRecord {
    const aliveHit = this.windows.firstAfter(m.credKey, memberClass, m.generation, m.seq)
    const [mr, or] = [m.route, o.route]
    return {
      pairKey,
      round,
      key: o.key,
      parity: o.parity,
      ownerCarriage: o.carriage,
      memberCarriage: m.carriage,
      memberSeq: m.seq,
      windowStart: Math.min(o.seq, m.seq),
      memberClass,
      memberGeneration: m.generation,
      aliveSameGeneration:
        aliveHit !== null && aliveAdmission(memberClass, m.generation, aliveHit.generation).same,
      attestedAuthHeaders: Object.freeze([...new Set([...o.attested, ...m.attested])].sort()),
      ownerSnapshot: o.snapshot,
      memberSnapshot: m.snapshot,
      aliveSnapshot: aliveHit?.snapshot ?? null,
      route: routeFacts(
        mr.routeModuleId ?? or.routeModuleId,
        mr.routeExclusiveVerified ?? or.routeExclusiveVerified,
        mr.sharedScopeIds ?? or.sharedScopeIds,
      ),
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
    }
  }

  // A `redirect_away` denial is refuted once its OWNER was redirected away on the same request (not role-exclusive).
  private admittedRecords(): readonly LedgerRecord[] {
    const redirected = (r: LedgerRecord): boolean =>
      r.memberClass === 'redirect_away' &&
      (this.index.get(r.key) ?? []).some(
        c => c.credKey === r.pair.ownerCredKey && isMemberOfClass(c.side, r.memberClass),
      )
    return this.records.filter(r => this.antiForgeryAdmitted(r) && !redirected(r))
  }

  /** Each admitted pair identity's latest re-witness (admission inputs are identical across one identity's history). */
  private latestAdmitted(): readonly LedgerRecord[] {
    return this.admittedRecords().filter(r => this.records[this.pairAt.get(r.pairKey)!] === r)
  }

  private latestRolePairs(): readonly LiveRoleDenialPair[] {
    return this.latestAdmitted()
      .map(r => r.pair)
      .filter(isRoleDenialWitness)
  }

  /**
   * batch-5apps P0-2: anti-forgery control admission of an unsafe-method denial, judged lazily (later exchanges count)
   * from host-observed exchanges of the same request (key + parity) only — never response wording. Refuted when the
   * member itself got a non-denied 2xx on it; when the paired owner, sent with the member's anti-forgery carriage, got
   * the same denial class (the denial tracks the carriage, not the role); or when the member omitted a carrier the
   * owner sent and no owner exchange with the member's carriage came out differently (unexplained gap: fail closed).
   */
  private antiForgeryAdmitted(r: LedgerRecord): boolean {
    if (isStrictSafeMethod(r.pair.method)) return true
    let controlled = false
    for (const c of this.index.get(r.key) ?? []) {
      if (c.parity !== r.parity) continue
      if (c.credKey === r.pair.memberCredKey) {
        if (isServedSide(c.side)) return false
      } else if (c.credKey === r.pair.ownerCredKey && c.carriage === r.memberCarriage) {
        if (isMemberOfClass(c.side, r.memberClass)) return false
        controlled = true
      }
    }
    return controlled || !lacksCarrier(r.ownerCarriage, r.memberCarriage)
  }

  /** P0-1: record a rank-free soft candidate (per request + principal pair; later same-shape windows append; `maxPairs`). */
  private noteSoftCandidate(x: Classified, y: Classified): void {
    if (
      x.template === null ||
      y.template === null ||
      x.template === y.template ||
      x.credKey === y.credKey ||
      x.tenant !== y.tenant ||
      x.parity !== y.parity ||
      (x.side.kind === 'member' && y.side.kind === 'member')
    )
      return
    const softKey = `${x.key}|${[x.credKey, y.credKey].sort().join('|')}`
    const at = this.softAt.get(softKey)
    const fresh = { a: x, b: y }
    if (at !== undefined) {
      // Fresh re-witness of the SAME shape (each principal's class + template) with a later window is appended; the
      // earlier (possibly the only pre-probe) candidate is kept verbatim.
      const prev = this.softCandidates[at]!
      if (softShape(prev) !== softShape(fresh) || softWindow(prev) >= softWindow(fresh)) return
    }
    if (this.softCandidates.length >= this.maxPairs) return this.count(LIVE_DENIAL_LEDGER_TRUNCATED)
    this.softAt.set(softKey, this.softCandidates.length)
    this.softCandidates.push(fresh)
  }

  /** C50: GET 2xx body anchored by `credKey`'s attested custody (shared wordlist-free owner; no peers needed here). */
  private anchored(credKey: string, responseJson: unknown, tenant: string): boolean {
    const custody = this.identities.custodyFor(credKey)
    return custody.length > 0 && isCustodyAnchoredRead(responseJson, custody, tenant)
  }

  /** Anchored self read of `credKey`: alive-probe target, its generation window's `memberAlive`, pair back-fill. */
  private admitAlive(credKey: string, origin: string, pathAndQuery: string, ev: AliveEvent): void {
    if (!this.windows.admit(credKey, origin, pathAndQuery, ev)) return
    for (const [i, r] of this.records.entries()) {
      const admit = aliveAdmission(r.memberClass, r.memberGeneration, ev.generation)
      if (
        r.pair.memberCredKey !== credKey ||
        r.pair.memberAliveExchangeId !== null ||
        r.memberSeq > ev.sentAfter ||
        !admit.ok ||
        this.records.some(
          x => x.pairKey === r.pairKey && x.round > r.round && x.memberSeq <= ev.sentAfter,
        )
      )
        continue
      this.records[i] = {
        ...r,
        aliveSnapshot: ev.snapshot,
        aliveSameGeneration: admit.same,
        pair: Object.freeze({ ...r.pair, memberAliveExchangeId: ev.exchangeId }),
      }
    }
  }
}
