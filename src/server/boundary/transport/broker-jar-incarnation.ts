/**
 * DJ-RCP S2: the broker-side producer of the sealed `JarLineage` port (`kernel-host-ports.ts`).
 *
 * - Jar incarnation (CE-5/CE-6): every session jar carries ONE shared `{ value }` cell (worker handles reach it through
 *   the prototype chain). Every cookie-map write goes through {@link writeJarCookies}, which re-stamps the cell from the
 *   run-global {@link PrincipalLineageRegistry.nextJarIncarnation} counter, so two hops that read the same incarnation
 *   rode the same jar cookie state. The only non-bumping write is a {@link isToleratedCookieRotation} capture.
 * - Principal lineage (CE-1/CE-2/CE-15/CE-16): per `(run, persona)` the registry counts hop / channel starts
 *   (`hopStartSeq`), the hops and channels in flight, and a `principalEpoch` bumped whenever a hop's response carried
 *   `Set-Cookie` (jar-less and `frozen_jar` hops included, CE-22), a hop failed after dispatch (unknown server effect),
 *   or an external channel (broker WebSocket, browser page socket, cross-site page, re-mint login) sent client activity.
 * - One process-wide registry (`principalLineage` in `broker-jar.ts`): the browser channels share it with every broker.
 *   Its state is run-keyed and released by `disposeRun`; every counter restarts above the disposed high-water mark, so a
 *   value never repeats inside one process.
 */
import { Buffer } from 'node:buffer'
import { assertNever } from '../../../shared/run-status.ts'
import { ANTI_FORGERY_HEADER_NAMES } from '../../core/http/credential-headers.ts'
import {
  type AttestedSentCookieSource,
  freezeJarLineage,
  type JarLineage,
  type JarLineageGap,
  type WireBindingHmac,
} from '../../core/ports/kernel-host-ports.ts'
import { sessionScopeOf } from '../../core/auth/principal-binding.ts'
import { cookieValueStrength, decodeCookieValue } from '../identity/cookie-ablation.ts'
import { parseSetCookieHeaderEntries } from './broker-jar-cookies.ts'
import type { JarCookieEntry, SessionJar } from './broker-jar-types.ts'

/** The jar's incarnation cell (one object per base jar; never a primitive written through a handle). */
export interface JarLineageCell {
  value: number
}

/** Counters of one hop as read at its settle (its own `Set-Cookie` / failure bump included). */
export interface PrincipalHopSettle {
  readonly startSeqAtSettle: number
  readonly principalEpochAtSettle: number
}

/** One open hop interval of a persona (settle is idempotent: the first outcome wins). */
export interface PrincipalHop {
  readonly startSeqAtSend: number
  readonly inFlightAtSend: number
  readonly principalEpochAtSend: number
  settle(outcome: { readonly bumpEpoch: boolean }): PrincipalHopSettle
}

/** One open non-HTTP channel of a persona (close is idempotent). */
export interface PrincipalChannel {
  close(sentClientActivity: boolean): void
}

export interface PrincipalLineageRegistry {
  nextJarIncarnation(runKey: string): number
  beginHop(runKey: string, personaHandle: string): PrincipalHop
  beginExternalChannel(runKey: string, personaHandle: string): PrincipalChannel
  /** Release the run's counters (later values restart above every released one). */
  disposeRun(runKey: string): void
}

interface PrincipalState {
  principalEpoch: number
  hopStartSeq: number
  inFlight: number
}

export function createPrincipalLineageRegistry(): PrincipalLineageRegistry {
  const incarnations = new Map<string, number>()
  const principals = new Map<string, Map<string, PrincipalState>>()
  // High-water mark of every disposed counter: a recreated run restarts strictly above it.
  let floor = 0
  const stateOf = (runKey: string, personaHandle: string): PrincipalState => {
    let run = principals.get(runKey)
    if (!run) principals.set(runKey, (run = new Map()))
    let state = run.get(personaHandle)
    if (!state)
      run.set(personaHandle, (state = { principalEpoch: floor, hopStartSeq: floor, inFlight: 0 }))
    return state
  }
  const open = (runKey: string, personaHandle: string) => {
    const state = stateOf(runKey, personaHandle)
    state.hopStartSeq += 1
    const atSend = {
      startSeqAtSend: state.hopStartSeq,
      inFlightAtSend: state.inFlight,
      principalEpochAtSend: state.principalEpoch,
    }
    state.inFlight += 1
    return { state, atSend }
  }
  return {
    nextJarIncarnation(runKey) {
      const next = Math.max(incarnations.get(runKey) ?? 0, floor) + 1
      incarnations.set(runKey, next)
      return next
    },
    beginHop(runKey, personaHandle) {
      const { state, atSend } = open(runKey, personaHandle)
      let settled: PrincipalHopSettle | null = null
      return {
        ...atSend,
        settle(outcome) {
          if (settled !== null) return settled
          state.inFlight -= 1
          if (outcome.bumpEpoch) state.principalEpoch += 1
          settled = Object.freeze({
            startSeqAtSettle: state.hopStartSeq,
            principalEpochAtSettle: state.principalEpoch,
          })
          return settled
        },
      }
    },
    beginExternalChannel(runKey, personaHandle) {
      const { state } = open(runKey, personaHandle)
      let closed = false
      return {
        close(sentClientActivity) {
          if (closed) return
          closed = true
          state.inFlight -= 1
          if (sentClientActivity) state.principalEpoch += 1
        },
      }
    },
    disposeRun(runKey) {
      floor = Math.max(floor, incarnations.get(runKey) ?? 0)
      for (const s of principals.get(runKey)?.values() ?? [])
        floor = Math.max(floor, s.principalEpoch, s.hopStartSeq)
      incarnations.delete(runKey)
      principals.delete(runKey)
    },
  }
}

/** An anonymous channel rides no principal: closing it moves nothing. */
const ANONYMOUS_CHANNEL: PrincipalChannel = Object.freeze({ close: () => undefined })

/** Open `personaHandle`'s external channel (a persona-less channel is the inert {@link ANONYMOUS_CHANNEL}). */
export function openPersonaChannel(
  registry: PrincipalLineageRegistry,
  runKey: string,
  personaHandle: string | null | undefined,
): PrincipalChannel {
  return personaHandle ? registry.beginExternalChannel(runKey, personaHandle) : ANONYMOUS_CHANNEL
}

/** Re-stamp `jar`'s shared incarnation cell with a fresh run-global value (visible through every worker handle). */
export function bumpJarIncarnation(
  registry: PrincipalLineageRegistry,
  runKey: string,
  jar: Pick<SessionJar, 'lineage'>,
): number {
  jar.lineage.value = registry.nextJarIncarnation(runKey)
  return jar.lineage.value
}

/** Persona credential time each jar cell last rode with (CE-6 vault / isolated-login drift; keyed by the cell). */
const PERSONA_UPDATED_AT_BY_CELL = new WeakMap<JarLineageCell, number>()

/**
 * The persona credential `jar` rides with was refreshed (vault `updatedAt` / isolated re-mint) since its last hop: the
 * cookies the jar presents now pair with a different principal credential, so its incarnation moves before `atSend`.
 */
export function bumpJarOnPersonaDrift(
  registry: PrincipalLineageRegistry,
  jar: Pick<SessionJar, 'lineage' | 'runId'>,
  personaUpdatedAtMs: number,
): void {
  const seen = PERSONA_UPDATED_AT_BY_CELL.get(jar.lineage)
  PERSONA_UPDATED_AT_BY_CELL.set(jar.lineage, personaUpdatedAtMs)
  if (seen !== undefined && seen !== personaUpdatedAtMs)
    bumpJarIncarnation(registry, jar.runId, jar)
}

/** One write of a jar's cookie map. */
export type JarCookieWrite =
  | { readonly kind: 'set'; readonly key: string; readonly entry: JarCookieEntry }
  | { readonly kind: 'delete'; readonly key: string }
  | { readonly kind: 'clear' }

/** `bump`: every write moves the incarnation; `tolerated_rotation`: a {@link isToleratedCookieRotation} capture. */
export type JarCookieWriteLineage = 'bump' | 'tolerated_rotation'

/**
 * The ONE raw writer of `jar.cookies` (CE-5; `tests/dj-rcp-s2-broker-jar-lineage.test.ts` bans every other one): applies
 * `writes` in order (a `set` re-inserts its key at the LRU tail) and bumps the incarnation once when the map changed.
 */
export function writeJarCookies(
  registry: PrincipalLineageRegistry,
  jar: Pick<SessionJar, 'cookies' | 'lineage' | 'runId'>,
  writes: readonly JarCookieWrite[],
  lineage: JarCookieWriteLineage,
): void {
  let changed = false
  for (const write of writes) {
    switch (write.kind) {
      case 'set':
        jar.cookies.delete(write.key)
        jar.cookies.set(write.key, write.entry)
        changed = true
        break
      case 'delete':
        changed = jar.cookies.delete(write.key) || changed
        break
      case 'clear':
        changed = jar.cookies.size > 0 || changed
        jar.cookies.clear()
        break
      default:
        assertNever(write)
    }
  }
  if (changed && lineage === 'bump') bumpJarIncarnation(registry, jar.runId, jar)
}

/** RFC 7519 §4.1 time / uniqueness claims a re-issued token refreshes without changing its principal. */
// @syntactic-regex: rfc RFC 7519 §4.1 registered claims — the closed iat / exp / nbf / jti set.
const JWS_REFRESH_CLAIMS: ReadonlySet<string> = new Set(['iat', 'exp', 'nbf', 'jti'])

/** The decoded JWS claims set minus {@link JWS_REFRESH_CLAIMS}, serialized in wire order; `null` = not a JWS object. */
function jwsPrincipalClaims(raw: string): string | null {
  const segments = decodeCookieValue(raw.trim()).split('.')
  if (segments.length !== 3) return null
  let claims: unknown
  try {
    claims = JSON.parse(Buffer.from(segments[1]!, 'base64url').toString('utf8'))
  } catch {
    return null // an undecodable claims segment never tolerates a rotation (fail closed)
  }
  if (typeof claims !== 'object' || claims === null || Array.isArray(claims)) return null
  return JSON.stringify(Object.entries(claims).filter(([k]) => !JWS_REFRESH_CLAIMS.has(k)))
}

/**
 * CE-3/CE-18: a response `Set-Cookie` the jar absorbs WITHOUT moving its incarnation: a non-auth 4xx (never `401` /
 * `407`) re-issuing the one existing entry of that name with two identity-strength values (`cookieValueStrength >= 2`),
 * and, for a strength-3 JWS, a claims set byte-equal outside `iat` / `exp` / `nbf` / `jti`. Everything else bumps.
 */
export function isToleratedCookieRotation(params: {
  readonly status: number
  readonly existingEntryKey: boolean
  readonly action: 'set' | 'delete'
  readonly singleEntryForName: boolean
  readonly oldValue: string
  readonly newValue: string
}): boolean {
  const { status, oldValue, newValue } = params
  if (status < 400 || status > 499 || status === 401 || status === 407) return false
  if (!params.existingEntryKey || params.action !== 'set' || !params.singleEntryForName)
    return false
  const oldStrength = cookieValueStrength(oldValue)
  const newStrength = cookieValueStrength(newValue)
  if (oldStrength < 2 || newStrength < 2) return false
  if (oldStrength !== 3 && newStrength !== 3) return true
  if (oldStrength !== newStrength) return false
  const before = jwsPrincipalClaims(oldValue)
  return before !== null && before === jwsPrincipalClaims(newValue)
}

/**
 * CE-3/CE-18/CE-22: the ONE tolerance decision of a response's `Set-Cookie` lines against the PRE-capture `jar`, read by
 * the hop settle (`principalEpoch`) and the jar capture (`jarIncarnation`) alike so the two never disagree. `true` only
 * when a live, non-`frozen_jar` jar is present, no line was cut, at least one line arrived, every line parses, no name
 * repeats, and every entry is an {@link isToleratedCookieRotation} re-issue. Anything else (`false`) bumps both.
 */
export function allSetCookiesToleratedForJar(params: {
  readonly status: number
  readonly jar: SessionJar | undefined
  readonly setCookieLines: readonly string[]
  readonly url: string
  readonly responseSetCookieHeaderTruncated: boolean
}): boolean {
  const { jar, setCookieLines } = params
  if (!jar || jar.lifecycle.kind !== 'live' || sessionScopeOf(jar.session)?.kind === 'frozen_jar')
    return false
  if (params.responseSetCookieHeaderTruncated || setCookieLines.length === 0) return false
  if (!URL.canParse(params.url)) return false
  const items = parseSetCookieHeaderEntries(
    { 'set-cookie': [...setCookieLines] },
    new URL(params.url),
  )
  if (items.length !== setCookieLines.length) return false // an unparseable / empty line (fail closed)
  if (new Set(items.map(i => i.entry.cookie.name)).size !== items.length) return false
  return items.every(item => {
    const existing = jar.cookies.get(item.entry.key)
    let sameName = 0
    for (const c of jar.cookies.values())
      if (c.cookie.name === item.entry.cookie.name) sameName += 1
    return isToleratedCookieRotation({
      status: params.status,
      existingEntryKey: existing !== undefined,
      action: item.action,
      singleEntryForName: sameName === 1,
      oldValue: existing?.cookie.value ?? '',
      newValue: item.entry.cookie.value,
    })
  })
}

/** Run-scoped broker HMAC of one domain-separated value (`BrokerWireAuthCustody.bind` under the hop's run). */
export type LineageHmac = (value: string) => WireBindingHmac

/** A broker-stated lineage gap (never the seal's own `legacy_absent` / `malformed` / `fact_log_unbound`). */
export type BrokerJarLineageGap = Exclude<
  JarLineageGap,
  'legacy_absent' | 'malformed' | 'fact_log_unbound'
>

export type SentCookieSourcesOutcome =
  | { readonly kind: 'sources'; readonly sources: readonly AttestedSentCookieSource[] }
  | { readonly kind: 'gap'; readonly reason: BrokerJarLineageGap }

/**
 * CE-3/CE-4/CE-23: the custody entry of every cookie on the hop's final wire `Cookie` header, from the post-merge
 * `mergedCookies`: `jar` keyed by `HMAC(scope\0path\0name)` (the jar incarnation covers its value), `vault` keyed by
 * `HMAC(name, value)`. A sent name two eligible jar entries could fill, a name repeated on the wire, or a wire cookie
 * that is not exactly the merged value stamps a gap.
 */
export function computeSentCookieSources(params: {
  readonly wireCookieHeader: string | undefined
  readonly mergedCookies: ReadonlyMap<string, string>
  readonly jarCookieNames: readonly string[]
  /** Every jar entry eligible to ride the hop, per cookie name (more than one = a shadowed name). */
  readonly eligibleJarEntries: ReadonlyMap<string, readonly JarCookieEntry[]>
  readonly hmac: LineageHmac
}): SentCookieSourcesOutcome {
  const wire = new Map<string, string>()
  for (const part of (params.wireCookieHeader ?? '').split(';')) {
    const pair = part.trim()
    if (pair === '') continue
    const eq = pair.indexOf('=')
    const name = (eq < 0 ? pair : pair.slice(0, eq)).trim()
    if (wire.has(name)) return { kind: 'gap', reason: 'duplicate_carrier' }
    wire.set(name, eq < 0 ? '' : pair.slice(eq + 1).trim())
  }
  if (wire.size !== params.mergedCookies.size) return { kind: 'gap', reason: 'foreign_cookie' }
  const jarNames = new Set(params.jarCookieNames)
  const sources: AttestedSentCookieSource[] = []
  for (const [name, value] of wire) {
    if (params.mergedCookies.get(name) !== value) return { kind: 'gap', reason: 'foreign_cookie' }
    if (!jarNames.has(name)) {
      sources.push({
        name,
        source: 'vault',
        entryKeyHmac: params.hmac(JSON.stringify(['vault', name, value])),
      })
      continue
    }
    const entries = params.eligibleJarEntries.get(name) ?? []
    if (entries.length !== 1) return { kind: 'gap', reason: 'cookie_shadowed' }
    sources.push({
      name,
      source: 'jar',
      entryKeyHmac: params.hmac(JSON.stringify(['jar', entries[0]!.key])),
    })
  }
  sources.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
  return { kind: 'sources', sources }
}

/** RFC 9110 / 9112 framing, representation and negotiation headers (never a principal or tenancy selector). */
// @syntactic-regex: rfc RFC 9110 / RFC 9112 framing + representation field names — closed set.
const FRAMING_HEADERS: ReadonlySet<string> = new Set([
  'content-length',
  'content-type',
  'content-encoding',
  'accept',
  'accept-encoding',
  'accept-language',
  'user-agent',
  'connection',
  'keep-alive',
  'transfer-encoding',
  'date',
  'cache-control',
  'pragma',
  'range',
  'te',
  'upgrade',
  'dnt',
  'priority',
])
/** The closed RFC 9110 §13.1 precondition set. */
// @syntactic-regex: rfc RFC 9110 §13.1 conditional request fields — closed set.
const PRECONDITION_HEADERS: ReadonlySet<string> = new Set([
  'if-match',
  'if-none-match',
  'if-modified-since',
  'if-unmodified-since',
  'if-range',
])
const ANTI_FORGERY: ReadonlySet<string> = new Set(ANTI_FORGERY_HEADER_NAMES)

/** The origin a cross-origin `Origin` / `Referer` names; `null` (⊥) when same-origin as the request. */
function crossOriginPart(value: string, requestOrigin: string): string | null {
  const origin = URL.canParse(value) ? new URL(value).origin : value.trim()
  return origin === requestOrigin ? null : origin
}

/**
 * CE-12/CE-20: wordlist-free run HMAC over the sorted `(name, value)` of EVERY outbound header except framing /
 * representation, the RFC 9110 §13.1 preconditions, broker `x-kovo-*`, `cookie`, anti-forgery / broker-injected CSRF
 * headers and (browser-originated hops only) `sec-*`. `Origin` / `Referer` contribute their origin only, and only
 * when cross-origin. Tenant, org and impersonation selectors are digested like any other header.
 */
export function computeNonCookieContextHeaderDigest(params: {
  readonly headers: Readonly<Record<string, string>>
  readonly requestOrigin: string
  readonly browserOriginated: boolean
  readonly injectedCsrfHeaderName: string | undefined
  readonly hmac: LineageHmac
}): WireBindingHmac {
  const injected = params.injectedCsrfHeaderName?.trim().toLowerCase()
  const pairs: [string, string][] = []
  for (const [raw, value] of Object.entries(params.headers)) {
    const name = raw.trim().toLowerCase()
    if (FRAMING_HEADERS.has(name) || PRECONDITION_HEADERS.has(name) || name === 'cookie') continue
    if (name.startsWith('x-kovo-') || ANTI_FORGERY.has(name) || name === injected) continue
    if (params.browserOriginated && name.startsWith('sec-')) continue
    if (name === 'origin' || name === 'referer') {
      const origin = crossOriginPart(value, params.requestOrigin)
      if (origin !== null) pairs.push([name, origin])
      continue
    }
    pairs.push([name, value])
  }
  pairs.sort(([an, av], [bn, bv]) => (an < bn ? -1 : an > bn ? 1 : av < bv ? -1 : av > bv ? 1 : 0))
  return params.hmac(JSON.stringify(['non_cookie_context', pairs]))
}

/** The request-side lineage facts of one hop, read right before its wire dispatch. */
export interface HopJarLineageFacts {
  readonly jarId: WireBindingHmac
  readonly cell: JarLineageCell
  readonly sent: SentCookieSourcesOutcome
  readonly nonCookieContextHeaderDigest: WireBindingHmac
}

/**
 * The jar lineage of one brokered exchange across its hops: the first hop's send counters, the latest hop's settle
 * counters, request facts and redirect count, and the first gap any hop stated.
 */
export class ExchangeJarLineage {
  #gap: BrokerJarLineageGap | null = null
  #first: {
    readonly hop: PrincipalHop
    readonly incarnationAtSend: number
    readonly cell: JarLineageCell
  } | null = null
  #latest: { readonly hop: PrincipalHop; readonly facts: HopJarLineageFacts | null } | null = null
  #hops = 0

  /** Record a gap (the first one stated wins). */
  gap(reason: BrokerJarLineageGap): void {
    this.#gap ??= reason
  }

  /** Open one hop interval for the exchange's persona; `facts` is `null` for a jar-less hop. */
  beginHop(
    registry: PrincipalLineageRegistry,
    runKey: string,
    personaHandle: string,
    facts: HopJarLineageFacts | null,
  ): PrincipalHop {
    const hop = registry.beginHop(runKey, personaHandle)
    this.#hops += 1
    if (facts === null) this.gap('no_jar')
    else if (facts.sent.kind === 'gap') this.gap(facts.sent.reason)
    this.#first ??=
      facts === null ? null : { hop, incarnationAtSend: facts.cell.value, cell: facts.cell }
    this.#latest = { hop, facts }
    return hop
  }

  /** Seal the exchange's lineage at projection (`jar` = the jar the exchange keeps after its last capture). */
  mint(
    registry: PrincipalLineageRegistry,
    runKey: string,
    personaHandle: string,
    jar: SessionJar,
  ): Readonly<JarLineage> {
    if (this.#gap !== null) return mintJarLineage({ kind: 'gap', reason: this.#gap })
    const first = this.#first
    const latest = this.#latest
    if (
      first === null ||
      latest === null ||
      latest.facts === null ||
      latest.facts.sent.kind !== 'sources'
    )
      return mintJarLineage({ kind: 'gap', reason: 'no_jar' })
    // A settle-time jar re-bind (a detached jar merged into its live sibling) reads as a fresh incarnation.
    const incarnationAtSettle =
      jar.lineage === first.cell ? jar.lineage.value : registry.nextJarIncarnation(runKey)
    const settle = latest.hop.settle({ bumpEpoch: true })
    return mintJarLineage({
      kind: 'attested',
      personaHandle,
      jarId: latest.facts.jarId,
      incarnationAtSend: first.incarnationAtSend,
      incarnationAtSettle,
      principalEpochAtSend: first.hop.principalEpochAtSend,
      principalEpochAtSettle: settle.principalEpochAtSettle,
      startSeqAtSend: first.hop.startSeqAtSend,
      startSeqAtSettle: settle.startSeqAtSettle,
      inFlightAtSend: first.hop.inFlightAtSend,
      redirectHopCount: this.#hops - 1,
      sentCookieSources: latest.facts.sent.sources,
      nonCookieContextHeaderDigest: latest.facts.nonCookieContextHeaderDigest,
    })
  }
}

export type JarLineageDraft =
  | { readonly kind: 'gap'; readonly reason: BrokerJarLineageGap }
  | Extract<JarLineage, { readonly kind: 'attested' }>

/** The one mint of a broker jar lineage: sealed through `freezeJarLineage` (any bound violation reads `malformed`). */
export function mintJarLineage(draft: JarLineageDraft): Readonly<JarLineage> {
  return draft.kind === 'gap'
    ? freezeJarLineage({ kind: 'unattested', reason: draft.reason })
    : freezeJarLineage({ ...draft })
}
