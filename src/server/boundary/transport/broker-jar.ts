/**
 * Request-broker cookie jar layer: per-persona session jars, Set-Cookie parsing, CSRF token lookup, scope
 * revocation, and jar-backed persona session re-minting.
 *
 * Split out of `broker.ts` (behavior-preserving). `RequestBroker` in `./broker.ts` is the only concrete subclass.
 */
import type { SecondOrderStore } from './canary-broker.ts'
import type { NamedSecret } from '../../redact.ts'
import type { CsrfFormFieldToken } from '../../core/http/csrf-extract.ts'
import { forgetPersonaCookieJars } from '../identity/cookie-ablation.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { parseCookieHeaderPairs } from './broker-jar-cookies.ts'
import { BrokerRecordingBase } from './broker-recording.ts'
import {
  emitRunOriginPurged,
  type JarPurgeScope,
  type RunOriginPurgeTally,
  type RunScopeKey,
  runScopeKey,
} from './broker-jar-scope.ts'
import { brokerCsrfSecretLabel } from './broker-csrf-attestation.ts'
import {
  cloneSeedCsrfTokens,
  csrfCustodyKey,
  csrfMapsOf,
  csrfSlotKey,
  jarHoldsOriginCsrf,
  lookupCsrfCustody,
  restampCsrfPairsSince,
  stampCsrfPair,
  workerCsrfHandle,
} from './broker-jar-csrf.ts'
import { type BrokerHttpRequest, normalizeRunKey } from './broker-types.ts'
import { jarCookieRidesToOrigin } from '../../broker-session-isolation.ts'
import { invokeBrokerReauth, reauthSurface } from './broker-reauth-recovery.ts'
import { cookieDomainMatchesHost, storedCookieHostAdmits } from '../../core/http/cookie-scope.ts'
import type { Grant, JarKeyScope } from './broker.ts'
import {
  admitSessionJar,
  emitSessionJarEvent,
  type JarAdmission,
  type JarAdmissionPhase,
  type JarLifecycle,
  type JarTeardownCause,
  jarBudgetExhausted,
  jarHoldsCustody,
  type JarSlotRelease,
  mergeDetachedJar,
  newSessionJar,
  resolveJarPolicy,
} from './broker-jar-policy.ts'

export {
  jarCookieSupersedesVault,
  normalizeCookiePath,
  parseCookieHeaderPairs,
  parseSetCookieHeaderEntries,
  personaVaultUpdatedAtMs,
} from './broker-jar-cookies.ts'

export interface JarCookieEntry {
  key: string
  /** Origin that issued the cookie. Host-only cookies are scoped strictly to it. */
  origin: string
  /** RFC-6265 Domain scope (hostname). Equals the issuing hostname when host-only. */
  domain: string
  hostOnly: boolean
  name: string
  value: string
  path: string
  secure: boolean
  httpOnly: boolean
  sameSite: string | null
  expiresAt?: number
  /** Epoch ms of the most recent Set-Cookie write for this jar entry. */
  setAt: number
  /**
   * Q4: True when this cookie entry was explicitly issued by a server `Set-Cookie` response.
   * Paired with `vaultValueAtWrite` and timestamp checks so the very first server-issued
   * rotation supersedes a stale Persona Vault cookie immediately while untouched Vault seed
   * cookies and fresher post-reauth Vault refreshes win cleanly.
   */
  rotatedFromResponse: boolean
  /** Vault cookie value observed on the request that received this `Set-Cookie`, if any. */
  vaultValueAtWrite?: string | undefined
  /** Number of Set-Cookie writes observed for this entry inside the current jar. */
  writeCount: number
}

export interface StoredCsrfToken {
  value: string
  sourceKind: 'cookie' | 'meta' | 'hidden_input' | 'json' | 'header' | 'vault_cookie'
  detectedName?: string
  updatedAt: number
  /** Broker-wide monotonic write stamp (jar writes only); orders same-origin fallbacks without same-ms ties. */
  generation?: number
  /** Session-pair stamp: digest of the jar cookies this token was harvested under (`jarSessionPairStamp`). */
  pairStamp?: string
}

/** Browser-safe projection of a jar cookie, used to mirror non-HttpOnly cookies into Playwright. */
export interface BrowserMirrorCookie {
  name: string
  value: string
  domain: string
  path: string
  secure: boolean
  httpOnly: boolean
  sameSite: 'Strict' | 'Lax' | 'None'
  expires?: number
}

export interface SessionJar {
  jarKey: string
  assignmentKey: string
  runId: string
  assignmentId: string
  role: string
  session: string
  /** Persona that owns every credential in this jar (request-level, never ambient). */
  persona?: string
  scopeRevision: number
  cookies: Map<string, JarCookieEntry>
  /** CSRF tokens this jar handle writes (a run-scoped jar handle's own per-worker sub-map). */
  csrfTokens: Map<string, StoredCsrfToken>
  /**
   * Per-worker CSRF sub-maps of a run-scoped baseline persona jar (`null` for every other jar): each worker
   * (assignment) writes its own sub-map, so concurrent workers never clobber each other's synchronizer tokens.
   */
  csrfWorkers: Map<string, Map<string, StoredCsrfToken>> | null
  /** Worker whose sub-map `csrfTokens` is (`null` = the jar's own map). */
  csrfWorker: string | null
  /**
   * Jar key of the persona's run-scoped baseline jar a round-isolated persona jar seeds from (and gap-fills with its
   * harvested CSRF pair); `null` for every other jar.
   */
  roundBaseKey: string | null
  /**
   * C99 M5: double-submit cookies the app's OWN JS was seen echoing onto a request header, learned only from
   * browser-originated app-JS requests (never broker / agent replays): `origin\0cookieName` -> lowercased header name.
   * A run-scoped jar's worker handles share it (app behavior, not a per-worker token).
   */
  browserEchoedCsrfValues: Map<string, string>
  /** Active slot-to-secret bindings owned by this jar in `redactedSecretsByRun` for lifecycle-aware release. */
  secretSlots: Map<string, string>
  /** Jar-table lifecycle (shared by a run-scoped jar's worker handles through the prototype chain). */
  lifecycle: JarLifecycle
  /** Epoch ms when broker auto-reauth refreshed the owning persona's Vault credential. */
  vaultRefreshedAt?: number
  lastUsedAt: number
}

/**
 * Jar identity: one jar per (worker session, group role, persona, session label).
 *
 * Persona scope is a **request attribute**, never ambient state: `RequestBroker.executeHttp(req)`
 * carries `req.persona` on every call, and the jar it may read or write is derived exclusively from
 * that value. Two personas therefore can never observe each other's Set-Cookie rotations even when
 * a caller passes the same `session` label for both.
 */
function sessionJarKey(
  assignmentKey: string,
  role: string,
  persona: string | undefined,
  session: string | undefined,
): string {
  return `${assignmentKey}\0${role}\0${persona ? `p:${persona}` : 'p:'}\0${session ? `s:${session}` : 's:'}`
}

export interface ResolvedJarKey {
  runId: string
  assignmentId: string
  role: string
  persona: string | undefined
  session: string | undefined
  assignmentKey: string
  jarKey: string
  /** True when the jar is the run-scoped baseline persona jar shared across assignments of one run. */
  runScoped: boolean
}

/** Assignment-key suffix of the run-scoped baseline persona jar. */
const RUN_SCOPED_PERSONA_JAR = 'persona_base'

/**
 * Optional structural isolation marker: `'isolated'` keeps a baseline persona request on its own
 * assignment-siloed jar (verification / ephemeral clones). Verification group roles
 * (`setup` / `control` / `probe` / `cleanup`) and explicit `session` labels are always isolated.
 */
export interface JarIsolationScope {
  jarIsolation?: 'isolated'
}

/**
 * Single authoritative jar-key resolver shared by HTTP session jars and `sessionCookiesForBrowser()`.
 * Always consults both `req.runId` and `grant?.scopePolicy?.runId` (or `req.scopePolicy?.runId`)
 * so the browser mirror and HTTP transport never disagree.
 *
 * Baseline persona jars (persona set, default group role, no session label, not explicitly isolated) are
 * promoted to the run-scoped key `${runId}\0persona_base`, so CSRF tokens and rotated cookies harvested in
 * one assignment (Phase-0 `threat_model`) stay live for later assignments (`investigation`, `-repl-*`) of
 * the SAME run. Different runs never share a jar.
 */
export function resolveJarKey(
  req: JarKeyScope & JarIsolationScope,
  grant?: Pick<Grant, 'scopePolicy'>,
): ResolvedJarKey {
  const runId = normalizeRunKey(req.runId ?? grant?.scopePolicy?.runId ?? req.scopePolicy?.runId)
  const assignmentId = req.assignmentId ?? 'default'
  const groupRole = req.sessionGroupRole ?? 'default'
  // A round fork never shares a key with a verification-group jar of the same role and session label.
  const role =
    req.forkFromRound === undefined ? groupRole : `${groupRole}@fork:${req.forkFromRound}`
  const persona = req.persona ?? req.personaHandle
  const session = req.session
  const runScoped =
    persona !== undefined &&
    role === 'default' &&
    session === undefined &&
    req.jarIsolation !== 'isolated'
  const assignmentKey = runScoped
    ? `${runId}\0${RUN_SCOPED_PERSONA_JAR}`
    : `${runId}\0${assignmentId}`
  const jarKey = sessionJarKey(assignmentKey, role, persona, session)
  return { runId, assignmentId, role, persona, session, assignmentKey, jarKey, runScoped }
}

/**
 * RFC-6265 single custody test: `entry` rides to `origin` (host `originHost`) — it was issued by that origin, or it is
 * a Domain cookie whose scope covers the host. The one predicate a jar purge uses to decide what an origin holds.
 */
function jarReaches(
  entry: Pick<JarCookieEntry, 'origin' | 'hostOnly' | 'domain'>,
  origin: string,
  originHost: string,
): boolean {
  return (
    entry.origin === origin ||
    (!entry.hostOnly && cookieDomainMatchesHost(entry.domain, originHost))
  )
}

/** Cookie entries a round clone copied from its seed jar (vs the round's own Set-Cookie rotations). */
const CLONED_COOKIES = new WeakSet<JarCookieEntry>()

/**
 * Why `jar` may not settle into the table: it was torn down while in flight, or (a detached jar that was never in the
 * table to be torn down) its scope revision is below the run's revoked floor. `null` = live.
 */
function jarTeardownAtSettle(jar: SessionJar, scopeFloor: number): JarTeardownCause | null {
  if (jar.lifecycle.kind === 'torn_down') return jar.lifecycle.cause
  return jar.scopeRevision < scopeFloor ? 'scope_revoked' : null
}

/** Redaction-binding options threaded through every CSRF jar write. */
interface CsrfBindOpts {
  storage?: SecondOrderStore | undefined
  wasMutating: boolean
  retiredSecrets: NamedSecret[]
  transientSecrets: NamedSecret[]
}

/** Cookie-jar layer of `RequestBroker`. */
export abstract class BrokerJarBase extends BrokerRecordingBase {
  private deleteSessionJar(jarKey: string): void {
    const jar = this.sessionJars.get(jarKey)
    if (!jar) return
    this.releaseAllJarSecrets(jar)
    this.sessionJars.delete(jarKey)
  }

  /** Remove a jar for good: an in-flight exchange still holding it can never re-admit it (`settleDetachedSessionJar`). */
  private tearDownSessionJar(jarKey: string, cause: JarTeardownCause): void {
    const jar = this.sessionJars.get(jarKey)
    if (!jar) return
    jar.lifecycle = { kind: 'torn_down', cause }
    this.deleteSessionJar(jarKey)
  }

  /**
   * C47-MWPI W1-S5: round-end disposal of ONE round-isolated session jar label (`req.session`) across every persona /
   * assignment of the run (its cookies, CSRF tokens and secret slots); run-scoped baseline jars never match a round
   * label. Returns the number of jars released (0 when the round never minted one).
   */
  releaseRoundSessionJar(runId: string, session: string): number {
    const runKey = normalizeRunKey(runId)
    let released = 0
    for (const [key, jar] of [...this.sessionJars.entries()]) {
      if (jar.runId !== runKey || jar.session !== session || jar.csrfWorkers !== null) continue
      this.tearDownSessionJar(key, 'round_released')
      released += 1
    }
    this.redeemedTokens.releaseRound(runKey, session)
    return released
  }

  resolveJarKey(req: JarKeyScope, grant?: Pick<Grant, 'scopePolicy'>): ResolvedJarKey {
    return resolveJarKey(req, grant)
  }

  /** Raise `runId`'s scope-revision floor and tear down that run's jars minted below it (other runs stay intact). */
  revokeScope(runId: string, scopeRevision: number): void {
    const runKey = runScopeKey(runId)
    const prev = this.latestScopeRevisionByRun.get(runKey) ?? 0
    if (scopeRevision > prev) this.latestScopeRevisionByRun.set(runKey, scopeRevision)
    for (const [key, jar] of [...this.sessionJars.entries()]) {
      if (jar.runId === runKey && jar.scopeRevision < scopeRevision)
        this.tearDownSessionJar(key, 'scope_revoked')
    }
  }

  /** C99 M2: purge session-jar custody for exactly the runs `scope` names (`storage` receives the purge telemetry). */
  purgeSessionJars(scope: JarPurgeScope, storage: SecondOrderStore | undefined): void {
    switch (scope.kind) {
      case 'all_runs_shutdown':
        for (const key of [...this.sessionJars.keys()]) this.tearDownSessionJar(key, 'run_purged')
        this.ephemeralTokenDigestsByRun.clear()
        this.redeemedTokens.clear()
        this.retiredCredentials.clear()
        return
      case 'run':
        this.ephemeralTokenDigestsByRun.delete(scope.runId)
        this.redeemedTokens.disposeRun(scope.runId)
        for (const [key, jar] of [...this.sessionJars.entries()]) {
          if (jar.runId === scope.runId) this.tearDownSessionJar(key, 'run_purged')
        }
        return
      case 'run_origin':
        emitRunOriginPurged(storage, scope, this.purgeRunOriginCustody(scope.runId, scope.origin))
        return
      default:
        return assertNever(scope)
    }
  }

  private purgeRunOriginCustody(runId: RunScopeKey, origin: string): RunOriginPurgeTally {
    this.redeemedTokens.purgeRunOrigin(runId, origin)
    const tokens = this.ephemeralTokenDigestsByRun.get(runId)
    if (tokens) {
      for (const [digest, meta] of tokens.entries())
        if (meta.origin === origin) tokens.delete(digest)
      if (tokens.size === 0) this.ephemeralTokenDigestsByRun.delete(runId)
    }
    const originHost = URL.canParse(origin) ? new URL(origin).hostname : ''
    let jars = 0
    let cookies = 0
    let csrfTokens = 0
    for (const jar of this.sessionJars.values()) {
      if (jar.runId !== runId) continue
      const before = cookies + csrfTokens
      for (const [ck, c] of [...jar.cookies.entries()]) {
        if (!jarReaches(c, origin, originHost)) continue
        this.releaseJarSecretSlot(jar, `cookie:${ck}`)
        jar.cookies.delete(ck)
        cookies += 1
      }
      for (const [worker, csrf] of csrfMapsOf(jar)) {
        for (const tokenKey of [...csrf.keys()]) {
          if (!tokenKey.startsWith(`${origin}\0`) && tokenKey !== origin) continue
          this.releaseJarSecretSlot(jar, `csrf:${csrfSlotKey(worker, tokenKey)}`)
          this.releaseJarSecretSlot(jar, `csrf_raw:${csrfSlotKey(worker, tokenKey)}`)
          csrf.delete(tokenKey)
          csrfTokens += 1
        }
      }
      if (cookies + csrfTokens > before) jars += 1
    }
    return { jars, cookies, csrfTokens }
  }

  protected getOrCreateSessionJar(req: BrokerHttpRequest, grant: Grant): SessionJar | undefined {
    // Persona scope is per-request: the jar key carries the persona, so a Set-Cookie rotation is
    // scoped strictly back to the persona that received it.
    const resolved = resolveJarKey(req, grant)
    const { runId, role, persona, jarKey } = resolved
    // Only `setup` jars may seed `control` or `probe` via deep-clone on first access;
    // `control` and `probe` remain strictly isolated from each other. A persona's round-isolated jar (`explore:<n>`,
    // `r1:<n>`, `r2:<n>` session label) starts as a read-only clone of THAT persona's run-scoped baseline jar, so
    // harvested form tokens and rotated session cookies seed every round while one round's writes never reach a
    // sibling round (nor the baseline, except the token-less gap-fill of `adoptRoundCsrfPair`).
    const baseKey =
      persona === undefined
        ? null
        : sessionJarKey(`${runId}\0${RUN_SCOPED_PERSONA_JAR}`, 'default', persona, undefined)
    const roundBaseKey = role === 'default' && req.session !== undefined ? baseKey : null
    // A round fork (`forkFromRound`: a `kovo.diff` control / probe page) clones its parent round jar, else the persona
    // baseline that round jar itself clones on first use; the fork never writes back into either.
    const forkParentKey =
      req.forkFromRound === undefined
        ? null
        : resolveJarKey(
            {
              ...req,
              sessionGroupRole: undefined,
              forkFromRound: undefined,
              session: req.forkFromRound,
            },
            grant,
          ).jarKey
    const seedKeys =
      forkParentKey !== null
        ? [forkParentKey, baseKey]
        : role === 'control' || role === 'probe'
          ? [resolveJarKey({ ...req, sessionGroupRole: 'setup' }, grant).jarKey]
          : [roundBaseKey]
    const seed = seedKeys.flatMap(k => (k === null ? [] : (this.sessionJars.get(k) ?? []))).at(0)
    const policy = resolveJarPolicy({
      ...{ resolved, existing: this.sessionJars.get(jarKey), seed },
      sessionLabel: req.session !== undefined,
      csrfBind: req.csrfBind !== undefined,
    })
    if (policy.kind === 'unbound') return undefined
    const handle = (jar: SessionJar) =>
      resolved.runScoped ? workerCsrfHandle(jar, resolved.assignmentId) : jar
    if (policy.kind === 'reuse') {
      policy.jar.lastUsedAt = Date.now()
      // Refresh LRU order
      this.sessionJars.delete(jarKey)
      this.sessionJars.set(jarKey, policy.jar)
      return handle(policy.jar)
    }
    const latestForRun = this.latestScopeRevisionByRun.get(runId) ?? 0
    const created = newSessionJar(resolved, {
      session: req.session ?? persona ?? 'default',
      persona,
      scopeRevision: Math.max(latestForRun, req.scopeRevision ?? grant.scopeRevision ?? 0),
      roundBaseKey,
      vaultRefreshedAt: seed?.vaultRefreshedAt,
    })
    const storage = this.options.storage ?? grant.storage
    if (policy.kind === 'lazy_skipped') {
      emitSessionJarEvent(storage, { kind: 'lazy_skipped', jar: created })
      return created
    }
    if (policy.seed) this.seedJarClone(policy.seed, created)
    const admission = this.insertSessionJar(created, storage, 'dispatch')
    if (admission.kind === 'exhausted') {
      this.releaseAllJarSecrets(created)
      throw jarBudgetExhausted(created, admission, 'dispatch')
    }
    return handle(created)
  }

  /** Admit a jar into its assignment's jar table, evicting only stateless jars (`admitSessionJar`). */
  private insertSessionJar(
    jar: SessionJar,
    storage: SecondOrderStore | undefined,
    phase: JarAdmissionPhase,
  ): JarAdmission {
    const admission = admitSessionJar(
      [...this.sessionJars.values()].filter(j => j.assignmentKey === jar.assignmentKey),
    )
    if (admission.kind === 'exhausted') {
      emitSessionJarEvent(storage, { kind: 'budget_exhausted', jar, admission, phase })
      return admission
    }
    for (const victim of admission.evict) {
      this.deleteSessionJar(victim.jarKey)
      emitSessionJarEvent(storage, { kind: 'evicted', jar: victim })
    }
    this.sessionJars.set(jar.jarKey, jar)
    return admission
  }

  /**
   * Post-capture settle of the exchange's jar. A jar torn down while the exchange was in flight drains: the custody its
   * response wrote is released into `retired` (still redacted in this exchange's record) and never rejoins the table,
   * merges into a sibling's fresh jar, or rides a later hop. Otherwise a detached jar (lazily skipped at dispatch, or
   * evicted while stateless and in flight) that learned cookie / CSRF custody joins the jar table — merged into a
   * sibling dispatch's jar of the same key when one joined first — or fails closed with `jar_budget_exhausted`.
   * Returns the jar the exchange keeps.
   */
  protected settleDetachedSessionJar(
    jar: SessionJar,
    storage: SecondOrderStore | undefined,
    retired: NamedSecret[],
  ): SessionJar {
    const torn = jarTeardownAtSettle(jar, this.latestScopeRevisionByRun.get(jar.runId) ?? 0)
    if (torn !== null) {
      if (jarHoldsCustody(jar) || jar.secretSlots.size > 0) {
        emitSessionJarEvent(storage, { kind: 'torn_down_settle', jar, cause: torn })
        for (const slot of [...jar.secretSlots.keys()])
          this.releaseJarSecretSlot(jar, slot, retired)
        jar.cookies.clear()
        for (const [, tokens] of csrfMapsOf(jar)) tokens.clear()
      }
      return jar
    }
    const live = this.sessionJars.get(jar.jarKey)
    if (live === jar || jar.csrfWorker !== null || !jarHoldsCustody(jar)) return jar
    if (live) {
      const release: JarSlotRelease = (j, slot, out) => this.releaseJarSecretSlot(j, slot, out)
      mergeDetachedJar(live, jar, release, retired)
      return live
    }
    jar.lastUsedAt = Date.now()
    const admission = this.insertSessionJar(jar, storage, 'late_custody')
    if (admission.kind === 'admit') return jar
    for (const slot of [...jar.secretSlots.keys()]) this.releaseJarSecretSlot(jar, slot, retired)
    throw jarBudgetExhausted(jar, admission, 'late_custody')
  }

  /**
   * Settle one response capture into `jar` (every transport): re-stamp the session pair of each token the capture
   * wrote after `sinceGeneration` (Set-Cookie and CSRF writes interleave inside one capture), then gap-fill the
   * persona's baseline jar from a round jar that learned a token. Retired / transient secrets land in `extraSecrets`.
   */
  protected settleCapturedCsrfPairs(
    jar: SessionJar,
    url: URL,
    sinceGeneration: number,
    storage: SecondOrderStore | undefined,
    extraSecrets: NamedSecret[],
  ): void {
    if (this.csrfGeneration <= sinceGeneration) return
    restampCsrfPairsSince(jar, sinceGeneration)
    const bindOpts = { storage, wasMutating: false, retiredSecrets: [], transientSecrets: [] }
    this.adoptRoundCsrfPair(jar, url.origin, bindOpts)
    extraSecrets.push(...bindOpts.retiredSecrets, ...bindOpts.transientSecrets)
  }

  /**
   * Gap-fill a persona's run-scoped baseline jar from one of ITS round jars that harvested a CSRF token for `origin`
   * while the baseline holds none (in any worker sub-map): the round's own rotations of the persona's Vault session
   * cookie and the tokens' carrier cookies for `origin`, plus every token it holds for `origin`, are adopted together as one session+CSRF pair (the baseline is created when absent), so
   * later round clones start paired instead of token-less. A baseline token is never overwritten, the baseline key
   * carries the round's persona (no cross-persona flow), and sibling rounds are never written.
   */
  private adoptRoundCsrfPair(round: SessionJar, origin: string, bindOpts: CsrfBindOpts): void {
    if (round.roundBaseKey === null || round.persona === undefined) return
    if (jarTeardownAtSettle(round, this.latestScopeRevisionByRun.get(round.runId) ?? 0) !== null)
      return
    const tokens = [...round.csrfTokens].filter(([k]) => k.startsWith(`${origin}\0`))
    const existing = this.sessionJars.get(round.roundBaseKey)
    if (tokens.length === 0 || (existing && jarHoldsOriginCsrf(existing, origin))) return
    const base =
      existing ??
      newSessionJar(
        {
          ...{ jarKey: round.roundBaseKey, runId: round.runId, assignmentId: round.assignmentId },
          ...{
            assignmentKey: `${round.runId}\0${RUN_SCOPED_PERSONA_JAR}`,
            role: round.role,
            runScoped: true,
          },
        },
        {
          ...{ session: round.persona, persona: round.persona, scopeRevision: round.scopeRevision },
          ...{ roundBaseKey: null, vaultRefreshedAt: round.vaultRefreshedAt },
        },
      )
    // An all-pinned baseline table skips the gap-fill (the round keeps its pair; telemetry is emitted).
    if (
      !existing &&
      this.insertSessionJar(base, bindOpts.storage, 'baseline_gap_fill').kind !== 'admit'
    )
      return
    const url = new URL(origin)
    const maxCookies = Math.max(1, Math.min(this.options.maxCookiesPerJar ?? 32, 64))
    // Only the pair's own cookies leave the round: rotations of the persona's Vault session cookie (attested at write)
    // and the carrier cookies of the adopted tokens. Every other round-minted cookie stays round-isolated.
    const carriers = new Set(
      tokens.flatMap(([, t]) =>
        t.sourceKind === 'cookie' && t.detectedName ? [t.detectedName] : [],
      ),
    )
    for (const [key, entry] of round.cookies) {
      if (CLONED_COOKIES.has(entry) || !storedCookieHostAdmits(entry, url)) continue
      if (entry.vaultValueAtWrite === undefined && !carriers.has(entry.name)) continue
      const label = `jar:${base.session}:${entry.name}`
      if (!this.bindJarSecretSlot(base, `cookie:${key}`, label, entry.value, bindOpts)) continue
      if (!base.cookies.delete(key))
        for (const oldest of base.cookies.keys()) {
          if (base.cookies.size < maxCookies) break
          this.releaseJarSecretSlot(base, `cookie:${oldest}`, bindOpts.retiredSecrets)
          base.cookies.delete(oldest)
        }
      base.cookies.set(key, { ...entry })
    }
    const handle = workerCsrfHandle(base, round.assignmentId)
    tokens.sort(([, a], [, b]) => (a.generation ?? 0) - (b.generation ?? 0))
    for (const [key, { updatedAt: _u, generation: _g, pairStamp: _p, ...token }] of tokens) {
      const raw = round.secretSlots.get(`csrf_raw:${key}`) ?? token.value
      this.writeJarCsrfSlot(handle, key, token, bindOpts, raw)
    }
  }

  /**
   * Read-only clone of `source` into a fresh (non-worker) jar: its cookies, per key the newest CSRF token paired with
   * those cookies (else the newest) across every worker sub-map (oldest-first, keeping LRU order), and their secret
   * slots re-keyed + ref-counted. Never writes `source`.
   */
  private seedJarClone(
    source: SessionJar,
    into: Pick<SessionJar, 'cookies' | 'csrfTokens' | 'secretSlots'>,
  ): void {
    const runRefs = this.redactedSecretRefsByRun.get(normalizeRunKey(source.runId))
    const copySlot = (from: string, to: string): void => {
      const secretVal = source.secretSlots.get(from)
      if (secretVal === undefined) return
      into.secretSlots.set(to, secretVal)
      const ref = runRefs?.get(secretVal)
      if (ref) ref.jarRefs += 1
    }
    for (const [k, v] of source.cookies.entries()) {
      const copy = { ...v }
      CLONED_COOKIES.add(copy)
      into.cookies.set(k, copy)
      copySlot(`cookie:${k}`, `cookie:${k}`)
    }
    for (const [k, { worker, token }] of cloneSeedCsrfTokens(source)) {
      into.csrfTokens.set(k, { ...token })
      copySlot(`csrf:${csrfSlotKey(worker, k)}`, `csrf:${k}`)
      copySlot(`csrf_raw:${csrfSlotKey(worker, k)}`, `csrf_raw:${k}`)
    }
  }

  /**
   * Generation-stamped CSRF jar write: the header-carrier token lands in `mapKey`'s header custody; a body harvest's
   * hidden `<input>` (`formField`) lands separately in the form-field custody of the same key, so a later `<meta>`
   * token never renames or re-values the form field a urlencoded submit echoes. Returns the header-custody write.
   */
  protected writeJarCsrfToken(
    jar: SessionJar,
    mapKey: string,
    token: Omit<StoredCsrfToken, 'updatedAt' | 'generation' | 'pairStamp'> & {
      readonly formField?: CsrfFormFieldToken
    },
    bindOpts: CsrfBindOpts,
    rawValue = token.value,
  ): StoredCsrfToken | null {
    const { formField, ...headerToken } = token
    if (formField) {
      const field = { ...formField, sourceKind: 'hidden_input' as const }
      this.writeJarCsrfSlot(jar, csrfCustodyKey(mapKey, 'form_field'), field, bindOpts, field.value)
    }
    return this.writeJarCsrfSlot(jar, mapKey, headerToken, bindOpts, rawValue)
  }

  /**
   * Single generation-stamped CSRF slot write (LRU-evicting): redaction-bind the decoded token (and its raw form when
   * it differs) BEFORE storing it, so a redaction-cap overflow fails closed and never leaves an unredacted jar token.
   */
  private writeJarCsrfSlot(
    jar: SessionJar,
    mapKey: string,
    token: Omit<StoredCsrfToken, 'updatedAt' | 'generation' | 'pairStamp'>,
    bindOpts: CsrfBindOpts,
    rawValue: string,
  ): StoredCsrfToken | null {
    const maxTokens = Math.max(1, Math.min(this.options.maxCookiesPerJar ?? 32, 64))
    if (!jar.csrfTokens.delete(mapKey)) {
      // re-inserting an existing key refreshes its LRU slot; otherwise evict oldest
      for (const oldest of jar.csrfTokens.keys()) {
        if (jar.csrfTokens.size < maxTokens) break
        const evicted = csrfSlotKey(jar.csrfWorker, oldest)
        this.releaseJarSecretSlot(jar, `csrf:${evicted}`, bindOpts.retiredSecrets)
        this.releaseJarSecretSlot(jar, `csrf_raw:${evicted}`, bindOpts.retiredSecrets)
        jar.csrfTokens.delete(oldest)
      }
    }
    const label = (value: string) =>
      brokerCsrfSecretLabel(jar.session, token.detectedName ?? 'token', value)
    const slot = csrfSlotKey(jar.csrfWorker, mapKey)
    const bound = this.bindJarSecretSlot(
      jar,
      `csrf:${slot}`,
      label(token.value),
      token.value,
      bindOpts,
    )
    let rawBound = true
    if (rawValue === token.value)
      this.releaseJarSecretSlot(jar, `csrf_raw:${slot}`, bindOpts.retiredSecrets)
    else
      rawBound = this.bindJarSecretSlot(
        jar,
        `csrf_raw:${slot}`,
        label(rawValue),
        rawValue,
        bindOpts,
      )
    if (!bound || !rawBound) return null
    const stored: StoredCsrfToken = {
      ...token,
      updatedAt: Date.now(),
      generation: ++this.csrfGeneration,
    }
    stampCsrfPair(jar.cookies, mapKey, stored)
    jar.csrfTokens.set(mapKey, stored)
    return stored
  }

  /**
   * Look up a CSRF token for a hop: `(origin, pathPrefix)` first, then most-recent origin fallback — a token paired with
   * the jar's current session cookies first, then in the handle's own map, then (run-scoped jar) the freshest
   * sibling-worker token, so a Phase-0 harvest still serves later workers.
   */
  protected lookupCsrfToken(jar: SessionJar, url: URL): StoredCsrfToken | undefined {
    return lookupCsrfCustody(jar, url, 'header')
  }

  /** The hidden `<input>` form-field token for a hop (same lookup order as `lookupCsrfToken`, form-field custody). */
  protected lookupCsrfFormField(jar: SessionJar, url: URL): StoredCsrfToken | undefined {
    return lookupCsrfCustody(jar, url, 'form_field')
  }

  /** Internal helper for ScopedBrowser: non-HttpOnly jar cookies applicable to `origin` (never logged/serialized). */
  sessionCookiesForBrowser(
    scope: JarKeyScope,
    origin: string,
    grant?: Pick<Grant, 'scopePolicy'>,
  ): BrowserMirrorCookie[] {
    const resolved = resolveJarKey(scope, grant)
    if (!resolved.session && !resolved.persona) return []
    const jar = this.sessionJars.get(resolved.jarKey)
    if (!jar) return []
    let parsed: URL
    try {
      parsed = new URL('/', origin)
    } catch {
      return []
    }
    const now = Date.now()
    const out: BrowserMirrorCookie[] = []
    for (const entry of jar.cookies.values()) {
      if (entry.httpOnly) continue
      if (!storedCookieHostAdmits(entry, parsed)) continue
      if (entry.expiresAt !== undefined && entry.expiresAt <= now) continue
      if (!jarCookieRidesToOrigin(entry, parsed)) continue
      const sameSite = entry.sameSite?.toLowerCase()
      out.push({
        name: entry.name,
        value: entry.value,
        domain: entry.hostOnly ? parsed.hostname : entry.domain,
        path: entry.path,
        secure: entry.secure,
        httpOnly: false,
        sameSite: sameSite === 'strict' ? 'Strict' : sameSite === 'none' ? 'None' : 'Lax',
        ...(entry.expiresAt !== undefined ? { expires: Math.floor(entry.expiresAt / 1000) } : {}),
      })
    }
    return out
  }

  protected clearRefreshedJarCookies(
    jar: SessionJar | undefined,
    refreshedHeaders: Record<string, string> | null,
  ): void {
    if (!jar) return
    jar.vaultRefreshedAt = Date.now()
    if (!refreshedHeaders) return
    const cookieHeader = Object.entries(refreshedHeaders).find(
      ([k]) => k.toLowerCase() === 'cookie',
    )?.[1]
    if (!cookieHeader) return
    const refreshedNames = new Set(parseCookieHeaderPairs(cookieHeader).keys())
    for (const [key, entry] of [...jar.cookies.entries()]) {
      if (refreshedNames.has(entry.name)) {
        this.releaseJarSecretSlot(jar, `cookie:${key}`)
        jar.cookies.delete(key)
      }
    }
  }

  /**
   * R2-08: Invalidate all broker session jars and session-ownership records for `personaHandle`
   * within `runId`, and attempt to re-mint its session via `reauthHandler` when available.
   * Called when a mutating floor-recipe state restore fails or is denied so drifted session
   * state cannot bleed into subsequent probes.
   */
  async invalidateAndRemintPersonaSession(input: {
    personaHandle: string
    runId?: string
    origin?: string
    grant?: Pick<Grant, 'scopePolicy' | 'personas' | 'storage'>
  }): Promise<{ invalidatedJars: number; reminted: boolean }> {
    const runKey = this.resolveScopeRunKey(
      input.runId !== undefined ? { runId: input.runId } : {},
      input.grant as Grant | undefined,
    )
    let invalidatedJars = 0
    for (const [key, jar] of [...this.sessionJars.entries()]) {
      if (jar.runId !== runKey) continue
      if (jar.persona !== input.personaHandle) continue
      this.tearDownSessionJar(key, 'persona_invalidated')
      invalidatedJars += 1
    }
    const owners = this.personaSessionOwnersByRun.get(runKey)
    this.isolatedSessions.evictPersona(runKey, input.personaHandle)
    if (owners) {
      forgetPersonaCookieJars(owners, input.personaHandle)
      if (owners.size === 0) this.personaSessionOwnersByRun.delete(runKey)
    }
    if (!this.reauthHandler) return { invalidatedJars, reminted: false }
    const runId = input.runId ?? input.grant?.scopePolicy?.runId ?? undefined
    const surface = reauthSurface(input.grant?.storage ?? this.options.storage, runKey)
    const { personaHandle, origin } = input
    const call = { handler: this.reauthHandler, personaHandle, runId, origin }
    const recovery = await invokeBrokerReauth({ ...call, signal: undefined, surface })
    return { invalidatedJars, reminted: recovery.kind === 'recovered' }
  }
}
