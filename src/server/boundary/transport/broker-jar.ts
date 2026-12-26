/**
 * Request-broker cookie jar layer: per-persona session jars, Set-Cookie parsing, CSRF token lookup, scope
 * revocation, and jar-backed persona session re-minting.
 *
 * Split out of `broker.ts` (behavior-preserving). `RequestBroker` in `./broker.ts` is the only concrete subclass.
 */
import {
  toCanonicalOrigin,
  requireCanonicalOrigin,
  type CanonicalOrigin,
} from '../../core/ports/floor-and-load.ts'
import type { SecondOrderStore } from './canary-broker.ts'
import type { NamedSecret } from '../../redact.ts'
import type { CsrfFormFieldToken } from '../../core/http/csrf-extract.ts'
import { forgetPersonaCookieJars } from '../identity/cookie-ablation.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { BROKER_SESSION_JAR_CUSTODY_BUDGETS } from '../../core/budgets/run-safety-budgets-transport.ts'
import {
  cookieRetentionRank,
  pageReadableCookiesOf,
  parseCookieHeaderPairs,
} from './broker-jar-cookies.ts'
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
  isFormActionCsrfKey,
  jarHoldsOriginCsrf,
  lookupCsrfCustody,
  restampCsrfPairsSince,
  sessionBoundCsrfTokens,
  stampCsrfPair,
  workerCsrfHandle,
} from './broker-jar-csrf.ts'
import { BrokerDenied, type BrokerHttpRequest, normalizeRunKey } from './broker-types.ts'
import { sessionScopeOf } from '../../core/auth/principal-binding.ts'
import { invokeBrokerReauth, reauthSurface } from './broker-reauth-recovery.ts'
import { headerCI } from '../../core/http/header-read.ts'
import { resolveIsolatedSessionKey } from '../../broker-session-isolation.ts'
import type { MintedPersonaSession } from '../custody/vault.ts'
import { recordedCookieAdmitsHost } from '../../core/http/cookie-scope.ts'
import type { CustodyCookie } from '../custody/persona-session-snapshot.ts'
import { cookieExpired, jarReaches, jarredCookieAdmits } from './broker-hop-cookies.ts'
import { FORK_JAR_SCOPE } from './broker-contracts.ts'
import type { Grant, JarKeyScope } from './broker.ts'
import {
  isFrozenForkRole,
  type ResolvedJarKey,
  RUN_SCOPED_PERSONA_JAR,
  resolveJarKey,
  sessionJarKey,
} from './broker-jar-key.ts'
import {
  admitSessionJar,
  emitSessionJarEvent,
  type JarAdmission,
  type JarAdmissionPhase,
  type JarLifecycle,
  type JarTeardownCause,
  jarBudgetExhausted,
  jarHoldsCustody,
  jarLearnedState,
  type JarSlotRelease,
  mergeDetachedJar,
  newSessionJar,
  resolveJarPolicy,
} from './broker-jar-policy.ts'
import {
  bumpJarIncarnation,
  type JarCookieWrite,
  type PrincipalLineageRegistry,
  writeJarCookies,
} from './broker-jar-incarnation.ts'

export {
  jarCookieSupersedesVault,
  normalizeCookiePath,
  parseCookieHeaderPairs,
  parseSetCookieHeaderEntries,
  personaVaultUpdatedAtMs,
} from './broker-jar-cookies.ts'
export { type JarIsolationScope, type ResolvedJarKey, resolveJarKey } from './broker-jar-key.ts'

import {
  type JarCookieEntry,
  type JarRotationDelta,
  principalLineage,
  type SessionJar,
  type StoredCsrfToken,
} from './broker-jar-types.ts'
export type { JarCookieEntry, JarRotationDelta, SessionJar, StoredCsrfToken }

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

/** Whether a persona jar pairs with the run's live shared login. */
function ridesSharedLogin(jar: SessionJar): boolean {
  if (jar.csrfWorkers !== null) return true
  const { runId, assignmentId, session, persona } = jar
  if (jar.assignmentKey !== `${runId}\0${assignmentId}` || isFrozenForkRole(jar.role)) return false
  const sessionGroupRole = jar.role === 'default' ? {} : { sessionGroupRole: jar.role }
  const scope = { assignmentId, session, ...sessionGroupRole }
  return resolveIsolatedSessionKey(scope, persona ? { personaHandle: persona } : {}) === null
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
  protected readonly lineageRegistry: PrincipalLineageRegistry = principalLineage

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
    const reached = toCanonicalOrigin(origin)
    const originHost = reached === null ? '' : new URL(reached).hostname
    let jars = 0
    let cookies = 0
    let csrfTokens = 0
    for (const jar of this.sessionJars.values()) {
      if (jar.runId !== runId) continue
      const before = cookies + csrfTokens
      const purged: JarCookieWrite[] = []
      for (const [ck, c] of jar.cookies) {
        if (reached === null || !jarReaches(c, reached, originHost)) continue
        this.releaseJarSecretSlot(jar, `cookie:${ck}`)
        purged.push({ kind: 'delete', key: ck })
      }
      writeJarCookies(this.lineageRegistry, jar, purged, 'bump')
      cookies += purged.length
      for (const [worker, csrf] of csrfMapsOf(jar)) {
        for (const tokenKey of [...csrf.keys()]) {
          if (!tokenKey.startsWith(`${origin}\0`) && tokenKey !== origin) continue
          this.dropJarCsrfToken(jar, worker, tokenKey)
          csrfTokens += 1
        }
      }
      if (cookies + csrfTokens === before) continue
      jars += 1
      bumpJarIncarnation(this.lineageRegistry, runId, jar)
    }
    return { jars, cookies, csrfTokens }
  }

  /**
   * The jars a first-used jar clones, in preference order, all in `req`'s own universe but the persona baseline. Only
   * `setup` jars may seed `control` or `probe`; `control` and `probe` remain strictly isolated from each other. A
   * persona's round-isolated jar (`explore:<n>`, `r1:<n>`, `r2:<n>` session label) starts as a read-only clone of THAT
   * persona's run-scoped baseline jar, so harvested form tokens and rotated session cookies seed every round while one
   * round's writes never reach a sibling round (nor the baseline, except the token-less gap-fill of
   * `adoptRoundCsrfPair`). A round fork (`forkFromRound`: a `kovo.diff` control / probe page) clones its parent round
   * jar, else the persona baseline that round jar itself clones on first use; the fork never writes back into either.
   */
  private jarSeedKeys(
    req: JarKeyScope,
    grant: Grant,
    baseKey: string | null,
  ): readonly (string | null)[] {
    if (req.forkFromRound !== undefined) {
      const parent = { sessionGroupRole: undefined, forkFromRound: undefined }
      const parentReq = { ...req, ...parent, session: req.forkFromRound }
      return [resolveJarKey(parentReq, grant).jarKey, baseKey]
    }
    if (req.sessionGroupRole === 'control' || req.sessionGroupRole === 'probe')
      return [resolveJarKey({ ...req, sessionGroupRole: 'setup' }, grant).jarKey]
    return [
      (req.sessionGroupRole ?? 'default') === 'default' && req.session !== undefined
        ? baseKey
        : null,
    ]
  }

  protected getOrCreateSessionJar(req: BrokerHttpRequest, grant: Grant): SessionJar | undefined {
    // Persona scope is per-request: the jar key carries the persona, so a Set-Cookie rotation is
    // scoped strictly back to the persona that received it.
    const resolved = resolveJarKey(req, grant)
    const { runId, role, persona, jarKey } = resolved
    const baseKey =
      persona === undefined
        ? null
        : sessionJarKey(`${runId}\0${RUN_SCOPED_PERSONA_JAR}`, 'default', persona, undefined)
    // A lab fork's jar never writes back into the live baseline.
    const roundBaseKey =
      req.forkDial === undefined && role === 'default' && req.session !== undefined ? baseKey : null
    // A lab fork is a clone of the target, so a fork jar with no parent of its own universe starts as a clone of the
    // jar the same hop would ride on the live target; from then on the two never meet.
    const live = req.forkDial === undefined ? null : { ...req, forkDial: undefined }
    const liveJar = live === null ? null : resolveJarKey(live, grant)
    const frozenSourceKey = this.frozenForkSourceKey(req, grant)
    const seedKeys =
      frozenSourceKey !== null
        ? [frozenSourceKey, live === null ? null : this.frozenForkSourceKey(live, grant)]
        : [
            ...this.jarSeedKeys(req, grant, baseKey),
            ...(live && liveJar ? [liveJar.jarKey, ...this.jarSeedKeys(live, grant, baseKey)] : []),
          ]
    const seed = seedKeys.flatMap(k => (k === null ? [] : (this.sessionJars.get(k) ?? []))).at(0)
    // A frozen fork clones its source's live jar only: no source jar, no fork (never a baseline stand-in).
    if (frozenSourceKey !== null && seed === undefined && !this.sessionJars.has(jarKey))
      throw new BrokerDenied(
        'Frozen jar fork refused: its source session has no jar to clone.',
        'exchange_hop_refused',
      )
    const policy = resolveJarPolicy({
      ...{ resolved, existing: this.sessionJars.get(jarKey), seed },
      // A fork hop of the persona's run-scoped baseline jar needs its fork copy like any labelled hop.
      sessionLabel: req.session !== undefined || liveJar?.runScoped === true,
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
    const created = newSessionJar(this.lineageRegistry, resolved, {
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
      victim.cleared.clear() // an in-flight exchange re-admits only what its own response clears
      emitSessionJarEvent(storage, { kind: 'evicted', jar: victim })
    }
    this.sessionJars.set(jar.jarKey, jar)
    return admission
  }

  /**
   * Post-capture settle of the exchange's jar. A jar torn down while the exchange was in flight drains: the custody its
   * response wrote is released into `retired` (still redacted in this exchange's record) and never rejoins the table,
   * merges into a sibling's fresh jar, or rides a later hop. Otherwise a detached jar (lazily skipped at dispatch, or
   * evicted while stateless and in flight) that learned cookie / CSRF custody or a cleared cookie joins the jar table —
   * merged into a sibling dispatch's jar of the same key when one joined first — or fails closed with
   * `jar_budget_exhausted` (cleared records alone hold no live session to lose, so they never fail the exchange).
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
        writeJarCookies(this.lineageRegistry, jar, [{ kind: 'clear' }], 'bump')
        for (const [, tokens] of csrfMapsOf(jar)) tokens.clear()
        bumpJarIncarnation(this.lineageRegistry, jar.runId, jar)
      }
      return jar
    }
    const live = this.sessionJars.get(jar.jarKey)
    if (live === jar || jar.csrfWorker !== null || !jarLearnedState(jar)) return jar
    if (live) {
      const release: JarSlotRelease = (j, slot, out) => this.releaseJarSecretSlot(j, slot, out)
      mergeDetachedJar(this.lineageRegistry, live, jar, release, retired)
      return live
    }
    jar.lastUsedAt = Date.now()
    const admission = this.insertSessionJar(jar, storage, 'late_custody')
    if (admission.kind === 'admit' || !jarHoldsCustody(jar)) return jar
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
    this.adoptRoundCsrfPair(jar, requireCanonicalOrigin(url.origin), bindOpts)
    extraSecrets.push(...bindOpts.retiredSecrets, ...bindOpts.transientSecrets)
  }

  /**
   * Gap-fill a persona's run-scoped baseline jar from one of ITS round jars that harvested a CSRF token for `origin`
   * while the baseline holds none (in any worker sub-map): the round's own rotations of the persona's Vault session
   * cookie and the tokens' carrier cookies for `origin`, plus every token it holds for `origin`, are adopted together as one session+CSRF pair (the baseline is created when absent), so
   * later round clones start paired instead of token-less. A baseline token is never overwritten, the baseline key
   * carries the round's persona (no cross-persona flow), and sibling rounds are never written.
   */
  private adoptRoundCsrfPair(
    round: SessionJar,
    origin: CanonicalOrigin,
    bindOpts: CsrfBindOpts,
  ): void {
    if (round.roundBaseKey === null || round.persona === undefined) return
    if (jarTeardownAtSettle(round, this.latestScopeRevisionByRun.get(round.runId) ?? 0) !== null)
      return
    const tokens = [...round.csrfTokens].filter(([k]) => k.startsWith(`${origin}\0`))
    const existing = this.sessionJars.get(round.roundBaseKey)
    if (tokens.length === 0 || (existing && jarHoldsOriginCsrf(existing, origin))) return
    const base =
      existing ??
      newSessionJar(
        this.lineageRegistry,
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
    // Only the pair's own cookies leave the round: rotations of the persona's Vault session cookie (attested at write)
    // and the carrier cookies of the adopted tokens. Every other round-minted cookie stays round-isolated.
    const carriers = new Set(
      tokens.flatMap(([, t]) =>
        t.sourceKind === 'cookie' && t.detectedName ? [t.detectedName] : [],
      ),
    )
    for (const [key, entry] of round.cookies) {
      if (CLONED_COOKIES.has(entry) || !jarredCookieAdmits(entry, url)) continue
      if (entry.vaultValueAtWrite === undefined && !carriers.has(entry.cookie.name)) continue
      this.makeJarCookieRoom(base, key, bindOpts)
      const { name, value } = entry.cookie
      const label = `jar:${base.session}:${name}`
      if (!this.bindJarSecretSlot(base, `cookie:${key}`, label, value, bindOpts)) continue
      const write = { kind: 'set', key, entry: { ...entry } } as const
      writeJarCookies(this.lineageRegistry, base, [write], 'bump')
    }
    const handle = workerCsrfHandle(base, round.assignmentId)
    tokens.sort(([, a], [, b]) => (a.generation ?? 0) - (b.generation ?? 0))
    for (const [key, { updatedAt: _u, generation: _g, pairStamp: _p, ...token }] of tokens) {
      const raw = round.secretSlots.get(`csrf_raw:${key}`) ?? token.value
      this.writeJarCsrfSlot(handle, key, token, bindOpts, raw)
    }
    bumpJarIncarnation(this.lineageRegistry, base.runId, base) // the baseline's session+CSRF pair moved as one unit
  }

  /**
   * DJ-AFL S2.5: the source jar key of a `frozenForkFromJarId` hop (`null`: no frozen fork). The hop's own session must
   * be a `frozen_jar` scope (its jar then never absorbs a response `Set-Cookie`), else the hop is refused.
   */
  private frozenForkSourceKey(req: JarKeyScope, grant: Grant): string | null {
    const source = req.frozenForkFromJarId
    if (source === undefined) return null
    if (sessionScopeOf(req.session)?.kind !== 'frozen_jar' || source === req.session)
      throw new BrokerDenied(
        'Frozen jar fork refused: the hop must ride its own frozen_jar session.',
        'exchange_hop_refused',
      )
    const parent = { ...req, sessionGroupRole: undefined, forkFromRound: undefined }
    return resolveJarKey({ ...parent, frozenForkFromJarId: undefined, session: source }, grant)
      .jarKey
  }

  /**
   * Read-only clone of `source` into a fresh (non-worker) jar: its cookies, per key the newest CSRF token paired with
   * those cookies (else the newest) across every worker sub-map (oldest-first, keeping LRU order), and their secret
   * slots re-keyed + ref-counted. Never writes `source`.
   */
  private seedJarClone(source: SessionJar, into: SessionJar): void {
    const runRefs = this.redactedSecretRefsByRun.get(normalizeRunKey(source.runId))
    const copySlot = (from: string, to: string): void => {
      const secretVal = source.secretSlots.get(from)
      if (secretVal === undefined) return
      into.secretSlots.set(to, secretVal)
      const ref = runRefs?.get(secretVal)
      if (ref) ref.jarRefs += 1
    }
    const copies: JarCookieWrite[] = []
    const fromLive = !source.assignmentKey.includes(FORK_JAR_SCOPE)
    for (const [k, v] of source.cookies.entries()) {
      const copy = { ...v, liveSeeded: v.liveSeeded || fromLive }
      CLONED_COOKIES.add(copy)
      copies.push({ kind: 'set', key: k, entry: copy })
      copySlot(`cookie:${k}`, `cookie:${k}`)
    }
    writeJarCookies(this.lineageRegistry, into, copies, 'bump')
    for (const [k, slot] of source.cleared) into.cleared.set(k, slot)
    for (const [k, { worker, token }] of cloneSeedCsrfTokens(source)) {
      into.csrfTokens.set(k, { ...token })
      copySlot(`csrf:${csrfSlotKey(worker, k)}`, `csrf:${k}`)
      copySlot(`csrf_raw:${csrfSlotKey(worker, k)}`, `csrf_raw:${k}`)
    }
  }

  private maxEntriesPerJar(): number {
    return this.options.maxCookiesPerJar ?? BROKER_SESSION_JAR_CUSTODY_BUDGETS.maxEntriesPerJar
  }

  /**
   * Make room for a write of cookie `key` into `jar` (a no-op when the jar already holds it): expired cookies leave
   * first, then, only past the ceiling, live ones by `cookieRetentionRank` (oldest write first within a rank).
   */
  protected makeJarCookieRoom(jar: SessionJar, key: string, bindOpts: CsrfBindOpts): void {
    if (jar.cookies.has(key)) return
    const drop = (entries: readonly JarCookieEntry[]): void => {
      for (const c of entries)
        this.releaseJarSecretSlot(jar, `cookie:${c.key}`, bindOpts.retiredSecrets)
      const writes = entries.map(c => ({ kind: 'delete' as const, key: c.key }))
      writeJarCookies(this.lineageRegistry, jar, writes, 'bump')
    }
    const now = Date.now()
    const expired = [...jar.cookies.values()].filter(c => cookieExpired(c.cookie, now))
    drop(expired)
    const overflow = jar.cookies.size - this.maxEntriesPerJar() + 1
    if (overflow <= 0) return
    const carriers = new Set(
      [...jar.browserEchoedCsrfValues.keys()].map(k => k.split('\0')[1] ?? ''),
    )
    for (const [, tokens] of csrfMapsOf(jar))
      for (const t of tokens.values())
        if (t.sourceKind === 'cookie' && t.detectedName) carriers.add(t.detectedName)
    const evicted = [...jar.cookies.values()]
      .map(entry => ({ entry, rank: cookieRetentionRank(entry, carriers) }))
      .sort((a, b) => a.rank - b.rank)
      .slice(0, overflow)
      .map(v => v.entry)
    drop(evicted)
    this.emitCustodyEvicted(jar, bindOpts.storage, {
      ...{ custody: 'cookie', evicted: evicted.length, expiredPruned: expired.length },
      names: evicted.map(c => c.cookie.name),
      httpOnlyEvicted: evicted.filter(c => c.cookie.httpOnly).length,
    })
  }

  /** `broker.session_jar.custody_evicted`: live custody left a full jar (names only; never alters the exchange). */
  private emitCustodyEvicted(
    jar: SessionJar,
    storage: SecondOrderStore | undefined,
    detail: { readonly custody: 'cookie' | 'csrf'; readonly evicted: number } & Record<
      string,
      unknown
    >,
  ): void {
    const { runId, assignmentId, role, session } = jar
    try {
      ;(storage ?? this.options.storage)?.event(
        runId === 'default' ? null : runId,
        'broker.session_jar.custody_evicted',
        'A session jar reached its custody ceiling and evicted live entries.',
        { runId, assignmentId, role, session, ceiling: this.maxEntriesPerJar(), ...detail },
      )
    } catch {
      /* telemetry is best-effort and must never alter the exchange */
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
   * Single generation-stamped CSRF slot write (LRU-evicting, with telemetry): redaction-bind the decoded token (and its raw form when
   * it differs) BEFORE storing it, so a redaction-cap overflow fails closed and never leaves an unredacted jar token.
   * Per-form action slots and page-level (header / form-field) slots evict only within their own class, so a page of many
   * forms never pushes out the header token.
   */
  private writeJarCsrfSlot(
    jar: SessionJar,
    mapKey: string,
    token: Omit<StoredCsrfToken, 'updatedAt' | 'generation' | 'pairStamp'>,
    bindOpts: CsrfBindOpts,
    rawValue: string,
  ): StoredCsrfToken | null {
    if (!jar.csrfTokens.delete(mapKey)) {
      // re-inserting an existing key refreshes its LRU slot; otherwise evict the oldest of the key's own class
      const formAction = isFormActionCsrfKey(mapKey)
      const peers = [...jar.csrfTokens.keys()].filter(k => isFormActionCsrfKey(k) === formAction)
      const evictions = peers.slice(0, Math.max(0, peers.length - this.maxEntriesPerJar() + 1))
      for (const oldest of evictions) {
        const evicted = csrfSlotKey(jar.csrfWorker, oldest)
        this.releaseJarSecretSlot(jar, `csrf:${evicted}`, bindOpts.retiredSecrets)
        this.releaseJarSecretSlot(jar, `csrf_raw:${evicted}`, bindOpts.retiredSecrets)
        jar.csrfTokens.delete(oldest)
      }
      if (evictions.length > 0)
        this.emitCustodyEvicted(jar, bindOpts.storage, {
          ...{ custody: 'csrf', evicted: evictions.length, formAction },
        })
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
    stampCsrfPair(jar, mapKey, stored)
    jar.csrfTokens.set(mapKey, stored)
    return stored
  }

  /** Internal helper for ScopedBrowser: non-HttpOnly jar cookies applicable to `origin` (never logged/serialized). */
  sessionCookiesForBrowser(
    scope: JarKeyScope,
    origin: string,
    grant?: Pick<Grant, 'scopePolicy'>,
  ): readonly CustodyCookie[] {
    return this.jarRotationDeltaForBrowser(scope, origin, grant).live
  }

  /** What a page of the jar's session at `origin` must change to observe the jar, server-cleared cookies included. */
  jarRotationDeltaForBrowser(
    scope: JarKeyScope,
    origin: string,
    grant?: Pick<Grant, 'scopePolicy'>,
  ): JarRotationDelta {
    const { jarKey, session, persona } = resolveJarKey(scope, grant)
    const jar = session || persona ? this.sessionJars.get(jarKey) : undefined
    const url = URL.parse('/', origin)
    if (!jar || url === null) return { cleared: [], live: [] }
    const cleared = [...jar.cleared].flatMap(([key, slot]) =>
      !jar.cookies.has(key) && recordedCookieAdmitsHost(slot.domain, url.hostname) ? [slot] : [],
    )
    return { cleared, live: pageReadableCookiesOf(jar.cookies.values(), url) }
  }

  /** Remove one CSRF token of `jar` (in `worker`'s sub-map, or the handle's own map) with its secret slots. */
  private dropJarCsrfToken(jar: SessionJar, worker: string | null, mapKey: string): void {
    const slot = csrfSlotKey(worker, mapKey)
    this.releaseJarSecretSlot(jar, `csrf:${slot}`)
    this.releaseJarSecretSlot(jar, `csrf_raw:${slot}`)
    for (const [owner, tokens] of csrfMapsOf(jar)) if (owner === worker) tokens.delete(mapKey)
  }

  /**
   * The persona's session was replaced: the jar drops its copies of the refreshed cookies, then every anti-forgery token
   * harvested under the old session, in every worker's sub-map (a later page read arms the new session's token).
   */
  protected clearRefreshedJarCookies(
    jar: SessionJar | undefined,
    refreshedHeaders: Record<string, string> | null,
  ): void {
    if (!jar) return
    jar.vaultRefreshedAt = Date.now()
    bumpJarIncarnation(this.lineageRegistry, jar.runId, jar) // the vault credential the jar pairs with moved
    jar.cleared.clear() // the new session's cookies are not the ones the server cleared
    this.dropRefreshedCookies(jar, headerCI(refreshedHeaders ?? {}, 'cookie'))
    for (const [worker, key] of sessionBoundCsrfTokens(jar)) this.dropJarCsrfToken(jar, worker, key)
  }

  /**
   * The run's shared session of `personaHandle` rotated to `session`: every live jar riding it drops its stale copies.
   * A jar of an isolated login or a lab fork pairs with its own session, and a frozen fork replays a past one.
   */
  protected clearRotatedPersonaJars(
    runKey: string,
    personaHandle: string,
    session: MintedPersonaSession,
  ): number {
    const bundled = (session.bundle?.cookies ?? []).map(c => `${c.name}=${c.value}`)
    const flat = session.headerType === 'cookie' ? [session.value] : []
    const refreshed = { Cookie: [...bundled, ...flat].join('; ') }
    let cleared = 0
    for (const jar of this.sessionJars.values()) {
      if (jar.runId !== runKey || jar.persona !== personaHandle || !ridesSharedLogin(jar)) continue
      this.clearRefreshedJarCookies(jar, refreshed)
      cleared += 1
    }
    return cleared
  }

  private dropRefreshedCookies(jar: SessionJar, cookieHeader: string): void {
    const refreshedNames = new Set(parseCookieHeaderPairs(cookieHeader).keys())
    const cleared: JarCookieWrite[] = []
    for (const [key, entry] of jar.cookies) {
      if (!refreshedNames.has(entry.cookie.name)) continue
      this.releaseJarSecretSlot(jar, `cookie:${key}`)
      cleared.push({ kind: 'delete', key })
    }
    writeJarCookies(this.lineageRegistry, jar, cleared, 'bump')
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
    this.forkSessions.evictPersona(runKey, input.personaHandle)
    if (owners) {
      forgetPersonaCookieJars(owners, input.personaHandle)
      if (owners.size === 0) this.personaSessionOwnersByRun.delete(runKey)
    }
    if (!this.reauthHandler) return { invalidatedJars, reminted: false }
    const runId = input.runId ?? input.grant?.scopePolicy?.runId ?? undefined
    const surface = reauthSurface(input.grant?.storage ?? this.options.storage, runKey)
    const { personaHandle, origin } = input
    const trigger = { kind: 'forced_remint', reason: 'state_restore_invalidation' } as const
    const call = { handler: this.reauthHandler, personaHandle, runId, origin, trigger }
    // DJ-RCP S2 (CE-2): the re-mint login is an external channel of the persona from its start to its settle.
    const login = this.lineageRegistry.beginExternalChannel(runKey, personaHandle)
    try {
      const recovery = await invokeBrokerReauth({ ...call, signal: undefined, surface })
      return { invalidatedJars, reminted: recovery.kind === 'recovered' }
    } finally {
      login.close(true)
    }
  }
}
