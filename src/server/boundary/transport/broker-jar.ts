/**
 * Request-broker cookie jar layer: per-persona session jars, Set-Cookie parsing, CSRF token lookup, scope
 * revocation, and jar-backed persona session re-minting.
 *
 * Split out of `broker.ts` (behavior-preserving). `RequestBroker` in `./broker.ts` is the only concrete subclass.
 */
import type { IncomingHttpHeaders } from 'node:http'
import type { SecondOrderStore } from './canary-broker.ts'
import type { ResolvedPersona } from '../custody/vault.ts'
import type { NamedSecret } from '../../redact.ts'
import type { CsrfFormFieldToken } from '../../core/http/csrf-extract.ts'
import { forgetPersonaCookieJars } from '../identity/cookie-ablation.ts'
import { parseSetCookie } from '../auth/persona-cookie-jar.ts'
import { BrokerRecordingBase } from './broker-recording.ts'
import {
  cloneSeedCsrfTokens,
  cookieDomainMatches,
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
import type { Grant, JarKeyScope } from './broker.ts'

export { cookieDomainMatches, cookiePathMatches } from './broker-jar-csrf.ts'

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
  /** Active slot-to-secret bindings owned by this jar in `redactedSecretsByRun` for lifecycle-aware release. */
  secretSlots: Map<string, string>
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
  jarIsolation?: 'isolated' | 'run_scoped'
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
  const role = req.sessionGroupRole ?? 'default'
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

export function normalizeCookiePath(rawPath: string | undefined, requestPathname: string): string {
  if (rawPath && rawPath.startsWith('/')) {
    return rawPath.length > 1 && rawPath.endsWith('/') ? rawPath.slice(0, -1) : rawPath
  }
  const idx = requestPathname.lastIndexOf('/')
  if (idx <= 0) return '/'
  return requestPathname.slice(0, idx)
}

/** Cookie entries a round clone copied from its seed jar (vs the round's own Set-Cookie rotations). */
const CLONED_COOKIES = new WeakSet<JarCookieEntry>()

/** Redaction-binding options threaded through every CSRF jar write. */
interface CsrfBindOpts {
  storage?: SecondOrderStore | undefined
  wasMutating: boolean
  retiredSecrets: NamedSecret[]
  transientSecrets: NamedSecret[]
}

export function parseSetCookieHeaderEntries(
  headers: IncomingHttpHeaders,
  requestUrl: URL,
): Array<{ action: 'set' | 'delete'; entry: JarCookieEntry }> {
  const raw = headers['set-cookie']
  if (!raw) return []
  const out: Array<{ action: 'set' | 'delete'; entry: JarCookieEntry }> = []
  const now = Date.now()
  for (const line of Array.isArray(raw) ? raw : [raw]) {
    const parsed = parseSetCookie(line, requestUrl, now)
    if (!parsed) continue
    const { name, value, hostOnly, domain, secure, httpOnly, expiresAt } = parsed
    const path = normalizeCookiePath(parsed.path, requestUrl.pathname)
    // Host-only keys stay scoped to the issuing origin (port included); Domain keys are
    // shared across in-scope subdomains (`app.` <-> `api.`) inside the same session jar.
    const scopeKey = hostOnly ? `host:${requestUrl.origin}` : `domain:${domain}`
    out.push({
      action: parsed.expired ? 'delete' : 'set',
      entry: {
        key: `${scopeKey}\0${path}\0${name}`,
        origin: requestUrl.origin,
        domain,
        hostOnly,
        name,
        value,
        path,
        secure,
        httpOnly,
        sameSite: parsed.sameSite ?? null,
        ...(expiresAt !== undefined ? { expiresAt } : {}),
        setAt: now,
        rotatedFromResponse: true,
        writeCount: 0,
      },
    })
  }
  return out
}

export function parseCookieHeaderPairs(headerValue: string): Map<string, string> {
  const out = new Map<string, string>()
  for (const part of headerValue.split(';')) {
    const trimmed = part.trim()
    if (!trimmed) continue
    const eq = trimmed.indexOf('=')
    if (eq <= 0) continue
    const k = trimmed.slice(0, eq).trim()
    const v = trimmed.slice(eq + 1).trim()
    if (k) out.set(k, v)
  }
  return out
}

export function personaVaultUpdatedAtMs(persona: ResolvedPersona | undefined): number {
  if (!persona) return 0
  return Math.max(
    persona.session?.updatedAt ?? 0,
    persona.sessionMtimeMs ?? 0,
    persona.secretMtimeMs ?? 0,
  )
}

export function jarCookieSupersedesVault(
  entry: JarCookieEntry,
  vaultValue: string,
  vaultUpdatedAtMs: number,
  jarVaultRefreshedAtMs: number,
): boolean {
  if (!entry.rotatedFromResponse) return false
  if (entry.value === vaultValue) return false
  if (entry.vaultValueAtWrite !== vaultValue) return false
  if (jarVaultRefreshedAtMs > 0 && entry.setAt < jarVaultRefreshedAtMs) return false
  if (vaultUpdatedAtMs > 0 && Math.floor(vaultUpdatedAtMs) > entry.setAt) return false
  return true
}

/** Cookie-jar layer of `RequestBroker`. */
export abstract class BrokerJarBase extends BrokerRecordingBase {
  private deleteSessionJar(jarKey: string): void {
    const jar = this.sessionJars.get(jarKey)
    if (!jar) return
    this.releaseAllJarSecrets(jar)
    this.sessionJars.delete(jarKey)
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
      this.deleteSessionJar(key)
      released += 1
    }
    return released
  }

  resolveJarKey(req: JarKeyScope, grant?: Pick<Grant, 'scopePolicy'>): ResolvedJarKey {
    return resolveJarKey(req, grant)
  }

  revokeOrigin(origin: string, scopeRevision?: number, runId?: string) {
    let normalized: string
    try {
      normalized = new URL(origin).origin
    } catch {
      normalized = origin
    }
    if (scopeRevision !== undefined) {
      const key = normalizeRunKey(runId)
      const prev = this.latestScopeRevisionByRun.get(key) ?? 0
      if (scopeRevision > prev) {
        this.latestScopeRevisionByRun.set(key, scopeRevision)
      }
    }
    this.purgeSessionJars(runId, normalized)
  }

  revokeScope(scopeRevision: number): void
  revokeScope(runId: string, scopeRevision: number): void
  revokeScope(runIdOrRevision: string | number, maybeRevision?: number): void {
    if (typeof runIdOrRevision === 'string') {
      const runId = normalizeRunKey(runIdOrRevision)
      const scopeRevision = maybeRevision ?? 0
      const prev = this.latestScopeRevisionByRun.get(runId) ?? 0
      if (scopeRevision > prev) {
        this.latestScopeRevisionByRun.set(runId, scopeRevision)
      }
      for (const [key, jar] of [...this.sessionJars.entries()]) {
        if (jar.runId === runId && jar.scopeRevision < scopeRevision) {
          this.deleteSessionJar(key)
        }
      }
      return
    }
    // Legacy single-arg signature `revokeScope(scopeRevision)`: updates the `'default'` run
    // floor and evicts stale jars without locking out unrelated named runs.
    const scopeRevision = runIdOrRevision
    const prev = this.latestScopeRevisionByRun.get('default') ?? 0
    if (scopeRevision > prev) {
      this.latestScopeRevisionByRun.set('default', scopeRevision)
    }
    for (const [key, jar] of [...this.sessionJars.entries()]) {
      if (jar.scopeRevision < scopeRevision) {
        this.deleteSessionJar(key)
      }
    }
  }

  purgeSessionJars(runId?: string, origin?: string) {
    const normalizedRunId = runId !== undefined ? normalizeRunKey(runId) : undefined
    if (!normalizedRunId && !origin) {
      for (const jar of this.sessionJars.values()) {
        this.releaseAllJarSecrets(jar)
      }
      this.sessionJars.clear()
      this.ephemeralTokenDigestsByRun.clear()
      return
    }
    if (!origin && normalizedRunId) {
      this.ephemeralTokenDigestsByRun.delete(normalizedRunId)
    } else if (origin) {
      for (const [rKey, tokens] of this.ephemeralTokenDigestsByRun.entries()) {
        if (normalizedRunId && rKey !== normalizedRunId) continue
        for (const [digest, meta] of tokens.entries()) {
          if (meta.origin === origin) tokens.delete(digest)
        }
        if (tokens.size === 0) this.ephemeralTokenDigestsByRun.delete(rKey)
      }
    }
    for (const [key, jar] of [...this.sessionJars.entries()]) {
      if (normalizedRunId && jar.runId !== normalizedRunId) continue
      if (!origin) {
        this.deleteSessionJar(key)
        continue
      }
      let originHost = ''
      try {
        originHost = new URL(origin).hostname.toLowerCase()
      } catch {
        originHost = ''
      }
      for (const [ck, c] of [...jar.cookies.entries()]) {
        const domainScopedToOrigin =
          !c.hostOnly &&
          originHost !== '' &&
          (c.domain === originHost || originHost.endsWith(`.${c.domain}`))
        if (c.origin === origin || domainScopedToOrigin) {
          this.releaseJarSecretSlot(jar, `cookie:${ck}`)
          jar.cookies.delete(ck)
        }
      }
      for (const [worker, tokens] of csrfMapsOf(jar)) {
        for (const tokenKey of [...tokens.keys()]) {
          if (tokenKey.startsWith(`${origin}\0`) || tokenKey === origin) {
            this.releaseJarSecretSlot(jar, `csrf:${csrfSlotKey(worker, tokenKey)}`)
            this.releaseJarSecretSlot(jar, `csrf_raw:${csrfSlotKey(worker, tokenKey)}`)
            tokens.delete(tokenKey)
          }
        }
      }
    }
  }

  protected getOrCreateSessionJar(req: BrokerHttpRequest, grant: Grant): SessionJar | undefined {
    // Persona scope is per-request: the jar key carries the persona, so a Set-Cookie rotation is
    // scoped strictly back to the persona that received it.
    const resolved = resolveJarKey(req, grant)
    const { runId, assignmentId, role, persona, assignmentKey, jarKey } = resolved
    // A jar exists only for requests that carry or need session state. Creating one eagerly for
    // every persona read would evict the CSRF/setup jars the probe families rely on.
    // A run-scoped baseline persona jar, once created, serves every later assignment of the run (even plain persona
    // reads), so cookies / CSRF tokens harvested earlier stay live. It is created by CSRF-bound requests or by
    // requests that explicitly opt into run-scoped harvesting (`jarIsolation: 'run_scoped'`). An anonymous CSRF-bound
    // request (no persona, no session label) gets an assignment-scoped jar so its Set-Cookie / CSRF tokens persist.
    const existing = this.sessionJars.get(jarKey)
    const createsJar =
      req.session !== undefined ||
      req.csrfBind !== undefined ||
      (resolved.runScoped && (req as JarIsolationScope).jarIsolation === 'run_scoped')
    if (!createsJar && !(resolved.runScoped && existing)) return undefined
    const latestForRun = this.latestScopeRevisionByRun.get(runId) ?? 0
    const effectiveRevision = Math.max(latestForRun, req.scopeRevision ?? grant.scopeRevision ?? 0)

    if (existing) {
      existing.lastUsedAt = Date.now()
      // Refresh LRU order
      this.sessionJars.delete(jarKey)
      this.sessionJars.set(jarKey, existing)
      return resolved.runScoped ? workerCsrfHandle(existing, assignmentId) : existing
    }

    const cookies = new Map<string, JarCookieEntry>()
    const csrfTokens = new Map<string, StoredCsrfToken>()
    const secretSlots = new Map<string, string>()

    // Only `setup` jars may seed `control` or `probe` via deep-clone on first access;
    // `control` and `probe` remain strictly isolated from each other. A persona's round-isolated jar (`explore:<n>`,
    // `r1:<n>`, `r2:<n>` session label) starts as a read-only clone of THAT persona's run-scoped baseline jar, so
    // harvested form tokens and rotated session cookies seed every round while one round's writes never reach a
    // sibling round (nor the baseline, except the token-less gap-fill of `adoptRoundCsrfPair`).
    const roundBaseKey =
      role === 'default' && persona !== undefined && req.session !== undefined
        ? sessionJarKey(`${runId}\0${RUN_SCOPED_PERSONA_JAR}`, role, persona, undefined)
        : null
    const seedKey =
      role === 'control' || role === 'probe'
        ? resolveJarKey({ ...req, sessionGroupRole: 'setup' }, grant).jarKey
        : (roundBaseKey ?? undefined)
    const seedJar = seedKey === undefined ? undefined : this.sessionJars.get(seedKey)
    if (seedJar) this.seedJarClone(seedJar, { cookies, csrfTokens, secretSlots })

    const created: SessionJar = {
      jarKey,
      assignmentKey,
      runId,
      assignmentId,
      role,
      session: req.session ?? persona ?? 'default',
      ...(persona ? { persona } : {}),
      scopeRevision: effectiveRevision,
      cookies,
      csrfTokens,
      csrfWorkers: resolved.runScoped ? new Map() : null,
      csrfWorker: null,
      roundBaseKey,
      secretSlots,
      ...(seedJar?.vaultRefreshedAt !== undefined
        ? { vaultRefreshedAt: seedJar.vaultRefreshedAt }
        : {}),
      lastUsedAt: Date.now(),
    }
    this.insertSessionJar(created)
    return resolved.runScoped ? workerCsrfHandle(created, assignmentId) : created
  }

  /** Insert a fresh jar, first LRU-evicting its assignment's oldest jars down to the per-assignment jar ceiling. */
  private insertSessionJar(jar: SessionJar): void {
    const maxJars = Math.max(1, Math.min(this.options.maxJarsPerAssignment ?? 12, 12))
    const assignmentJars = [...this.sessionJars.values()].filter(
      j => j.assignmentKey === jar.assignmentKey,
    )
    if (assignmentJars.length >= maxJars) {
      assignmentJars.sort((a, b) => a.lastUsedAt - b.lastUsedAt)
      const toEvict = assignmentJars.length - maxJars + 1
      for (let i = 0; i < toEvict; i += 1) {
        const victim = assignmentJars[i]
        if (victim) this.deleteSessionJar(victim.jarKey)
      }
    }
    this.sessionJars.set(jar.jarKey, jar)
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
    const tokens = [...round.csrfTokens].filter(([k]) => k.startsWith(`${origin}\0`))
    const existing = this.sessionJars.get(round.roundBaseKey)
    if (tokens.length === 0 || (existing && jarHoldsOriginCsrf(existing, origin))) return
    const base: SessionJar = existing ?? {
      jarKey: round.roundBaseKey,
      assignmentKey: `${round.runId}\0${RUN_SCOPED_PERSONA_JAR}`,
      runId: round.runId,
      assignmentId: round.assignmentId,
      role: round.role,
      session: round.persona,
      persona: round.persona,
      scopeRevision: round.scopeRevision,
      cookies: new Map(),
      csrfTokens: new Map(),
      csrfWorkers: new Map(),
      csrfWorker: null,
      roundBaseKey: null,
      secretSlots: new Map(),
      ...(round.vaultRefreshedAt !== undefined ? { vaultRefreshedAt: round.vaultRefreshedAt } : {}),
      lastUsedAt: Date.now(),
    }
    if (!existing) this.insertSessionJar(base)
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
      if (CLONED_COOKIES.has(entry) || !cookieDomainMatches(entry, url)) continue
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
    const label = `csrf:${jar.session}:${token.detectedName ?? 'token'}`
    const slot = csrfSlotKey(jar.csrfWorker, mapKey)
    const bound = this.bindJarSecretSlot(jar, `csrf:${slot}`, label, token.value, bindOpts)
    let rawBound = true
    if (rawValue === token.value)
      this.releaseJarSecretSlot(jar, `csrf_raw:${slot}`, bindOpts.retiredSecrets)
    else rawBound = this.bindJarSecretSlot(jar, `csrf_raw:${slot}`, label, rawValue, bindOpts)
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
      if (!cookieDomainMatches(entry, parsed)) continue
      if (entry.expiresAt !== undefined && entry.expiresAt <= now) continue
      if (entry.secure && parsed.protocol !== 'https:') continue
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
      this.deleteSessionJar(key)
      invalidatedJars += 1
    }
    const owners = this.personaSessionOwnersByRun.get(runKey)
    this.isolatedSessions.evictPersona(runKey, input.personaHandle)
    if (owners) {
      forgetPersonaCookieJars(owners, input.personaHandle)
      if (owners.size === 0) this.personaSessionOwnersByRun.delete(runKey)
    }
    let reminted = false
    if (this.reauthHandler) {
      const reauthRunId = input.runId ?? input.grant?.scopePolicy?.runId ?? undefined
      const refreshed = await this.reauthHandler(
        input.personaHandle,
        reauthRunId,
        input.origin,
      ).catch(() => false)
      reminted = refreshed !== false
    }
    return { invalidatedJars, reminted }
  }
}
