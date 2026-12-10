/**
 * Always-on shared-persona auth custody (Council #46 S1): the run-scoped liveness sentinel, in-band rotation escrow,
 * self-brick quarantine and `[auth_degraded]` health the request broker keeps for every shared persona session —
 * independent of whether a re-auth handler is wired (static / arena runs included).
 *
 * - Liveness: an ordinary 401 on a restricted route never declares a session dead. Death is CONFIRMED only when the
 *   persona's known-2xx liveness template (its first `2xx` GET) now answers 401 / 419 / 440. A GET template that answered
 *   `2xx` earlier in the run and now answers 401 / 419 / 440 is promoted to the liveness template (a public first GET
 *   such as `/` never proves an authenticated session alive).
 * - Re-mint: a persona with no liveness template yet whose exchange answers 401 / 419 / 440 re-mints directly, and a
 *   degraded persona retries its re-mint paced by the keeper's soft-refresh interval (one transient failure never
 *   bricks it for the rest of the run).
 * - Rotation escrow: a `2xx` persona mutation returning a fresh credential shaped like the persona's live one is
 *   escrowed; on confirmed death each candidate is probed against the liveness template and the first alive one is
 *   adopted atomically (grant persona credential + `PersonaSessionPool.rotate()` for every clone).
 * - Quarantine: the persona's last accepted mutation preceding a confirmed death is quarantined for the run.
 * - Health: an unrecoverable death publishes ONE `broker.persona_auth.degraded` per (persona, generation) on the
 *   run-keyed {@link personaAuthHealthFeed}; a later heal publishes `broker.persona_auth.healed`.
 * - Generation check: an expiry whose request was SENT before the persona's latest heal is stale-generation evidence
 *   (`evidenceInvalid: 'stale_generation'`): it is retried once with the current credential and never confirms death,
 *   promotes a template or quarantines a mutation.
 * - Blame: the newest accepted mutation on the dead persona's origin (any persona, `host.now()` clock) after the dead
 *   persona's last success is quarantined; a death a single-session sibling re-mint explains is never self-brick.
 */
import type { PersonaSessionPool } from '../auth/persona-auth-pool.ts'
import {
  classifyForbiddenDrift,
  type KeeperRefreshTrigger,
  type PersonaSessionKeeper,
  reauthErrorClass,
  type SessionExpiryReason,
  type SessionExpirySignal,
} from '../auth/session-liveness.ts'
import { PERSONA_SESSION_KEEPER_LIMITS } from '../../core/budgets/run-safety-budgets-auth.ts'
import type { ResolvedPersona } from '../custody/vault-types.ts'
import {
  type AdoptablePersonaCarrier,
  adoptableCarrier,
  carrierRotationCandidates,
  type PersonaCredentialCarrier,
  personaCredentialCarrier,
  remintDegradedReason,
  withCarrierCredential,
} from './persona-credential-carrier.ts'
import { isLogoutPath } from './session-destructive-path.ts'
import { type BrokerHttpRequest, normalizeRunKey } from './broker-types.ts'
import {
  BROKER_REAUTH_DEADLINE_MS,
  personaSessionKeeperKey,
} from '../../broker-session-isolation.ts'

/** A freshly minted credential value for the persona's configured credential header (bearer token / API key). */
export interface MintedCredential {
  readonly secret: string
}

/** How a confirmed-dead shared persona session recovers: re-mint a credential, or an explicit unrecoverable static one. */
export type PersonaReauth =
  | { readonly kind: 'remint'; readonly mint: (signal: AbortSignal) => Promise<MintedCredential> }
  | { readonly kind: 'static_unrecoverable'; readonly reason: string }

/** Run-scoped persona custody: each persona's recovery ADT + the clone pool an adopted credential heals atomically. */
export interface RunPersonaCustodyBinding {
  readonly reauth: ReadonlyMap<string, PersonaReauth>
  readonly pool: Pick<
    PersonaSessionPool,
    'has' | 'session' | 'rotate' | 'generation' | 'noteSuccess'
  >
}

export type PersonaHealVia = 'refresh' | 'remint' | 'rotation_escrow' | 'liveness_success'
export type PersonaAuthHealthEvent =
  | {
      readonly kind: 'degraded'
      readonly persona: string
      readonly generation: number
      readonly reason: string
    }
  | {
      readonly kind: 'healed'
      readonly persona: string
      readonly generation: number
      readonly via: PersonaHealVia
    }

/** Run-keyed persona auth health feed (`broker.persona_auth.degraded` / `.healed`) engines subscribe to by run id. */
class PersonaAuthHealthFeed {
  private readonly listeners = new Map<string, Set<(event: PersonaAuthHealthEvent) => void>>()

  subscribe(runId: string, listener: (event: PersonaAuthHealthEvent) => void): () => void {
    const key = normalizeRunKey(runId)
    const set = this.listeners.get(key) ?? new Set()
    this.listeners.set(key, set.add(listener))
    return () => {
      set.delete(listener)
      if (set.size === 0 && this.listeners.get(key) === set) this.listeners.delete(key)
    }
  }

  publish(runKey: string, event: PersonaAuthHealthEvent): void {
    for (const listener of [...(this.listeners.get(runKey) ?? [])]) listener(event)
  }
}
export const personaAuthHealthFeed = new PersonaAuthHealthFeed()

export type LivenessProbeOutcome = 'alive' | 'dead' | 'drifted' | 'inconclusive'

/**
 * Confirmed session death = the persona's known-2xx liveness template now answers 401 / 419 / 440. A `403` on a
 * `knownGood` route (the liveness template) is privilege drift (session alive, authority lost), never death.
 */
export function livenessProbeOutcome(status: number, knownGood: boolean): LivenessProbeOutcome {
  if (status >= 200 && status < 300) return 'alive'
  if (status === 401 || status === 419 || status === 440) return 'dead'
  const drift = classifyForbiddenDrift({ status, priorSuccess: knownGood, anonymousStatus: null })
  return drift === 'privilege_drift' ? 'drifted' : 'inconclusive'
}

/**
 * Single-session concurrency of a persona, classified by ONE liveness GET of its shared session right after an
 * isolated sibling re-mint: the shared session dying means each login evicts the previous one (ping-pong eviction).
 */
export type SessionConcurrencyMode =
  | { readonly kind: 'unknown' }
  | { readonly kind: 'concurrent'; readonly probedAt: number }
  | { readonly kind: 'single_session'; readonly probedAt: number }

export function classifySessionConcurrency(
  sharedAfterSiblingMint: LivenessProbeOutcome,
  probedAt: number,
): SessionConcurrencyMode {
  switch (sharedAfterSiblingMint) {
    case 'alive':
      return { kind: 'concurrent', probedAt }
    case 'dead':
      return { kind: 'single_session', probedAt }
    case 'drifted':
    case 'inconclusive':
      return { kind: 'unknown' }
    default: {
      const unhandled: never = sharedAfterSiblingMint
      throw new Error(`unhandled liveness outcome ${String(unhandled)}`)
    }
  }
}

/**
 * Keeper trigger of a session-expiry signal: a request-context soft-200 RPC expiry (`soft200`), a status / redirect /
 * envelope expiry (`status`), or `null` for a login redirect answered by a logout route (no refresh applies).
 */
export function sessionExpiryTrigger(
  reason: SessionExpiryReason | null,
  pathname: string,
): KeeperRefreshTrigger | null {
  if ((reason === 'login_redirect' || reason === 'clerk_signed_out') && isLogoutPath(pathname))
    return null
  return reason === 'rpc_login_redirect' || reason === 'spa_login_shell' ? 'soft200' : 'status'
}

/** One persona-bound exchange as the custody sees it (shared session only; isolated sessions are re-minted). */
export interface CustodyExchange {
  readonly runKey: string
  readonly personaKey: string
  readonly handle: string
  readonly persona: ResolvedPersona | undefined
  readonly origin: string
  readonly pathAndQuery: string
  readonly template: string
  readonly method: string
  readonly mutating: boolean
  readonly status: number
  /** Epoch ms the exchange was sent (a success sent after a suspect mutation clears the suspicion). */
  readonly startedAt: number
}

/** An isolated sibling login's minted credential headers + the shared persona's current headers (escrow input). */
export interface SiblingMintEscrow {
  readonly mintedHeaders: Record<string, string>
  /** The shared persona session's current headers (`null` when the persona carries no grant credential). */
  readonly sharedHeaders: Record<string, string> | null
}

type LivenessTemplate = {
  readonly origin: string
  readonly pathAndQuery: string
  readonly template: string
}

/** Broker capabilities the custody drives (probe through the full broker pipeline, redaction, events, clock). */
export interface CustodyHost {
  /** GET the liveness template as the persona: `headers` = candidate persona headers, `null` = its current ones. */
  probe(
    liveness: LivenessTemplate,
    headers: Record<string, string> | null,
  ): Promise<LivenessProbeOutcome>
  registerSecret(label: string, value: string): void
  event(kind: string, message: string, detail: Record<string, unknown>): void
  reauthSignal(): AbortSignal
  now(): number
}

/** `probeClass` of a custody liveness probe (its own response never feeds the custody it is confirming). */
export const PERSONA_LIVENESS_PROBE_CLASS = 'session_liveness'

/**
 * Bind the custody host to one broker exchange: a liveness probe is a persona `GET` of the template through the full
 * broker pipeline (`send`, no auto re-auth), a failed probe is a reported `inconclusive` verdict, and a re-mint is
 * bounded by the caller signal plus the broker re-auth deadline.
 */
export function createCustodyHost(io: {
  readonly personaHandle: string
  readonly request: Pick<BrokerHttpRequest, 'runId' | 'assignmentId' | 'scopeRevision'>
  /** Send through the full broker pipeline without auto re-auth; `headers` = candidate persona headers (or `null`). */
  send(
    probe: BrokerHttpRequest,
    headers: Record<string, string> | null,
  ): Promise<{ readonly status: number }>
  registerSecret(label: string, value: string): void
  event: CustodyHost['event']
  readonly callerSignal: AbortSignal | undefined
  now(): number
}): CustodyHost {
  const { request } = io
  return {
    probe: async (liveness, headers) => {
      const probe: BrokerHttpRequest = {
        origin: liveness.origin,
        method: 'GET',
        pathAndQuery: liveness.pathAndQuery,
        personaHandle: io.personaHandle,
        disableAutoReauth: true,
        probeClass: PERSONA_LIVENESS_PROBE_CLASS,
        ...(request.runId !== undefined ? { runId: request.runId } : {}),
        ...(request.assignmentId !== undefined ? { assignmentId: request.assignmentId } : {}),
        ...(request.scopeRevision !== undefined ? { scopeRevision: request.scopeRevision } : {}),
      }
      try {
        return livenessProbeOutcome((await io.send(probe, headers)).status, true)
      } catch (err) {
        io.event(
          'broker.persona_liveness_probe_failed',
          'Persona liveness probe failed; verdict inconclusive.',
          {
            persona: io.personaHandle,
            errorClass: reauthErrorClass(err),
          },
        )
        return 'inconclusive'
      }
    },
    registerSecret: io.registerSecret,
    event: io.event,
    reauthSignal: () => {
      const deadline = AbortSignal.timeout(BROKER_REAUTH_DEADLINE_MS)
      return io.callerSignal ? AbortSignal.any([io.callerSignal, deadline]) : deadline
    },
    now: io.now,
  }
}

const livenessOf = (x: CustodyExchange): LivenessTemplate => ({
  origin: x.origin,
  pathAndQuery: x.pathAndQuery,
  template: x.template,
})

export type CustodyRecovery = { readonly ok: boolean; readonly rebuilt?: Record<string, string> }
const NOT_RECOVERED: CustodyRecovery = { ok: false }

function degradedReason(
  reauth: PersonaReauth | undefined,
  refreshFailed: boolean,
  carrier: PersonaCredentialCarrier | null,
): string {
  if (reauth === undefined) return refreshFailed ? 'refresh_failed' : 'no_reauth_bound'
  switch (reauth.kind) {
    case 'static_unrecoverable':
      return `static_unrecoverable: ${reauth.reason}`
    case 'remint':
      return remintDegradedReason(carrier)
    default: {
      const unhandled: never = reauth
      throw new Error(`unhandled PersonaReauth ${String(unhandled)}`)
    }
  }
}

/** Seam event of every request-context soft-200 RPC session-expiry detection (keeper decision attached). */
export const SOFT200_RPC_REAUTH_CHECKED_EVENT = 'broker.soft200_rpc_reauth_checked'

/** One persona-bound exchange's session sentinel inputs (the broker binds its keeper, custody and refresh paths). */
export interface PersonaSessionSentinel {
  readonly keeper: PersonaSessionKeeper
  readonly custody: PersonaAuthCustody
  readonly exchange: CustodyExchange
  readonly signal: SessionExpirySignal
  /** Isolated (re-minted, never shared) session: no shared custody; only its own re-mint refreshes it. */
  readonly isolated: boolean
  readonly pathname: string
  /** False for `disableAutoReauth` requests and retries / probes that already re-authed. */
  readonly autoReauth: boolean
  /** A custody liveness probe never feeds the custody it is confirming. */
  readonly livenessProbe: boolean
  readonly response: {
    readonly headers: Record<string, string>
    readonly body: string
    readonly mediaType: string
  }
  readonly personaHeaders: Record<string, string> | undefined
  readonly host: CustodyHost
  /** The broker-wide re-auth (or the isolated re-mint); `null` when none is wired. */
  readonly refresh: (() => Promise<CustodyRecovery>) | null
  /** A joiner's jar was not cleared by the shared refresh: drop its stale refreshed cookies too. */
  readonly clearJoinedJar: (rebuilt: Record<string, string> | null) => void
}

/**
 * Always-on persona session sentinel: every persona response feeds the keeper and the shared-session custody, handler
 * or not. On an expiry an isolated session re-mints and a shared one without a run-bound `PersonaReauth` runs the
 * broker-wide re-auth, single-flighted per SESSION; otherwise (static / arena, run-bound ADT, failed refresh) the
 * custody confirms death on the persona's known-good liveness endpoint, then adopts an escrowed credential, re-mints,
 * or publishes ONE `[auth_degraded]`. `null` when no refresh applies.
 */
export async function runPersonaSessionSentinel(
  x: PersonaSessionSentinel,
): Promise<CustodyRecovery | null> {
  const { keeper, custody, exchange, signal, host } = x
  const { personaKey, template, handle } = exchange
  if (!signal.expired) {
    if (!keeper.noteSuccess(personaKey, template))
      host.event(
        'broker.session_keeper_budget_truncated',
        'Session keeper template budget reached.',
        {
          omittedTemplates: keeper.stats().omittedTemplates,
        },
      )
    if (!x.isolated && !x.livenessProbe) custody.observe(exchange, x.response, host)
    return null
  }
  const trigger = x.autoReauth ? sessionExpiryTrigger(signal.reason, x.pathname) : null
  if (trigger === null) return null
  // One custody generation for every shared-session recovery path (broker-wide re-auth included).
  const stale = x.isolated ? null : custody.retryStaleGeneration(exchange, x.personaHeaders, host)
  if (stale) return stale
  const decision = keeper.gate(personaKey, template, trigger)
  if (trigger === 'soft200')
    host.event(
      SOFT200_RPC_REAUTH_CHECKED_EVENT,
      `Soft-200 RPC session expiry for persona "${handle}" (${decision.reason}).`,
      {
        persona: handle,
        status: exchange.status,
        ...decision,
        ...keeper.stats(),
      },
    )
  if (!decision.refresh) return null
  const runReauth = x.isolated ? undefined : custody.reauthFor(exchange.runKey, handle)
  if (!runReauth && x.refresh) {
    const mintStartedAt = host.now()
    const { result, joined } = await keeper.refresh(personaKey, x.refresh)
    if (joined && result.ok) x.clearJoinedJar(result.rebuilt ?? null)
    if (result.ok && !x.isolated) custody.noteRefreshed(exchange, host)
    if (result.ok && x.isolated && !joined)
      await custody.probeSessionConcurrency(exchange, mintStartedAt, host, null)
    if (result.ok || x.isolated) return result
  }
  if (x.isolated) return null
  const refreshFailed = !runReauth && x.refresh !== null
  const { result } = await keeper.refresh(personaKey, () =>
    custody.recover(exchange, x.personaHeaders, runReauth, refreshFailed, host),
  )
  return result.ok ? result : null
}

/** An accepted persona mutation that may have bricked a session (blamed on a later confirmed death). */
interface SuspectMutation {
  readonly personaKey: string
  readonly handle: string
  readonly method: string
  readonly template: string
  /** `host.now()` when the mutation's response was observed. */
  readonly at: number
}

/**
 * Run-scoped shared-persona auth custody, keyed by `personaSessionKeeperKey` (`runKey\0` prefix): the persona's
 * known-2xx liveness template, the newest rotation-escrow candidates, the last accepted mutation per persona and per
 * origin (self-brick / cross-persona suspects), quarantined `(persona, method, template)` keys, the custody generation
 * with its heal time (stale-generation check), the single-session concurrency mode and the degraded mark.
 */
export class PersonaAuthCustody {
  readonly bindings = new Map<string, RunPersonaCustodyBinding>()
  private readonly liveness = new Map<string, LivenessTemplate>()
  private readonly escrow = new Map<string, readonly string[]>()
  private readonly suspects = new Map<string, SuspectMutation>()
  /** `runKey\0origin` -> newest accepted mutation on that origin by ANY persona of the run. */
  private readonly originSuspects = new Map<string, SuspectMutation>()
  /** Send time (`startedAt`) of the persona's newest `2xx` exchange. */
  private readonly lastOkSentAt = new Map<string, number>()
  private readonly quarantined = new Set<string>()
  private readonly lastAliveProbeAt = new Map<string, number>()
  private readonly lastRemintAt = new Map<string, number>()
  /** `personaKey\0template` of every GET that answered `2xx` (liveness-template promotion candidates). */
  private readonly okGets = new Set<string>()
  private okGetsOmitted = 0
  private readonly degraded = new Set<string>()
  private readonly generations = new Map<string, number>()
  /** `host.now()` of the persona's latest heal (generation advance). */
  private readonly healedAt = new Map<string, number>()
  /** Shared persona key -> classified single-session concurrency (absent = unknown). */
  private readonly concurrency = new Map<string, SessionConcurrencyMode>()
  /** Shared persona key -> `host.now()` an isolated sibling session of the persona last re-minted. */
  private readonly siblingMintAt = new Map<string, number>()
  /** Persona key -> generation whose privilege drift was already reported. */
  private readonly driftReported = new Map<string, number>()

  /** Run-bound recovery ADT of one persona (`undefined` = no run binding: the broker-wide handler applies). */
  reauthFor(runKey: string, handle: string): PersonaReauth | undefined {
    return this.bindings.get(runKey)?.reauth.get(handle)
  }

  /** Denial message when a shared persona (`personaKey`, `null` = isolated / opted-in) replays a quarantined mutation. */
  selfBrickDenial(personaKey: string | null, method: string, template: string): string | null {
    if (
      personaKey === null ||
      !this.quarantined.has(`${personaKey}\0${method.toUpperCase()}\0${template}`)
    )
      return null
    return `Quarantined: ${method.toUpperCase()} ${template} bricked this persona's session earlier in the run.`
  }

  /** Non-expired exchange: liveness template, liveness-heal, self-brick suspicion and rotation escrow. */
  observe(
    x: CustodyExchange,
    response: { headers: Record<string, string>; body: string; mediaType: string },
    host: CustodyHost,
  ): void {
    const pk = x.personaKey
    const ok = x.status >= 200 && x.status < 300
    if (ok) this.lastOkSentAt.set(pk, Math.max(this.lastOkSentAt.get(pk) ?? 0, x.startedAt))
    if (ok) this.notePoolSuccess(x)
    if (ok && x.method.toUpperCase() === 'GET') {
      if (!this.liveness.has(pk)) this.liveness.set(pk, livenessOf(x))
      this.noteOkGet(pk, x.template, host)
    }
    if (ok && this.degraded.has(pk) && this.liveness.get(pk)?.template === x.template)
      this.healed(x, 'liveness_success', null, host)
    if (!x.mutating) {
      const suspect = this.suspects.get(pk)
      if (ok && suspect && x.startedAt > suspect.at) this.suspects.delete(pk)
      return
    }
    if (x.status < 400) {
      const suspect: SuspectMutation = {
        ...{ personaKey: pk, handle: x.handle, method: x.method.toUpperCase() },
        ...{ template: x.template, at: host.now() },
      }
      this.suspects.set(pk, suspect)
      this.originSuspects.set(`${x.runKey}\0${x.origin}`, suspect)
    }
    const carrier = personaCredentialCarrier(x.persona)
    if (!ok || !carrier) return
    const candidates = carrierRotationCandidates(carrier, response)
    if (candidates.length > 0) this.escrow.set(pk, candidates)
  }

  /**
   * Expired-session signal with no successful refresh: a stale-generation expiry retries with the current credential;
   * otherwise confirm death on the liveness template (paced after an `alive` verdict by the keeper's soft-refresh
   * interval), quarantine the blamed mutation, adopt an escrowed credential or re-mint, else publish ONE degraded
   * event for the current generation. A `403` liveness verdict is reported privilege drift, never death.
   */
  async recover(
    x: CustodyExchange,
    personaHeaders: Record<string, string> | undefined,
    reauth: PersonaReauth | undefined,
    refreshFailed: boolean,
    host: CustodyHost,
  ): Promise<CustodyRecovery> {
    const pk = x.personaKey
    const stale = this.retryStaleGeneration(x, personaHeaders, host)
    if (stale) return stale
    if (this.degraded.has(pk)) return this.pacedRemint(x, personaHeaders, reauth, host)
    const ownVerdict = livenessProbeOutcome(x.status, false)
    const isGet = x.method.toUpperCase() === 'GET'
    if (isGet && ownVerdict === 'dead' && this.okGets.has(`${pk}\0${x.template}`))
      this.promoteLiveness(x, host)
    const liveness = this.liveness.get(pk)
    if (!liveness)
      return ownVerdict === 'dead'
        ? this.pacedRemint(x, personaHeaders, reauth, host)
        : NOT_RECOVERED
    let verdict: LivenessProbeOutcome
    if (liveness.template === x.template && isGet) verdict = ownVerdict
    else {
      const last = this.lastAliveProbeAt.get(pk)
      if (
        last !== undefined &&
        host.now() - last < PERSONA_SESSION_KEEPER_LIMITS.minSoftRefreshIntervalMs
      )
        return NOT_RECOVERED
      verdict = await host.probe(liveness, null)
    }
    if (verdict === 'alive') this.lastAliveProbeAt.set(pk, host.now())
    if (verdict === 'drifted') this.reportPrivilegeDrift(x, liveness, host)
    if (verdict !== 'dead') return NOT_RECOVERED
    this.quarantineSuspect(x, host)
    const carrier = personaCredentialCarrier(x.persona)
    const adoptable = adoptableCarrier(carrier)
    const escrowed = this.escrow.get(pk) ?? []
    this.escrow.delete(pk)
    if (adoptable && personaHeaders) {
      for (const token of escrowed) {
        const headers = withCarrierCredential(personaHeaders, adoptable, token)
        if ((await host.probe(liveness, headers)) !== 'alive') continue
        const generation = this.adopt(x, adoptable, token, 'rotation_escrow', host)
        host.event(
          'auth.rotation_escrow_adopted',
          `Persona "${x.handle}" healed with its in-band rotated credential.`,
          {
            persona: x.handle,
            generation,
            candidates: escrowed.length,
          },
        )
        return { ok: true, rebuilt: headers }
      }
      const minted = reauth?.kind === 'remint' ? await this.remint(x, reauth.mint, host) : null
      if (minted)
        return { ok: true, rebuilt: withCarrierCredential(personaHeaders, adoptable, minted) }
    }
    this.markDegraded(x, degradedReason(reauth, refreshFailed, carrier), host)
    return NOT_RECOVERED
  }

  /** A broker-wide re-auth refreshed the persona: advance its generation (heals a degraded mark). */
  noteRefreshed(x: CustodyExchange, host: CustodyHost): void {
    this.healed(x, 'refresh', null, host)
  }

  /**
   * An isolated sibling session of `x`'s persona re-minted at `mintStartedAt`: record it for blame and, while the
   * persona's concurrency is unknown and its shared session was alive within the keeper's soft-refresh interval, issue
   * ONE liveness GET of the shared session — dead now = single-session ping-pong eviction. A single-session cookie
   * persona then adopts the sibling's freshly minted cookie session (escrow) once it proves alive on the liveness
   * template, instead of re-logging in (which would evict the sibling again).
   */
  async probeSessionConcurrency(
    x: Pick<CustodyExchange, 'runKey' | 'handle' | 'persona'>,
    mintStartedAt: number,
    host: CustodyHost,
    sibling: SiblingMintEscrow | null,
  ): Promise<void> {
    const shared = personaSessionKeeperKey(x.runKey, x.handle, null)
    this.siblingMintAt.set(shared, mintStartedAt)
    if (this.concurrency.has(shared)) return
    const liveness = this.liveness.get(shared)
    const lastOk = this.lastOkSentAt.get(shared)
    const window = PERSONA_SESSION_KEEPER_LIMITS.minSoftRefreshIntervalMs
    if (!liveness || this.degraded.has(shared) || lastOk === undefined) return
    if (mintStartedAt - lastOk > window) return
    const mode = classifySessionConcurrency(await host.probe(liveness, null), host.now())
    if (mode.kind === 'unknown') return
    this.concurrency.set(shared, mode)
    host.event(
      'broker.persona_session_concurrency_classified',
      `Persona "${x.handle}" session concurrency: ${mode.kind}.`,
      { persona: x.handle, mode: mode.kind, template: liveness.template },
    )
    if (mode.kind === 'single_session' && sibling)
      await this.adoptSiblingCookieEscrow({ ...x, personaKey: shared }, liveness, sibling, host)
  }

  /** Adopt a single-session cookie persona's sibling-minted cookie session once it answers the liveness template. */
  private async adoptSiblingCookieEscrow(
    x: Pick<CustodyExchange, 'runKey' | 'handle' | 'persona' | 'personaKey'>,
    liveness: LivenessTemplate,
    sibling: SiblingMintEscrow,
    host: CustodyHost,
  ): Promise<void> {
    const carrier = personaCredentialCarrier(x.persona)
    if (carrier?.kind !== 'cookie' || !sibling.sharedHeaders) return
    const minted = Object.entries(sibling.mintedHeaders).find(
      ([name]) => name.toLowerCase() === 'cookie',
    )?.[1]
    if (!minted || minted === carrier.current) return
    const headers = withCarrierCredential(sibling.sharedHeaders, carrier, minted)
    if ((await host.probe(liveness, headers)) !== 'alive') return
    const generation = this.adopt(x, carrier, minted, 'rotation_escrow', host)
    host.event(
      'broker.persona_auth.cookie_escrow_adopted',
      `Persona "${x.handle}" single-session cookie healed with its sibling's minted session.`,
      { persona: x.handle, generation, template: liveness.template },
    )
  }

  /** Generation that superseded `x`'s credential (sent before the persona's latest heal); `null` when current. */
  supersedingGeneration(x: Pick<CustodyExchange, 'personaKey' | 'startedAt'>): number | null {
    const healedAt = this.healedAt.get(x.personaKey)
    return healedAt === undefined || x.startedAt >= healedAt ? null : this.generation(x.personaKey)
  }

  /** An expiry of a request sent before the persona's latest heal: retry once with the current credential. */
  retryStaleGeneration(
    x: CustodyExchange,
    personaHeaders: Record<string, string> | undefined,
    host: CustodyHost,
  ): CustodyRecovery | null {
    const generation = this.supersedingGeneration(x)
    if (generation === null) return null
    host.event(
      'broker.persona_auth.stale_generation_retry',
      `Persona "${x.handle}" expiry predates its generation ${generation} heal; retrying with the current credential.`,
      { persona: x.handle, generation, template: x.template, evidenceInvalid: 'stale_generation' },
    )
    const adoptable = adoptableCarrier(personaCredentialCarrier(x.persona))
    return adoptable && personaHeaders
      ? { ok: true, rebuilt: withCarrierCredential(personaHeaders, adoptable, adoptable.current) }
      : { ok: true }
  }

  /** ONE privilege-drift report per (persona, generation): the liveness template answered `403`. */
  private reportPrivilegeDrift(x: CustodyExchange, liveness: LivenessTemplate, host: CustodyHost) {
    const generation = this.generation(x.personaKey)
    if (this.driftReported.get(x.personaKey) === generation) return
    this.driftReported.set(x.personaKey, generation)
    host.event(
      'broker.persona_auth.privilege_drift',
      `Persona "${x.handle}" lost access to its known-good liveness route (403); session alive.`,
      { persona: x.handle, generation, template: liveness.template },
    )
  }

  /**
   * Re-mint without a confirmed death on the liveness template (no template yet, or a degraded persona), paced by the
   * keeper's soft-refresh interval since the persona's last re-mint attempt.
   */
  private async pacedRemint(
    x: CustodyExchange,
    personaHeaders: Record<string, string> | undefined,
    reauth: PersonaReauth | undefined,
    host: CustodyHost,
  ): Promise<CustodyRecovery> {
    const adoptable = adoptableCarrier(personaCredentialCarrier(x.persona))
    if (reauth?.kind !== 'remint' || !adoptable || !personaHeaders) return NOT_RECOVERED
    const last = this.lastRemintAt.get(x.personaKey)
    if (
      last !== undefined &&
      host.now() - last < PERSONA_SESSION_KEEPER_LIMITS.minSoftRefreshIntervalMs
    )
      return NOT_RECOVERED
    const minted = await this.remint(x, reauth.mint, host)
    return minted
      ? { ok: true, rebuilt: withCarrierCredential(personaHeaders, adoptable, minted) }
      : NOT_RECOVERED
  }

  /** Record a `2xx` GET template (promotion candidate), bounded by the keeper's template budget with telemetry. */
  private noteOkGet(pk: string, template: string, host: CustodyHost): void {
    const key = `${pk}\0${template}`
    if (this.okGets.has(key)) return
    if (this.okGets.size >= PERSONA_SESSION_KEEPER_LIMITS.maxTemplates) {
      this.okGetsOmitted += 1
      host.event(
        'broker.persona_liveness_candidates_truncated',
        'Persona liveness-template candidate budget reached.',
        { maxTemplates: PERSONA_SESSION_KEEPER_LIMITS.maxTemplates, omitted: this.okGetsOmitted },
      )
      return
    }
    this.okGets.add(key)
  }

  /** A previously-`2xx` GET now answering 401 / 419 / 440 becomes the persona's liveness template. */
  private promoteLiveness(x: CustodyExchange, host: CustodyHost): void {
    const prev = this.liveness.get(x.personaKey)
    if (prev?.template === x.template) return
    this.liveness.set(x.personaKey, livenessOf(x))
    host.event(
      'broker.persona_liveness_template_promoted',
      `Persona "${x.handle}" liveness template promoted to ${x.template}.`,
      { persona: x.handle, template: x.template, previous: prev?.template ?? null },
    )
  }

  private async remint(
    x: CustodyExchange,
    mint: (signal: AbortSignal) => Promise<MintedCredential>,
    host: CustodyHost,
  ) {
    this.lastRemintAt.set(x.personaKey, host.now())
    let secret: string
    try {
      secret = (await mint(host.reauthSignal())).secret
    } catch (err) {
      host.event('broker.persona_remint_failed', `Persona "${x.handle}" re-mint failed.`, {
        persona: x.handle,
        errorClass: reauthErrorClass(err),
      })
      return null
    }
    const adoptable = adoptableCarrier(personaCredentialCarrier(x.persona))
    if (!secret || !adoptable) return null
    this.adopt(x, adoptable, secret, 'remint', host)
    return secret
  }

  /** A persona `2xx` proves the pool's current credential generation (resets its refresh-failure streak). */
  private notePoolSuccess(x: Pick<CustodyExchange, 'runKey' | 'handle'>): void {
    const pool = this.bindings.get(x.runKey)?.pool
    const poolRunId = x.runKey === 'default' ? undefined : x.runKey
    if (pool?.has(x.handle, poolRunId))
      pool.noteSuccess(x.handle, pool.generation(x.handle, poolRunId), poolRunId)
  }

  /** Adopt `token` atomically: redaction first (fails closed), then the grant persona + every pool clone. */
  private adopt(
    x: Pick<CustodyExchange, 'runKey' | 'personaKey' | 'handle'>,
    carrier: AdoptablePersonaCarrier,
    token: string,
    via: PersonaHealVia,
    host: CustodyHost,
  ): number {
    host.registerSecret(`persona:${x.handle}:adopted`, token)
    carrier.adopt(token)
    const pool = this.bindings.get(x.runKey)?.pool
    const poolRunId = x.runKey === 'default' ? undefined : x.runKey
    const prev = pool?.has(x.handle, poolRunId) ? pool.session(x.handle, poolRunId) : null
    const rotated = prev
      ? (pool?.rotate(
          x.handle,
          { ...prev, value: token, scrubTokens: [...(prev.scrubTokens ?? []), prev.value] },
          poolRunId,
        ) ?? null)
      : null
    return this.healed(x, via, rotated, host)
  }

  private healed(
    x: Pick<CustodyExchange, 'runKey' | 'personaKey' | 'handle'>,
    via: PersonaHealVia,
    poolGeneration: number | null,
    host: CustodyHost,
  ): number {
    const pk = x.personaKey
    const generation = Math.max(this.generation(pk) + 1, poolGeneration ?? 0)
    this.generations.set(pk, generation)
    this.healedAt.set(pk, host.now())
    if (!this.degraded.delete(pk)) return generation
    host.event('broker.persona_auth.healed', `Persona "${x.handle}" session healed (${via}).`, {
      persona: x.handle,
      generation,
      via,
    })
    personaAuthHealthFeed.publish(x.runKey, { kind: 'healed', persona: x.handle, generation, via })
    return generation
  }

  private markDegraded(x: CustodyExchange, reason: string, host: CustodyHost): void {
    if (this.degraded.has(x.personaKey)) return
    this.degraded.add(x.personaKey)
    const generation = this.generation(x.personaKey)
    host.event(
      'broker.persona_auth.degraded',
      `Persona "${x.handle}" session confirmed dead and unrecoverable.`,
      {
        persona: x.handle,
        generation,
        reason,
      },
    )
    personaAuthHealthFeed.publish(x.runKey, {
      kind: 'degraded',
      persona: x.handle,
      generation,
      reason,
    })
  }

  /**
   * Blame the confirmed death of `x`'s persona on the newest accepted mutation after its last success: its own, or
   * one by any persona on the same origin. A single-session persona whose sibling re-minted after that mutation was
   * evicted by the re-mint, not bricked by the mutation (no quarantine).
   */
  private quarantineSuspect(x: CustodyExchange, host: CustodyHost): void {
    const pk = x.personaKey
    const own = this.suspects.get(pk)
    const lastOk = this.lastOkSentAt.get(pk) ?? Number.NEGATIVE_INFINITY
    const onOrigin = this.originSuspects.get(`${x.runKey}\0${x.origin}`)
    const cross = onOrigin && onOrigin.personaKey !== pk && onOrigin.at > lastOk ? onOrigin : null
    const suspect = own && (!cross || own.at >= cross.at) ? own : cross
    if (!suspect) return
    if (this.suspects.get(suspect.personaKey) === suspect) this.suspects.delete(suspect.personaKey)
    if (onOrigin === suspect) this.originSuspects.delete(`${x.runKey}\0${x.origin}`)
    const siblingMint = this.siblingMintAt.get(pk)
    if (this.concurrency.get(pk)?.kind === 'single_session' && (siblingMint ?? -1) >= suspect.at) {
      host.event(
        'broker.persona_session_evicted_by_sibling_mint',
        `Persona "${x.handle}" single-session login was evicted by a sibling re-mint; no mutation quarantined.`,
        { persona: x.handle, method: suspect.method, template: suspect.template },
      )
      return
    }
    this.quarantined.add(`${suspect.personaKey}\0${suspect.method}\0${suspect.template}`)
    host.event(
      'broker.session_self_brick_quarantined',
      `Persona "${x.handle}" session died after ${suspect.method} ${suspect.template}; quarantined for this run.`,
      {
        persona: x.handle,
        blamedPersona: suspect.handle,
        method: suspect.method,
        template: suspect.template,
      },
    )
  }

  private generation(personaKey: string): number {
    return this.generations.get(personaKey) ?? 0
  }

  disposeRun(runKey: string): void {
    this.bindings.delete(runKey)
    const prefix = `${runKey}\0`
    for (const store of [
      this.liveness,
      this.escrow,
      this.suspects,
      this.originSuspects,
      this.lastOkSentAt,
      this.lastAliveProbeAt,
      this.lastRemintAt,
      this.generations,
      this.healedAt,
      this.concurrency,
      this.siblingMintAt,
      this.driftReported,
    ])
      for (const key of [...store.keys()]) if (key.startsWith(prefix)) store.delete(key)
    for (const store of [this.quarantined, this.degraded, this.okGets])
      for (const key of [...store]) if (key.startsWith(prefix)) store.delete(key)
  }
}
