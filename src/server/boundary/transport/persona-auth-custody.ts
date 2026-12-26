/**
 * Always-on shared-persona auth custody (Council #46 S1): the run-scoped liveness sentinel, in-band rotation escrow,
 * self-brick quarantine and `[auth_degraded]` health the broker keeps for every shared persona session, re-auth or not.
 *
 * - Liveness: an ordinary 401 on a restricted route never declares a session dead. Death is CONFIRMED only when the
 *   persona's known-2xx liveness template (its first `2xx` GET) now answers 401 / 419 / 440. A GET template that answered
 *   `2xx` earlier in the run and now answers 401 / 419 / 440 is promoted to the liveness template. Every witness must
 *   answer non-`2xx` to ONE anonymous GET first (`persona-liveness-gate.ts`): a public route never proves a session.
 * - Re-mint: a persona with no liveness template yet answering 401 / 419 / 440 re-mints directly; a degraded persona
 *   retries its re-mint paced by the keeper's soft-refresh interval (one transient failure never bricks it).
 * - Rotation escrow: a `2xx` persona mutation returning a fresh credential shaped like the live one is escrowed; on
 *   confirmed death the first candidate alive on the liveness template is adopted atomically (persona + pool clones).
 * - Quarantine / evidence (`persona-death-attribution.ts`): a confirmed death first blames the persona's last exchange
 *   of ANY method whose response cleared / rewrote its session cookie; only credential-dependent `2xx` proves alive.
 * - Health (`persona-auth-lifecycle.ts`): ONE `authenticated | degraded` state per persona; an unrecoverable death
 *   publishes ONE `degraded` per (persona, generation) on {@link personaAuthHealthFeed}; every heal publishes `healed`.
 * - Attribution: a death after a mutation naming the persona's own attested principal (another persona's role /
 *   credential change) is attributed to that exchange and flags the persona's declared privileges stale.
 * - Generation check: an expiry SENT before the persona's latest heal is `evidenceInvalid: 'stale_generation'`: retried
 *   once with the current credential, it never confirms death, promotes a template or quarantines a mutation.
 * - Blame: else the newest accepted mutation on the dead persona's origin (any persona, `host.now()` clock) after its
 *   last success is quarantined; a death a single-session sibling re-mint explains is never self-brick.
 * - Carrier: an exchange with a caller-set credential header is never session evidence (`persona-caller-carrier.ts`).
 */
import type { CredentialGeneration } from '../auth/persona-auth-types.ts'
import {
  reauthErrorClass,
  type SessionExpiryReason,
  type SessionExpirySignal,
} from '../auth/session-liveness.ts'
import { PERSONA_SESSION_KEEPER_LIMITS } from '../../core/budgets/run-safety-budgets-auth.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import type { ResolvedPersona } from '../custody/vault-types.ts'
import type { BrokerHttpRequest } from './broker-types.ts'
import { IsolatedSelfPrincipalLedger } from './isolated-self-principal.ts'
import {
  type AdoptablePersonaCarrier,
  adoptableCarrier,
  adoptedSession,
  carrierRotationCandidates,
  type PersonaCredentialCarrier,
  personaCredentialCarrier,
  remintDegradedReason,
  withCarrierCredential,
} from './persona-credential-carrier.ts'
import {
  type PersonaAuthHealthEvent,
  type PersonaHealVia,
  personaAuthHealthFeed,
} from './persona-auth-health.ts'
import { degradedFenceDecision, PERSONA_DEGRADED_REASON } from './persona-degraded-fence.ts'
import { ownSessionVeto, principalAddressVeto } from './persona-principal-vetoes.ts'
import { createPersonaLeaseRegistry } from './persona-round-lease.ts'
import {
  type CustodyExchange,
  type CustodyPreWireHop,
  type CustodyPreWireRequest,
  degradedReason,
  type MintedCredential,
  type PersonaReauth,
  type RunPersonaCustodyBinding,
  type SiblingMintEscrow,
} from './persona-auth-custody-types.ts'
import {
  type CustodySuspect,
  type PersonaDeathCause,
  PersonaAuthLifecycle,
  PersonaPrincipalTargets,
  type PersonaDegradeSource,
  wireCarrierSignature,
} from './persona-auth-lifecycle.ts'
import { PersonaSelfPrincipalLedger } from './persona-self-principal.ts'
import {
  credentialDependentResponse,
  PersonaDeathAttribution,
  type WireSessionCookies,
} from './persona-death-attribution.ts'
import { personaSessionKeeperKey } from '../../broker-session-isolation.ts'
import {
  NOT_RECOVERED,
  type PersonaRecoveryOutcome,
  recoveredWith,
} from './broker-reauth-recovery.ts'
import {
  classifySessionConcurrency,
  type CustodyHost,
  type LivenessProbeOutcome,
  livenessProbeOutcome,
  type LivenessTemplate,
  PERSONA_LIVENESS_PROBE_CLASS,
  type SessionConcurrencyMode,
} from './persona-custody-host.ts'
import { jarSupersededVaultCookie } from './broker-jar-cookies.ts'
import { sameLivenessRequest } from './persona-liveness-request.ts'
import { PersonaLivenessGate } from './persona-liveness-gate.ts'
import { settleUnattributedRedirect } from './persona-redirect-attribution.ts'
import { LiveEgressJudges } from './live-egress-judge.ts'
import { vaultCarried } from './persona-caller-carrier.ts'
import { siblingMintedCredential } from './persona-sibling-escrow.ts'

export { type PersonaAuthHealthEvent, type PersonaHealVia, personaAuthHealthFeed }
export type {
  CustodyExchange,
  CustodyPreWireHop,
  CustodyPreWireRequest,
  MintedCredential,
  PersonaReauth,
  RunPersonaCustodyBinding,
  SiblingMintEscrow,
} from './persona-auth-custody-types.ts'

export {
  classifySessionConcurrency,
  createCustodyHost,
  type CustodyHost,
  type LivenessProbeOutcome,
  livenessProbeOutcome,
  PERSONA_LIVENESS_PROBE_CLASS,
  type SessionConcurrencyMode,
} from './persona-custody-host.ts'

const livenessOf = (x: CustodyExchange): LivenessTemplate => ({
  origin: x.origin,
  pathAndQuery: x.pathAndQuery,
  template: x.template,
})
/** The exchange's wire credential-carrier signature (death-witness carrier parity). */
const carrierOf = (x: CustodyExchange) =>
  wireCarrierSignature(personaCredentialCarrier(x.persona), x.wireCookies)
const SHARED_DEATH: PersonaDegradeSource = 'shared_session'

/**
 * Run-scoped shared-persona auth custody, keyed by `personaSessionKeeperKey` (`runKey\0` prefix): the persona's
 * known-2xx liveness template, the newest rotation-escrow candidates, the last accepted mutation per persona and per
 * origin (self-brick / cross-persona suspects), quarantined `(persona, method, template)` keys, the custody generation
 * with its heal time (stale-generation check), the single-session concurrency mode and the degraded mark.
 */
export class PersonaAuthCustody {
  readonly bindings = new Map<string, RunPersonaCustodyBinding>()
  /** Differentially attested own principal ids of each shared persona (self-credential rotation shield). */
  readonly selfPrincipals = new PersonaSelfPrincipalLedger()
  /** Own principal ids attested on round-isolated login generations, never mixed into the shared ledger. */
  readonly isolatedPrincipals = new IsolatedSelfPrincipalLedger()
  /** The run's live egress judges: which hop may reach its live target (`live-egress-judge.ts`). */
  readonly liveEgress = new LiveEgressJudges(this.selfPrincipals)
  /** Per-round persona leases + the run's isolation tier (`persona-round-lease.ts`). */
  readonly leases = createPersonaLeaseRegistry(runKey => this.liveEgress.hasEnded(runKey))
  /** Per-persona `authenticated | degraded` state machine (generation, credential clock, pre-wire fence). */
  private readonly lifecycle = new PersonaAuthLifecycle()
  private readonly attribution = new PersonaDeathAttribution()
  private readonly liveness = new Map<string, LivenessTemplate>()
  private readonly escrow = new Map<string, readonly string[]>()
  private readonly suspects = new Map<string, CustodySuspect>()
  /** `runKey\0origin` -> newest accepted mutation on that origin by ANY persona of the run. */
  private readonly originSuspects = new Map<string, CustodySuspect>()
  /** Accepted mutations naming a shared persona's own attested principal (H-P1-1 death attribution). */
  private readonly principalTargets = new PersonaPrincipalTargets()
  /** Send time (`startedAt`) of the persona's newest `2xx` exchange. */
  private readonly lastOkSentAt = new Map<string, number>()
  private readonly quarantined = new Set<string>()
  readonly lastAliveProbeAt = new Map<string, number>()
  private readonly lastRemintAt = new Map<string, number>()
  /** `personaKey\0template` -> every GET that answered `2xx` + its wire carrier (promotion + corroboration). */
  readonly okGets = new Map<string, LivenessTemplate & { readonly carrier: string }>()
  /** `personaKey\0template` of liveness templates a promotion superseded (never death-corroboration witnesses). */
  private readonly demotedLiveness = new Set<string>()
  /** Anonymous control: a witness answering `2xx` credential-free is public, never liveness (C-LIVENESS-PUBLIC). */
  readonly gate = new PersonaLivenessGate()
  /** `host.now()` a degraded persona's death was confirmed or it was last actively re-probed. */
  private readonly lastDegradedProbeAt = new Map<string, number>()
  private okGetsOmitted = 0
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
    const key = `${personaKey}\0${method.toUpperCase()}\0${template}`
    if (personaKey === null || !this.quarantined.has(key)) return null
    return `Quarantined: ${method.toUpperCase()} ${template} bricked this persona's session earlier in the run.`
  }

  /**
   * Pre-wire custody shields of one hop: the admin-lane isolation and session-ending shared-principal vetoes (any
   * persona or none), the persona's own-session vetoes (`ownSessionVeto`), the degraded fence.
   */
  preWireDenial(
    hop: CustodyPreWireHop,
    req: CustodyPreWireRequest,
    now: number,
  ): { message: string; reasonCode: string } | null {
    const lane = principalAddressVeto(this, hop)
    if (lane) return { message: lane, reasonCode: 'broker_denied' }
    const { runKey, handle } = hop
    if (handle === null) return null
    const own = ownSessionVeto(this, this.attribution, { ...hop, handle }, req)
    if (own) return { message: own, reasonCode: 'broker_denied' }
    const fenced = this.degradedDenial(runKey, handle, req, now)
    return fenced ? { message: fenced, reasonCode: PERSONA_DEGRADED_REASON } : null
  }

  /**
   * An isolated login of the account threw (no clean credential to send): it spends a degraded account's half-open
   * slot (the fence re-arms, as a failed half-open send would) and returns the account's typed fence, if any.
   */
  isolatedMintFailedDenial(
    runKey: string,
    handle: string,
    req: CustodyPreWireRequest,
    now: number,
  ): string | null {
    const shared = personaSessionKeeperKey(runKey, handle, null)
    if (!this.degradedDenial(runKey, handle, req, now))
      this.lifecycle.fence(shared, { kind: 'rearm_fence', at: now })
    return this.degradedDenial(runKey, handle, req, now)
  }

  /** Degraded-account fence of one send (`null` = admitted, incl. the half-open slot). */
  private degradedDenial(
    runKey: string,
    handle: string,
    req: CustodyPreWireRequest,
    now: number,
  ): string | null {
    if (req.authMutation || req.probeClass === PERSONA_LIVENESS_PROBE_CLASS) return null
    const shared = personaSessionKeeperKey(runKey, handle, null)
    const decision = degradedFenceDecision(this.lifecycle.state(shared), handle, now)
    // The half-open slot is CLAIMED before the send (re-armed now): concurrent sends stay fenced, ONE probe goes out.
    if (decision.kind === 'half_open_probe')
      this.lifecycle.fence(shared, { kind: 'rearm_fence', at: now })
    return decision.kind === 'fenced' ? decision.message : null
  }

  /** Isolated-session exchange: the account authenticated + round-scoped own principal ids (no shared custody). */
  observeIsolated(
    x: CustodyExchange,
    response: { headers: Record<string, string>; body: string; mediaType: string },
    host: CustodyHost,
  ): void {
    if (!vaultCarried(x)) return
    const ok = x.status >= 200 && x.status < 300
    if (ok && credentialDependentResponse(response.headers)) {
      this.lifecycle.noteAuthenticated(x)
      this.healIsolatedDegrade(x, 'liveness_success', host)
    }
    this.isolatedPrincipals.observe(x, response, host)
  }

  /**
   * An isolated session's re-login settled. Success lifts the account's fence and heals a degrade a failed isolated
   * re-login minted; failure degrades a previously authenticated account (ONE event per generation) or re-arms it.
   */
  isolatedRelogin(x: CustodyExchange, result: PersonaRecoveryOutcome, host: CustodyHost): void {
    const shared = { ...x, personaKey: personaSessionKeeperKey(x.runKey, x.handle, null) }
    const error = result.kind === 'failed' ? result.errorClass : null
    if (error !== null)
      host.event(
        'broker.isolated_relogin_mint_failed',
        `Isolated re-login of persona "${x.handle}" threw (${error}); the shared session is not substituted.`,
        { persona: x.handle, method: x.method, template: x.template, error },
      )
    if (result.kind === 'recovered') {
      this.lifecycle.fence(shared.personaKey, { kind: 'lift_fence' })
      this.healIsolatedDegrade(x, 'isolated_relogin', host)
    } else if (this.lifecycle.previouslyAuthenticated(x)) {
      const source: PersonaDegradeSource = 'isolated_relogin'
      this.markDegraded(shared, { source, reason: 'isolated_relogin_failed' }, host, null)
    }
  }

  /** The account authenticated on an isolated session: heal a degrade only an isolated re-login minted. */
  private healIsolatedDegrade(x: CustodyExchange, via: PersonaHealVia, host: CustodyHost): void {
    const shared = { ...x, personaKey: personaSessionKeeperKey(x.runKey, x.handle, null) }
    // The shared credential did not change: the generation advances, the stale-generation clock does not.
    this.lifecycle.heal(shared, via, { kind: 'isolated_healed' }, host)
  }

  /** An expired exchange of a degraded account (its half-open send failed) re-arms the account's fence. */
  rearmDegradedFence(x: CustodyExchange, host: CustodyHost): void {
    const shared = personaSessionKeeperKey(x.runKey, x.handle, null)
    this.lifecycle.fence(shared, { kind: 'rearm_fence', at: host.now() })
  }

  /** Non-expired exchange: liveness template, liveness-heal, self-brick suspicion and rotation escrow. */
  observe(
    x: CustodyExchange,
    response: { headers: Record<string, string>; body: string; mediaType: string },
    host: CustodyHost,
  ): void {
    const pk = x.personaKey
    const ok = x.status >= 200 && x.status < 300 && vaultCarried(x)
    const evidence = this.attribution.observe(x, response.headers, host) && ok
    if (evidence) this.lastOkSentAt.set(pk, Math.max(this.lastOkSentAt.get(pk) ?? 0, x.startedAt))
    if (evidence) this.lifecycle.noteAuthenticated(x)
    this.principalTargets.noteObserved(x)
    if (ok) this.notePoolSuccess(x)
    if (ok && x.method.toUpperCase() === 'GET') {
      if (evidence && !this.liveness.has(pk) && !this.gate.isPublic(pk, x.template))
        this.liveness.set(pk, livenessOf(x))
      if (evidence) this.noteOkGet(x, host)
    }
    if (ok) this.selfPrincipals.observe(x, response, host)
    const degraded = this.lifecycle.state(pk).kind === 'degraded'
    if (ok && degraded && sameLivenessRequest(this.liveness.get(pk), x))
      this.healed(x, 'liveness_success', null, host)
    if (!x.mutating) {
      const suspect = this.suspects.get(pk)
      if (evidence && suspect && x.startedAt > suspect.at) this.suspects.delete(pk)
      return
    }
    if (x.status < 400) {
      const pathname = x.pathAndQuery.split('?')[0] ?? x.pathAndQuery
      const suspect: CustodySuspect = {
        ...{ personaKey: pk, handle: x.handle, method: x.method.toUpperCase() },
        ...{
          template: x.template,
          at: host.now(),
          pathname,
          exchangeSeq: this.principalTargets.nextSeq(),
        },
      }
      this.suspects.set(pk, suspect)
      this.originSuspects.set(`${x.runKey}\0${x.origin}`, suspect)
      this.principalTargets.noteMutation(x.runKey, suspect, this.selfPrincipals)
    }
    const carrier = personaCredentialCarrier(x.persona)
    if (!ok || !carrier) return
    const candidates = carrierRotationCandidates(carrier, response)
    if (candidates.length > 0) this.escrow.set(pk, candidates)
  }

  /**
   * Expired-session signal (`expiry`: its classified reason, so the exchange's own verdict is dead, never `alive`)
   * with no successful refresh: a stale-generation expiry retries with the current credential;
   * otherwise confirm death on the liveness template (paced after an `alive` verdict by the keeper's soft-refresh
   * interval) corroborated on another known-good GET, fall back to a still-live vault cookie the session jar had
   * superseded (`clearJar` drops the dead rotation), quarantine the blamed mutation, adopt an escrowed credential or
   * re-mint, else publish ONE degraded event for the current generation (a degraded persona that cannot re-mint is
   * re-probed, cooled). A `403` liveness verdict is reported privilege drift, never death.
   */
  async recover(
    x: CustodyExchange,
    expiry: SessionExpiryReason,
    personaHeaders: Record<string, string> | undefined,
    reauth: PersonaReauth | undefined,
    refreshFailed: boolean,
    clearJar: (vaultHeaders: Record<string, string>) => void,
    host: CustodyHost,
  ): Promise<PersonaRecoveryOutcome> {
    const pk = x.personaKey
    const stale = this.retryStaleGeneration(x, personaHeaders, host)
    if (stale) return stale
    if (this.lifecycle.state(pk).kind === 'degraded')
      return reauth?.kind === 'remint' &&
        adoptableCarrier(personaCredentialCarrier(x.persona)) &&
        personaHeaders
        ? this.pacedRemint(x, personaHeaders, reauth, host)
        : this.reprobeDegraded(x, host)
    const ownVerdict = livenessProbeOutcome(x.status, false, expiry)
    const isGet = x.method.toUpperCase() === 'GET'
    const knownOk = this.okGets.get(`${pk}\0${x.template}`)
    if (isGet && ownVerdict === 'dead' && sameLivenessRequest(knownOk, x))
      this.promoteLiveness(x, host)
    const liveness = await this.gatedLiveness(x, host)
    if (!liveness)
      return ownVerdict === 'dead'
        ? this.pacedRemint(x, personaHeaders, reauth, host)
        : NOT_RECOVERED
    let verdict: LivenessProbeOutcome
    if (isGet && sameLivenessRequest(liveness, x)) verdict = ownVerdict
    else {
      const last = this.lastAliveProbeAt.get(pk)
      if (
        last !== undefined &&
        host.now() - last < PERSONA_SESSION_KEEPER_LIMITS.minSoftRefreshIntervalMs
      )
        return NOT_RECOVERED
      verdict = await this.gate.probe(x, liveness, null, host)
    }
    if (verdict === 'alive') this.lastAliveProbeAt.set(pk, host.now())
    if (verdict === 'drifted') this.reportPrivilegeDrift(x, liveness, host)
    if (verdict !== 'dead') return NOT_RECOVERED
    // A persona that cannot re-mint is about to die permanently: corroborate on another known-good GET first.
    if (reauth?.kind !== 'remint' && !(await this.corroborateDeath(x, liveness, host)))
      return NOT_RECOVERED
    // Only the jar's rotation died so far: the vault's own cookie is judged on the wire before the persona is.
    if (personaHeaders && jarSupersededVaultCookie(x.wireCookies.sent, personaHeaders)) {
      clearJar(personaHeaders)
      if ((await this.gate.probe(x, liveness, null, host)) === 'alive') {
        this.healed(x, 'liveness_success', null, host)
        return recoveredWith({ ...personaHeaders })
      }
    }
    this.quarantineSuspect(x, liveness, host)
    const lastOk = this.lastOkSentAt.get(pk) ?? Number.NEGATIVE_INFINITY
    const cause = this.principalTargets.take(x, lastOk, this.generation(pk), host)
    const carrier = personaCredentialCarrier(x.persona)
    const adoptable = adoptableCarrier(carrier)
    const escrowed = this.escrow.get(pk) ?? []
    this.escrow.delete(pk)
    if (adoptable && personaHeaders) {
      for (const token of escrowed) {
        const headers = withCarrierCredential(personaHeaders, adoptable, token)
        if ((await this.gate.probe(x, liveness, headers, host)) !== 'alive') continue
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
        return recoveredWith(headers)
      }
      const minted = reauth?.kind === 'remint' ? await this.remint(x, reauth.mint, host) : null
      if (minted) return recoveredWith(withCarrierCredential(personaHeaders, adoptable, minted))
    }
    const reason = degradedReason(reauth, refreshFailed, carrier)
    this.markDegraded(x, { source: SHARED_DEATH, reason }, host, cause)
    return NOT_RECOVERED
  }

  /** A broker-wide re-auth refreshed the persona (a pool-held one was already healed by its rotation). */
  noteRefreshed(x: CustodyExchange, host: CustodyHost): void {
    if (this.poolOf(x) === null) this.noteRotated(x, null, host)
  }

  /**
   * The shared login of `x` was renewed, whoever asked (an expiry, a detached caller's re-login, the periodic timer):
   * advance its generation (heals a degraded mark). A cookie kill observed since the last success is the death the
   * refresh silently healed: its route is quarantined for every shared persona.
   */
  noteRotated(
    x: Pick<CustodyExchange, 'runKey' | 'personaKey' | 'handle'>,
    poolGeneration: CredentialGeneration | null,
    host: Pick<CustodyHost, 'event' | 'now'>,
  ): void {
    const lastOk = this.lastOkSentAt.get(x.personaKey) ?? Number.NEGATIVE_INFINITY
    const killer = this.attribution.takeCookieKill(x.personaKey, lastOk)
    if (killer) this.attribution.quarantineSharedRoute(x.runKey, x.handle, killer, host)
    this.healed(x, 'refresh', poolGeneration, host)
  }

  /** The bound pool holding `x`'s persona under its run (`null` = none). */
  private poolOf(x: Pick<CustodyExchange, 'runKey' | 'handle'>) {
    const pool = this.bindings.get(x.runKey)?.pool
    const runId = x.runKey === 'default' ? undefined : x.runKey
    return pool?.has(x.handle, runId) ? { pool, runId } : null
  }

  /**
   * An isolated sibling session of `x`'s persona re-minted at `mintStartedAt`: record it for blame and, while the
   * persona's concurrency is unknown and its shared session is known-live before the mint (a vault-carried `2xx`, no
   * confirmed death since — no wall-clock cliff), issue ONE liveness GET of the shared session — dead now =
   * single-session ping-pong eviction. A single-session persona then adopts the sibling's freshly minted credential
   * (cookie, bearer or auth header escrow) once it proves alive on the liveness template, on every sibling mint,
   * instead of re-logging in (which would evict the sibling again).
   */
  async probeSessionConcurrency(
    x: Pick<CustodyExchange, 'runKey' | 'handle' | 'persona'>,
    mintStartedAt: number,
    host: CustodyHost,
    sibling: SiblingMintEscrow | null,
  ): Promise<void> {
    const shared = personaSessionKeeperKey(x.runKey, x.handle, null)
    this.siblingMintAt.set(shared, mintStartedAt)
    const sx = { ...x, personaKey: shared }
    const known = this.concurrency.get(shared)?.kind
    if (known === 'single_session') return this.adoptSiblingEscrow(sx, sibling, host)
    if (known) return
    const lastOk = this.lastOkSentAt.get(shared)
    if (lastOk === undefined || this.lifecycle.state(shared).kind === 'degraded') return
    const liveness = await this.gatedLiveness(sx, host)
    if (!liveness) return
    const verdict = await this.gate.probe(sx, liveness, null, host)
    const mode = classifySessionConcurrency(verdict, host.now())
    if (mode.kind === 'unknown') return
    this.concurrency.set(shared, mode)
    if (mode.kind === 'single_session') this.leases.pinFixedPair(x.runKey, 'single_session')
    const lastOkAgeMs = Math.max(0, mintStartedAt - lastOk)
    host.event(
      'broker.persona_session_concurrency_classified',
      `Persona "${x.handle}" session concurrency: ${mode.kind}.`,
      { persona: x.handle, mode: mode.kind, template: liveness.template, lastOkAgeMs },
    )
    if (mode.kind === 'single_session') await this.adoptSiblingEscrow(sx, sibling, host)
  }

  /** Adopt a single-session persona's sibling-minted credential once alive (kind kept for the quiesce tally). */
  private async adoptSiblingEscrow(
    x: Pick<CustodyExchange, 'runKey' | 'handle' | 'persona' | 'personaKey'>,
    sibling: SiblingMintEscrow | null,
    host: CustodyHost,
  ): Promise<void> {
    const carrier = adoptableCarrier(personaCredentialCarrier(x.persona))
    if (!carrier || !sibling?.sharedHeaders) return
    const minted = siblingMintedCredential(carrier, { ...sibling.mintedHeaders })
    const liveness = minted && minted !== carrier.current ? await this.gatedLiveness(x, host) : null
    if (!minted || !liveness) return
    const headers = withCarrierCredential(sibling.sharedHeaders, carrier, minted)
    if ((await this.gate.probe(x, liveness, headers, host)) !== 'alive') return
    const generation = this.adopt(x, carrier, minted, 'rotation_escrow', host)
    host.event(
      'broker.persona_auth.cookie_escrow_adopted',
      `Persona "${x.handle}" single-session ${carrier.kind} credential healed with its sibling's minted session.`,
      { persona: x.handle, generation, template: liveness.template, carrier: carrier.kind },
    )
  }

  /** Generation that superseded `x`'s credential (sent before the persona's latest heal); `null` when current. */
  supersedingGeneration(x: Pick<CustodyExchange, 'personaKey' | 'startedAt'>): number | null {
    const { credentialAt, generation } = this.lifecycle.state(x.personaKey)
    return credentialAt === null || x.startedAt >= credentialAt ? null : generation
  }

  /** An expiry of a request sent before the persona's latest heal: retry once with the current credential. */
  retryStaleGeneration(
    x: CustodyExchange,
    personaHeaders: Record<string, string> | undefined,
    host: CustodyHost,
  ): PersonaRecoveryOutcome | null {
    const generation = this.supersedingGeneration(x)
    if (generation === null) return null
    host.event(
      'broker.persona_auth.stale_generation_retry',
      `Persona "${x.handle}" expiry predates its generation ${generation} heal; retrying with the current credential.`,
      { persona: x.handle, generation, template: x.template, evidenceInvalid: 'stale_generation' },
    )
    const adoptable = adoptableCarrier(personaCredentialCarrier(x.persona))
    return adoptable && personaHeaders
      ? recoveredWith(withCarrierCredential(personaHeaders, adoptable, adoptable.current))
      : recoveredWith(null)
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
  ): Promise<PersonaRecoveryOutcome> {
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
      ? recoveredWith(withCarrierCredential(personaHeaders, adoptable, minted))
      : NOT_RECOVERED
  }

  /**
   * Cooled active re-probe of a degraded persona that cannot re-mint (static / header / cookie carrier): ONE liveness
   * GET per keeper soft-refresh interval since its death was confirmed or last re-probed; `alive` heals it. The
   * exchange's own rejection stands (a restricted route on a live session), so the recovery never retries it.
   */
  private async reprobeDegraded(
    x: CustodyExchange,
    host: CustodyHost,
  ): Promise<PersonaRecoveryOutcome> {
    const pk = x.personaKey
    const last = this.lastDegradedProbeAt.get(pk)
    const interval = PERSONA_SESSION_KEEPER_LIMITS.minSoftRefreshIntervalMs
    if (last !== undefined && host.now() - last < interval) return NOT_RECOVERED
    const liveness = await this.gatedLiveness(x, host)
    if (!liveness) return NOT_RECOVERED
    this.lastDegradedProbeAt.set(pk, host.now())
    if ((await this.gate.probe(x, liveness, null, host)) !== 'alive') return NOT_RECOVERED
    this.lastAliveProbeAt.set(pk, host.now())
    this.healed(x, 'liveness_success', null, host)
    return NOT_RECOVERED
  }

  /**
   * Structural death corroboration before a permanent death: the dead liveness verdict stands only when the persona's
   * newest OTHER anonymously-gated `2xx` GET (when one exists; never a superseded liveness template or public route)
   * answers dead too. Any other answer keeps the session (one restricted endpoint never bricks the persona). Carrier
   * parity: the witness's `2xx` rode the SAME wire credential carrier as the failed exchange, so a revoked API
   * bearer is never kept alive by an HTML route a jar cookie session authenticates.
   */
  private async corroborateDeath(
    x: CustodyExchange,
    liveness: LivenessTemplate,
    host: CustodyHost,
  ) {
    const pk = x.personaKey
    const carrier = carrierOf(x)
    const candidates = [...this.okGets].filter(
      ([key, t]) =>
        key.startsWith(`${pk}\0`) &&
        ![liveness.template, x.template].includes(t.template) &&
        t.carrier === carrier &&
        !this.demotedLiveness.has(key),
    )
    const witness = await this.gate.firstGated(x, candidates.map(([, t]) => t).reverse(), host)
    if (!witness) return (this.attribution.noteWitnessMissing(x, liveness, host), true)
    const verdict = await this.gate.probe(x, witness, null, host)
    if (verdict === 'dead') return true
    if (verdict === 'alive') this.lastAliveProbeAt.set(pk, host.now())
    host.event(
      'broker.persona_auth.death_uncorroborated',
      `Persona "${x.handle}" liveness ${liveness.template} answered dead but ${witness.template} answered ${verdict}.`,
      { persona: x.handle, template: liveness.template, corroboration: witness.template, verdict },
    )
    return false
  }

  /** The persona's anonymously-gated liveness template (a public one yields to the newest gated `2xx` GET). */
  private gatedLiveness(x: Pick<CustodyExchange, 'personaKey' | 'handle'>, host: CustodyHost) {
    const stores = { liveness: this.liveness, demoted: this.demotedLiveness, okGets: this.okGets }
    return this.gate.liveness(x, stores, host)
  }

  /** `signal` once a redirect no login page explains was compared with the anonymous first hop of its template. */
  settleRedirect(x: CustodyExchange, signal: SessionExpirySignal, host: CustodyHost) {
    return settleUnattributedRedirect(this, x, signal, host)
  }

  /** Record a `2xx` GET template (promotion candidate), bounded by the keeper's template budget with telemetry. */
  private noteOkGet(x: CustodyExchange, host: CustodyHost): void {
    const key = `${x.personaKey}\0${x.template}`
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
    this.okGets.set(key, { ...livenessOf(x), carrier: carrierOf(x) })
  }

  /** A previously-`2xx` GET now answering 401 / 419 / 440 becomes the persona's liveness template. */
  private promoteLiveness(x: CustodyExchange, host: CustodyHost): void {
    const prev = this.liveness.get(x.personaKey)
    if (prev?.template === x.template) return
    if (prev) this.demotedLiveness.add(`${x.personaKey}\0${prev.template}`)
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

  /** A persona `2xx` proves the credential generation it carried (a superseded one never vouches for its successor). */
  private notePoolSuccess(x: CustodyExchange): void {
    const held = this.poolOf(x)
    held?.pool.noteSuccess(x.handle, x.servedGeneration, held.runId)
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
    const held = this.poolOf(x)
    const prev = held?.pool.session(x.handle, held.runId)
    const rotated =
      held && prev ? held.pool.rotate(x.handle, adoptedSession(prev, token), held.runId) : null
    return this.healed(x, via, rotated, host)
  }

  private healed(
    x: Pick<CustodyExchange, 'runKey' | 'personaKey' | 'handle'>,
    via: PersonaHealVia,
    poolGeneration: number | null,
    host: Pick<CustodyHost, 'event' | 'now'>,
  ): number {
    const t = { kind: 'credential_healed', at: host.now(), poolGeneration } as const
    return this.lifecycle.heal(x, via, t, host)
  }

  private markDegraded(
    x: CustodyExchange,
    d: { readonly source: PersonaDegradeSource; readonly reason: string },
    host: CustodyHost,
    cause: PersonaDeathCause | null,
  ): void {
    if (this.lifecycle.state(x.personaKey).kind !== 'degraded')
      this.lastDegradedProbeAt.set(x.personaKey, host.now())
    const pk = x.personaKey
    const evidence = { status: x.status, method: x.method, template: x.template }
    const livenessTemplate = this.liveness.get(pk)?.template ?? null
    const lastOkSentAt = this.lastOkSentAt.get(pk) ?? null
    this.lifecycle.degrade(x, d, cause, { ...evidence, livenessTemplate, lastOkSentAt }, host)
  }

  /**
   * Blame the confirmed death of `x`'s persona on the newest accepted mutation after its last success: its own, or
   * one by any persona on the same origin. A single-session persona whose sibling re-minted after that mutation was
   * evicted by the re-mint, not bricked by the mutation (no quarantine). A header-carried credential (no cookie kill)
   * also blames its tenancy scope's newest `2xx` mutation, quarantined for every shared persona of the run.
   */
  private quarantineSuspect(
    x: CustodyExchange,
    liveness: LivenessTemplate,
    host: CustodyHost,
  ): void {
    const pk = x.personaKey
    const own = this.suspects.get(pk)
    const lastOk = this.lastOkSentAt.get(pk) ?? Number.NEGATIVE_INFINITY
    const onOrigin = this.originSuspects.get(`${x.runKey}\0${x.origin}`)
    const cross = onOrigin && onOrigin.personaKey !== pk && onOrigin.at > lastOk ? onOrigin : null
    const killer = this.attribution.takeCookieKill(pk, lastOk)
    const revoker = killer ? null : this.attribution.takeCredentialKill(x, lastOk)
    const suspect = killer ?? (own && (!cross || own.at >= cross.at) ? own : cross) ?? revoker
    if (!suspect) return
    if (this.suspects.get(suspect.personaKey) === suspect) this.suspects.delete(suspect.personaKey)
    if (onOrigin === suspect) this.originSuspects.delete(`${x.runKey}\0${x.origin}`)
    const siblingMint = this.siblingMintAt.get(pk) ?? -1
    const evicted = (at: number) =>
      this.concurrency.get(pk)?.kind === 'single_session' && siblingMint >= at
    if (evicted(suspect.at)) {
      host.event(
        'broker.persona_session_evicted_by_sibling_mint',
        `Persona "${x.handle}" single-session login was evicted by a sibling re-mint; no mutation quarantined.`,
        { persona: x.handle, method: suspect.method, template: suspect.template },
      )
      return
    }
    this.quarantined.add(`${suspect.personaKey}\0${suspect.method}\0${suspect.template}`)
    if (killer) this.attribution.quarantineSharedRoute(x.runKey, x.handle, killer, host)
    const dead = { handle: x.handle, livenessTemplate: liveness.template }
    if (revoker && !evicted(revoker.at))
      this.attribution.credentialDied(x.runKey, dead, revoker, host)
    host.event(
      'broker.session_self_brick_quarantined',
      `Persona "${x.handle}" session died after ${suspect.method} ${suspect.template}; quarantined for this run.`,
      {
        persona: x.handle,
        blamedPersona: suspect.handle,
        method: suspect.method,
        template: suspect.template,
        cause: killer ? `session_cookie_${killer.effect}` : 'mutation',
      },
    )
  }

  private generation(personaKey: string): number {
    return this.lifecycle.generation(personaKey)
  }

  disposeRun(runKey: string): void {
    this.bindings.delete(runKey)
    this.selfPrincipals.disposeRun(runKey)
    this.isolatedPrincipals.disposeRun(runKey)
    this.leases.disposeRun(runKey)
    this.liveEgress.disposeRun(runKey)
    this.lifecycle.disposeRun(runKey)
    this.principalTargets.disposeRun(runKey)
    this.attribution.disposeRun(runKey)
    this.gate.disposeRun(runKey)
    const prefix = `${runKey}\0`
    for (const store of [
      this.liveness,
      this.escrow,
      this.suspects,
      this.originSuspects,
      this.lastOkSentAt,
      this.lastAliveProbeAt,
      this.lastRemintAt,
      this.concurrency,
      this.siblingMintAt,
      this.driftReported,
      this.okGets,
      this.lastDegradedProbeAt,
    ])
      for (const key of [...store.keys()]) if (key.startsWith(prefix)) store.delete(key)
    for (const store of [this.quarantined, this.demotedLiveness])
      for (const key of [...store]) if (key.startsWith(prefix)) store.delete(key)
  }
}
