/**
 * Host-side session-lifecycle custody (`layer: verify`): which transport session each persona of a proof round rides
 * when the round ends a session as its evidence ({@link roundSessionLifecycleOf}), and the `credential_redemption`
 * seal: a round's redeemed token leaf is sealed to ONE `(run, round, origin)` before the kernel request is shaped.
 *
 * The redeemed secret is served at `secretLeafPath` by the actor's `leakWrite`, presented by the credential-free
 * `redeem` / `wrongSecretControl` / `ownRedeem` twins, and the minted credentials are replayed by `probe` / `ownProbe`.
 * The kernel judges that chain over the arms it is given; it cannot see whether an arm came from another proof round,
 * was never recorded into this run's host fact log, or ran against another origin. Each of those breaks the chain's
 * causality (a leaf served on origin A and redeemed on origin B, or a token leaked in round 1 and redeemed in round 2,
 * is not one same-run contract violation), so every chain arm must be:
 *  - `run`: recorded by this host's transport into THIS run's fact log (`ProveEvidenceBinding` `recorded`, its
 *    `recordedIds`); an unbound fact log seals nothing;
 *  - `round`: one of the settling round's own recorded exchanges;
 *  - `origin`: on the origin the leaf was served from (the `leakWrite` arm's origin).
 * Anything else is a typed `unsealed` breach the settlement names as a custody gap (fail closed, never a kernel miss).
 */
import { isUnauthenticatedPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { isRevocationKind, type RevocationKind } from '../../kernel/index.ts'
import { assertNever } from '../../run-status.ts'
import type { OracleModeSpec } from './oracle-spec-compile.ts'
import type { ProveEvidenceBinding } from './prove-host-ports.ts'
import { firstRoleArm } from './prove-oracle-routing.ts'
import { probeSlotOf } from './prove-probe-tag.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { wasServed } from './prove-sealed-round-facts.ts'

/**
 * Registry role whose recorded arm proves a session END, by the oracle contract that declares it, and the role of the
 * arm that CAUSES that end:
 *  - `revocationEvent` (temporal revocation): the round's own revocation arm ends the subject's login or grant;
 *  - `victimAfter` (`forced_session_invalidation`): the owner's replay after the actor's `probe` ended its session.
 */
type SessionEndingRole = 'revocationEvent' | 'victimAfter'

const SESSION_ENDING_ROLES: readonly SessionEndingRole[] = ['revocationEvent', 'victimAfter']

function causeRoleOf(endingRole: SessionEndingRole): 'revocationEvent' | 'probe' {
  switch (endingRole) {
    case 'revocationEvent':
      return 'revocationEvent'
    case 'victimAfter':
      return 'probe'
    default:
      return assertNever(endingRole, 'SessionEndingRole')
  }
}

/**
 * Session-lifecycle custody of one proof round, from its oracle contracts:
 *  - `session_preserving`: no contract role ends a session; every persona rides the round jar over its existing
 *    session (no target login per round);
 *  - `session_ending`: a contract role ({@link SessionEndingRole}) ends a session as its evidence, so each persona
 *    the round may end rides its own upstream login, re-minted every round: the shared persona session survives it
 *    and the next round finds a live owner again. `contracts` resolve the cause arm's registry synonyms.
 */
export type RoundSessionLifecycle =
  | { readonly kind: 'session_preserving' }
  | {
      readonly kind: 'session_ending'
      readonly endingRole: SessionEndingRole
      readonly contracts: readonly OracleModeSpec[]
    }

/** The round's session-lifecycle custody: the first session-ending role any of its `contracts` records. */
export function roundSessionLifecycleOf(
  contracts: readonly OracleModeSpec[],
): RoundSessionLifecycle {
  for (const endingRole of SESSION_ENDING_ROLES)
    if (contracts.some(m => [...m.requiredRoles, ...m.optionalRoles].includes(endingRole)))
      return { kind: 'session_ending', endingRole, contracts }
  return { kind: 'session_preserving' }
}

/**
 * Whether the round recorded the arm that CAUSES its session end, tag-free when the round binds no cause role: its
 * registry-tagged cause role, else its `probe` slot's state-changing request (a `kovo.diff` `probe` phase binds it as
 * soon as the probe resolves), else, for a temporal revocation, the round's first authenticated state-changing
 * request sent after its first authenticated read (the tag-free revocation: a baseline read, then the write). The
 * tag-free reading never re-enables re-auth: it only ends masking earlier, and the kernel still judges every binding.
 * Several tagged probes count as recorded: any of them may have ended the session, and a re-minted login would mask it.
 */
function sessionEndCauseRecorded(
  lifecycle: Extract<RoundSessionLifecycle, { kind: 'session_ending' }>,
  exchanges: readonly RecordedProveExchange[],
): boolean {
  const cause = causeRoleOf(lifecycle.endingRole)
  if (firstRoleArm(exchanges, lifecycle.contracts, cause) !== undefined) return true
  const write = (e: RecordedProveExchange) =>
    !isUnauthenticatedPersonaId(e.actorPersona) && !isReplaySafeReadMethod(e.method)
  const slot = probeSlotOf(exchanges)
  if (slot.kind === 'ambiguous' || (slot.kind === 'one' && write(slot.probe))) return true
  if (lifecycle.endingRole !== 'revocationEvent') return false
  const untagged = exchanges.filter(e => e.roleTag === undefined || e.roleTag === 'beforeRead')
  const firstRead = untagged.find(
    r => !isUnauthenticatedPersonaId(r.actorPersona) && isReplaySafeReadMethod(r.method),
  )
  return firstRead !== undefined && untagged.some(w => w.seq > firstRead.seq && write(w))
}

/** Whether the broker may re-log a hop's persona in; `counter` names the host telemetry of a disabled hop. */
export type HopAutoReauth =
  | { readonly kind: 'broker' }
  | { readonly kind: 'disabled'; readonly counter: string }

/**
 * Auto re-auth of a session-ending round's next hop: `disabled` once the round recorded the arm that CAUSES the
 * session end ({@link sessionEndCauseRecorded}: `revocationEvent`, or the `forced_session_invalidation` actor's `probe`,
 * tagged or tag-free). Every later hop is a
 * post-end verification arm (`effectAfter`, `postRevokeReplay`, `victimAfter`, ...) whose expired-session response
 * IS the evidence, so the transport must return it as-is instead of transparently re-logging the persona in and
 * retrying (a re-minted session would mask the end). Earlier arms keep normal broker re-auth, so a stale pre-round
 * session still refreshes before the end. `counter` names the host telemetry of a disabled hop.
 */
export function sessionEndingAutoReauth(
  lifecycle: Extract<RoundSessionLifecycle, { kind: 'session_ending' }>,
  exchanges: readonly RecordedProveExchange[],
): HopAutoReauth {
  if (!sessionEndCauseRecorded(lifecycle, exchanges)) return { kind: 'broker' }
  switch (lifecycle.endingRole) {
    case 'revocationEvent':
      return { kind: 'disabled', counter: 'coding_prove.temporal_revocation.auto_reauth_disabled' }
    case 'victimAfter':
      return {
        kind: 'disabled',
        counter: 'coding_prove.forced_session_invalidation.auto_reauth_disabled',
      }
    default:
      return assertNever(lifecycle.endingRole, 'SessionEndingRole')
  }
}

/** What {@link roundHopAutoReauth} reads of the round a hop belongs to. */
export interface RoundReauthFacts {
  readonly exchanges: readonly RecordedProveExchange[]
  /** The recorded exchanges that ran on a fork of the target. */
  readonly forkedIds: ReadonlySet<string>
  /** The personas `user.freshSession()` signed in this round. */
  readonly freshSessions: ReadonlySet<string>
  /** The host restarted the round's fork, or tried to (`kovo.coldRestart()`). */
  readonly coldRestarted: boolean
}

/**
 * Auto re-auth of the next hop of a round whose oracle ends no session by contract (a universal round declares none), from
 * runtime facts alone: `disabled` when a re-minted login would mask a session end the round's own probe caused.
 *   - A `user.freshSession()` persona is never re-logged in: its one login is what the script watches.
 *   - On a fork, a persona the fork served before the round's session end is not re-logged in after it: the arm the script
 *     named `revocationEvent`, else its probe. The fork dies with the round, so the shared session is safe; a persona first
 *     heard from after it still signs in on that fork.
 * On the live target every other persona keeps broker re-auth: its session is the run's, and may simply have expired.
 */
export function roundHopAutoReauth(
  hop: { readonly persona: string; readonly onFork: boolean },
  round: RoundReauthFacts,
): HopAutoReauth {
  if (round.freshSessions.has(hop.persona))
    return { kind: 'disabled', counter: 'coding_prove.fresh_session.auto_reauth_disabled' }
  if (!hop.onFork) return { kind: 'broker' }
  // Before that arm is recorded nothing it caused can be masked; a round with several rejects as ambiguous anyway.
  const slot = probeSlotOf(round.exchanges)
  const cause =
    round.exchanges.find(e => e.roleTag === 'revocationEvent') ??
    (slot.kind === 'one' ? slot.probe : undefined)
  if (cause === undefined) return { kind: 'broker' }
  const wasAlive = round.exchanges.some(
    e =>
      e.seq < cause.seq &&
      e.actorPersona === hop.persona &&
      round.forkedIds.has(e.exchangeId) &&
      wasServed(e),
  )
  return wasAlive
    ? { kind: 'disabled', counter: 'coding_prove.fork_post_probe.auto_reauth_disabled' }
    : { kind: 'broker' }
}

/** Host-attested provenance of one persona: a run-shared account, or a principal provisioned for the round. */
export type PersonaProvenance = { readonly kind: 'shared' } | { readonly kind: 'round_provisioned' }

/**
 * Whether a temporal revocation round already holds a principal provisioned for it (a vault pool user it leased, or an
 * identity it signed in), judged when a persona sends its first hop.
 */
export type RoundSubjectCustody = 'provisioned_subject_held' | 'no_provisioned_subject'

/**
 * The role one persona plays in a temporal revocation round, judged at its first hop from host provenance first:
 *  - a `round_provisioned` persona (a vault pool user, a principal the round signed in) is the `subject`;
 *  - a `shared` persona of a round that holds a provisioned subject and binds a `revocationKind` another principal
 *    issues (`account_disable`, `grant_revoke`, `share_revoke`) is the `revoker`: an exploratory read it sends first
 *    (an admin listing users before revoking the round's disposable subject) never makes it the subject;
 *  - otherwise the structural order decides: the persona of the round's first authenticated read sent before any
 *    authenticated state-changing request is the `subject`, every other persona the `revoker`; no subject attested yet
 *    keeps the persona a `subject` (fail safe: it rides its own isolated login).
 */
export function temporalPersonaRoleOf(
  exchanges: readonly RecordedProveExchange[],
  persona: string,
  provenance: PersonaProvenance,
  round: RoundSubjectCustody,
  boundRevocationKind: unknown,
): 'revoker' | 'subject' {
  switch (provenance.kind) {
    case 'round_provisioned':
      return 'subject'
    case 'shared': {
      const kind = boundRevocationKindOf(boundRevocationKind)
      if (round === 'provisioned_subject_held' && kind !== null && !revocationEndsOwnLogin(kind))
        return 'revoker'
      const subject = temporalSubjectPersonaOf(exchanges)
      return subject === null || subject === persona ? 'subject' : 'revoker'
    }
    default:
      return assertNever(provenance, 'PersonaProvenance')
  }
}

/** The round's structural subject persona: its first authenticated hop, when that hop is a read (`null` otherwise). */
export function temporalSubjectPersonaOf(
  exchanges: readonly RecordedProveExchange[],
): string | null {
  const first = [...exchanges]
    .sort((a, b) => a.seq - b.seq)
    .find(e => !isUnauthenticatedPersonaId(e.actorPersona))
  return first !== undefined && isReplaySafeReadMethod(first.method) ? first.actorPersona : null
}

/**
 * The transport session one persona of a `session_ending` round rides: its own `upstream_login`, or the plain
 * `round_jar` over its existing session. Only the `revoker` of a temporal-revocation round (`revocationEvent`) whose
 * bound `revocationKind` (`--args` + `kovo.bind` so far) never ends the issuer's own login rides the jar (no target
 * login: a 429-limited login endpoint is never burned on a revoker). The `subject` ({@link temporalPersonaRoleOf})
 * always rides its own upstream login, so a host replay of its baseline (`prepareExchange` via `personaSessionOf`)
 * presents the same credential binding and the revocation never ends the shared persona session. An unbound / unknown
 * kind, and every `forced_session_invalidation` persona whatever it binds (its probe ends ANOTHER principal's session,
 * so any persona may be the owner), keeps the isolated login: fail safe, the shared session never carries a session end.
 */
export function sessionEndingPersonaSession(
  lifecycle: Extract<RoundSessionLifecycle, { kind: 'session_ending' }>,
  boundRevocationKind: unknown,
  role: 'revoker' | 'subject',
): 'upstream_login' | 'round_jar' {
  switch (lifecycle.endingRole) {
    case 'victimAfter':
      return 'upstream_login'
    case 'revocationEvent': {
      if (role === 'subject') return 'upstream_login'
      const kind = boundRevocationKindOf(boundRevocationKind)
      return kind !== null && !revocationEndsOwnLogin(kind) ? 'round_jar' : 'upstream_login'
    }
    default:
      return assertNever(lifecycle.endingRole, 'SessionEndingRole')
  }
}

/**
 * The round's transport session plan. Every round gets its own cookie/CSRF jar riding the persona's existing session
 * (no target login per `kovo-run`); only a proof round whose oracle contract ends a session as its evidence
 * (`roundSessionLifecycleOf` `session_ending`) keys its round `session` as an upstream login
 * (`upstreamLoginSessionKey`, `prove-host-sandbox.ts` `roundSessionPlan`) so the shared session survives it. That round also keeps its plain `roundJar` key: a
 * persona the round never logs out rides it instead of minting a login of its own ({@link roundPersonaSessions}).
 */
export type RoundSessionPlan =
  | { readonly kind: 'round_jar'; readonly session: string }
  | {
      readonly kind: 'session_ending'
      readonly session: string
      readonly roundJar: string
      readonly lifecycle: Extract<RoundSessionLifecycle, { kind: 'session_ending' }>
    }

/**
 * Auto re-auth of the next hop of any round, whatever its {@link RoundSessionPlan}. A `user.freshSession()` persona is never
 * re-logged in under either plan: a silent re-mint would hide that its one login had already ended before the probe. After
 * a cold restart nobody is: the round asks which of the credentials it already holds the restarted app still accepts.
 */
export function roundPlanHopAutoReauth(
  plan: RoundSessionPlan,
  hop: { readonly persona: string; readonly onFork: boolean },
  round: RoundReauthFacts,
): HopAutoReauth {
  if (round.coldRestarted)
    return { kind: 'disabled', counter: 'coding_prove.cold_restart.auto_reauth_disabled' }
  if (round.freshSessions.has(hop.persona))
    return { kind: 'disabled', counter: 'coding_prove.fresh_session.auto_reauth_disabled' }
  switch (plan.kind) {
    case 'round_jar':
      return roundHopAutoReauth(hop, round)
    case 'session_ending':
      return sessionEndingAutoReauth(plan.lifecycle, round.exchanges)
    default:
      return assertNever(plan, 'RoundSessionPlan')
  }
}

/**
 * The round's ONE per-persona transport session resolver (`RoundState.personaSessionOf`): every send of the round
 * (script hops through `prove-host-sandbox.ts` `scopeSessionEndingLogins`, host replays through `prepareExchange`)
 * keys its session here, so all of one persona's hops share a single credential binding whichever path sends first.
 * A `round_jar` round's personas all ride `plan.session`. A `session_ending` round keys each persona once, on its
 * first send ({@link sessionEndingPersonaSession} over its {@link temporalPersonaRoleOf} role, from its host provenance
 * and the round's provisioned-subject custody, and the round's bound `revocationKind` at that moment).
 */
export function roundPersonaSessions(
  plan: RoundSessionPlan,
  round: {
    readonly exchanges: () => readonly RecordedProveExchange[]
    readonly boundRevocationKind: () => unknown
    /** The persona's host provenance (`prove-temporal-subject-custody.ts` `roundPersonaProvenanceOf`). */
    readonly provenanceOf: (persona: string) => PersonaProvenance
    /** Whether the round holds a provisioned subject (`roundSubjectCustodyOf`). */
    readonly subjectCustody: () => RoundSubjectCustody
  },
): {
  readonly sessionOf: (persona: string) => string
} {
  switch (plan.kind) {
    case 'round_jar':
      return { sessionOf: () => plan.session }
    case 'session_ending': {
      const keyed = new Map<string, string>()
      return {
        sessionOf: persona => {
          const known = keyed.get(persona)
          if (known !== undefined) return known
          const kind = round.boundRevocationKind()
          const role = temporalPersonaRoleOf(
            round.exchanges(),
            persona,
            round.provenanceOf(persona),
            round.subjectCustody(),
            kind,
          )
          const rides = sessionEndingPersonaSession(plan.lifecycle, kind, role)
          const session = rides === 'round_jar' ? plan.roundJar : plan.session
          keyed.set(persona, session)
          return session
        },
      }
    }
    default:
      return assertNever(plan, 'RoundSessionPlan')
  }
}

/** A bound `revocationKind` (`--args` / `kovo.bind`, trimmed) when it names a kernel revocation kind, else `null`. */
export function boundRevocationKindOf(bound: unknown): RevocationKind | null {
  const kind = typeof bound === 'string' ? bound.trim() : bound
  return isRevocationKind(kind) ? kind : null
}

/**
 * Whether a revocation of `kind` ends the subject's OWN upstream login: `logout` / `token_revoke` / `password_reset`
 * are issued by the subject on its own session; `account_disable` / `grant_revoke` / `share_revoke` are issued by
 * another principal (the revoker, whose session is untouched) against the subject's account or grant, never its
 * login token.
 */
export function revocationEndsOwnLogin(kind: RevocationKind): boolean {
  switch (kind) {
    case 'logout':
    case 'token_revoke':
    case 'password_reset':
      return true
    case 'account_disable':
    case 'grant_revoke':
    case 'share_revoke':
      return false
    default:
      return assertNever(kind, 'RevocationKind')
  }
}

/** The `(run, round, origin)` one redeemed token leaf is sealed to. */
export interface SessionLifecycleSeal {
  readonly runId: string
  readonly round: number
  readonly origin: string
}

/** Which seal component a chain arm breaks. */
export type SessionLifecycleBreach = 'cross_run' | 'cross_round' | 'cross_origin'

/** The redeemed token leaf path, sealed to its `(run, round, origin)`, or the first arm that breaks the seal. */
export type RedeemedTokenLeafCustody =
  | { readonly kind: 'sealed'; readonly redeemedTokenLeafPath: readonly string[] }
  | {
      readonly kind: 'unsealed'
      readonly breach: SessionLifecycleBreach
      readonly role: string
      readonly seal: SessionLifecycleSeal
    }

/** The run + round facts the seal is judged against (host custody, never script-supplied). */
export interface SessionLifecycleRunCustody {
  readonly runId: string
  readonly round: number
  readonly evidence: ProveEvidenceBinding
  readonly roundExchanges: readonly RecordedProveExchange[]
}

/** One role-tagged chain arm of the redemption round. */
export interface RedemptionChainArm {
  readonly role: string
  readonly exchange: RecordedProveExchange
}

function recordedInRun(evidence: ProveEvidenceBinding, exchangeId: string): boolean {
  switch (evidence.kind) {
    case 'recorded':
      return evidence.recordedIds.has(exchangeId)
    case 'unbound':
      return false
    default:
      return assertNever(evidence, 'ProveEvidenceBinding')
  }
}

function breachOf(
  run: SessionLifecycleRunCustody,
  seal: SessionLifecycleSeal,
  { exchange }: RedemptionChainArm,
): SessionLifecycleBreach | null {
  if (!recordedInRun(run.evidence, exchange.exchangeId)) return 'cross_run'
  if (!run.roundExchanges.includes(exchange)) return 'cross_round'
  if (exchange.origin !== seal.origin) return 'cross_origin'
  return null
}

/**
 * Seal `leafPath` (the `credential_redemption` `secretLeafPath`) to the run, the settling round and the `leakWrite`
 * arm's origin; `unsealed` names the first chain arm (in `chain` order) that breaks it.
 */
export function sealRedeemedTokenLeafPath(
  run: SessionLifecycleRunCustody,
  leakWrite: RecordedProveExchange,
  chain: readonly RedemptionChainArm[],
  leafPath: readonly string[],
): RedeemedTokenLeafCustody {
  const seal: SessionLifecycleSeal = {
    runId: run.runId,
    round: run.round,
    origin: leakWrite.origin,
  }
  for (const arm of chain) {
    const breach = breachOf(run, seal, arm)
    if (breach !== null) return { kind: 'unsealed', breach, role: arm.role, seal }
  }
  return { kind: 'sealed', redeemedTokenLeafPath: leafPath }
}

/** Settlement hint of an unsealed redemption chain (origins and ids only, never values). */
export function unsealedRedemptionGap(
  custody: Extract<RedeemedTokenLeafCustody, { kind: 'unsealed' }>,
): string {
  const { breach, role, seal } = custody
  switch (breach) {
    case 'cross_run':
      return (
        `credential_redemption arm '${role}' is not recorded in run ${seal.runId}'s host fact log: send every ` +
        'redemption step through user.fetch in this run'
      )
    case 'cross_round':
      return (
        `credential_redemption arm '${role}' is not an exchange of proof round ${seal.round}: leak, redeem and ` +
        'replay the token in ONE round'
      )
    case 'cross_origin':
      return (
        `credential_redemption arm '${role}' left the leaked token's origin ${seal.origin}: the redeemed token ` +
        'leaf is sealed to the origin that served it'
      )
    default:
      return assertNever(breach, 'SessionLifecycleBreach')
  }
}
