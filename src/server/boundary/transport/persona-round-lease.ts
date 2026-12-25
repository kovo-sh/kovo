/**
 * Rotatable per-round persona leases (DJ-BL3 S1): the host's typed record of WHICH persona session a hop rides, in
 * WHICH lane, replacing the retired session-destructive path vocabulary (a wordlist that could never name a non-English
 * logout or an arbitrary teardown route).
 *
 * - Lanes: `explore` (navigation), `prove` (a `kovo-run --prove` round riding its own isolated login) and
 *   `admin_mutation` (host world-setup writes). A lease is held by every persona hop that rides a run-isolated round
 *   session; the round's session-jar release releases it.
 * - Tier: `round_isolated` once the run holds an isolated round login, `lane_isolated` before, `fixed_pair` once the
 *   host pins the persona pair unisolatable (a static credential with no login to replay) or single-session (a second
 *   login evicts the first). A lease is `rotatable` (its session may end and be re-minted) only off a fixed pair.
 * - Tier A lane isolation ({@link laneIsolationDenial}): an `admin_mutation` state-changing hop naming an ACTIVE prove
 *   lease's wire-attested own principal id is refused before the wire, so a setup write never mutates the principal a
 *   proof round is measuring.
 * - Session-ending shield ({@link sessionEndingSharedPrincipalDenial}): while a temporal-revocation round of the run is
 *   open ({@link PersonaLeaseRegistry.openSessionEndingRound}), a state-changing hop of ANY lane, persona or transport
 *   naming a shared persona's attested own principal id is refused before the wire.
 *
 * Every key is run-scoped (`${runKey}\0` prefix) and an ended run ignores late acquires (R7). Whether a run has ended is
 * its egress seal's to say (`LiveEgressJudges.hasEnded`): a run resumed under the same id is sealed again before its
 * first hop, and records its leases again from then on.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { SharedPrincipalAddress } from './broker-session-generations.ts'
import type { IsolatedSelfPrincipalLedger } from './isolated-self-principal.ts'
import { type PersonaSelfPrincipalLedger, SAFE_METHODS } from './persona-self-principal.ts'

export type PersonaLane = 'explore' | 'prove' | 'admin_mutation'

export type PersonaIsolationTier =
  | { readonly kind: 'lane_isolated' }
  | { readonly kind: 'round_isolated' }
  | { readonly kind: 'fixed_pair'; readonly reason: 'unisolatable' | 'single_session' }

export type PersonaLeaseId = string & { readonly __brand: 'PersonaLeaseId' }

export interface PersonaRoundLease {
  readonly id: PersonaLeaseId
  readonly runKey: string
  readonly lane: PersonaLane
  readonly handle: string
  readonly assignmentId: string
  /** The round session label (`req.session`) the lease's isolated login is keyed by. */
  readonly roundKey: string
  readonly origin: string
  /** The broker isolated-session key the lease rides (`null` = it rides the shared persona session). */
  readonly isolatedKey: string | null
  readonly rotatable: boolean
}

export interface PersonaLeaseAcquire {
  readonly runKey: string
  readonly lane: PersonaLane
  readonly handle: string
  readonly assignmentId: string
  readonly roundKey: string
  readonly origin: string
  readonly isolatedKey: string | null
}

export interface PersonaLeaseRegistry {
  tierOf(runKey: string): PersonaIsolationTier
  /** Host fact: the run's persona pair cannot rotate (static credential, or a single-session account). */
  pinFixedPair(
    runKey: string,
    reason: Extract<PersonaIsolationTier, { kind: 'fixed_pair' }>['reason'],
  ): void
  /** Idempotent per (run, lane, persona, round, origin): every hop of one round session shares its lease. */
  acquire(input: PersonaLeaseAcquire): PersonaRoundLease
  /** Round end: release every lease of round session `roundKey` (returns the number released). */
  release(runKey: string, roundKey: string): number
  /** The CURRENT lease (a later fixed-pair pin is visible), `null` when released, disposed or unknown. */
  lease(id: PersonaLeaseId | null): PersonaRoundLease | null
  activeProofHandles(runKey: string, origin: string): ReadonlySet<string>
  /**
   * A session-ending (temporal-revocation) proof round of `runKey` opened, protecting `sharedHandles` (the prove
   * host's attested shared personas); the returned release is idempotent. A disposed run records nothing.
   */
  openSessionEndingRound(runKey: string, sharedHandles: ReadonlySet<string>): () => void
  /** The shared handles every OPEN session-ending round of `runKey` protects (empty = no such round is open). */
  sessionEndingShared(runKey: string): ReadonlySet<string>
  disposeRun(runKey: string): void
}

/** Typed denial reason of a Tier A lane-isolation refusal (`broker_denied`). */
export const LANE_ISOLATION_REASON = 'LANE_ISOLATION'

/** Typed denial reason of a session-ending shared-principal refusal (`broker_denied`). */
const SESSION_ENDING_SHARED_PRINCIPAL_REASON = 'SESSION_ENDING_SHARED_PRINCIPAL'

const LANE_ISOLATED: PersonaIsolationTier = Object.freeze({ kind: 'lane_isolated' })
const ROUND_ISOLATED: PersonaIsolationTier = Object.freeze({ kind: 'round_isolated' })

export function createPersonaLeaseRegistry(
  /** Whether `runKey` was disposed and not resumed since. */
  hasEnded: (runKey: string) => boolean,
): PersonaLeaseRegistry {
  const leases = new Map<PersonaLeaseId, PersonaRoundLease>()
  const pinned = new Map<string, PersonaIsolationTier>()
  /** Runs that ever held an isolated round lease (`round_isolated`). */
  const isolatedRuns = new Set<string>()
  /** `runKey` -> the shared handles of each open session-ending round (one entry per open). */
  const sessionEnding = new Map<string, Set<ReadonlySet<string>>>()
  const tierOf = (runKey: string): PersonaIsolationTier =>
    pinned.get(runKey) ?? (isolatedRuns.has(runKey) ? ROUND_ISOLATED : LANE_ISOLATED)
  const rotatable = (runKey: string, isolatedKey: string | null): boolean => {
    const tier = tierOf(runKey)
    switch (tier.kind) {
      case 'fixed_pair':
        return false
      case 'lane_isolated':
      case 'round_isolated':
        return isolatedKey !== null
      default:
        return assertNever(tier, 'PersonaIsolationTier')
    }
  }
  const ofRun = (runKey: string): PersonaRoundLease[] =>
    [...leases.values()].filter(l => l.runKey === runKey)
  return {
    tierOf,
    pinFixedPair(runKey, reason) {
      if (hasEnded(runKey)) return
      pinned.set(runKey, Object.freeze({ kind: 'fixed_pair', reason }))
      for (const l of ofRun(runKey)) leases.set(l.id, Object.freeze({ ...l, rotatable: false }))
    },
    acquire(input) {
      const { runKey } = input
      const id = [runKey, input.lane, input.handle, input.roundKey, input.origin].join(
        '\0',
      ) as PersonaLeaseId
      const held = leases.get(id)
      if (held) return held
      if (input.isolatedKey !== null && !hasEnded(runKey)) isolatedRuns.add(runKey)
      const lease: PersonaRoundLease = Object.freeze({
        ...input,
        id,
        rotatable: rotatable(runKey, input.isolatedKey),
      })
      // An ended run's late hop still gets its typed lease, but the registry never retains it (R7).
      if (!hasEnded(runKey)) leases.set(id, lease)
      return lease
    },
    release(runKey, roundKey) {
      let released = 0
      for (const l of ofRun(runKey))
        if (l.roundKey === roundKey) released += Number(leases.delete(l.id))
      return released
    },
    lease: id => (id === null ? null : (leases.get(id) ?? null)),
    activeProofHandles(runKey, origin) {
      const out = new Set<string>()
      for (const l of ofRun(runKey))
        if (l.lane === 'prove' && l.origin === origin) out.add(l.handle)
      return out
    },
    openSessionEndingRound(runKey, sharedHandles) {
      if (hasEnded(runKey)) return () => undefined
      const entry = new Set(sharedHandles) as ReadonlySet<string>
      const open = sessionEnding.get(runKey) ?? new Set<ReadonlySet<string>>()
      open.add(entry)
      sessionEnding.set(runKey, open)
      return () => {
        const held = sessionEnding.get(runKey)
        if (held?.delete(entry) && held.size === 0) sessionEnding.delete(runKey)
      }
    },
    sessionEndingShared(runKey) {
      const out = new Set<string>()
      for (const handles of sessionEnding.get(runKey) ?? []) for (const h of handles) out.add(h)
      return out
    },
    disposeRun(runKey) {
      sessionEnding.delete(runKey)
      pinned.delete(runKey)
      isolatedRuns.delete(runKey)
      for (const l of ofRun(runKey)) leases.delete(l.id)
    },
  }
}

/**
 * The persona whose wire-attested own principal id `pathname` names: a shared persona's (shared-session attestation)
 * first, else one a round-isolated login generation attested.
 */
export function principalAddressedBy(
  ledgers: {
    readonly selfPrincipals: Pick<PersonaSelfPrincipalLedger, 'sharedPrincipalAddressedBy'>
    readonly isolatedPrincipals: Pick<IsolatedSelfPrincipalLedger, 'principalAddressedBy'>
  },
  runKey: string,
  pathname: string,
): SharedPrincipalAddress {
  const shared = ledgers.selfPrincipals.sharedPrincipalAddressedBy(runKey, pathname, 'any_persona')
  return shared.kind === 'addressed'
    ? shared
    : ledgers.isolatedPrincipals.principalAddressedBy(runKey, pathname)
}

/**
 * Tier A lane isolation: an `admin_mutation` state-changing hop whose path names an ACTIVE prove lease's attested own
 * principal id on the same origin is refused (`null` = admitted: another lane, a safe method, an unrelated principal,
 * or no active prove lease of that persona). Both reads are lazy: only an admin-lane write pays for them.
 */
export function laneIsolationDenial(
  hop: {
    readonly lane: PersonaLane | null
    readonly method: string
    readonly pathname: string
  },
  /** The persona whose attested own principal id the path names (`PersonaSelfPrincipalLedger`). */
  addressedBy: () => SharedPrincipalAddress,
  /** The handles holding an active prove lease on the hop's origin ({@link PersonaLeaseRegistry.activeProofHandles}). */
  activeProofHandles: () => ReadonlySet<string>,
): string | null {
  // A strict RFC 9110 safe method never mutates the principal (`QUERY` stays fenced).
  if (hop.lane !== 'admin_mutation' || SAFE_METHODS.has(hop.method.toUpperCase())) return null
  const addressed = addressedBy()
  if (addressed.kind !== 'addressed' || !activeProofHandles().has(addressed.handle)) return null
  return (
    `${LANE_ISOLATION_REASON}: ${hop.method.toUpperCase()} ${hop.pathname} (admin_mutation lane) mutates the ` +
    `principal of persona "${addressed.handle}", which an active prove round is measuring on this origin; ` +
    'refused before the wire. Target another principal, or run the setup write after the round settles.'
  )
}

/**
 * Session-ending shared-principal shield: while a session-ending (temporal-revocation) proof round of the run is open,
 * a state-changing hop whose path names ANY protected shared persona's wire-attested own principal id is refused before
 * the wire, whatever lane, persona (or none) and transport carry it, whatever the round read first and whenever it
 * binds its `revocationKind`: an account-scoped revocation there would disable, demote or re-key an account every other
 * round rides. `null` = admitted (no open round, a safe method, or no protected principal named). Lazy: only a
 * state-changing hop during an open round reads the ledger.
 */
export function sessionEndingSharedPrincipalDenial(
  hop: { readonly sessionEndingRound: boolean; readonly method: string; readonly pathname: string },
  /** The protected shared persona whose attested own principal id the path names (`unaddressed` = none). */
  addressedBy: () => SharedPrincipalAddress,
): string | null {
  if (!hop.sessionEndingRound || SAFE_METHODS.has(hop.method.toUpperCase())) return null
  const addressed = addressedBy()
  if (addressed.kind !== 'addressed') return null
  return (
    `${SESSION_ENDING_SHARED_PRINCIPAL_REASON}: ${hop.method.toUpperCase()} ${hop.pathname} addresses shared ` +
    `persona "${addressed.handle}"'s own principal while a session-ending proof round is open ` +
    '(temporal_subject_is_shared_persona); refused before the wire. Revoke a principal provisioned for the round ' +
    'instead (kovo.users.disposableUser, or an account the round itself signs up).'
  )
}
