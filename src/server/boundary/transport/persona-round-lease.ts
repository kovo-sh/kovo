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
 *
 * Every key is run-scoped (`${runKey}\0` prefix) and a disposed run ignores late acquires (R7).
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
  disposeRun(runKey: string): void
}

/** Typed denial reason of a Tier A lane-isolation refusal (`broker_denied`). */
export const LANE_ISOLATION_REASON = 'LANE_ISOLATION'

const LANE_ISOLATED: PersonaIsolationTier = Object.freeze({ kind: 'lane_isolated' })
const ROUND_ISOLATED: PersonaIsolationTier = Object.freeze({ kind: 'round_isolated' })

export function createPersonaLeaseRegistry(): PersonaLeaseRegistry {
  const leases = new Map<PersonaLeaseId, PersonaRoundLease>()
  const pinned = new Map<string, PersonaIsolationTier>()
  /** Runs that ever held an isolated round lease (`round_isolated`). */
  const isolatedRuns = new Set<string>()
  const disposed = new Set<string>()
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
      if (disposed.has(runKey)) return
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
      if (input.isolatedKey !== null && !disposed.has(runKey)) isolatedRuns.add(runKey)
      const lease: PersonaRoundLease = Object.freeze({
        ...input,
        id,
        rotatable: rotatable(runKey, input.isolatedKey),
      })
      // A disposed run's late hop still gets its typed lease, but the registry never retains it (R7).
      if (!disposed.has(runKey)) leases.set(id, lease)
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
    disposeRun(runKey) {
      disposed.add(runKey)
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
  const shared = ledgers.selfPrincipals.sharedPrincipalAddressedBy(runKey, pathname)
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
