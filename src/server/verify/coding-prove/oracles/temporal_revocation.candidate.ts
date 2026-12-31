/**
 * `temporal_revocation` universal candidate (kernel v8 family; auto-discovered, `oracle-module-contract.ts`
 * `UniversalRoleSlots`). A bare `kovo-run --prove` round claims:
 *   - `same_surface_reuse`: the script binds the mode's slots with `kovo.control('<slot>', fn)` and marks the revocation or
 *     the last replay with `kovo.probe` in place of its slot, or marks the revocation and lets `observe` read around it. It
 *     settles through the causal kernel (`prove-temporal-revocation-settlement.ts`), which cites the round's
 *     `kovo.coldRestart()` when it made one (`prove-cold-restart.ts`);
 *   - `revoked_credential_reuse`: the marked `setup` / `control` / `probe` are one user's served read, its refusal after a
 *     write, and a served read of another surface, under the family's kernel role fields (`roleSlots`).
 */
import { isUnauthenticatedPersonaId } from '../../../core/auth/unauthenticated-persona.ts'
import { normRedirectPath } from '../../../core/http/canonical-path-redirect.ts'
import { isReplaySafeReadMethod } from '../../../core/http/method-semantics.ts'
import { splitPathTail } from '../../../core/url/host-marker-path.ts'
import type {
  RouteAdmitModes,
  RouteCanSettle,
  UniversalRoleSlots,
} from '../oracle-module-contract.ts'
import type { RecordedProveExchange } from '../prove-rejection-diagnostics.ts'
import {
  sameTarget,
  soleArm,
  type SealedRoundFacts,
  wasDenied,
  wasServed,
} from '../prove-sealed-round-facts.ts'

/** Marked arm -> the family's kernel role field (`oracle-spec-v8-rows.ts` `TEMPORAL_REVOCATION_ROWS`). */
export const roleSlots: UniversalRoleSlots = {
  setup: 'preRevocationBaseline',
  control: 'primaryDeniedCheck',
  probe: 'secondarySuccess',
}

/** The round's revocation and the replay after it: each by its slot, else the marked probe or its later `observe` read. */
function revocationAndReplay(
  f: SealedRoundFacts,
): readonly [RecordedProveExchange, RecordedProveExchange] | null {
  const probe = soleArm(f, 'probe')
  const revocation = soleArm(f, 'revocationEvent') ?? probe
  const replay = soleArm(f, 'postRevokeReplay') ?? soleArm(f, 'afterRead') ?? probe
  return revocation === null || replay === null || revocation === replay
    ? null
    : [revocation, replay]
}

/**
 * A round that says it revokes (a `revocationKind`, or a slot only this family reads), whose replay repeats after the
 * revocation a request the same user sent before it. What the replay was answered is the kernel's to judge, so a patched
 * target is refuted rather than left without a candidate.
 */
function reusesOneSurface(f: SealedRoundFacts): boolean {
  const isNamed =
    f.paramNames.has('revocationKind') ||
    f.boundSlots.has('revocationEvent') ||
    f.boundSlots.has('postRevokeReplay')
  const pair = isNamed ? revocationAndReplay(f) : null
  if (pair === null) return false
  const [revocation, replay] = pair
  return (
    revocation.seq < replay.seq &&
    !isUnauthenticatedPersonaId(replay.actorPersona) &&
    f.exchanges.some(
      e =>
        e.seq < revocation.seq && e.actorPersona === replay.actorPersona && sameTarget(e, replay),
    )
  )
}

/** One origin, method, query and path, whatever the letter case or trailing slash of the path. */
const sameResource = (a: RecordedProveExchange, b: RecordedProveExchange): boolean => {
  const [pathA, tailA] = splitPathTail(a.pathAndQuery)
  const [pathB, tailB] = splitPathTail(b.pathAndQuery)
  return (
    a.origin === b.origin &&
    a.method === b.method &&
    tailA === tailB &&
    normRedirectPath(pathA) === normRedirectPath(pathB)
  )
}

/**
 * One user served a read, then refused that same read after somebody's write, then served on another surface. A refusal of
 * a resource the user was never served in the round shows no revocation, so such a round is another oracle's.
 */
function reusesAnotherSurface(f: SealedRoundFacts): boolean {
  if (f.arms.kind === 'none') return false
  const { setup, control, probe } = f.arms
  if (setup === null || control === null) return false
  return (
    [setup, control].every(e => e.actorPersona === probe.actorPersona) &&
    !isUnauthenticatedPersonaId(probe.actorPersona) &&
    isReplaySafeReadMethod(setup.method) &&
    sameResource(setup, control) &&
    wasServed(setup) &&
    wasDenied(control) &&
    wasServed(probe) &&
    !sameTarget(control, probe) &&
    f.exchanges.some(
      e => e.seq > setup.seq && e.seq < control.seq && !isReplaySafeReadMethod(e.method),
    )
  )
}

export const canSettle: RouteCanSettle = f => reusesOneSurface(f) || reusesAnotherSurface(f)

/** A same-surface settlement may re-send its replay to ablate a credential, and a replay can be a write. */
export const admitModes: RouteAdmitModes = f => [
  ...(reusesOneSurface(f)
    ? [{ mode: 'same_surface_reuse', phase: 'mutates_target' } as const]
    : []),
  ...(reusesAnotherSurface(f)
    ? [{ mode: 'revoked_credential_reuse', phase: 'read_only_prep' } as const]
    : []),
]
