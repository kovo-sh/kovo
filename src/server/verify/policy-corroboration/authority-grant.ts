/**
 * A write that changed what a role or a permission allows, on the very state the probe ran on. It names the role and not
 * who holds it (`PUT /roles/3/permissions`), so the wire does not say whom it helped, and the probe may have been served
 * only because of it. Such a write is tied to the probe wherever before the probe it stands, a round's own setup included.
 */
import { isPrivilegePath } from '../../../domain.ts'
import { removesTarget } from '../../core/http/action-method.ts'
import { isSafeMethod } from '../../core/http/method-semantics.ts'
import { isGrantRouteWord } from '../../kernel/support/tenancy-third-party-reach.ts'
import { isOpenGrantSegment } from '../../kernel/support/tenancy-visibility-helpers.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { comparableReadWith, stateUniverseOf } from './fork-universe-scope.ts'
import { sealedFactOf, segmentsNamedBy, sentLeavesOf } from './record-id-handover.ts'
import { accountHandlesOf, identitiesOf } from './shared-account.ts'

/** Where the exchanges of one round stand (`readRoundOf`). */
export interface AuthorityRound {
  /** `f` belongs to the round itself: it is no run-wide sibling. */
  readonly inRound: (f: KisFact) => boolean
  readonly isBefore: (a: KisFact, b: KisFact) => boolean
}

/** The path segments of `f` that address a role, a permission or an access list: the kernel reads them as a grant, never as a share. */
function authoritySegmentsOf(f: KisFact): ReadonlySet<number> {
  const sealed = sealedFactOf(f)
  if (sealed === undefined) return new Set()
  const isAuthority = (seg: string): boolean =>
    isPrivilegePath(`/${seg}`) && isGrantRouteWord(sealed, seg) && !isOpenGrantSegment(seg)
  return new Set(segmentsNamedBy(f).flatMap((seg, i) => (isAuthority(seg) ? [i] : [])))
}

/**
 * The reader of one round: `f`, an effective grant, is somebody else's write to a role or a permission on the probe's own
 * universe, not provably after the probe. Not one that names another attested user (`/users/ann/roles`): it says whom it
 * helped. The name of a role is no user (`/roles/ann`, `{"role":"ann"}`). Nor a run-wide sibling whose universe nobody
 * attests: no record places it on the probe's fork. A `DELETE` takes away.
 */
export function authorityGrantReaderOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  { inRound, isBefore }: AuthorityRound,
): (f: KisFact) => boolean {
  const { actorPersona } = probe
  if (actorPersona === null) return () => false
  const account = accountHandlesOf(snapshot, actorPersona)
  const others = new Set(
    (snapshot.runGrantCustody?.personaIdentities ?? []).flatMap(({ persona }) =>
      account.has(persona) ? [] : [...identitiesOf(snapshot, persona)],
    ),
  )
  const sharesState = (f: KisFact): boolean =>
    comparableReadWith(probe, f) && (stateUniverseOf(f).kind !== 'unattested' || inRound(f))
  const namesOther = (f: KisFact, authority: ReadonlySet<number>): boolean =>
    segmentsNamedBy(f).some((seg, i) => others.has(seg) && !authority.has(i - 1)) ||
    (sentLeavesOf(f) ?? []).some(
      ([keys, value]) =>
        others.has(String(value).trim().toLowerCase()) &&
        !keys.some(key => isPrivilegePath(`/${encodeURIComponent(key)}`)),
    )
  return f => {
    if (isSafeMethod(f.method) || removesTarget(f.method)) return false
    if (f.actorPersona === null || account.has(f.actorPersona)) return false
    if (f.origin !== probe.origin || !sharesState(f) || isBefore(probe, f)) return false
    const authority = authoritySegmentsOf(f)
    return authority.size > 0 && !namesOther(f, authority)
  }
}
