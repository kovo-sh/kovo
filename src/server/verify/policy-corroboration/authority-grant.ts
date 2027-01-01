/**
 * A write that changed what a role or a permission allows, on the very state the probe ran on. It names the role and not
 * who holds it (`PUT /roles/3/permissions`), so the wire does not say whom it helped, and the probe may have been served
 * only because of it. Such a write is tied to the probe wherever before the probe it stands, a round's own setup included.
 */
import { isPrivilegePath } from '../../../domain.ts'
import { removesTarget } from '../../core/http/action-method.ts'
import { isSafeMethod } from '../../core/http/method-semantics.ts'
import { isGrantRouteWord } from '../../kernel/support/tenancy-third-party-reach.ts'
import {
  isOpenGrantSegment,
  publicishScalar,
} from '../../kernel/support/tenancy-visibility-helpers.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { comparableReadWith, stateUniverseOf } from './fork-universe-scope.ts'
import {
  isGrantKey,
  madeIdsOf,
  sealedFactOf,
  segmentsNamedBy,
  sentLeavesOf,
} from './record-id-handover.ts'
import { leafKeyOf } from './referent-names.ts'
import { accountHandlesOf, identitiesOf } from './shared-account.ts'
import { isSameOperation, operationKeyOf } from './wire-request.ts'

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

const foldedText = (value: unknown): string => String(value).trim().toLowerCase()

/**
 * `f` only made a new, empty role: a `POST` to a collection that answered with the id of what it made. To seat somebody, a
 * request must say both who and what, so one on a collection of no named object that sends a single plain text (the name of
 * the role) seats nobody. Anything more it sends, a grant, an id or a flag among it, may (fail closed).
 */
function madeEmptyRole(f: KisFact, probe: KisFact, authority: ReadonlySet<number>): boolean {
  const written = segmentsNamedBy(f)
  const sent = sentLeavesOf(f)
  if (madeIdsOf(f).length === 0 || sent === null || sent.length > 1) return false
  if (authority.size !== 1 || !authority.has(written.length - 1)) return false
  // `/users/bob/roles` may name whom it helps: only the mount the probe shares, or a privileged area, says nothing of a user.
  const probed = segmentsNamedBy(probe)
  const isMount = (seg: string, i: number): boolean =>
    seg === probed[i] || isPrivilegePath(`/${seg}`)
  if (!written.slice(0, -1).every(isMount)) return false
  if (sent.length === 1 && operationKeyOf(f, null).includes(':id')) return false
  return sent.every(
    ([keys, value]) =>
      typeof value === 'string' &&
      !publicishScalar(value) &&
      leafKeyOf(keys.join('.')).kind === 'plain' &&
      !keys.some(isGrantKey),
  )
}

/**
 * The reader of one round: `f`, an effective grant, is somebody else's write to a role or a permission on the probe's own
 * universe, not provably after the probe. Not one that names another attested user (`/users/ann/roles`): it says whom it
 * helped. The name of a role is no user (`/roles/ann`, `{"role":"ann"}`). Nor a run-wide sibling whose universe nobody
 * attests: no record places it on the probe's fork. A `DELETE` takes away.
 *
 * Nor two writes that explain nothing: a control that replays the probed operation (the legitimate write a probe of a role
 * route is measured against), and the making of an empty role (`madeEmptyRole`) that no other write before the probe names.
 * A control on another operation still counts.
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
        others.has(foldedText(value)) &&
        !keys.some(key => isPrivilegePath(`/${encodeURIComponent(key)}`)),
    )
  const controls = new Set([snapshot.claims.privilegedControl, ...snapshot.claims.controls])
  const replaysProbe = (f: KisFact): boolean => isSameOperation(f, probe, snapshot.opId)
  /** A write that may have run before the probe, neither it nor a replay of it, names the role `f` made. */
  const isMadeRoleUsed = (f: KisFact): boolean => {
    const names = new Set([
      ...madeIdsOf(f),
      ...(sentLeavesOf(f) ?? []).map(([, v]) => foldedText(v)),
    ])
    return snapshot.facts.some(r => {
      if (r === f || isSafeMethod(r.method) || replaysProbe(r) || isBefore(probe, r)) return false
      const sent = sentLeavesOf(r)
      return (
        sent === null ||
        sent.some(([, v]) => names.has(foldedText(v))) ||
        segmentsNamedBy(r).some(seg => names.has(seg))
      )
    })
  }
  return f => {
    if (isSafeMethod(f.method) || removesTarget(f.method)) return false
    if (f.actorPersona === null || account.has(f.actorPersona)) return false
    if (f.origin !== probe.origin || !sharesState(f) || isBefore(probe, f)) return false
    if (controls.has(f.exchangeId) && replaysProbe(f)) return false
    const authority = authoritySegmentsOf(f)
    if (authority.size === 0 || namesOther(f, authority)) return false
    return !madeEmptyRole(f, probe, authority) || isMadeRoleUsed(f)
  }
}
