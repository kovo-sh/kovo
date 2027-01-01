/**
 * A write that changed what a role or a permission allows, on the very state the probe ran on. It names the role and not
 * who holds it (`PUT /roles/3/permissions`), so the wire does not say whom it helped, and the probe may have been served
 * only because of it. Such a write is tied to the probe wherever before the probe it stands, a round's own setup included.
 */
import { isPrivilegePath } from '../../../domain.ts'
import { removesTarget } from '../../core/http/action-method.ts'
import { isSafeMethod } from '../../core/http/method-semantics.ts'
import { isNumericSegment } from '../../core/url/id-segment-shape.ts'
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

/**
 * What a write says of the authority the probe ran under. `undecided`: it is a write to a role that may have helped the
 * probe and may not, and the wire shows neither, so whoever reads it must weigh it and never drop it.
 */
export type AuthorityReading = 'not_an_authority_write' | 'explains_probe' | 'undecided'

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
 * What `f` made, when it is a `POST` to a collection of no named object that answered with the id of what it made.
 * `empty_role`: it sent nothing, so it named nobody. `role_or_seat`: it sent a single plain text, the name of a new role or,
 * where the collection itself says what is given (`/role-members`), the login of whom it seats. `grant`: anything else, a
 * grant, an id or a flag it sent among it (fail closed).
 */
function madeBy(
  f: KisFact,
  probe: KisFact,
  authority: ReadonlySet<number>,
): 'empty_role' | 'role_or_seat' | 'grant' {
  const written = segmentsNamedBy(f)
  const sent = sentLeavesOf(f)
  if (madeIdsOf(f).length === 0 || sent === null || sent.length > 1) return 'grant'
  if (authority.size !== 1 || !authority.has(written.length - 1)) return 'grant'
  // `/users/bob/roles` may name whom it helps: only the mount the probe shares, or a privileged area, says nothing of a user.
  const probed = segmentsNamedBy(probe)
  const isMount = (seg: string, i: number): boolean =>
    seg === probed[i] || isPrivilegePath(`/${seg}`)
  if (!written.slice(0, -1).every(isMount)) return 'grant'
  const [only] = sent
  if (only === undefined) return 'empty_role'
  if (operationKeyOf(f, null).includes(':id')) return 'grant'
  const [keys, value] = only
  const isPlainText =
    typeof value === 'string' &&
    !publicishScalar(value) &&
    leafKeyOf(keys.join('.')).kind === 'plain' &&
    !keys.some(isGrantKey)
  return isPlainText ? 'role_or_seat' : 'grant'
}

/**
 * The reader of one round. `explains_probe`: `f`, an effective grant, is somebody else's write to a role or a permission on
 * the probe's own universe, not provably after the probe. Not one that names another attested user (`/users/ann/roles`): it says whom it
 * helped. The name of a role is no user (`/roles/ann`, `{"role":"ann"}`). Nor a run-wide sibling whose universe nobody
 * attests: no record places it on the probe's fork. A `DELETE` takes away.
 *
 * Nor the making of a role that says nothing of anybody (`empty_role`) and that no other write before the probe names.
 *
 * Two writes are `undecided`, unless an attested login of the actor's account stands in them: a control that replays the
 * probed operation (the legitimate write a probe of a role route is measured against, which may as well have given the
 * prober's role the permission to send it), and a `role_or_seat` no later write names. A control on another operation counts.
 */
export function authorityGrantReaderOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  { inRound, isBefore }: AuthorityRound,
): (f: KisFact) => AuthorityReading {
  const { actorPersona } = probe
  if (actorPersona === null) return () => 'not_an_authority_write'
  const account = accountHandlesOf(snapshot, actorPersona)
  // A number alone is no login for certain (`shared-account.ts`): it may be the id of the role.
  const own = new Set(
    [...account].flatMap(p => [...identitiesOf(snapshot, p)]).filter(v => !isNumericSegment(v)),
  )
  const others = new Set(
    (snapshot.runGrantCustody?.personaIdentities ?? []).flatMap(({ persona }) =>
      account.has(persona) ? [] : [...identitiesOf(snapshot, persona)],
    ),
  )
  const sharesState = (f: KisFact): boolean =>
    comparableReadWith(probe, f) && (stateUniverseOf(f).kind !== 'unattested' || inRound(f))
  const namesAny = (
    users: ReadonlySet<string>,
    f: KisFact,
    authority: ReadonlySet<number>,
  ): boolean =>
    segmentsNamedBy(f).some((seg, i) => users.has(seg) && !authority.has(i - 1)) ||
    (sentLeavesOf(f) ?? []).some(
      ([keys, value]) =>
        users.has(foldedText(value)) &&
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
    if (isSafeMethod(f.method) || removesTarget(f.method)) return 'not_an_authority_write'
    if (f.actorPersona === null || account.has(f.actorPersona)) return 'not_an_authority_write'
    if (f.origin !== probe.origin || !sharesState(f) || isBefore(probe, f))
      return 'not_an_authority_write'
    const authority = authoritySegmentsOf(f)
    if (authority.size === 0) return 'not_an_authority_write'
    if (namesAny(own, f, authority)) return 'explains_probe'
    if (namesAny(others, f, authority)) return 'not_an_authority_write'
    if (controls.has(f.exchangeId) && replaysProbe(f)) return 'undecided'
    const made = madeBy(f, probe, authority)
    if (made === 'grant' || isMadeRoleUsed(f)) return 'explains_probe'
    return made === 'empty_role' ? 'not_an_authority_write' : 'undecided'
  }
}
