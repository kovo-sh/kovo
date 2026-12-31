/**
 * Whom a write that reads as a grant may have helped, as far as the recorded wire tells. A grant explains why a probe was
 * served only when it helped the probe's own actor, so `grant-candidates.ts` asks this before it ties one to the probe.
 */
import { isNumericSegment } from '../../core/url/id-segment-shape.ts'
import {
  publicishScalar,
  visibilityKeyPolarity,
} from '../../kernel/support/tenancy-visibility-helpers.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { segmentsNamedBy, sentLeavesOf } from './record-id-handover.ts'
import { identitiesOf, sharesAccount } from './shared-account.ts'

export type GrantBeneficiary =
  /** The actor: it names the actor, handed it a value or a session, or came after the actor was refused the probed request. */
  | 'actor'
  /**
   * Whoever may reach the probed object: the write names it beside a visibility argument or a public value, or lands on the
   * probed path or beneath it, where it may have changed the very answer the probe got.
   */
  | 'object_audience'
  /** Another attested user, whose account both the write and the probe address: it says what that user may do. */
  | 'target_principal'
  /** The write names the probed object from elsewhere and opens it to no audience, but no attested user is behind it. */
  | 'target_object'
  /** The wire does not say. */
  | 'unknown'

/** What the caller reads off the round for one write. */
export interface BeneficiaryReading {
  /** `f` names the actor, handed it a value or a session, or may have lifted a refusal of the probed request. */
  readonly helpsActor: (f: KisFact) => boolean
  /** `f` names what the probe names, by more than a scope both ran under. */
  readonly namesTarget: (f: KisFact) => boolean
}

/** The write may open what it names to an audience: a visibility argument, or a public value under any name. */
const mayOpenAudience = (f: KisFact): boolean =>
  sentLeavesOf(f)?.every(
    ([keys, value]) =>
      !publicishScalar(value) && keys.every(key => visibilityKeyPolarity(key, undefined) === null),
  ) !== true

/** The reader of one round. Subtractive: a write is `target_principal` only on attested identities of both users. */
export function beneficiaryReaderOf(
  snapshot: KernelInputSnapshotV1,
  probe: KisFact,
  { helpsActor, namesTarget }: BeneficiaryReading,
): (f: KisFact) => GrantBeneficiary {
  const actor = probe.actorPersona
  const others = (snapshot.runGrantCustody?.personaIdentities ?? [])
    .map(({ persona }) => persona)
    .filter(persona => actor !== null && !sharesAccount(snapshot, actor, persona))
  // With no identity of the actor on record, nobody can tell that a write does not name it.
  const isActorKnown = actor !== null && identitiesOf(snapshot, actor).size > 0
  const probed = segmentsNamedBy(probe)
  const probedArguments = sentLeavesOf(probe)
  /**
   * `f` addresses the account of `persona` by the path the probe addresses it by, and names nothing else the probe names
   * (`/users/ann/roles`, then `/users/ann/password`; never `/users/ann/docs/7/share`, then `/users/ann/docs/7`). A number
   * names no user for certain (`shared-account.ts`). A user's write to its own account may open it to others.
   */
  const addressesAccountOf = (f: KisFact, persona: string): boolean => {
    if (f.actorPersona === null || sharesAccount(snapshot, f.actorPersona, persona)) return false
    const identities = identitiesOf(snapshot, persona)
    const at = probed.findIndex(seg => identities.has(seg) && !isNumericSegment(seg))
    const written = segmentsNamedBy(f)
    const sent = sentLeavesOf(f)
    if (at < 0 || sent === null || probedArguments === null) return false
    if (!probed.slice(0, at + 1).every((seg, i) => seg === written[i])) return false
    const textOf = (value: unknown): string => String(value).trim().toLowerCase()
    const besides = new Set([...probed.slice(at + 1), ...probedArguments.map(([, v]) => textOf(v))])
    const named = [...written.slice(at + 1), ...sent.map(([, v]) => textOf(v))]
    return !named.some(value => besides.has(value) && !identities.has(value))
  }
  const isAtOrBeneathProbe = (f: KisFact): boolean => {
    const written = segmentsNamedBy(f)
    return probed.every((seg, i) => seg === written[i])
  }
  return f => {
    if (helpsActor(f)) return 'actor'
    if (f.origin !== probe.origin || !namesTarget(f)) return 'unknown'
    if (mayOpenAudience(f)) return 'object_audience'
    if (isActorKnown && others.some(persona => addressesAccountOf(f, persona)))
      return 'target_principal'
    return isAtOrBeneathProbe(f) ? 'object_audience' : 'target_object'
  }
}
