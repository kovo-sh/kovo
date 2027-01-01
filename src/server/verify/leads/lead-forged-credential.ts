/**
 * An anonymous-persona probe that carried a credential of its own making (a forged or tampered token), for the Tier 2 wire
 * selector (`lead-admission.ts`). It is no anonymous serve: the caller without that credential was refused the very object,
 * so the claim is that the target accepted it. Pure over the sealed facts; an unrecorded custody plane is no crossing.
 */
import { comparableReadWith } from '../policy-corroboration/fork-universe-scope.ts'
import { isAnonymousKisFact, namesProbedObject } from '../policy-corroboration/wire-facts.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'

/** The credentials the script itself put on `f`; none when a vault secret or a signed-in jar's cookie rode with them. */
function callerCredentialsOf({
  armIdentity: arm,
  wireAuthCustody: wire,
}: KisFact): readonly string[] {
  if (arm?.kind !== 'attested' || arm.principal.kind !== 'caller_principal') return []
  if (wire?.kind !== 'projected' || wire.custody.vaultSecretAbsent !== true) return []
  if (arm.atoms.some(a => a.source.kind === 'jar_entry' && !a.source.guest)) return []
  return arm.atoms.flatMap(a => (a.source.kind === 'caller_supplied' ? [a.valueHmac] : []))
}

/** A signed-in request of the capsule sent `value`, or an answer set it as a cookie: the target issued it to somebody. */
const isKnownCredential = (s: KernelInputSnapshotV1, value: string): boolean =>
  s.facts.some(f => {
    const { wireAuthCustody: wire } = f
    if (wire?.kind !== 'projected') return false
    const { wireCredentialAtoms: sent, setCookieTransitions: set } = wire.custody
    return (
      set.some(t => t.kind === 'minted' && t.valueHmac === value) ||
      (!isAnonymousKisFact(s, f) && sent.some(a => a.valueHmac === value))
    )
  })

/**
 * Whether the anonymous `probe` carried only credentials no recorded account holds, and one of `refusals` (anonymous
 * requests on its operation) was turned away on the same object and state.
 */
export function isForgedCredentialCrossing(
  s: KernelInputSnapshotV1,
  probe: KisFact,
  refusals: readonly KisFact[],
): boolean {
  const presented = callerCredentialsOf(probe)
  return (
    presented.length > 0 &&
    !presented.some(value => isKnownCredential(s, value)) &&
    refusals.some(f => comparableReadWith(probe, f) && namesProbedObject(s, f, probe))
  )
}
