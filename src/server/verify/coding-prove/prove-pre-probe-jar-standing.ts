/**
 * What a signed-out cookie jar held before the probe signed it in (`layer: verify`, pure over broker-sealed wire custody).
 * A session cookie handed out before sign-in (a pending second factor, a CSRF session) is no account: the target itself
 * says so when it refuses a read that carried it. A jar that sent a persona's vault secret on any hop is no such jar: it
 * signed in with that persona's own credential, so whatever it reads next is an ordinary login. Shared by the login-stage
 * step-up settlement, the `missing_authentication` candidate and the Tier 2 minted-credential reach.
 */
import type { HostWireAuthCustody, WireCredentialAtom } from '../../core/ports/kernel-host-ports.ts'

/** One recorded exchange of the jar; `custody: null`: the broker sealed no wire custody for it. */
export interface JarHopCustody {
  readonly exchangeId: string
  readonly custody: HostWireAuthCustody | null
}

export type PreProbeJarStanding =
  | { readonly kind: 'credential_free' }
  | {
      readonly kind: 'unprivileged_pre_auth_jar'
      /** The reads the target refused under the very cookies the jar held, before the probe. */
      readonly preProbeDeniedReadIds: ReadonlySet<string>
      /** No hop of the jar carried a persona's vault secret; a jar that did, or was never scanned, has no standing. */
      readonly targetVaultSecretAbsent: true
    }

const isVaultFree = ({ custody }: JarHopCustody): boolean =>
  custody !== null &&
  custody.hostPersonaBinding.kind === 'unbound' &&
  custody.vaultSecretAbsent === true

/**
 * Every credential value `hop` stood for: what it sent, and the value its own answer gave a cookie it sent (a session that
 * rolls on every response).
 */
export function jarValuesOf({ custody }: JarHopCustody): ReadonlySet<string> {
  if (custody === null) return new Set()
  const { wireCredentialAtoms: sent, setCookieTransitions } = custody
  const names = new Set(sent.flatMap(a => (a.carrier === 'cookie' ? [a.name] : [])))
  const rolled = setCookieTransitions.flatMap(t =>
    t.kind === 'minted' && names.has(t.name) ? [t.valueHmac] : [],
  )
  return new Set<string>([...sent.map(a => a.valueHmac), ...rolled])
}

/**
 * The standing of a jar that `held` these credentials before the probe. `hops` is every recorded hop of the jar, and
 * `deniedReads` those before the probe that the target refused. `null`: a hop carried a vault secret or was not scanned
 * for one, or no refused read shows that the held credentials open nothing.
 */
export function preProbeJarStandingOf(
  held: readonly WireCredentialAtom[],
  hops: readonly JarHopCustody[],
  deniedReads: readonly JarHopCustody[],
): PreProbeJarStanding | null {
  if (hops.length === 0 || !hops.every(isVaultFree)) return null
  if (held.length === 0) return { kind: 'credential_free' }
  const refused = deniedReads.filter(read => {
    const stoodFor = jarValuesOf(read)
    return held.every(a => a.carrier === 'cookie' && stoodFor.has(a.valueHmac))
  })
  if (refused.length === 0) return null
  return {
    kind: 'unprivileged_pre_auth_jar',
    preProbeDeniedReadIds: new Set(refused.map(r => r.exchangeId)),
    targetVaultSecretAbsent: true,
  }
}
