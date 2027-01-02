/**
 * EP-PROBE-ISO P0-2 (layer `verify`): the ONE immutable per-fact credential custody record of the run fact log.
 *
 * A hop's credential identity is the custody the broker attested on THAT hop's wire, captured once when its fact lands
 * (`credentialCustodySnapshotOf`). It is kept beside the frozen fact (never inside it, never a mutable per-persona
 * latest), so a later persona re-login or jar rotation can never rewrite an earlier exchange's identity: the prove host's
 * `priorRunGrants` read the snapshot recorded at exchange time, and a fact with no recorded snapshot reads as
 * `unrecorded` (its consumer fails closed to an unattested credential, never a host-synthesized one).
 *
 * Keyed on the frozen fact object (a `WeakMap`): disposed with its run fact log, never an unbounded per-run map.
 */
import { responseCredentialAttestationOf } from '../boundary/transport/broker-response-custody.ts'
import { CREDENTIAL_HEADERS } from '../core/http/credential-headers.ts'
import type { JarLineage } from '../core/ports/kernel-host-ports.ts'
import type { CredentialCustodySnapshot } from '../evidence-provenance.ts'
import type { HostExchangeFact } from '../host-fact-log.ts'

const FACT_CREDENTIAL_CUSTODY = new WeakMap<Readonly<HostExchangeFact>, CredentialCustodySnapshot>()

/** The per-fact custody a consumer reads: `recorded` at exchange time, or `unrecorded` (no writer attested one). */
export type FactCredentialCustody =
  | { readonly kind: 'recorded'; readonly snapshot: CredentialCustodySnapshot }
  | { readonly kind: 'unrecorded' }

const ANONYMOUS: CredentialCustodySnapshot = Object.freeze({ kind: 'anonymous' })
const UNRECORDED: FactCredentialCustody = Object.freeze({ kind: 'unrecorded' })

/**
 * The ONE immutable historical snapshot of the credential custody a hop rode (EP-W1 M4c): `attested` carries the
 * broker's wire fingerprint (`responseCredentialAttestationOf`) and a frozen copy of the vault header names it rode,
 * captured when the hop lands; `anonymous` otherwise. A later persona re-authentication rotates the jar, never this
 * snapshot (deep-frozen, never aliasing the broker's provenance arrays).
 */
export function credentialCustodySnapshotOf(res: {
  readonly personaHandle: string | null
  readonly wireCredentialProvenance?:
    | { readonly authenticated: boolean; readonly vaultHeaderNames: readonly string[] }
    | undefined
  readonly credentialFingerprint?: string | undefined
  readonly jarLineage?: unknown
  readonly responseSetCookieHeaderTruncated?: boolean | undefined
}): CredentialCustodySnapshot {
  const { credentialFingerprint: fingerprint, jarLineage } = responseCredentialAttestationOf(res)
  if (fingerprint === undefined) return ANONYMOUS
  return Object.freeze({
    kind: 'attested',
    fingerprint,
    vaultHeaderNames: Object.freeze([...(res.wireCredentialProvenance?.vaultHeaderNames ?? [])]),
    // DJ-RCP S3: the sealed jar lineage rides only beside the broker-attested fingerprint (never a fallback one).
    ...(jarLineage ? { jarLineage } : {}),
  })
}

/**
 * DJ-RCP S3: the session-jar lineage a hop's exchange-time custody snapshot sealed: present only on an `attested`
 * snapshot that recorded one; `undefined` for an anonymous / absent snapshot or a legacy (pre-lineage) record.
 */
export function factJarLineageOf(
  custody: CredentialCustodySnapshot | undefined,
): JarLineage | undefined {
  return custody?.kind === 'attested' ? custody.jarLineage : undefined
}

/**
 * Record `fact`'s custody snapshot, write-once: the first snapshot recorded for a fact is its immutable identity. A
 * re-record of the same fact object (an idempotent fact-log re-record returns the existing fact) keeps the first one
 * and reports `false`, so a caller can never overwrite history.
 */
export function recordFactCredentialCustody(
  fact: Readonly<HostExchangeFact>,
  snapshot: CredentialCustodySnapshot,
): boolean {
  if (FACT_CREDENTIAL_CUSTODY.has(fact)) return false
  FACT_CREDENTIAL_CUSTODY.set(fact, snapshot)
  return true
}

/** The custody snapshot recorded for `fact` when it landed, or `unrecorded`. */
export function factCredentialCustodyOf(fact: Readonly<HostExchangeFact>): FactCredentialCustody {
  const snapshot = FACT_CREDENTIAL_CUSTODY.get(fact)
  return snapshot === undefined ? UNRECORDED : Object.freeze({ kind: 'recorded', snapshot })
}

/**
 * The kernel `credentialFingerprint` a recorded fact carries: its exchange-time attested fingerprint, `null` when it
 * rode no attested credential or no snapshot was recorded (fail closed: never the persona's latest mutable state).
 */
export function factCredentialFingerprintOf(custody: FactCredentialCustody): string | null {
  if (custody.kind === 'unrecorded') return null
  return custody.snapshot.kind === 'attested' ? custody.snapshot.fingerprint : null
}

/**
 * The fact log proves the exchange carried zero credential: no actor / tenant / ambient auth, broker-signed wire
 * provenance present and credential-free, no credential placement, and no credential-bearing request header.
 * Missing wire provenance or a scrubbed request plane is ambiguity, never anonymity.
 */
export function provesCredentialFree(fact: Readonly<HostExchangeFact>): boolean {
  const wire = fact.wireCredentialProvenance
  const placement = fact.credentialPlacement
  const wireFree =
    wire !== undefined &&
    !wire.authenticated &&
    !wire.authMutated &&
    wire.source === 'none' &&
    wire.personaHandle === null &&
    [wire.sources, wire.headerNames, wire.cookieNames, wire.callerAuthHeaderNames].every(
      names => names.length === 0,
    )
  const placementFree =
    placement === undefined ||
    ((placement.personaAuthKind ?? 'none') === 'none' &&
      !placement.capabilityAuthInjected &&
      !placement.authenticatingCookieName &&
      [placement.capabilityTargets, placement.wireAuthHeaders, placement.authSources].every(
        names => (names?.length ?? 0) === 0,
      ))
  return (
    wireFree &&
    placementFree &&
    fact.actor === null &&
    fact.actorTenant === null &&
    fact.ambientAuth === 'unknown' &&
    fact.requestPlaneVaultScrubbed !== true &&
    // systemic-7f3a7c1298: an unrecorded request header plane never proves a credential-free hop.
    fact.requestHeaders !== null &&
    !Object.keys(fact.requestHeaders).some(name => CREDENTIAL_HEADERS.has(name.toLowerCase()))
  )
}
