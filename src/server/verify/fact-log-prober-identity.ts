/**
 * PGI M3 (Seam Edge E2, layer `verify`): the per-persona prober identity port of one run fact log.
 *
 * The run's fact log already binds the vault login custody as RUN-WIDE salted digests (`HostFactLog.authCustody()`),
 * which cannot say WHOSE identity a value is. This port keeps the exact identity values the host attested per persona
 * (the operator-configured login identifier and the RFC 7519 `sub` of each vault credential,
 * `deriveVaultProberIdentities`), so a settlement can hand the kernel a `ProberIdentityAttestation` for the probe's own
 * persona and never an unattributed run-wide digest.
 *
 * Bound write-once beside the run's ONE fact log (keyed on the fact-log object, a `WeakMap`: disposed with the log,
 * never an unbounded per-run map). A log the run never bound reads `unbound`, so every consumer fails closed to an
 * unattested identity.
 */
import type { HostFactLog } from '../host-fact-log.ts'

/** Exact identity values per persona handle (frozen, sorted, de-duplicated; never a credential value). */
export type ProberIdentitiesByPersona = ReadonlyMap<string, readonly string[]>

export type ProberIdentityPort =
  | { readonly kind: 'bound'; readonly identitiesByPersona: ProberIdentitiesByPersona }
  | { readonly kind: 'unbound' }

const PORTS = new WeakMap<HostFactLog, ProberIdentityPort>()
const UNBOUND: ProberIdentityPort = Object.freeze({ kind: 'unbound' })

/**
 * Bind the run's per-persona identities to its fact log, write-once: a second bind on the same log keeps the first
 * and reports `false`, so a later caller can never rewrite whose identity a value is.
 */
export function bindProberIdentityPort(
  factLog: HostFactLog,
  identitiesByPersona: ProberIdentitiesByPersona,
): boolean {
  if (PORTS.has(factLog)) return false
  const frozen = new Map<string, readonly string[]>()
  for (const [persona, ids] of identitiesByPersona) {
    const clean = [...new Set(ids.map(v => v.trim()).filter(v => v.length > 0))].sort()
    if (clean.length > 0) frozen.set(persona, Object.freeze(clean))
  }
  PORTS.set(factLog, Object.freeze({ kind: 'bound', identitiesByPersona: frozen }))
  return true
}

/** The identity port bound to `factLog` (`unbound`: no run log, or the run bound no identities). */
export function proberIdentityPortOf(factLog: HostFactLog | undefined): ProberIdentityPort {
  return (factLog && PORTS.get(factLog)) ?? UNBOUND
}
