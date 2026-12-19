/**
 * PGI Wave 0 prior-run custody plumbing (layer `verify`, leaf module: host-fact types and kernel types only).
 *
 * The run fact log records every worker's exchanges with the broker's wire-auth custody (run-scoped HMAC atoms plus
 * the persona binding of exactly the atoms the persona vault put on the wire, `wire-auth-atoms.ts`). This module
 * projects that custody, unfiltered, onto every kernel input that carries a run fact:
 *   - {@link priorRunCustodyFieldsOf}: a run fact's `wireAuthCustody` plane plus its broker-attested credential header
 *     names (`attestedAuthHeaders`), the same two fields a round fact input carries (`roundFactExchanges`), so a
 *     `priorRunGrants` entry and a causal-ledger prior input seal with the same credential plane as the round.
 *   The immutable historical credential identity is the fact's frozen atom set itself: the kernel derives its
 *   `(carrier, name, hmac)` fingerprint from it (`run-grant-isolation.ts` `custodyOf`). The host never writes a digest
 *   of it into `credentialFingerprint`: that slot holds broker wire fingerprints, and a value in another namespace
 *   would read as a distinct principal in every kernel `fp !== other.fp` gate.
 *   - {@link preRunVaultCustodyOf} / {@link proberIdentityAttestationOf}: the per-persona `pre_run_vault` atom custody
 *     and prober identity attestation the causal run-grant isolation kernel reads (`kernel/causal/`).
 * Nothing here filters or drops a fact: the kernel alone decides what an exchange proves.
 */
import type { WireAuthCustodyPlane, WireBindingHmac } from '../../core/ports/kernel-host-ports.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import type { ProberIdentityAttestation } from '../../kernel/causal/authority-edge.ts'
import type { PreRunVaultCustody } from '../../kernel/causal/handle-flow.ts'
import type { RunGrantCustodyInput } from '../../kernel/causal/run-grant-custody-input.ts'
import { proberIdentityPortOf } from '../fact-log-prober-identity.ts'

/** PGI seam edge E1: prior-run kernel inputs that carried a projected broker wire-auth custody plane. */
export const PRIOR_RUN_WIRE_AUTH_PROJECTED = 'coding_prove.prior_run.wire_auth_custody_projected'
/** PGI seam edge E1: `pre_run_vault` atoms attested across the run's personas (delta = atoms). */
export const PRE_RUN_VAULT_ATOMS_ATTESTED = 'coding_prove.vault.pre_run_atoms_attested'
/** PGI seam edge E2: a settling probe's persona carried an attested identity (else the `_unattested` sibling). */
export const PROBER_IDENTITY_ATTESTED = 'coding_prove.run_grant_isolation.prober_identity_attested'
export const PROBER_IDENTITY_UNATTESTED =
  'coding_prove.run_grant_isolation.prober_identity_unattested'

/** One exchange's broker wire-auth custody plane (`unprojected` names the host reason, which seals unattested). */
export function wireAuthCustodyPlane(
  bound: boolean,
  fact: Readonly<HostExchangeFact> | undefined,
): WireAuthCustodyPlane {
  if (!bound) return { kind: 'unprojected', reason: 'fact_log_unbound' }
  if (fact === undefined) return { kind: 'unprojected', reason: 'exchange_unrecorded' }
  return fact.wireAuthCustody
    ? { kind: 'projected', custody: fact.wireAuthCustody }
    : { kind: 'unprojected', reason: 'broker_unprojected' }
}

/** A hop's broker-attested credential header names (`wireCredentialProvenance`), `null` when unrecorded. */
export function attestedAuthHeadersOf(
  fact: Readonly<HostExchangeFact> | undefined,
): readonly string[] | null {
  const prov = fact?.wireCredentialProvenance
  return prov ? [...prov.callerAuthHeaderNames, ...prov.vaultHeaderNames] : null
}

/** The credential-plane fields one run fact contributes to a prior-run kernel input (bound run log only). */
export interface PriorRunCustodyFields {
  readonly wireAuthCustody: WireAuthCustodyPlane
  readonly attestedAuthHeaders?: readonly string[]
}

/** {@link PriorRunCustodyFields} of a run fact (an id the log never recorded reads `exchange_unrecorded`). */
export function priorRunCustodyFieldsOf(
  fact: Readonly<HostExchangeFact> | undefined,
): PriorRunCustodyFields {
  const attested = attestedAuthHeadersOf(fact)
  return {
    wireAuthCustody: wireAuthCustodyPlane(true, fact),
    ...(attested !== null ? { attestedAuthHeaders: attested } : {}),
  }
}

/**
 * PGI M2 (E1): every persona's `pre_run_vault` atoms over the whole run fact log, read off each fact's broker persona
 * binding (exactly the atoms the broker stamped as that persona's own vault values). Unfiltered by worker, round or
 * origin. `unattested` when no run log is bound or no fact carries a persona vault binding.
 */
export function preRunVaultCustodyOf(factLog: HostFactLog | undefined): PreRunVaultCustody {
  if (!factLog) return Object.freeze({ kind: 'unattested', reason: 'fact_log_unbound' })
  const byPersona = new Map<string, Set<WireBindingHmac>>()
  for (const fact of factLog.orderedExchanges()) {
    const binding = fact.wireAuthCustody?.hostPersonaBinding
    if (binding?.kind !== 'persona') continue
    const atoms = byPersona.get(binding.personaHandle) ?? new Set<WireBindingHmac>()
    for (const hmac of binding.atomHmacs) atoms.add(hmac)
    byPersona.set(binding.personaHandle, atoms)
  }
  if (byPersona.size === 0)
    return Object.freeze({ kind: 'unattested', reason: 'no_persona_vault_binding_recorded' })
  const atomsByPersona = new Map<string, readonly WireBindingHmac[]>()
  for (const [persona, atoms] of byPersona)
    atomsByPersona.set(persona, Object.freeze([...atoms].sort()))
  return Object.freeze({ kind: 'attested', atomsByPersona })
}

/**
 * PGI M3 (E2): the per-persona identity attestation of `persona` from the run fact log's identity port. An unbound
 * port, or a persona the host attested no identity for, is `unattested` (the kernel fails closed).
 */
export function proberIdentityAttestationOf(
  factLog: HostFactLog | undefined,
  persona: string,
): ProberIdentityAttestation {
  const port = proberIdentityPortOf(factLog)
  const ids = port.kind === 'bound' ? (port.identitiesByPersona.get(persona) ?? []) : []
  if (ids.length === 0) return Object.freeze({ kind: 'unattested', persona })
  return Object.freeze({ kind: 'attested', persona, identities: new Set(ids) })
}

/** The probe-scoped custody pair the causal run-grant isolation kernel reads beside `priorRunGrants`. */
export type RunGrantIsolationCustody = RunGrantCustodyInput

/** {@link RunGrantIsolationCustody} of one settling probe (the run's vault custody + the probe persona's identity). */
export function runGrantIsolationCustodyOf(
  factLog: HostFactLog | undefined,
  probePersona: string,
): RunGrantIsolationCustody {
  return Object.freeze({
    vault: preRunVaultCustodyOf(factLog),
    identity: proberIdentityAttestationOf(factLog, probePersona),
  })
}

/**
 * Wave 0 seam telemetry (E1 / E2) of the probe-scoped custody the causal run-grant isolation kernel reads beside
 * `priorRunGrants`: bumps `pre_run_atoms_attested` (delta = atoms) and the prober identity edge for one settling probe.
 * Telemetry only, never a verdict input (the Wave 2 cutover hands both values to `evaluateRunGrantIsolation`); the
 * same pair rides into the settlement's KIS capsule (`kernel-input-custody-codec.ts`, seam edge E5).
 */
export function noteRunGrantIsolationCustody(
  custody: RunGrantIsolationCustody,
  onCounter: (name: string, delta?: number) => void,
): void {
  const { vault, identity } = custody
  if (vault.kind === 'attested') {
    const atoms = [...vault.atomsByPersona.values()].reduce((n, a) => n + a.length, 0)
    onCounter(PRE_RUN_VAULT_ATOMS_ATTESTED, atoms)
  }
  onCounter(identity.kind === 'attested' ? PROBER_IDENTITY_ATTESTED : PROBER_IDENTITY_UNATTESTED)
}
