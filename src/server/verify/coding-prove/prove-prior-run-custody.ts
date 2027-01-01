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
 *   `(carrier, name, hmac)` fingerprint from it. The host never writes a digest
 *   of it into `credentialFingerprint`: that slot holds broker wire fingerprints, and a value in another namespace
 *   would read as a distinct principal in every kernel `fp !== other.fp` gate.
 *   - {@link preRunVaultCustodyOf} / {@link proberIdentityAttestationOf}: the per-persona `pre_run_vault` atom custody
 *     and prober identity attestation the causal run-grant isolation kernel reads (`kernel/causal/`).
 * Nothing here filters or drops a fact: the kernel alone decides what an exchange proves.
 */
import {
  type HostWireAuthCustody,
  isUnauthenticatedPersonaId,
  type WireAuthCustodyPlane,
  type WireBindingHmac,
} from '../../core/ports/kernel-host-ports.ts'
import type { MintedBearerProvenance } from './prove-auth-jar-bearer.ts'
import { factHostPersonaOf } from './prove-host-persona-attribution.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import type {
  PreRunVaultCustody,
  ProberIdentityAttestation,
  RunGrantCustodyInput,
} from '../../kernel/causal/run-grant-custody-input.ts'
import {
  proberIdentityPortOf,
  type ProberIdentitiesByPersona,
} from '../fact-log-prober-identity.ts'

/** PGI seam edge E1: prior-run kernel inputs that carried a projected broker wire-auth custody plane. */
export const PRIOR_RUN_WIRE_AUTH_PROJECTED = 'coding_prove.prior_run.wire_auth_custody_projected'
/** PGI seam edge E1: `pre_run_vault` atoms attested across the run's personas (delta = atoms). */
export const PRE_RUN_VAULT_ATOMS_ATTESTED = 'coding_prove.vault.pre_run_atoms_attested'
/** PGI seam edge E2: a settling probe's persona carried an attested identity (else the `_unattested` sibling). */
export const PROBER_IDENTITY_ATTESTED = 'coding_prove.run_grant_isolation.prober_identity_attested'
export const PROBER_IDENTITY_UNATTESTED =
  'coding_prove.run_grant_isolation.prober_identity_unattested'

/** S0-IdentitySeal: personas whose attested identities a settled round's capsule seals (delta = personas). */
export const PERSONA_IDENTITIES_SEALED =
  'coding_prove.run_grant_isolation.persona_identities_sealed'

/** Live counter: guest cookie atoms the settlement filter stripped (a persona hop of the run carried or minted them). */
export const GUEST_ATOMS_STRIPPED_COUNTER = 'coding_prove.wire_auth_custody.guest_atoms_stripped'

/** A fact a principal rode: a non-anonymous actor, or a broker persona binding. */
const isPrincipalHop = (f: Readonly<HostExchangeFact>): boolean =>
  !isUnauthenticatedPersonaId(f.actor) || f.wireAuthCustody?.hostPersonaBinding.kind === 'persona'

/** Every value HMAC a principal hop of the run carried on the wire or was minted by `Set-Cookie`. */
function runPrincipalAtomHmacs(factLog: HostFactLog): ReadonlySet<string> {
  const out = new Set<string>()
  for (const f of factLog.orderedExchanges()) {
    const c = f.wireAuthCustody
    if (!c || !isPrincipalHop(f)) continue
    for (const a of c.wireCredentialAtoms) out.add(a.valueHmac)
    for (const t of c.setCookieTransitions) if (t.kind === 'minted') out.add(t.valueHmac)
  }
  return out
}

/**
 * DJ-7 S2 settlement disjointness filter: the broker stamps a guest cookie when it is minted, before any later persona
 * hop could carry the same value, so settlement strips from `guestAtomHmacs` every HMAC any principal hop of the run
 * carried or was minted (a value promoted to a principal session after minting is never a guest credential).
 */
function settledGuestCustody(
  custody: Readonly<HostWireAuthCustody>,
  factLog: HostFactLog,
  onStripped: ((n: number) => void) | undefined,
): Readonly<HostWireAuthCustody> {
  const guest = custody.guestAtomHmacs ?? []
  if (guest.length === 0) return custody
  const principal = runPrincipalAtomHmacs(factLog)
  const kept = guest.filter(h => !principal.has(h))
  if (kept.length === guest.length) return custody
  onStripped?.(guest.length - kept.length)
  const { guestAtomHmacs: _stripped, ...rest } = custody
  return Object.freeze(kept.length > 0 ? { ...rest, guestAtomHmacs: Object.freeze(kept) } : rest)
}

/**
 * One exchange's broker wire-auth custody plane (`unprojected` names the host reason, which seals unattested). Its guest
 * cookie atoms pass the run's settlement disjointness filter ({@link settledGuestCustody}) against `factLog`.
 */
export function wireAuthCustodyPlane(
  factLog: HostFactLog | undefined,
  fact: Readonly<HostExchangeFact> | undefined,
  onCounter?: (name: string, delta?: number) => void,
): WireAuthCustodyPlane {
  if (factLog === undefined) return { kind: 'unprojected', reason: 'fact_log_unbound' }
  if (fact === undefined) return { kind: 'unprojected', reason: 'exchange_unrecorded' }
  if (!fact.wireAuthCustody) return { kind: 'unprojected', reason: 'broker_unprojected' }
  const custody = settledGuestCustody(fact.wireAuthCustody, factLog, n =>
    onCounter?.(GUEST_ATOMS_STRIPPED_COUNTER, n),
  )
  return { kind: 'projected', custody }
}

/**
 * A prior-run fact's custody plane: guest stamps withheld whole (a prior-run projection is cached per fact, so no later
 * run-wide filter could reach it; withholding keeps every such atom a credential).
 */
function priorRunWireAuthCustodyPlane(
  fact: Readonly<HostExchangeFact> | undefined,
): WireAuthCustodyPlane {
  if (fact === undefined) return { kind: 'unprojected', reason: 'exchange_unrecorded' }
  if (!fact.wireAuthCustody) return { kind: 'unprojected', reason: 'broker_unprojected' }
  const { guestAtomHmacs: _withheld, ...custody } = fact.wireAuthCustody
  return { kind: 'projected', custody: Object.freeze(custody) }
}

/**
 * The broker attests that this hop carried no credential at all: no atom, no persona binding, nothing withheld, and no
 * vault value on any carrier. A hop without custody is unknown, never credential-free.
 */
export const attestedBare = (custody: Readonly<HostWireAuthCustody> | null | undefined): boolean =>
  custody != null &&
  custody.hostPersonaBinding.kind === 'unbound' &&
  custody.wireCredentialAtoms.length === 0 &&
  custody.livenessAblatedAtomHmac === null &&
  custody.vaultSecretAbsent === true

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
    wireAuthCustody: priorRunWireAuthCustodyPlane(fact),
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
 * What a round's capsule seals of the run's custody: the pair a kernel may read, and beside it every persona's attested
 * identities and the mint of every adopted jar token, which no kernel reads (the policy review tells by them whose
 * account a recorded answer shows, and that one actor is another's minted token).
 */
export interface CapsuleCustody {
  readonly runGrantCustody: RunGrantIsolationCustody
  readonly personaIdentities: ProberIdentitiesByPersona
  readonly mintedBearers: MintedBearersByPersona
}

/** The recorded mint of the token each `kovo.jar({ bearer, from })` account rode, by the account's persona. */
export type MintedBearersByPersona = ReadonlyMap<
  string,
  Extract<MintedBearerProvenance, { readonly kind: 'minted_bearer' }>
>

/** {@link MintedBearersByPersona} of every such account that sent a recorded hop of the run. */
function mintedBearersOf(factLog: HostFactLog | undefined): MintedBearersByPersona {
  const out = new Map<string, Extract<MintedBearerProvenance, { readonly kind: 'minted_bearer' }>>()
  for (const fact of factLog?.orderedExchanges() ?? []) {
    const rode = factHostPersonaOf(fact)
    const minted = rode?.incarnation.mintedBearer
    if (rode && minted?.kind === 'minted_bearer') out.set(rode.persona, minted)
  }
  return out
}

/** Every persona's host-attested identities, for the capsule of a settled round (none when the run bound no port). */
export function sealedPersonaIdentitiesOf(
  factLog: HostFactLog | undefined,
  onCounter: ((name: string, delta?: number) => void) | undefined,
): ProberIdentitiesByPersona {
  const port = proberIdentityPortOf(factLog)
  if (port.kind === 'unbound') return new Map()
  const { size } = port.identitiesByPersona
  if (size > 0) onCounter?.(PERSONA_IDENTITIES_SEALED, size)
  return port.identitiesByPersona
}

/** {@link CapsuleCustody} of one settled round, by its probe's persona. */
export const capsuleCustodyOf = (
  factLog: HostFactLog | undefined,
  probePersona: string,
  onCounter: ((name: string, delta?: number) => void) | undefined,
): CapsuleCustody => ({
  runGrantCustody: runGrantIsolationCustodyOf(factLog, probePersona),
  personaIdentities: sealedPersonaIdentitiesOf(factLog, onCounter),
  mintedBearers: mintedBearersOf(factLog),
})

/**
 * Wave 0 seam telemetry (E1 / E2) of the probe-scoped custody the causal run-grant isolation kernel reads beside
 * `priorRunGrants`: bumps `pre_run_atoms_attested` (delta = atoms) and the prober identity edge for one settling probe.
 * Telemetry only, never a verdict input; the same pair rides into the settlement's KIS capsule
 * (`kernel-input-custody-codec.ts`, seam edge E5).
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
