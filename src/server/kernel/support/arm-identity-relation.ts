/**
 * COUNCIL-ARM-IDENTITY W1-KERNEL: the ONE pure relation between two request arms' sealed host identities
 * (`HostArmIdentity`, stamped by the broker at egress before redaction). The kernel compares exact wire custody (the
 * arm's principal and every source-tagged credential / context atom HMAC inside one run-scoped `HmacDomainId`) instead
 * of re-deriving identity from header strings, so a redacted header, a scrubbed `Cookie` line or a cookie-free Bearer
 * reader never reads as "the same principal".
 *
 * `relateArms(probe, arm)`, in order:
 *  1. Either arm unattested (pre-W1 marker, unbound fact log, duplicate carrier, ambiguous source, malformed record)
 *     -> `scope_unproven` / `unattested`.
 *  2. Two HMAC domains -> `domain_differs`: atoms of two broker keys never compare (equal or distinct).
 *  3. Identical principal and identical atom multiset on `(carrier, name, valueHmac, source)` -> `same_wire`.
 *  4. The arm is credential-free (an attested principal that carries no credential and zero atoms on the wire) ->
 *     `credential_free`. It still binds every non-credential selector header at the caller: no arm may drop one.
 *  5. Either principal is a caller-supplied credential the host never attested -> `caller_principal_reader`.
 *  6. Two distinct personas -> `other_persona_same_scope` only when both carry the same non-null host-grant tenant,
 *     both vault atom HMAC sets are non-empty (systemic-727fe0d472: an empty set is vacuously disjoint, so it never
 *     proves a second credential; it reads `unattested`) and disjoint, and every non-vault atom matches on
 *     `(carrier, name, valueHmac)` (a jar's `current_org` selector cookie rides it); else `tenant_unattested`,
 *     `principal_differs` or `atoms_differ`.
 *  7. The same principal with other atoms -> `atoms_differ`; any other principal pair -> `principal_differs`.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import type {
  AttestedArmPrincipal,
  AttestedWireAtom,
  HostArmIdentity,
  WireAtomSource,
} from '../../core/ports/arm-identity-port.ts'

/** Why two arms' identities do not prove one scope. */
export type ArmScopeUnprovenReason =
  | 'atoms_differ'
  | 'principal_differs'
  | 'domain_differs'
  | 'tenant_unattested'
  | 'caller_principal_reader'
  | 'unattested'

export type ArmRelation =
  | { readonly kind: 'same_wire' }
  | { readonly kind: 'credential_free' }
  | { readonly kind: 'other_persona_same_scope' }
  | { readonly kind: 'scope_unproven'; readonly why: ArmScopeUnprovenReason }

type AttestedIdentity = Extract<HostArmIdentity, { readonly kind: 'attested' }>

/** Whether the principal puts a credential on the wire: a vault persona or a caller-supplied credential does. */
const carriesCredential = (p: AttestedArmPrincipal): boolean =>
  p.kind === 'persona' || p.kind === 'caller_principal'

function assertNeverSource(source: never): never {
  throw new TypeError(`unhandled WireAtomSource ${JSON.stringify(source)}`)
}

/** The atom's custody source as one comparable token (`observedInRun` is a clock fact, never wire identity). */
function sourceKey(source: WireAtomSource): string {
  switch (source.kind) {
    case 'persona_vault':
      return JSON.stringify([source.kind, source.persona])
    case 'jar_entry':
      return JSON.stringify([source.kind, source.guest])
    case 'caller_supplied':
      return source.kind
    default:
      return assertNeverSource(source)
  }
}

const wireKey = (a: AttestedWireAtom): string => JSON.stringify([a.carrier, a.name, a.valueHmac])
const custodyKey = (a: AttestedWireAtom): string =>
  JSON.stringify([wireKey(a), sourceKey(a.source)])

/** Two string multisets are equal. */
function sameMultiset(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false
  const [sa, sb] = [[...a].sort(), [...b].sort()]
  return sa.every((x, i) => x === sb[i])
}

const principalKey = (p: AttestedArmPrincipal): string =>
  p.kind === 'persona' ? JSON.stringify([p.kind, p.handle, p.tenant]) : p.kind

const unproven = (why: ArmScopeUnprovenReason): ArmRelation => ({ kind: 'scope_unproven', why })

type PersonaPrincipal = Extract<AttestedArmPrincipal, { readonly kind: 'persona' }>

/** The persona carries at least one vault atom (the codec guarantees it; the kernel never relies on that). */
const hasVault = (p: PersonaPrincipal): boolean => p.vaultAtomHmacs.length > 0

/** Two personas' vault credentials are both present and share no atom HMAC (an empty set never reads as disjoint). */
function vaultsDisjoint(a: PersonaPrincipal, b: PersonaPrincipal): boolean {
  if (!hasVault(a) || !hasVault(b)) return false
  const vault = new Set<string>(a.vaultAtomHmacs)
  return !b.vaultAtomHmacs.some(h => vault.has(h))
}

/** Two distinct attested personas (rule 6). */
function relatePersonas(probe: AttestedIdentity, arm: AttestedIdentity): ArmRelation {
  const [pp, ap] = [probe.principal, arm.principal]
  if (pp.kind !== 'persona' || ap.kind !== 'persona') return unproven('principal_differs')
  if (pp.tenant === null || ap.tenant === null) return unproven('tenant_unattested')
  if (pp.tenant !== ap.tenant) return unproven('principal_differs')
  if (!vaultsDisjoint(pp, ap))
    return unproven(hasVault(pp) && hasVault(ap) ? 'principal_differs' : 'unattested')
  const context = (x: AttestedIdentity): string[] =>
    x.atoms.filter(a => a.source.kind !== 'persona_vault').map(wireKey)
  return sameMultiset(context(probe), context(arm))
    ? { kind: 'other_persona_same_scope' }
    : unproven('atoms_differ')
}

/** How `arm`'s sealed identity relates to `probe`'s (module doc, rules 1-7). Total and pure. */
export function relateArms(
  probe: Readonly<HostArmIdentity>,
  arm: Readonly<HostArmIdentity>,
): ArmRelation {
  if (probe.kind !== 'attested' || arm.kind !== 'attested') return unproven('unattested')
  if (probe.domain !== arm.domain) return unproven('domain_differs')
  const [pp, ap] = [probe.principal, arm.principal]
  const samePrincipal = principalKey(pp) === principalKey(ap)
  if (samePrincipal && sameMultiset(probe.atoms.map(custodyKey), arm.atoms.map(custodyKey)))
    return { kind: 'same_wire' }
  if (!carriesCredential(ap) && arm.atoms.length === 0) return { kind: 'credential_free' }
  if (pp.kind === 'caller_principal' || ap.kind === 'caller_principal')
    return unproven('caller_principal_reader')
  if (samePrincipal) return unproven('atoms_differ')
  return pp.kind === 'persona' && ap.kind === 'persona'
    ? relatePersonas(probe, arm)
    : unproven('principal_differs')
}

/**
 * How a pairing reads the host identities: `same_principal` (a repeated or same-principal read: `same_wire` only),
 * `same_or_credential_free` (a same-principal or credential-free readback / denied control: `same_wire` or
 * `credential_free`), `credential_free` (an anonymous control: the arm carries no credential and no atom, never the probe's own session),
 * `credential_free_or_guest` (a peer anonymous control that may ride a CSRF-warmed guest session: `credential_free`, or
 * {@link guestOnlyAnonymous}; every other `credential_free` caller keeps refusing a guest jar),
 * `any_principal` (a cross-principal control or reader whose principal the caller binds elsewhere:
 * {@link anyPrincipalAdmits}), `any_attested` (arms whose principals differ by construction and whose oracle binds
 * each principal through its own host custody: a leaked-credential redemption's controls, a login-stage readback group
 * across a session transition; both arms attested in one HMAC domain, so an unattested, `null`, missing or one-sided
 * legacy identity still never binds).
 */
export type ArmIdentityPairing =
  | 'same_principal'
  | 'same_or_credential_free'
  | 'credential_free'
  | 'credential_free_or_guest'
  | 'any_principal'
  | 'any_attested'

/**
 * A recorded arm identity as the kernel reads it (required on every seam: arm-identity W1 R3 Part B). Only the
 * version-gated `legacy_pre_w1` marker (minted by the KIS decoder for an unstamped, genuinely pre-W1 capsule) reads as
 * a legacy record; `null`, the retired `legacy_snapshot`, and every other unattested reason read `unattested` and never
 * bind (systemic-727fe0d472 / c60-cd586bcd7f).
 */
export type RecordedArmIdentity = Readonly<HostArmIdentity> | null

/** One arm's recorded identity as an ADT: a pre-W1 legacy record, or a recorded (attested or unattested) identity. */
type ReadArmIdentity =
  | { readonly kind: 'legacy' }
  | { readonly kind: 'recorded'; readonly identity: Readonly<HostArmIdentity> }

const MALFORMED: Readonly<HostArmIdentity> = Object.freeze({
  kind: 'unattested',
  reason: 'malformed_record',
})

const PRE_W1_RECORD: Readonly<HostArmIdentity> = Object.freeze({ kind: 'legacy_pre_w1' })

/**
 * The ONE reading of a record format whose identity field is optional and unversioned (a composite-receipt transcript
 * entry, whose schema carries no egress identity; a raw fact / canary / transcript exchange; a corpus fixture that
 * predates W1): an absent field is that format's pre-W1 record, named here as the explicit `legacy_pre_w1` marker; a
 * recorded value (`null` included) passes verbatim. Every live producer stamps an explicit identity (attested, or
 * `unattested` / `null`), so only those identity-less formats ever read legacy. Residual (c60-cd586bcd7f follow-up):
 * retired once the receipt transcript schema and the parity corpus carry a version-gated identity.
 */
export const armIdentityOfRecord = (
  x: Readonly<HostArmIdentity> | null | undefined,
): RecordedArmIdentity => (x === undefined ? PRE_W1_RECORD : x)

/**
 * Fail closed on every reading but the explicit pre-W1 marker: a missing field (a caller bypassing the type at
 * runtime), `null`, or a non-record reads `malformed_record`, never legacy.
 */
function readArmIdentity(x: RecordedArmIdentity): ReadArmIdentity {
  if (typeof x !== 'object' || x === null) return { kind: 'recorded', identity: MALFORMED }
  return x.kind === 'legacy_pre_w1' ? { kind: 'legacy' } : { kind: 'recorded', identity: x }
}

/**
 * `any_principal`: the arms are two host-attested principals the kernel tells apart or equates exactly: `same_wire`,
 * a `credential_free` arm, `other_persona_same_scope`, or two personas with non-empty disjoint vault credentials (another
 * tenant's member). A same principal with other atoms (a swapped `current_org` selector cookie beside one session), a
 * caller-supplied credential, a credential-free principal still riding jar cookies, an empty vault, two HMAC domains or
 * an unattested arm never binds.
 */
function anyPrincipalAdmits(
  probe: AttestedIdentity,
  arm: AttestedIdentity,
  relation: ArmRelation,
): boolean {
  if (relation.kind !== 'scope_unproven') return true
  if (relation.why !== 'principal_differs' && relation.why !== 'tenant_unattested') return false
  const [pp, ap] = [probe.principal, arm.principal]
  if (pp.kind === 'persona' && ap.kind === 'persona')
    return pp.handle !== ap.handle && vaultsDisjoint(pp, ap)
  // The probe side is the credential-free one (the arm-side case is `credential_free` above).
  return !carriesCredential(pp) && probe.atoms.length === 0 && carriesCredential(ap)
}

/** `credential_free`: the arm itself carries no credential (an anonymous probe's own anonymous replay is `same_wire`). */
const credentialFreeArm = (arm: AttestedIdentity, relation: ArmRelation): boolean =>
  relation.kind === 'credential_free' ||
  (relation.kind === 'same_wire' && !carriesCredential(arm.principal) && arm.atoms.length === 0)

/** A cookie the broker's session jar supplied under its DJ-7 S2 `ephemeral_guest` provenance stamp. */
const isGuestJarCookie = (a: AttestedWireAtom): boolean =>
  a.carrier === 'cookie' && a.source.kind === 'jar_entry' && a.source.guest

/**
 * recall-659010daa3: an attested `anonymous` arm (no vault, no caller credential) in the probe's HMAC domain whose
 * every atom is a broker-minted guest jar cookie (a CSRF-warmed guest session), and none of whose values rides the
 * probe's own wire (a guest jar echoing the prober's session value is never anonymous). A persona or non-guest jar
 * cookie, a caller-supplied value, or an unattested arm never reads as one.
 */
function guestOnlyAnonymous(probe: AttestedIdentity, arm: AttestedIdentity): boolean {
  if (probe.domain !== arm.domain || arm.principal.kind !== 'anonymous') return false
  if (arm.atoms.length === 0 || !arm.atoms.every(isGuestJarCookie)) return false
  const probeValues = new Set<string>(probe.atoms.map(a => a.valueHmac))
  return !arm.atoms.some(a => probeValues.has(a.valueHmac))
}

/**
 * Whether two arms' recorded host identities admit `pairing`. Two explicit `legacy_pre_w1` records (a genuinely pre-W1
 * KIS capsule's arms) carry no egress identity fact, so the caller's header-plane binding alone decides; one legacy arm
 * beside a recorded one, a `null` / missing / malformed record, or any unattested reason (duplicate carrier, ambiguous
 * source, unbound fact log, ...) never binds, and two unattested arms never do either; two attested arms bind only on
 * the pairing's relation ({@link relateArms}). Every caller ANDs this with its own wire-plane binding.
 */
export function armIdentitiesAdmit(
  probe: RecordedArmIdentity,
  arm: RecordedArmIdentity,
  pairing: ArmIdentityPairing,
): boolean {
  const [rp, ra] = [readArmIdentity(probe), readArmIdentity(arm)]
  if (rp.kind === 'legacy' || ra.kind === 'legacy')
    return rp.kind === 'legacy' && ra.kind === 'legacy'
  const [p, a] = [rp.identity, ra.identity]
  if (p.kind !== 'attested' || a.kind !== 'attested') return false
  const relation = relateArms(p, a)
  switch (pairing) {
    case 'same_principal':
      return relation.kind === 'same_wire'
    case 'same_or_credential_free':
      return relation.kind === 'same_wire' || relation.kind === 'credential_free'
    case 'credential_free':
      return credentialFreeArm(a, relation)
    case 'credential_free_or_guest':
      return credentialFreeArm(a, relation) || guestOnlyAnonymous(p, a)
    case 'any_principal':
      return anyPrincipalAdmits(p, a, relation)
    case 'any_attested':
      return p.domain === a.domain
    default:
      return assertNeverPairing(pairing)
  }
}

function assertNeverPairing(p: never): never {
  throw new TypeError(`unhandled ArmIdentityPairing ${JSON.stringify(p)}`)
}
