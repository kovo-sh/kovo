/**
 * COUNCIL-ARM-IDENTITY W1-KERNEL: the ONE pure relation between two request arms' sealed host identities
 * (`HostArmIdentity`, stamped by the broker at egress before redaction). The kernel compares exact wire custody (the
 * arm's principal and every source-tagged credential / context atom HMAC inside one run-scoped `HmacDomainId`) instead
 * of re-deriving identity from header strings, so a redacted header, a scrubbed `Cookie` line or a cookie-free Bearer
 * reader never reads as "the same principal".
 *
 * `relateArms(probe, arm)`, in order:
 *  1. Either arm unattested (legacy snapshot, unbound fact log, duplicate carrier, ambiguous source, malformed record)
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
 * `credential_free`), `any_principal` (a cross-principal control or reader whose principal the caller binds elsewhere:
 * {@link anyPrincipalAdmits}).
 */
export type ArmIdentityPairing = 'same_principal' | 'same_or_credential_free' | 'any_principal'

/**
 * A recorded arm identity as the kernel reads it. Absent (`undefined`) = the record never carried the egress identity
 * field (a pre-W1 snapshot: every post-W1 producer writes one, attested or `unattested` with its reason, and a stamped
 * KIS capsule reads a stripped one as `fact_log_unbound`); `null` is never a legacy record (systemic-727fe0d472: it
 * reads `unattested`, like the KIS codec's `malformed_record`).
 */
export type RecordedArmIdentity = Readonly<HostArmIdentity> | null | undefined

/** One arm's recorded identity as an ADT: a pre-W1 legacy record, or a recorded (attested or unattested) identity. */
type ReadArmIdentity =
  | { readonly kind: 'legacy' }
  | { readonly kind: 'recorded'; readonly identity: Readonly<HostArmIdentity> }

function readArmIdentity(x: RecordedArmIdentity): ReadArmIdentity {
  if (x === undefined) return { kind: 'legacy' }
  if (x === null)
    return { kind: 'recorded', identity: { kind: 'unattested', reason: 'malformed_record' } }
  return x.kind === 'unattested' && x.reason === 'legacy_snapshot'
    ? { kind: 'legacy' }
    : { kind: 'recorded', identity: x }
}

/**
 * One arm's recorded credential custody: `legacy` (a pre-W1 record: no identity fact, the caller's header plane alone
 * decides), `credential_free` (an attested credential-free principal with zero wire atoms), or `credentialed` (any other
 * recorded identity: a persona, a caller credential, jar atoms, or an unattested / `null` record, failing closed).
 */
export type ArmCredentialCustody = 'legacy' | 'credential_free' | 'credentialed'

export function armCredentialCustody(x: RecordedArmIdentity): ArmCredentialCustody {
  const r = readArmIdentity(x)
  if (r.kind === 'legacy') return 'legacy'
  const id = r.identity
  return id.kind === 'attested' && !carriesCredential(id.principal) && id.atoms.length === 0
    ? 'credential_free'
    : 'credentialed'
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

/**
 * Whether two arms' recorded host identities admit `pairing`. Two pre-W1 legacy records carry no egress identity fact,
 * so the caller's header-plane binding alone decides; one legacy arm beside a recorded one, a `null` record, or any
 * other unattested reason (duplicate carrier, ambiguous source, malformed record, unbound fact log) never binds; two
 * attested arms bind only on the pairing's relation ({@link relateArms}). Every caller ANDs this with its own wire-plane
 * binding.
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
    case 'any_principal':
      return anyPrincipalAdmits(p, a, relation)
    default:
      return assertNeverPairing(pairing)
  }
}

function assertNeverPairing(p: never): never {
  throw new TypeError(`unhandled ArmIdentityPairing ${JSON.stringify(p)}`)
}
