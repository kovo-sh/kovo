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
 *     their (non-empty) vault atom HMAC sets are disjoint, and every non-vault atom matches on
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

/** Two distinct attested personas (rule 6). */
function relatePersonas(probe: AttestedIdentity, arm: AttestedIdentity): ArmRelation {
  const [pp, ap] = [probe.principal, arm.principal]
  if (pp.kind !== 'persona' || ap.kind !== 'persona') return unproven('principal_differs')
  if (pp.tenant === null || ap.tenant === null) return unproven('tenant_unattested')
  if (pp.tenant !== ap.tenant) return unproven('principal_differs')
  const vault = new Set<string>(pp.vaultAtomHmacs)
  if (ap.vaultAtomHmacs.some(h => vault.has(h))) return unproven('principal_differs')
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
 * `same_or_credential_free` (a same-principal or credential-free readback: `same_wire` or `credential_free`).
 */
export type ArmIdentityPairing = 'same_principal' | 'same_or_credential_free'

/** A recorded arm identity as the kernel reads it: absent / `null` is a legacy snapshot (no egress identity). */
export type RecordedArmIdentity = Readonly<HostArmIdentity> | null | undefined

const isLegacySnapshot = (x: RecordedArmIdentity): boolean =>
  x === undefined || x === null || (x.kind === 'unattested' && x.reason === 'legacy_snapshot')

/**
 * Whether two arms' recorded host identities admit `pairing`. Two legacy snapshots carry no egress identity fact, so
 * the caller's header-plane binding alone decides; one legacy arm beside a recorded one, or any other unattested
 * reason (duplicate carrier, ambiguous source, malformed record, unbound fact log), never binds; two attested arms bind
 * only on the pairing's relation ({@link relateArms}). Every caller ANDs this with its own wire-plane binding.
 */
export function armIdentitiesAdmit(
  probe: RecordedArmIdentity,
  arm: RecordedArmIdentity,
  pairing: ArmIdentityPairing,
): boolean {
  const [lp, la] = [isLegacySnapshot(probe), isLegacySnapshot(arm)]
  if (lp || la) return lp && la
  const relation = relateArms(probe!, arm!)
  switch (pairing) {
    case 'same_principal':
      return relation.kind === 'same_wire'
    case 'same_or_credential_free':
      return relation.kind === 'same_wire' || relation.kind === 'credential_free'
    default:
      return assertNeverPairing(pairing)
  }
}

function assertNeverPairing(p: never): never {
  throw new TypeError(`unhandled ArmIdentityPairing ${JSON.stringify(p)}`)
}
