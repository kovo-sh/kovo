/**
 * COUNCIL-ARM-IDENTITY W0-PORTS: ONE host-attested identity per request arm, stamped by the broker at egress
 * BEFORE redaction. It carries the attested principal, the run-scoped HMAC domain the atom HMACs were minted under,
 * and every credential/context atom on the wire tagged with its host custody source (3-way provenance:
 * `persona_vault` | `jar_entry` | `caller_supplied`). The kernel relates two arms over these sealed facts instead of
 * re-deriving identity from header strings.
 *
 * Leaf port: type-only import of `WireBindingHmac`; kernel modules import this file with `import type` only, so the
 * fail-closed decoder below stays host-side (fact log / KIS hydration) and never joins the kernel call graph.
 */
import type { WireBindingHmac } from './kernel-host-ports.ts'

/**
 * Commitment to the run-scoped broker HMAC key the arm's atoms were minted under (64 lowercase hex). Two arms'
 * `valueHmac`s compare only inside one domain: atoms of two broker instances never read as "distinct principal".
 */
export type HmacDomainId = string & { readonly __brand: 'HmacDomainId' }
export type PersonaHandle = string & { readonly __brand: 'PersonaHandle' }
/** A tenant the host grant attested for the persona; never a script- or step-declared tenant. */
export type TenantRef = string & { readonly __brand: 'TenantRef' }
export type NonEmptyReadonlyArray<T> = readonly [T, ...T[]]

/** Who put one atom on the wire (3-way host provenance; census found 0 stored one-shot receipts, so no capability arm). */
export type WireAtomSource =
  | { readonly kind: 'persona_vault'; readonly persona: PersonaHandle }
  /** A session-jar cookie; the jar id stays diagnostic on `JarLineage`, never part of context equality. */
  | { readonly kind: 'jar_entry'; readonly guest: boolean }
  | { readonly kind: 'caller_supplied'; readonly observedInRun: boolean }

export type AttestedWireAtomCarrier = 'header' | 'cookie' | 'query' | 'body'

export interface AttestedWireAtom {
  /** `query` / `body` atoms carry host-custody provenance only (`persona_vault` / `jar_entry`). */
  readonly carrier: AttestedWireAtomCarrier
  /** Lowercased header name, verbatim cookie / query name, or RFC 6901 JSON pointer. */
  readonly name: string
  readonly valueHmac: WireBindingHmac
  readonly source: WireAtomSource
}

/**
 * True when `lower` (a trimmed lowercase wire name) is an RFC 9110 §12.5 proactive negotiation request field the
 * target selects a representation by (`Accept`, `Accept-Language`): the same grammar the kernel's negotiation binding
 * reads. `Accept-Encoding` is transport content coding (a per-protocol transport default), never representation choice.
 */
export const isProactiveNegotiationName = (lower: string): boolean =>
  lower === 'accept' || lower === 'accept-language'

/**
 * One proactive negotiation line the hop sent on the wire AFTER the header-profile gap fill (the arm's negotiation
 * plane): a lowercased {@link isProactiveNegotiationName} name and the run-scoped HMAC of its trimmed value.
 */
export interface ArmNegotiationLine {
  readonly name: string
  readonly valueHmac: WireBindingHmac
}

export type AttestedArmPrincipal =
  | {
      readonly kind: 'persona'
      readonly handle: PersonaHandle
      readonly tenant: TenantRef | null
      /** Non-empty by construction: exactly the arm's `persona_vault` atom HMACs (blocks vacuous disjointness). */
      readonly vaultAtomHmacs: NonEmptyReadonlyArray<WireBindingHmac>
    }
  | { readonly kind: 'anonymous' }
  | { readonly kind: 'caller_principal' }

export type ArmIdentityUnattestedReason =
  | 'fact_log_unbound'
  | 'broker_unprojected'
  /** Two atoms share one `(carrier, name)`: which value the target read is ambiguous. */
  | 'duplicate_carrier'
  /** An atom's source contradicts the principal (a foreign or principal-less vault atom, an unknown source). */
  | 'ambiguous_source'
  /** A recorded identity that fails the codec (bad domain / HMAC / carrier, empty vault, vault-set mismatch). */
  | 'malformed_record'
  /** A followed redirect sent hops whose own identities differ: no one identity holds for the exchange's bytes. */
  | 'redirect_hops_differ'

export type HostArmIdentity =
  | {
      readonly kind: 'attested'
      readonly domain: HmacDomainId
      readonly principal: AttestedArmPrincipal
      readonly atoms: readonly AttestedWireAtom[]
      /** The arm's post-profile proactive negotiation plane, in wire order (one line per name; empty: none sent). */
      readonly negotiation: readonly ArmNegotiationLine[]
    }
  | { readonly kind: 'unattested'; readonly reason: ArmIdentityUnattestedReason }
  /**
   * A genuinely pre-W1 record (an unstamped KIS capsule: no `armIdentitySchemaVersion`): it never carried the egress
   * identity field. Version-gated: minted only by {@link absentArmIdentityOf} on an unstamped decode, never decoded
   * from a recorded value (a recorded `legacy_pre_w1` is `malformed_record`), never stamped on a live / post-W1 fact.
   */
  | { readonly kind: 'legacy_pre_w1' }

/** Recorded unattested reasons the codec decodes (a retired `legacy_snapshot` spelling is never one). */
const UNATTESTED_REASONS: ReadonlySet<string> = new Set<ArmIdentityUnattestedReason>([
  'fact_log_unbound',
  'broker_unprojected',
  'duplicate_carrier',
  'ambiguous_source',
  'malformed_record',
  'redirect_hops_differ',
])
const CARRIERS: ReadonlySet<string> = new Set<AttestedWireAtomCarrier>([
  'header',
  'cookie',
  'query',
  'body',
])

function assertNever(value: never): never {
  throw new Error(`unhandled WireAtomSource variant: ${JSON.stringify(value)}`)
}

/** Whether the host (vault or jar) custodied the atom's value; a caller-supplied value is never host custody. */
function isHostCustodySource(source: WireAtomSource): boolean {
  switch (source.kind) {
    case 'persona_vault':
    case 'jar_entry':
      return true
    case 'caller_supplied':
      return false
    default:
      return assertNever(source)
  }
}

type Decoded<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly reason: ArmIdentityUnattestedReason }

const fail = (
  reason: ArmIdentityUnattestedReason,
): { readonly ok: false; readonly reason: ArmIdentityUnattestedReason } => ({
  ok: false,
  reason,
})

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v)
}

function isHmacHex(v: unknown): v is string {
  // @syntactic-regex: wire-grammar RFC 4648 base16 of an RFC 2104 HMAC-SHA256 digest — the `WireBindingHmac` encoding
  return typeof v === 'string' && /^[0-9a-f]{64}$/.test(v)
}

function isNonEmptyString(v: unknown): v is string {
  return typeof v === 'string' && v.trim() !== ''
}

function decodeSource(raw: unknown): Decoded<WireAtomSource> {
  if (!isRecord(raw)) return fail('malformed_record')
  if (raw.kind === 'persona_vault') {
    if (!isNonEmptyString(raw.persona)) return fail('malformed_record')
    return {
      ok: true,
      value: Object.freeze({ kind: 'persona_vault', persona: raw.persona as PersonaHandle }),
    }
  }
  if (raw.kind === 'jar_entry') {
    if (typeof raw.guest !== 'boolean') return fail('malformed_record')
    return { ok: true, value: Object.freeze({ kind: 'jar_entry', guest: raw.guest }) }
  }
  if (raw.kind === 'caller_supplied') {
    if (typeof raw.observedInRun !== 'boolean') return fail('malformed_record')
    return {
      ok: true,
      value: Object.freeze({ kind: 'caller_supplied', observedInRun: raw.observedInRun }),
    }
  }
  return fail('ambiguous_source')
}

function decodeAtom(raw: unknown): Decoded<AttestedWireAtom> {
  if (!isRecord(raw) || typeof raw.carrier !== 'string' || !CARRIERS.has(raw.carrier))
    return fail('malformed_record')
  const carrier = raw.carrier as AttestedWireAtomCarrier
  if (!isNonEmptyString(raw.name) || !isHmacHex(raw.valueHmac)) return fail('malformed_record')
  if (carrier === 'header' && raw.name !== raw.name.toLowerCase()) return fail('malformed_record')
  const source = decodeSource(raw.source)
  if (!source.ok) return source
  // A jar holds cookies only; query / body atoms exist for host-custodied values only.
  if (source.value.kind === 'jar_entry' && carrier !== 'cookie') return fail('malformed_record')
  if ((carrier === 'query' || carrier === 'body') && !isHostCustodySource(source.value))
    return fail('malformed_record')
  const atom: AttestedWireAtom = {
    carrier,
    name: raw.name,
    valueHmac: raw.valueHmac as WireBindingHmac,
    source: source.value,
  }
  return { ok: true, value: Object.freeze(atom) }
}

/** The recorded negotiation plane: required, every line a lowercased negotiation name + HMAC, one line per name. */
function decodeNegotiation(raw: unknown): Decoded<readonly ArmNegotiationLine[]> {
  if (!Array.isArray(raw)) return fail('malformed_record')
  const lines: ArmNegotiationLine[] = []
  const names = new Set<string>()
  for (const line of raw) {
    if (!isRecord(line) || typeof line.name !== 'string' || !isHmacHex(line.valueHmac))
      return fail('malformed_record')
    if (!isProactiveNegotiationName(line.name)) return fail('malformed_record')
    if (names.has(line.name)) return fail('duplicate_carrier')
    names.add(line.name)
    lines.push(Object.freeze({ name: line.name, valueHmac: line.valueHmac as WireBindingHmac }))
  }
  return { ok: true, value: Object.freeze(lines) }
}

function decodePrincipal(
  raw: unknown,
  atoms: readonly AttestedWireAtom[],
): Decoded<AttestedArmPrincipal> {
  if (!isRecord(raw)) return fail('malformed_record')
  const vaultAtoms = atoms.filter(a => a.source.kind === 'persona_vault')
  if (raw.kind === 'anonymous' || raw.kind === 'caller_principal') {
    if (vaultAtoms.length > 0) return fail('ambiguous_source')
    return { ok: true, value: Object.freeze({ kind: raw.kind }) }
  }
  if (raw.kind !== 'persona' || !isNonEmptyString(raw.handle)) return fail('malformed_record')
  const tenant = raw.tenant
  if (tenant !== null && !isNonEmptyString(tenant)) return fail('malformed_record')
  const hmacs = raw.vaultAtomHmacs
  if (!Array.isArray(hmacs) || !hmacs.every(isHmacHex)) return fail('malformed_record')
  const [first, ...rest] = hmacs as WireBindingHmac[]
  if (first === undefined) return fail('malformed_record')
  if (vaultAtoms.some(a => a.source.kind === 'persona_vault' && a.source.persona !== raw.handle)) {
    return fail('ambiguous_source')
  }
  // `vaultAtomHmacs` is exactly the multiset of this arm's vault atom HMACs (no phantom or omitted vault atom).
  const sortedVault = vaultAtoms.map(a => a.valueHmac).sort()
  const sortedClaim = [first, ...rest].sort()
  if (
    sortedVault.length !== sortedClaim.length ||
    sortedVault.some((h, i) => h !== sortedClaim[i])
  ) {
    return fail('malformed_record')
  }
  const vaultAtomHmacs: NonEmptyReadonlyArray<WireBindingHmac> = Object.freeze([
    first,
    ...rest,
  ] as const)
  return {
    ok: true,
    value: Object.freeze({
      kind: 'persona',
      handle: raw.handle as PersonaHandle,
      tenant: tenant === null ? null : (tenant as TenantRef),
      vaultAtomHmacs,
    }),
  }
}

const PRE_W1: Readonly<HostArmIdentity> = Object.freeze({ kind: 'legacy_pre_w1' })

/**
 * Whether `raw` IS the one minted `legacy_pre_w1` marker ({@link absentArmIdentityOf}, `pre_w1`), by reference: an arm
 * already read under its capsule's schema keeps that reading when it re-enters a hydration step. A persisted / parsed
 * `{kind:'legacy_pre_w1'}` is never this reference (`JSON.parse` cannot produce it), so the codec still reads a recorded
 * one `malformed_record`.
 */
export const isMintedPreW1ArmIdentity = (raw: unknown): raw is Readonly<HostArmIdentity> =>
  raw === PRE_W1

/**
 * Which arm-identity schema a recorded arm was written under: `pre_w1` (an unstamped KIS capsule, written before any
 * producer recorded egress identity) or `post_w1` (`armIdentitySchemaVersion >= 1`, a live fact, a fact log entry).
 */
export type ArmIdentitySchema = { readonly kind: 'pre_w1' } | { readonly kind: 'post_w1' }

/**
 * The reading of an arm that recorded NO identity, gated on its schema: the ONE mint of the `legacy_pre_w1` marker
 * (`pre_w1` only). A `post_w1` record never reads legacy: an absent identity there was stripped or never bound
 * (`fact_log_unbound`).
 */
export function absentArmIdentityOf(schema: ArmIdentitySchema): Readonly<HostArmIdentity> {
  switch (schema.kind) {
    case 'pre_w1':
      return PRE_W1
    case 'post_w1':
      return Object.freeze({ kind: 'unattested', reason: 'fact_log_unbound' })
    default:
      return assertNeverSchema(schema)
  }
}

function assertNeverSchema(value: never): never {
  throw new Error(`unhandled ArmIdentitySchema: ${JSON.stringify(value)}`)
}

/**
 * Fail-closed codec + deep freeze for one recorded arm identity (host fact log and KIS hydration). Absent reads
 * `unattested` (`fact_log_unbound`) and `null` reads `malformed_record`: the codec never mints a legacy reading (only
 * {@link absentArmIdentityOf} does, version-gated); a recorded `legacy_pre_w1` / retired `legacy_snapshot`, and any
 * malformed, ambiguous or duplicate-carrier record decode to `unattested`, never a partial attestation.
 */
export function freezeHostArmIdentity(raw: unknown): Readonly<HostArmIdentity> {
  const unattested = (reason: ArmIdentityUnattestedReason): HostArmIdentity =>
    Object.freeze({ kind: 'unattested', reason })
  if (raw === undefined) return unattested('fact_log_unbound')
  if (raw === null || !isRecord(raw)) return unattested('malformed_record')
  if (raw.kind === 'unattested') {
    return typeof raw.reason === 'string' && UNATTESTED_REASONS.has(raw.reason)
      ? unattested(raw.reason as ArmIdentityUnattestedReason)
      : unattested('malformed_record')
  }
  if (raw.kind !== 'attested' || !isHmacHex(raw.domain) || !Array.isArray(raw.atoms)) {
    return unattested('malformed_record')
  }
  const atoms: AttestedWireAtom[] = []
  const carrierKeys = new Set<string>()
  for (const rawAtom of raw.atoms) {
    const atom = decodeAtom(rawAtom)
    if (!atom.ok) return unattested(atom.reason)
    const key = JSON.stringify([atom.value.carrier, atom.value.name])
    if (carrierKeys.has(key)) return unattested('duplicate_carrier')
    carrierKeys.add(key)
    atoms.push(atom.value)
  }
  const principal = decodePrincipal(raw.principal, atoms)
  if (!principal.ok) return unattested(principal.reason)
  const negotiation = decodeNegotiation(raw.negotiation)
  if (!negotiation.ok) return unattested(negotiation.reason)
  return Object.freeze({
    kind: 'attested',
    domain: raw.domain as HmacDomainId,
    principal: principal.value,
    atoms: Object.freeze(atoms),
    negotiation: negotiation.value,
  })
}
