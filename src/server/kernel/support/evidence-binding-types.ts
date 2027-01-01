/**
 * C60 S3a: the pure evidence-binding vocabulary (dimensions, unbound reasons, results, reject suffixes) and the one
 * shared fold from per-dimension reasons to a binding result. Type-only imports, so both `evidence-binding.ts`
 * (requirement matching over host transcripts) and `kernel/evidence-view/` (`view.bind()` over sealed exchanges)
 * depend on it without either importing the other: the evidence-view tree never reaches `evidence-binding.ts` or the
 * `composite-terminal.ts` cycle behind it. C104a W0-A1: also the one fail-closed kernel seal of the host's broker
 * wire-auth custody ADT (`HostWireAuthCustody` in `core/ports/kernel-host-ports.ts`, the only custody contract).
 */
import type {
  CompanionRenewal,
  HostPersonaBinding,
  HostWireAuthCustody,
  NecessityCookie,
  NecessityProof,
  NecessityStatus,
  RefusalProof,
  SetCookieTransition,
  StampedWireCredentialAtom,
  WireAuthCustodyPlane,
  WireBindingHmac,
  WireCredentialAtom,
} from '../../core/ports/kernel-host-ports.ts'

export type EvidenceBindingDimension =
  | 'object'
  | 'principal'
  | 'persona'
  | 'operation'
  | 'requestPlane'
  | 'delta'
  | 'origin'

/** Missing evidence: the host never observed a fact the binding needs, so nothing was judged. Never a refutation. */
export type EvidenceGapReason =
  | 'unobserved_fact'
  | 'object_not_exact'
  | 'anonymous_principal'
  | 'readback_unbound'
  | 'absent_baseline_delta'

/** Sealed broker wire-auth custody of one exchange (`null` = no well-formed broker projection reached the kernel). */
export type SealedWireAuthCustody = Readonly<HostWireAuthCustody> | null

const nonBlank = (v: unknown): v is string => typeof v === 'string' && v.trim() !== ''
const isRecord = (v: unknown): v is Readonly<Record<string, unknown>> =>
  typeof v === 'object' && v !== null
/** An atom with no readable JWS stamp (a recording older than it) seals as `non_jws`: it witnesses no signed token. */
const sealAtom = (a: Readonly<Record<string, unknown>>): StampedWireCredentialAtom | null =>
  (a.carrier === 'header' || a.carrier === 'cookie' || a.carrier === 'query') &&
  nonBlank(a.name) &&
  nonBlank(a.valueHmac)
    ? (Object.freeze({
        carrier: a.carrier,
        name: a.name,
        valueHmac: a.valueHmac,
        jwsCustody:
          a.jwsCustody === 'signed_jws' || a.jwsCustody === 'unsecured_jws'
            ? a.jwsCustody
            : 'non_jws',
      }) as StampedWireCredentialAtom)
    : null
const sealTransition = (t: Readonly<Record<string, unknown>>): SetCookieTransition | null => {
  if (!nonBlank(t.name)) return null
  if (t.kind === 'cleared') return Object.freeze({ kind: 'cleared', name: t.name })
  return t.kind === 'minted' && nonBlank(t.valueHmac)
    ? (Object.freeze({
        kind: 'minted',
        name: t.name,
        valueHmac: t.valueHmac,
      }) as SetCookieTransition)
    : null
}
/** Every-or-nothing seal of one array: any malformed member drops the whole record (`null`). */
function sealAll<T>(
  xs: unknown,
  one: (x: Readonly<Record<string, unknown>>) => T | null,
): readonly T[] | null {
  if (!Array.isArray(xs)) return null
  const out: T[] = []
  for (const x of xs as readonly unknown[]) {
    const sealed = isRecord(x) ? one(x) : null
    if (sealed === null) return null
    out.push(sealed)
  }
  return Object.freeze(out)
}
/**
 * DJ-7 S2: the sealed guest cookie atoms of one custody: only HMACs of `cookie` atoms the request carried and the persona
 * binding never claims. A non-array or any malformed member seals as none (`[]`: every atom stays a credential).
 */
function sealGuestAtomHmacs(
  raw: unknown,
  atoms: readonly WireCredentialAtom[],
  personaAtoms: readonly string[],
): readonly WireBindingHmac[] {
  if (!Array.isArray(raw) || !(raw as readonly unknown[]).every(nonBlank)) return Object.freeze([])
  const cookies = new Set<string>(atoms.filter(a => a.carrier === 'cookie').map(a => a.valueHmac))
  const persona = new Set(personaAtoms)
  const kept = (raw as readonly string[]).filter(h => cookies.has(h) && !persona.has(h))
  return Object.freeze([...new Set(kept)]) as readonly WireBindingHmac[]
}
const textList = (raw: unknown): readonly string[] | null =>
  Array.isArray(raw) && raw.length > 0 && (raw as readonly unknown[]).every(nonBlank)
    ? Object.freeze([...(raw as readonly string[])])
    : null
/**
 * Seal the identity proofs of a renewed binding: each names a bound value, and the exchange that proved it when the host
 * stored one. Absent: none. Malformed: `null`.
 */
function sealRefusalProofs(raw: unknown, atomHmacs: readonly string[]) {
  if (raw === undefined) return Object.freeze([])
  return sealAll(raw, p =>
    nonBlank(p.name) &&
    nonBlank(p.mintedHmac) &&
    nonBlank(p.valueHmac) &&
    (p.proofExchangeId === undefined || nonBlank(p.proofExchangeId)) &&
    atomHmacs.includes(p.valueHmac)
      ? (Object.freeze({
          ...{ name: p.name, valueHmac: p.valueHmac, mintedHmac: p.mintedHmac },
          ...(p.proofExchangeId === undefined ? {} : { proofExchangeId: p.proofExchangeId }),
        }) as RefusalProof)
      : null,
  )
}
/**
 * Seal the renewal a `renewed_persona` binding or a `companionRenewal` states: every renewed value rode the request as a
 * cookie, none is also a vault value it claims to descend from, and it names those vault values, the jar and the cookie
 * slots. Anything else is malformed (`null`).
 */
function sealRenewal(
  b: Readonly<Record<string, unknown>>,
  atoms: readonly WireCredentialAtom[],
): CompanionRenewal | null {
  const atomHmacs = textList(b.atomHmacs),
    rootHmacs = textList(b.rootHmacs),
    cookieScopes = textList(b.cookieScopes),
    cookies = new Set<string>(atoms.filter(a => a.carrier === 'cookie').map(a => a.valueHmac))
  if (!nonBlank(b.jarId)) return null
  if (atomHmacs === null || rootHmacs === null || cookieScopes === null) return null
  if (!atomHmacs.every(h => cookies.has(h) && !rootHmacs.includes(h))) return null
  const refusalProofs = sealRefusalProofs(b.refusalProofs, atomHmacs)
  if (refusalProofs === null) return null
  return Object.freeze({
    atomHmacs,
    rootHmacs,
    jarId: b.jarId,
    cookieScopes,
    ...(refusalProofs.length > 0 ? { refusalProofs } : {}),
  }) as CompanionRenewal
}
const sealNecessityCookie = (c: Readonly<Record<string, unknown>>): NecessityCookie | null =>
  nonBlank(c.name) && nonBlank(c.valueHmac) && nonBlank(c.rootHmac)
    ? (Object.freeze({
        ...{ name: c.name, valueHmac: c.valueHmac, rootHmac: c.rootHmac },
      }) as NecessityCookie)
    : null
/** The one {@link NecessityStatus}. Any other status may come from a proxy, a limit or a missing preference. */
const UNAUTHENTICATED: NecessityStatus = 401
function sealNecessityProof(p: Readonly<Record<string, unknown>>): NecessityProof | null {
  const withheld = isRecord(p.withheld) ? sealNecessityCookie(p.withheld) : null,
    renewed = sealAll(p.renewed, sealNecessityCookie),
    steady = sealAll(p.steady, c =>
      c.carrier === undefined || c.carrier === 'cookie'
        ? sealAtom({ ...c, carrier: 'cookie' })
        : null,
    ),
    { status, proofExchangeId } = p
  if (!withheld || !renewed || !steady || !nonBlank(proofExchangeId)) return null
  if (status !== UNAUTHENTICATED) return null
  const sent = steady.map(({ name, valueHmac }) => Object.freeze({ name, valueHmac }))
  return Object.freeze({
    ...{ withheld, renewed, steady: Object.freeze(sent), status, proofExchangeId },
  })
}
/** One spelling per member, in one order: equal for two lists that hold the same members, each as often. */
const bagOf = (xs: readonly (readonly string[])[]): string =>
  JSON.stringify(xs.map(x => JSON.stringify(x)).sort())
/**
 * Seal the reads that showed each of several renewed `cookies` is needed: one stored read per cookie, that left out this
 * one and carried every steady cookie at its value on this hop and every other renewed one, under one value each in all of
 * them, and was answered with a `401`. Without a whole set a mere preference may ride among them, and every rule
 * that reads the sealed session would take its turns for the session's. Anything else: `null`.
 */
function sealNecessity(
  raw: unknown,
  cookies: readonly WireCredentialAtom[],
  rootHmacs: readonly string[],
  steady: readonly WireCredentialAtom[],
): readonly NecessityProof[] | null {
  const proofs = sealAll(raw, sealNecessityProof)
  if (proofs === null || proofs.length !== cookies.length) return null
  if (new Set(proofs.map(p => p.proofExchangeId)).size !== proofs.length) return null
  const all = proofs.map(p => p.withheld)
  const keyOf = (c: NecessityCookie) => [c.name, c.valueHmac, c.rootHmac]
  const names = bagOf(cookies.map(c => [c.name])),
    roots = bagOf(rootHmacs.map(h => [h])),
    beside = bagOf(steady.map(a => [a.name, a.valueHmac]))
  if (bagOf(all.map(c => [c.name])) !== names || bagOf(all.map(c => [c.rootHmac])) !== roots)
    return null
  const fixed = new Set<string>([...rootHmacs, ...steady.map(a => a.valueHmac)])
  if (new Set(all.map(c => c.valueHmac)).size !== all.length) return null
  if (all.some(c => fixed.has(c.valueHmac))) return null
  const isWhole = proofs.every(
    p =>
      bagOf([p.withheld, ...p.renewed].map(keyOf)) === bagOf(all.map(keyOf)) &&
      bagOf(p.steady.map(c => [c.name, c.valueHmac])) === beside,
  )
  return isWhole ? proofs : null
}
/**
 * Seal a `companionRenewal` beside the vault values `steady`: the cookies of the hop that moved are exactly those the host
 * asked about, one value, one vault value and one slot each. An answer to several renewed cookies at once does not say
 * which of them signs the persona in, so a mere preference could move among them: several seal only with a read for each
 * that left it out and named nobody ({@link sealNecessity}). The steady, renewed and root values are disjoint, and no
 * steady or renewed value rides off the cookie plane: next to a vault token a renewed cookie may be a preference too.
 * Anything else: `null`.
 */
function sealCompanion(
  raw: unknown,
  steady: readonly string[],
  atoms: readonly WireCredentialAtom[],
): CompanionRenewal | null {
  const companion = isRecord(raw) ? sealRenewal(raw, atoms) : null
  if (!isRecord(raw) || companion === null) return null
  const { atomHmacs, rootHmacs, cookieScopes } = companion
  const count = atomHmacs.length
  const isEachOnce = (xs: readonly string[]) => xs.length === count && new Set(xs).size === count
  if (![atomHmacs, rootHmacs, cookieScopes].every(isEachOnce)) return null
  // One value under two names is two cookies: both would move as the one the host asked about.
  const cookies = atoms.filter(a => atomHmacs.some(h => h === a.valueHmac))
  if (!isEachOnce(cookies.map(c => c.name)) || !isEachOnce(cookies.map(c => c.valueHmac)))
    return null
  const slotsOf = (c: WireCredentialAtom) =>
    cookieScopes.filter(s => s.startsWith(`[${JSON.stringify(c.name)},`))
  if (!cookies.every(c => slotsOf(c).length === 1)) return null
  if (steady.some(h => [...atomHmacs, ...rootHmacs].some(r => r === h))) return null
  const beside = atoms.filter(a => steady.includes(a.valueHmac))
  if (beside.some(a => a.carrier !== 'cookie')) return null
  if (count === 1) return companion
  const necessityProofs = sealNecessity(raw.necessityProofs, cookies, rootHmacs, beside)
  return necessityProofs && Object.freeze({ ...companion, necessityProofs })
}
/**
 * Seal a `persona` binding. A `companionRenewal` that does not seal is left out, as if the host had proven none: the
 * vault values still bind the hop, and every other cookie on it must then stay the same.
 */
function sealPersonaBinding(
  b: Readonly<Record<string, unknown>>,
  atoms: readonly WireCredentialAtom[],
): HostPersonaBinding | null {
  const steady = textList(b.atomHmacs)
  if (!nonBlank(b.personaHandle) || steady === null) return null
  if (!steady.every(h => atoms.some(a => a.valueHmac === h))) return null
  const persona = { kind: 'persona', personaHandle: b.personaHandle, atomHmacs: steady }
  const companionRenewal = sealCompanion(b.companionRenewal, steady, atoms)
  return Object.freeze({
    ...persona,
    ...(companionRenewal ? { companionRenewal } : {}),
  }) as HostPersonaBinding
}
/** The cookies the server renewed on this hop, alone or beside steady vault cookies (`undefined`: none). */
const renewalOf = (b: HostPersonaBinding): CompanionRenewal | undefined =>
  b.kind === 'renewed_persona' ? b : b.kind === 'persona' ? b.companionRenewal : undefined
/**
 * C104a W0-A1: seal the host's broker wire-auth custody plane (`WireAuthCustodyPlane`). Only a well-formed `projected`
 * custody seals; `unprojected`, absent, or malformed records (blank HMAC / name / handle, non-array plane, a `persona`
 * binding atom the request never carried, a withheld liveness-ablated atom that still rode the wire) seal as `null`:
 * a partial attestation is never credited, and no field is fabricated. DJ-7 S2 `guestAtomHmacs` seals fail-closed on
 * its own ({@link sealGuestAtomHmacs}): written only when non-empty, absent reads as none.
 */
export function sealWireAuthCustody(
  raw: WireAuthCustodyPlane | null | undefined,
): SealedWireAuthCustody {
  if (raw?.kind !== 'projected' || !isRecord(raw.custody)) return null
  const c = raw.custody
  const wireCredentialAtoms = sealAll(c.wireCredentialAtoms, sealAtom),
    setCookieTransitions = sealAll(c.setCookieTransitions, sealTransition),
    withheld: unknown = c.livenessAblatedAtomHmac,
    b: unknown = c.hostPersonaBinding
  if (!wireCredentialAtoms || !setCookieTransitions || !isRecord(b)) return null
  const onWire = new Set<string>(wireCredentialAtoms.map(a => a.valueHmac))
  if (withheld !== null && (!nonBlank(withheld) || onWire.has(withheld))) return null
  let hostPersonaBinding: HostPersonaBinding | null = null
  if (b.kind === 'unbound') hostPersonaBinding = Object.freeze({ kind: 'unbound' })
  else if (b.kind === 'persona') hostPersonaBinding = sealPersonaBinding(b, wireCredentialAtoms)
  else if (b.kind === 'renewed_persona' && nonBlank(b.personaHandle)) {
    const renewal = sealRenewal(b, wireCredentialAtoms)
    hostPersonaBinding =
      renewal && Object.freeze({ kind: b.kind, personaHandle: b.personaHandle, ...renewal })
  }
  if (hostPersonaBinding === null) return null
  const guestAtomHmacs = sealGuestAtomHmacs(
    c.guestAtomHmacs,
    wireCredentialAtoms,
    hostPersonaBinding.kind === 'persona' ? hostPersonaBinding.atomHmacs : [],
  )
  return Object.freeze({
    wireCredentialAtoms,
    setCookieTransitions,
    livenessAblatedAtomHmac: withheld as HostWireAuthCustody['livenessAblatedAtomHmac'],
    hostPersonaBinding,
    ...(guestAtomHmacs.length > 0 ? { guestAtomHmacs } : {}),
  })
}
/**
 * P28-K2: the persona session the broker attests on this hop's wire (`null`: none). A vault-injected `Cookie` (or header)
 * never rides the recorded caller header plane, so only host-sealed custody attests it: a `persona` or `renewed_persona`
 * binding, nothing withheld, and >= 1 bound atom on the wire, none of them guest-stamped. Absent, unprojected, `unbound`,
 * partly guest, ablated or atom-free custody attests nothing (the header plane alone decides). `session` names the vault
 * values the bound atoms are or descend from; `others` names every remaining atom.
 */
export function sealedPersonaSession(c: SealedWireAuthCustody): {
  readonly session: string
  readonly others: string
  readonly bound: readonly WireCredentialAtom[]
  /** The jar and cookie slots of the renewed cookies; `null`: the vault values themselves rode. */
  readonly renewedIn: string | null
} | null {
  if (c === null || c.hostPersonaBinding.kind === 'unbound' || c.livenessAblatedAtomHmac !== null)
    return null
  const b = c.hostPersonaBinding,
    companion = b.kind === 'persona' ? b.companionRenewal : undefined,
    renewal = renewalOf(b),
    claimed = new Set<string>([...b.atomHmacs, ...(companion?.atomHmacs ?? [])]),
    guest = new Set<string>(c.guestAtomHmacs ?? []),
    bound = c.wireCredentialAtoms.filter(a => claimed.has(a.valueHmac))
  if (bound.length === 0 || bound.some(a => guest.has(a.valueHmac))) return null
  const rootHmacs =
    b.kind === 'renewed_persona' ? b.rootHmacs : [...b.atomHmacs, ...(companion?.rootHmacs ?? [])]
  const key = (a: WireCredentialAtom) => JSON.stringify([a.carrier, a.name, a.valueHmac])
  const slots = bound.map(a => JSON.stringify([a.carrier, a.name]))
  return {
    session: JSON.stringify([b.personaHandle, [...new Set(rootHmacs)].sort(), slots.sort()]),
    others: JSON.stringify(
      c.wireCredentialAtoms
        .filter(a => !claimed.has(a.valueHmac))
        .map(key)
        .sort(),
    ),
    bound,
    renewedIn: renewal ? JSON.stringify([renewal.jarId, [...renewal.cookieScopes].sort()]) : null,
  }
}
/**
 * Whether two custodies hold one credential once each renewal is read as the vault value it descends from: a vault value
 * behind either side's persona binding is also behind the other's, or rides the other's wire on any carrier (a cookie
 * beside a vault header included). Read whatever the hops withheld: an alias is never cleared by an ablated hop.
 */
export function sharesSealedLineage(a: SealedWireAuthCustody, b: SealedWireAuthCustody): boolean {
  if (a === null || b === null) return false
  const rootsOf = ({ hostPersonaBinding: p }: NonNullable<SealedWireAuthCustody>) => [
    ...(p.kind === 'persona' ? p.atomHmacs : []),
    ...(renewalOf(p)?.rootHmacs ?? []),
  ]
  const reaches = (x: typeof a, y: typeof b): boolean => {
    const held = new Set([...rootsOf(y), ...y.wireCredentialAtoms.map(t => t.valueHmac)])
    return rootsOf(x).some(h => held.has(h))
  }
  return reaches(a, b) || reaches(b, a)
}
/** What {@link renewedWithin} reads of an exchange. */
interface CustodyHop {
  readonly wireAuthCustody: SealedWireAuthCustody
}
/**
 * What an answer says of the session cookie it minted. `renewed`: it continues the session. `needs_proof`: it may be a
 * visitor's, so only the host's identity read (`refusalProofs`) links it. `none`: it links nothing.
 */
export type RenewalBasis = 'renewed' | 'needs_proof' | 'none'
/** Whether custody `c` cleared a cookie its hop is seen to hold: one it carried, minted or bound to a slot. */
function clearsHeldCookie(c: NonNullable<SealedWireAuthCustody>): boolean {
  const { hostPersonaBinding: b, setCookieTransitions: sets } = c
  const held = new Set([
    ...c.wireCredentialAtoms.filter(a => a.carrier === 'cookie').map(a => a.name),
    ...sets.filter(t => t.kind === 'minted').map(t => t.name),
  ])
  const slots = renewalOf(b)?.cookieScopes ?? []
  return sets.some(
    t =>
      t.kind === 'cleared' &&
      (held.has(t.name) || slots.some(s => s.startsWith(`[${JSON.stringify(t.name)},`))),
  )
}
/**
 * Whether `last` rides the session `first` rode, renewed directly by `first`'s own response: every bound cookie of
 * `last` is the one `first` carried, or was minted for it by the sole `Set-Cookie` for that name on `first` (which cleared
 * no cookie it held), in the same persona, vault values, jar, cookie slots and other wire atoms. Only a cookie `last`
 * holds as renewed may have moved: a vault cookie beside it is the same on both. `basis` is the caller's reading of
 * `first`'s answer. The identity read that proved a companion renewal may itself have renewed the cookie `first` minted;
 * its proof links the two. Any other hop between `first` and `last` that re-mints the session cookie (e.g. a step-up
 * or scope-switch `GET`) is never bridged here. The caller admits only a `first` strictly ordered before `last`.
 */
export function renewedWithin(first: CustodyHop, last: CustodyHop, basis: RenewalBasis): boolean {
  const from = sealedPersonaSession(first.wireAuthCustody),
    to = sealedPersonaSession(last.wireAuthCustody)
  if (!from || !to || to.renewedIn === null || first.wireAuthCustody === null) return false
  if (from.session !== to.session || from.others !== to.others) return false
  if (from.renewedIn !== null && from.renewedIn !== to.renewedIn) return false
  if (clearsHeldCookie(first.wireAuthCustody)) return false
  if (basis === 'none') return false
  const b = last.wireAuthCustody?.hostPersonaBinding
  const renewal = b && renewalOf(b)
  const proofs = renewal?.refusalProofs ?? []
  const takesProof = basis === 'needs_proof' || b?.kind === 'persona'
  const key = (a: WireCredentialAtom) => JSON.stringify([a.carrier, a.name, a.valueHmac])
  const reached = new Set(from.bound.map(key))
  const moved = to.bound.filter(a => renewal?.atomHmacs.includes(a.valueHmac)).map(a => a.name)
  for (const { carrier, name } of from.bound) {
    if (carrier !== 'cookie' || !moved.includes(name)) continue
    const [only, ...more] = first.wireAuthCustody.setCookieTransitions.filter(t => t.name === name)
    if (only?.kind !== 'minted' || more.length > 0) continue
    if (basis === 'renewed') reached.add(key({ carrier, name, valueHmac: only.valueHmac }))
    for (const p of proofs)
      if (takesProof && p.name === name && p.mintedHmac === only.valueHmac)
        reached.add(key({ carrier, name, valueHmac: p.valueHmac }))
  }
  return to.bound.every(a => reached.has(key(a)))
}
/**
 * C104a W0-A1 actor identity (`null` = anonymous): a broker `persona` binding decides it (the vault handle), and so does
 * a `renewed_persona` one (a session the server renewed from that vault). `unbound`
 * custody (anonymous, caller-minted or jar-only hops) attests no persona and no anonymity, so it and absent custody
 * keep the caller's already-filtered persona label (`legacyActor`).
 */
export function canonicalActorOf(
  custody: SealedWireAuthCustody,
  legacyActor: string | null,
): string | null {
  const binding = custody?.hostPersonaBinding
  if (binding !== undefined && binding.kind !== 'unbound')
    return binding.personaHandle.trim().toLowerCase()
  return legacyActor?.toLowerCase() ?? null
}
/** Contradiction: both facts were observed and decoded, and they disagree. The only refuting unbound reasons. */
export type EvidenceContradictionReason =
  | 'principal_mismatch'
  | 'persona_mismatch'
  | 'operation_mismatch'
  | 'request_plane_mismatch'
  | 'origin_mismatch'

export type EvidenceUnboundReason = EvidenceGapReason | EvidenceContradictionReason

/** Total reason -> kind table: a new reason cannot compile until it is classified as missing evidence or contradiction. */
const UNBOUND_REASON_KIND: Readonly<Record<EvidenceUnboundReason, 'missing' | 'contradicted'>> =
  Object.freeze({
    unobserved_fact: 'missing',
    object_not_exact: 'missing',
    anonymous_principal: 'missing',
    readback_unbound: 'missing',
    absent_baseline_delta: 'missing',
    principal_mismatch: 'contradicted',
    persona_mismatch: 'contradicted',
    operation_mismatch: 'contradicted',
    request_plane_mismatch: 'contradicted',
    origin_mismatch: 'contradicted',
  })
const isContradiction = (r: EvidenceUnboundReason): r is EvidenceContradictionReason =>
  UNBOUND_REASON_KIND[r] === 'contradicted'

/** Missing-evidence arm of {@link UnboundEvidence}. */
export type MissingEvidence =
  | {
      readonly bound: false
      readonly kind: 'missing'
      readonly reason: 'no_requirement'
      readonly missingEvidence: 'evidence_binding_requirement'
    }
  | {
      readonly bound: false
      readonly kind: 'missing'
      readonly reason: EvidenceGapReason
      readonly dimension: EvidenceBindingDimension
      /** Index of the first unbound requirement. */
      readonly index: number
      readonly missingEvidence:
        | `observed_${EvidenceBindingDimension}_fact`
        | `bound_${EvidenceBindingDimension}`
    }

/** Contradiction arm of {@link UnboundEvidence}. */
export type ContradictedEvidence = {
  readonly bound: false
  readonly kind: 'contradicted'
  readonly reason: EvidenceContradictionReason
  readonly dimension: EvidenceBindingDimension
  /** Index of the first unbound requirement. */
  readonly index: number
  readonly missingEvidence: `bound_${EvidenceBindingDimension}`
}

/**
 * Unbound result, discriminated by `kind`: `missing` (missing evidence, `missingEvidence` names the unobserved fact
 * `observed_<dimension>_fact` or the unbound `bound_<dimension>`) versus `contradicted` (a decoded contradicting
 * observation). Callers map it to a reject code only through {@link evidenceBindingRejectSuffix}.
 */
export type UnboundEvidence = MissingEvidence | ContradictedEvidence

export type EvidenceBinding =
  | { readonly bound: true; readonly dimensions: readonly EvidenceBindingDimension[] }
  | UnboundEvidence

/** Lower snake_case code token per dimension (the reject lattice lowercases codes before lookup). */
const DIMENSION_CODE = Object.freeze({
  object: 'object',
  principal: 'principal',
  persona: 'persona',
  operation: 'operation',
  requestPlane: 'request_plane',
  delta: 'delta',
  origin: 'origin',
} as const satisfies Record<EvidenceBindingDimension, string>)
type DimensionCode = (typeof DIMENSION_CODE)[EvidenceBindingDimension]

/** Missing-evidence suffixes (classified flash_suppliable, never a refutation). */
export type EvidenceBindingUnobservedSuffix = `${DimensionCode | 'requirement'}_unobserved`
/** Contradiction suffixes (classified refuted). */
export type EvidenceBindingUnboundSuffix = `${DimensionCode}_unbound`
export type EvidenceBindingRejectSuffix =
  | EvidenceBindingUnboundSuffix
  | EvidenceBindingUnobservedSuffix

function assertNeverUnbound(b: never): never {
  throw new TypeError(`unknown unbound evidence kind ${JSON.stringify(b)}`)
}

/**
 * Reject-code suffix for an unbound result (the oracle adds its own prefix). The one shared mapping every migrated
 * oracle and `view.bind()` use: a contradiction is `<dimension>_unbound` (classified refuted), missing evidence is
 * `<dimension>_unobserved` / `requirement_unobserved` (classified flash_suppliable, never a refutation, so a retest
 * can never read missing evidence as `fixed`). Register both spellings in the reject lattice.
 */
export function evidenceBindingRejectSuffix(b: MissingEvidence): EvidenceBindingUnobservedSuffix
export function evidenceBindingRejectSuffix(b: ContradictedEvidence): EvidenceBindingUnboundSuffix
export function evidenceBindingRejectSuffix(b: UnboundEvidence): EvidenceBindingRejectSuffix
export function evidenceBindingRejectSuffix(b: UnboundEvidence): EvidenceBindingRejectSuffix {
  switch (b.kind) {
    case 'contradicted':
      return `${DIMENSION_CODE[b.dimension]}_unbound`
    case 'missing':
      return b.reason === 'no_requirement'
        ? 'requirement_unobserved'
        : `${DIMENSION_CODE[b.dimension]}_unobserved`
    default:
      return assertNeverUnbound(b)
  }
}

/** One requirement's verdict: its dimension and its first unbound reason (`null` when it binds). */
export interface DimensionVerdict {
  readonly dimension: EvidenceBindingDimension
  readonly reason: EvidenceUnboundReason | null
}

/**
 * Fold per-requirement verdicts into a binding. Bound only when at least one requirement is given and every one binds;
 * otherwise the first missing-evidence requirement if any (never order-dependent: an unobserved fact never refutes),
 * else the first contradicting one, with its dimension, index, and typed reason.
 */
export function foldEvidenceBinding(verdicts: readonly DimensionVerdict[]): EvidenceBinding {
  if (verdicts.length === 0)
    return Object.freeze({
      bound: false,
      kind: 'missing',
      reason: 'no_requirement',
      missingEvidence: 'evidence_binding_requirement',
    })
  let contradiction: ContradictedEvidence | null = null
  for (const [index, { dimension, reason }] of verdicts.entries()) {
    if (reason === null) continue
    if (!isContradiction(reason)) {
      const missingEvidence =
        reason === 'unobserved_fact'
          ? (`observed_${dimension}_fact` as const)
          : (`bound_${dimension}` as const)
      return Object.freeze({
        bound: false,
        kind: 'missing',
        reason,
        dimension,
        index,
        missingEvidence,
      })
    }
    contradiction ??= Object.freeze({
      bound: false,
      kind: 'contradicted',
      reason,
      dimension,
      index,
      missingEvidence: `bound_${dimension}` as const,
    })
  }
  if (contradiction) return contradiction
  return Object.freeze({
    bound: true,
    dimensions: Object.freeze([...new Set(verdicts.map(v => v.dimension))]),
  })
}
