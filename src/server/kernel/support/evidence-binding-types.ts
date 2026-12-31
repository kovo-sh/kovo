/**
 * C60 S3a: the pure evidence-binding vocabulary (dimensions, unbound reasons, results, reject suffixes) and the one
 * shared fold from per-dimension reasons to a binding result. No runtime import but the pure wire fold, so both `evidence-binding.ts`
 * (requirement matching over host transcripts) and `kernel/evidence-view/` (`view.bind()` over sealed exchanges)
 * depend on it without either importing the other: the evidence-view tree never reaches `evidence-binding.ts` or the
 * `composite-terminal.ts` cycle behind it. C104a W0-A1: also the one fail-closed kernel seal of the host's broker
 * wire-auth custody ADT (`HostWireAuthCustody` in `core/ports/kernel-host-ports.ts`, the only custody contract).
 */
import type {
  HostWireAuthCustody,
  RefusalProof,
  SetCookieTransition,
  WireAuthCustodyPlane,
  WireBindingHmac,
  WireCredentialAtom,
} from '../../core/ports/kernel-host-ports.ts'
import { foldStatus, outcomeIsDeniedOrNotFound, outcomeIsOk } from '../../protocol/wire-outcome.ts'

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
const sealAtom = (a: Readonly<Record<string, unknown>>): WireCredentialAtom | null =>
  (a.carrier === 'header' || a.carrier === 'cookie' || a.carrier === 'query') &&
  nonBlank(a.name) &&
  nonBlank(a.valueHmac)
    ? (Object.freeze({
        carrier: a.carrier,
        name: a.name,
        valueHmac: a.valueHmac,
      }) as WireCredentialAtom)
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
/** Seal the identity proofs of a renewed binding: each names a bound value. Absent: none. Malformed: `null`. */
function sealRefusalProofs(raw: unknown, atomHmacs: readonly string[]) {
  if (raw === undefined) return Object.freeze([])
  return sealAll(raw, p =>
    nonBlank(p.name) &&
    nonBlank(p.mintedHmac) &&
    nonBlank(p.valueHmac) &&
    atomHmacs.includes(p.valueHmac)
      ? (Object.freeze({
          ...{ name: p.name, valueHmac: p.valueHmac, mintedHmac: p.mintedHmac },
        }) as RefusalProof)
      : null,
  )
}
/**
 * Seal a `renewed_persona` binding: every renewed value rode the request as a cookie, none is also a vault value it claims
 * to descend from, and it names those vault values, the jar and the cookie slots. Anything else is malformed (`null`).
 */
function sealRenewedBinding(
  b: Readonly<Record<string, unknown>>,
  atoms: readonly WireCredentialAtom[],
): HostWireAuthCustody['hostPersonaBinding'] | null {
  const atomHmacs = textList(b.atomHmacs),
    rootHmacs = textList(b.rootHmacs),
    cookieScopes = textList(b.cookieScopes),
    cookies = new Set<string>(atoms.filter(a => a.carrier === 'cookie').map(a => a.valueHmac))
  if (!nonBlank(b.personaHandle) || !nonBlank(b.jarId)) return null
  if (atomHmacs === null || rootHmacs === null || cookieScopes === null) return null
  if (!atomHmacs.every(h => cookies.has(h) && !rootHmacs.includes(h))) return null
  const refusalProofs = sealRefusalProofs(b.refusalProofs, atomHmacs)
  if (refusalProofs === null) return null
  return Object.freeze({
    kind: 'renewed_persona',
    personaHandle: b.personaHandle,
    atomHmacs,
    rootHmacs,
    jarId: b.jarId,
    cookieScopes,
    ...(refusalProofs.length > 0 ? { refusalProofs } : {}),
  }) as HostWireAuthCustody['hostPersonaBinding']
}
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
  let hostPersonaBinding: HostWireAuthCustody['hostPersonaBinding']
  if (b.kind === 'unbound') hostPersonaBinding = Object.freeze({ kind: 'unbound' })
  else if (
    b.kind === 'persona' &&
    nonBlank(b.personaHandle) &&
    Array.isArray(b.atomHmacs) &&
    b.atomHmacs.length > 0 &&
    (b.atomHmacs as readonly unknown[]).every(h => nonBlank(h) && onWire.has(h))
  ) {
    const atomHmacs = Object.freeze([...(b.atomHmacs as readonly string[])])
    hostPersonaBinding = Object.freeze({
      kind: 'persona',
      personaHandle: b.personaHandle,
      atomHmacs,
    }) as HostWireAuthCustody['hostPersonaBinding']
  } else {
    const renewed = b.kind === 'renewed_persona' ? sealRenewedBinding(b, wireCredentialAtoms) : null
    if (renewed === null) return null
    hostPersonaBinding = renewed
  }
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
  /** The jar and cookie slots of a renewed session; `null`: the vault values themselves rode. */
  readonly renewedIn: string | null
} | null {
  if (c === null || c.hostPersonaBinding.kind === 'unbound' || c.livenessAblatedAtomHmac !== null)
    return null
  const b = c.hostPersonaBinding,
    claimed = new Set<string>(b.atomHmacs),
    guest = new Set<string>(c.guestAtomHmacs ?? []),
    bound = c.wireCredentialAtoms.filter(a => claimed.has(a.valueHmac))
  if (bound.length === 0 || bound.some(a => guest.has(a.valueHmac))) return null
  const rootHmacs = b.kind === 'renewed_persona' ? b.rootHmacs : b.atomHmacs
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
    renewedIn:
      b.kind === 'renewed_persona' ? JSON.stringify([b.jarId, [...b.cookieScopes].sort()]) : null,
  }
}
/**
 * Whether two custodies hold one credential once each renewal is read as the vault value it descends from: a vault value
 * behind either side's persona binding is also behind the other's, or rides the other's wire on any carrier (a cookie
 * beside a vault header included). Read whatever the hops withheld: an alias is never cleared by an ablated hop.
 */
export function sharesSealedLineage(a: SealedWireAuthCustody, b: SealedWireAuthCustody): boolean {
  if (a === null || b === null) return false
  const rootsOf = ({ hostPersonaBinding: p }: NonNullable<SealedWireAuthCustody>) =>
    p.kind === 'renewed_persona' ? p.rootHmacs : p.kind === 'persona' ? p.atomHmacs : []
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
interface RenewingHop extends CustodyHop {
  readonly method: string
  readonly status: number | null
}
/** Whether custody `c` cleared a cookie its hop is seen to hold: one it carried, minted or bound to a slot. */
function clearsHeldCookie(c: NonNullable<SealedWireAuthCustody>): boolean {
  const { hostPersonaBinding: b, setCookieTransitions: sets } = c
  const held = new Set([
    ...c.wireCredentialAtoms.filter(a => a.carrier === 'cookie').map(a => a.name),
    ...sets.filter(t => t.kind === 'minted').map(t => t.name),
  ])
  const slots = b.kind === 'renewed_persona' ? b.cookieScopes : []
  return sets.some(
    t =>
      t.kind === 'cleared' &&
      (held.has(t.name) || slots.some(s => s.startsWith(`[${JSON.stringify(t.name)},`))),
  )
}
/**
 * Whether `last` rides the session `first` rode, renewed directly by `first`'s own response: every bound cookie of
 * `last` is the one `first` carried, or was minted for it by the sole `Set-Cookie` for that name on `first` (which cleared
 * no cookie it held), in the same persona, vault values, jar, cookie slots and other wire atoms. A `2xx` `first` renews by
 * itself. A safe read refused with a `403` / `404` may have handed out a visitor cookie, so what it minted counts only
 * through the host's own identity read of that very cookie (`refusalProofs`). Any other hop between `first` and `last`
 * that re-mints the session cookie (e.g. a step-up or scope-switch `GET`) is never bridged here. The caller admits only a
 * `first` strictly ordered before `last`.
 */
export function renewedWithin(first: RenewingHop, last: CustodyHop): boolean {
  const from = sealedPersonaSession(first.wireAuthCustody),
    to = sealedPersonaSession(last.wireAuthCustody)
  if (!from || !to || to.renewedIn === null || first.wireAuthCustody === null) return false
  if (from.session !== to.session || from.others !== to.others) return false
  if (from.renewedIn !== null && from.renewedIn !== to.renewedIn) return false
  if (clearsHeldCookie(first.wireAuthCustody)) return false
  const outcome = foldStatus(first.status)
  const renews = outcomeIsOk(outcome)
  // A `401` ended the session, so it is the one denial that never renews.
  const refuses =
    (first.method === 'GET' || first.method === 'HEAD') &&
    outcomeIsDeniedOrNotFound(outcome) &&
    outcome.kind !== 'unauthenticated'
  if (!renews && !refuses) return false
  const b = last.wireAuthCustody?.hostPersonaBinding
  const proofs = b?.kind === 'renewed_persona' ? (b.refusalProofs ?? []) : []
  const key = (name: string, valueHmac: string) => JSON.stringify([name, valueHmac])
  const reached = new Set(from.bound.map(a => key(a.name, a.valueHmac)))
  for (const { name } of from.bound) {
    const [only, ...more] = first.wireAuthCustody.setCookieTransitions.filter(t => t.name === name)
    if (only?.kind !== 'minted' || more.length > 0) continue
    if (renews) reached.add(key(name, only.valueHmac))
    for (const p of proofs)
      if (refuses && p.name === name && p.mintedHmac === only.valueHmac)
        reached.add(key(name, p.valueHmac))
  }
  return to.bound.every(a => reached.has(key(a.name, a.valueHmac)))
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
