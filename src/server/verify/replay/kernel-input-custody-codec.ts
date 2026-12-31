/**
 * PGI seam edge E5 (layer `verify/replay`, leaf): the Kernel-Input Snapshot codec of a settlement's run-grant custody
 * plane, the two probe-scoped host attestations the causal run-grant isolation kernel reads beside `priorRunGrants`
 * (`kernel/causal/run-grant-custody-input.ts`):
 *   - `wireAuthCustody`: every persona's `pre_run_vault` atom HMACs over the whole run fact log (`PreRunVaultCustody`);
 *   - `proberIdentity`: the probe persona's host-attested identity values (`ProberIdentityAttestation`).
 * Beside them `personaIdentities` keeps every persona's attested identities. It is replay-layer custody only: it is never
 * decoded into a kernel value, and the policy review alone reads it.
 * `mintedBearers` likewise names the exchange that minted the token each `kovo.jar({ bearer, from })` account rode.
 * All ride one optional capsule field (`runGrantCustody`), additive under the existing `KIS_SCHEMA_VERSION = 1` /
 * `KIS_CAUSAL_SCHEMA_VERSION` capsules: a capsule records the plane whole or not at all.
 *
 * Encoding is plain, canonical JSON (sorted, de-duplicated arrays; no `Map` / `Set`), so a v1 plain, v2 tagged and v3
 * content-addressed row of the same capsule carry byte-identical custody. Decoding is fail closed: a malformed plane
 * refuses the whole capsule, and a legacy capsule without one decodes to explicit `unattested` kernel values (no carrier
 * is ever subtracted, and the authority edge vetoes on the unattested identity), never a guessed attestation.
 */
import type {
  PreRunVaultCustody,
  ProberIdentityAttestation,
} from '../../kernel/causal/run-grant-custody-input.ts'
import type { WireBindingHmac } from '../../core/ports/kernel-host-ports.ts'
import type {
  CapsuleCustody,
  RunGrantIsolationCustody,
} from '../coding-prove/prove-prior-run-custody.ts'
import type { MintedBearerProvenance } from '../coding-prove/prove-auth-jar-bearer.ts'
import type { ProberIdentitiesByPersona } from '../fact-log-prober-identity.ts'

/** One persona's `pre_run_vault` atom HMACs (sorted, de-duplicated). */
export interface KisPersonaVaultAtoms {
  readonly persona: string
  readonly atomHmacs: readonly string[]
}

/** Persisted `PreRunVaultCustody` (personas sorted by handle). */
export type KisPreRunVaultCustody =
  | { readonly kind: 'attested'; readonly atomsByPersona: readonly KisPersonaVaultAtoms[] }
  | { readonly kind: 'unattested'; readonly reason: string }

/**
 * Persisted `ProberIdentityAttestation`. `identity_redacted`: the host attested identities, but one of them is a value
 * the KIS sanitizer would rewrite, so it is withheld whole (a partial identity set would drop authority-edge vetoes).
 */
export type KisProberIdentity =
  | { readonly kind: 'attested'; readonly persona: string; readonly identities: readonly string[] }
  | {
      readonly kind: 'unattested'
      readonly persona: string
      readonly reason: 'host_unattested' | 'identity_redacted'
    }

type MintedBearer = Extract<MintedBearerProvenance, { readonly kind: 'minted_bearer' }>

/** The account persona of one adopted jar token, and the token's mint. */
export interface KisMintedBearer {
  readonly persona: string
  readonly provenance: MintedBearer
}

/** The capsule's run-grant custody plane (`KisSnapshotEnvelope.runGrantCustody`). */
export interface KisRunGrantCustody {
  readonly wireAuthCustody: KisPreRunVaultCustody
  readonly proberIdentity: KisProberIdentity
  /** Every persona's identities, sorted by handle; absent: the host attested none, or the capsule predates the field. */
  readonly personaIdentities?: readonly KisProberIdentity[]
  /** Every adopted jar token, sorted by persona; absent: none rode a hop, or the capsule predates the field. */
  readonly mintedBearers?: readonly KisMintedBearer[]
}

/** The reason a legacy capsule (no recorded plane) hands the kernel an unattested vault. */
export const KIS_CUSTODY_UNRECORDED = 'kis_custody_unrecorded'

/** A capsule's decoded plane: `recorded`, legacy `unrecorded` (fail-closed kernel values), or `malformed` (refused). */
export type KisRunGrantCustodyRead =
  | ({ readonly kind: 'recorded'; readonly plane: KisRunGrantCustody } & RunGrantIsolationCustody)
  | ({ readonly kind: 'unrecorded' } & RunGrantIsolationCustody)
  | { readonly kind: 'malformed'; readonly reason: string }

const sortedUnique = (xs: Iterable<string>): string[] => [...new Set(xs)].sort()
const isRec = (v: unknown): v is Readonly<Record<string, unknown>> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)
const nonBlank = (v: unknown): v is string => typeof v === 'string' && v.trim().length > 0
const nonBlankList = (v: unknown): v is readonly string[] => Array.isArray(v) && v.every(nonBlank)

type OfPersona = { readonly persona: string }
const byPersona = (a: OfPersona, b: OfPersona): number =>
  a.persona < b.persona ? -1 : a.persona > b.persona ? 1 : 0

/** The identities of a run's personas as a capsule keeps them. */
const encodePersonaIdentities = (
  identities: ProberIdentitiesByPersona,
): readonly KisProberIdentity[] =>
  [...identities].map(([persona, ids]) => ({
    kind: 'attested',
    persona,
    identities: sortedUnique(ids),
  }))

/** Canonical persisted plane of the host's live run-grant custody (lossless up to set order). */
export function encodeCustodyPlane(
  custody: RunGrantIsolationCustody,
  personaIdentities: readonly KisProberIdentity[] = [],
  unattestedReason: UnattestedReason = 'host_unattested',
  mintedBearers: readonly KisMintedBearer[] = [],
): KisRunGrantCustody {
  const { vault, identity } = custody
  const wireAuthCustody: KisPreRunVaultCustody =
    vault.kind === 'attested'
      ? {
          kind: 'attested',
          atomsByPersona: [...vault.atomsByPersona]
            .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
            .map(([persona, atoms]) => ({ persona, atomHmacs: sortedUnique(atoms) })),
        }
      : { kind: 'unattested', reason: vault.reason }
  const proberIdentity: KisProberIdentity =
    identity.kind === 'attested'
      ? {
          kind: 'attested',
          persona: identity.persona,
          identities: sortedUnique(identity.identities),
        }
      : { kind: 'unattested', persona: identity.persona, reason: unattestedReason }
  return {
    wireAuthCustody,
    proberIdentity,
    ...(personaIdentities.length > 0
      ? { personaIdentities: personaIdentities.toSorted(byPersona) }
      : {}),
    ...(mintedBearers.length > 0 ? { mintedBearers: mintedBearers.toSorted(byPersona) } : {}),
  }
}

/** The plane one capture seals, as its capsule field: a capture handed no run-grant custody seals none. */
export const capturedCustodyOf = ({
  runGrantCustody,
  personaIdentities = new Map(),
  mintedBearers = new Map(),
}: Partial<CapsuleCustody>): { readonly runGrantCustody?: KisRunGrantCustody } =>
  runGrantCustody === undefined
    ? {}
    : {
        runGrantCustody: encodeCustodyPlane(
          runGrantCustody,
          encodePersonaIdentities(personaIdentities),
          undefined,
          [...mintedBearers].map(([persona, provenance]) => ({ persona, provenance })),
        ),
      }

function decodeVault(raw: unknown): PreRunVaultCustody | string {
  if (!isRec(raw)) return 'wire_auth_custody_not_object'
  if (raw.kind === 'unattested')
    return nonBlank(raw.reason)
      ? Object.freeze({ kind: 'unattested', reason: raw.reason })
      : 'wire_auth_custody_reason_blank'
  if (raw.kind !== 'attested' || !Array.isArray(raw.atomsByPersona))
    return 'wire_auth_custody_kind_unknown'
  const atomsByPersona = new Map<string, readonly WireBindingHmac[]>()
  for (const e of raw.atomsByPersona as readonly unknown[]) {
    if (!isRec(e) || !nonBlank(e.persona) || !nonBlankList(e.atomHmacs))
      return 'wire_auth_custody_entry_malformed'
    if (atomsByPersona.has(e.persona)) return 'wire_auth_custody_persona_duplicate'
    atomsByPersona.set(e.persona, Object.freeze(sortedUnique(e.atomHmacs) as WireBindingHmac[]))
  }
  return Object.freeze({ kind: 'attested', atomsByPersona })
}

type UnattestedReason = Extract<KisProberIdentity, { kind: 'unattested' }>['reason']
const isUnattestedReason = (v: unknown): v is UnattestedReason =>
  v === 'host_unattested' || v === 'identity_redacted'

function decodeIdentity(raw: unknown): ProberIdentityAttestation | string {
  if (!isRec(raw) || typeof raw.persona !== 'string') return 'prober_identity_malformed'
  const persona = raw.persona
  if (raw.kind === 'unattested')
    return isUnattestedReason(raw.reason)
      ? Object.freeze({ kind: 'unattested', persona })
      : 'prober_identity_reason_unknown'
  if (raw.kind !== 'attested' || !nonBlank(persona) || !nonBlankList(raw.identities))
    return 'prober_identity_malformed'
  return Object.freeze({ kind: 'attested', persona, identities: new Set(raw.identities) })
}

/** The recorded identities of every persona, canonically re-encoded; a string names why the plane is malformed. */
function decodePersonaIdentities(raw: unknown): readonly KisProberIdentity[] | string {
  if (raw === undefined) return []
  if (!Array.isArray(raw)) return 'persona_identities_not_list'
  const out = new Map<string, KisProberIdentity>()
  for (const entry of raw as readonly unknown[]) {
    const read = decodeIdentity(entry)
    if (typeof read === 'string' || !nonBlank(read.persona)) return 'persona_identities_malformed'
    const { persona } = read
    if (out.has(persona)) return 'persona_identities_persona_duplicate'
    const reason =
      isRec(entry) && isUnattestedReason(entry.reason) ? entry.reason : 'host_unattested'
    out.set(
      persona,
      read.kind === 'attested'
        ? { kind: 'attested', persona, identities: sortedUnique(read.identities) }
        : { kind: 'unattested', persona, reason },
    )
  }
  return [...out.values()]
}

/** The recorded adopted tokens, rebuilt field by field; a string names why the plane is malformed. */
function decodeMintedBearers(raw: unknown): readonly KisMintedBearer[] | string {
  if (raw === undefined) return []
  if (!Array.isArray(raw)) return 'minted_bearers_not_list'
  const out = new Map<string, KisMintedBearer>()
  for (const entry of raw as readonly unknown[]) {
    if (!isRec(entry) || !nonBlank(entry.persona) || !isRec(entry.provenance))
      return 'minted_bearers_malformed'
    const { persona, provenance } = entry
    const { kind, mintExchangeId, mintActorPersona, tokenHmac, sanitizedJwtClaims } = provenance
    if (
      kind !== 'minted_bearer' ||
      !nonBlank(mintExchangeId) ||
      !(mintActorPersona === null || nonBlank(mintActorPersona)) ||
      !nonBlank(tokenHmac) ||
      !(sanitizedJwtClaims === null || isRec(sanitizedJwtClaims))
    )
      return 'minted_bearers_malformed'
    if (out.has(persona)) return 'minted_bearers_persona_duplicate'
    out.set(persona, {
      persona,
      provenance: {
        ...{ kind, mintExchangeId, mintActorPersona, sanitizedJwtClaims },
        tokenHmac: tokenHmac as WireBindingHmac,
      },
    })
  }
  return [...out.values()]
}

/** The probe fact's persona of a capsule (`''` when the capsule carries no probe fact: never a foreign persona). */
function probePersonaOf(capsule: Readonly<Record<string, unknown>>): string {
  const probe = isRec(capsule.claims) ? capsule.claims.probe : undefined
  const facts = Array.isArray(capsule.facts) ? (capsule.facts as readonly unknown[]) : []
  const fact = facts.find(f => isRec(f) && f.exchangeId === probe)
  return isRec(fact) && typeof fact.actorPersona === 'string' ? fact.actorPersona : ''
}

/**
 * Decode a parsed capsule's `runGrantCustody` (E5 consumer). Absent: `unrecorded`, with the explicit fail-closed kernel
 * values a legacy capsule replays under. Present but malformed in any member: `malformed` (the reader refuses the capsule).
 */
export function decodeCustodyPlane(
  capsule: Readonly<Record<string, unknown>>,
): KisRunGrantCustodyRead {
  const raw = capsule.runGrantCustody
  if (raw === undefined)
    return Object.freeze({
      kind: 'unrecorded',
      vault: Object.freeze({ kind: 'unattested', reason: KIS_CUSTODY_UNRECORDED }),
      identity: Object.freeze({ kind: 'unattested', persona: probePersonaOf(capsule) }),
    })
  if (!isRec(raw)) return { kind: 'malformed', reason: 'run_grant_custody_not_object' }
  const vault = decodeVault(raw.wireAuthCustody)
  if (typeof vault === 'string') return { kind: 'malformed', reason: vault }
  const identity = decodeIdentity(raw.proberIdentity)
  if (typeof identity === 'string') return { kind: 'malformed', reason: identity }
  const personaIdentities = decodePersonaIdentities(raw.personaIdentities)
  if (typeof personaIdentities === 'string') return { kind: 'malformed', reason: personaIdentities }
  const mintedBearers = decodeMintedBearers(raw.mintedBearers)
  if (typeof mintedBearers === 'string') return { kind: 'malformed', reason: mintedBearers }
  // The validated plane re-encoded canonically (the withheld-identity reason kept), never the raw record verbatim.
  const reason = isRec(raw.proberIdentity) ? raw.proberIdentity.reason : undefined
  const plane = encodeCustodyPlane(
    { vault, identity },
    personaIdentities,
    isUnattestedReason(reason) ? reason : undefined,
    mintedBearers,
  )
  return Object.freeze({ kind: 'recorded', vault, identity, plane })
}

/**
 * Secret-free plane (`kis-sanitize.ts`). Vault atoms are run-scoped HMACs and persona handles (verbatim). An attested
 * identity is kept only when the capsule sanitizer `str` leaves every value byte-exact, so it still equals its wire
 * occurrences on replay; otherwise the whole attestation is withheld as `identity_redacted` (the kernel vetoes on an
 * unattested identity, so withholding never clears a veto the live kernel raised). Each persona's identities are withheld
 * by the same rule, one persona at a time. An adopted token's JWT claims pass the capsule's own `value` sanitizer; its
 * exchange id, handles and HMAC stay as they are. Idempotent.
 */
export function sanitizeCustodyPlane(
  plane: KisRunGrantCustody,
  str: (v: string) => string,
  value: (v: object) => object,
): KisRunGrantCustody {
  const withheld = (id: KisProberIdentity): KisProberIdentity =>
    id.kind !== 'attested' || id.identities.every(v => str(v) === v)
      ? id
      : { kind: 'unattested', persona: id.persona, reason: 'identity_redacted' }
  const { personaIdentities, proberIdentity, mintedBearers } = plane
  return {
    ...plane,
    proberIdentity: withheld(proberIdentity),
    ...(personaIdentities ? { personaIdentities: personaIdentities.map(withheld) } : {}),
    ...(mintedBearers
      ? {
          mintedBearers: mintedBearers.map(({ persona, provenance: p }) => ({
            persona,
            provenance: {
              ...p,
              sanitizedJwtClaims:
                p.sanitizedJwtClaims && { ...value(p.sanitizedJwtClaims) },
            },
          })),
        }
      : {}),
  }
}
