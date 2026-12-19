/**
 * PGI seam edge E5 (layer `verify/replay`, leaf): the Kernel-Input Snapshot codec of a settlement's run-grant custody
 * plane, the two probe-scoped host attestations the causal run-grant isolation kernel reads beside `priorRunGrants`
 * (`kernel/causal/run-grant-isolation.ts`):
 *   - `wireAuthCustody`: every persona's `pre_run_vault` atom HMACs over the whole run fact log (`PreRunVaultCustody`);
 *   - `proberIdentity`: the probe persona's host-attested identity values (`ProberIdentityAttestation`).
 * Both ride one optional capsule field (`runGrantCustody`), additive under the existing `KIS_SCHEMA_VERSION = 1` /
 * `KIS_CAUSAL_SCHEMA_VERSION` capsules: a capsule records the plane whole or not at all.
 *
 * Encoding is plain, canonical JSON (sorted, de-duplicated arrays; no `Map` / `Set`), so a v1 plain, v2 tagged and v3
 * content-addressed row of the same capsule carry byte-identical custody. Decoding is fail closed: a malformed plane
 * refuses the whole capsule, and a legacy capsule without one decodes to explicit `unattested` kernel values (no carrier
 * is ever subtracted, and the authority edge vetoes on the unattested identity), never a guessed attestation.
 */
import type { ProberIdentityAttestation } from '../../kernel/causal/authority-edge.ts'
import type { PreRunVaultCustody } from '../../kernel/causal/handle-flow.ts'
import type { WireBindingHmac } from '../../core/ports/kernel-host-ports.ts'
import type { RunGrantIsolationCustody } from '../coding-prove/prove-prior-run-custody.ts'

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

/** The capsule's run-grant custody plane (`KisSnapshotEnvelope.runGrantCustody`). */
export interface KisRunGrantCustody {
  readonly wireAuthCustody: KisPreRunVaultCustody
  readonly proberIdentity: KisProberIdentity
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

/** Canonical persisted plane of the host's live run-grant custody (lossless up to set order). */
export function encodeCustodyPlane(
  custody: RunGrantIsolationCustody,
  unattestedReason: UnattestedReason = 'host_unattested',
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
  return { wireAuthCustody, proberIdentity }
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
  // The validated plane re-encoded canonically (the withheld-identity reason kept), never the raw record verbatim.
  const reason = isRec(raw.proberIdentity) ? raw.proberIdentity.reason : undefined
  const plane = encodeCustodyPlane(
    { vault, identity },
    isUnattestedReason(reason) ? reason : undefined,
  )
  return Object.freeze({ kind: 'recorded', vault, identity, plane })
}

/**
 * Secret-free plane (`kis-sanitize.ts`). Vault atoms are run-scoped HMACs and persona handles (verbatim). An attested
 * identity is kept only when the capsule sanitizer `str` leaves every value byte-exact, so it still equals its wire
 * occurrences on replay; otherwise the whole attestation is withheld as `identity_redacted` (the kernel vetoes on an
 * unattested identity, so withholding never clears a veto the live kernel raised). Idempotent.
 */
export function sanitizeCustodyPlane(
  plane: KisRunGrantCustody,
  str: (v: string) => string,
): KisRunGrantCustody {
  const id = plane.proberIdentity
  if (id.kind !== 'attested' || id.identities.every(v => str(v) === v)) return plane
  return {
    ...plane,
    proberIdentity: { kind: 'unattested', persona: id.persona, reason: 'identity_redacted' },
  }
}
