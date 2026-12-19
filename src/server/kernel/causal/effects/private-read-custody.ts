/**
 * CC-W1D: the canary-less private-read custody evaluator behind `read_disclosure`'s `projection_differential` mode
 * (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM, zero-regex, zero-wordlist). With no host-minted secret, the
 * only proof that a served value is PRIVATE to its custodian is the recorded wire: custody is derived from cited and
 * uncited sealed exchanges alone. There is deliberately no seed / isolation attestation input: a runner claim that a
 * row is tenant-private never stands in for a wire fact. Per entity (one {@link ProjectionDisclosureTarget}):
 *  - R1 custody leaf: the custodian's (privileged) read is served whole and binds an identifier-shaped entity handle
 *    plus a non-trivial string / number leaf (a boolean / null carries at most one viewer-relative bit).
 *  - R2 non-owner-only taint: no projected exchange whose principal is not wire-BOUND to the custodian's (the viewer,
 *    a third member, an anonymous caller, an unobserved credential) ever sent or was served the leaf, in any host
 *    order, except the cited exposures themselves; an unprojectable fact taints. Only the custodian's own wire is
 *    exempt, so a shared catalog row, a members-wide library item or a value the viewer already saw is no disclosure.
 *  - R3 anonymous control: an anonymous read of the exposure target never shows the leaf (a public value is no leak).
 *  - R4 viewer withholding: the viewer's canonical read never shows the leaf and is a wire `401` / `403` or binds the
 *    same entity with the leaf absent or masked (a read the viewer is already served is no boundary).
 *  - R5 exposure binding: the viewer's exposure is served, never sends the leaf (an echo is a reflection), binds the
 *    same typed handle and serves the identical typed scalar (`42` never stands for `"42"`).
 *  - R6 per-entity custody: entities are pairwise distinct and their leaves pairwise differ (coercion-closed), so a
 *    shared constant / default is never a disclosure.
 * Host order, wholeness and the quiet window stay the caller's obligation tree; checks run in the caller's legacy
 * order (R3 / R5 anonymity, R1, R4, R5, R3 exposure, R2) so each pre-existing reject keeps its reason.
 */
import type { CustodyArm, FactEvidenceProjection } from '../../support/typed-outcome.ts'
import {
  bindCreatedEntity,
  entityBoundAt,
  readCodecPath,
  type CodecDocument,
  type CodecLeaf,
  type CodecPath,
  type EntityHandle,
} from '../entity-binding.ts'

/** Where a read binds its entity handle and serves the disclosed leaf (positional codec paths only). */
export interface DisclosureReadSite {
  readonly entityPath: CodecPath
  readonly fieldPath: CodecPath
}

/** One entity: the custodian's privileged read, the viewer's canonical and exposure reads, the anonymous control. */
export interface ProjectionDisclosureTarget {
  readonly privileged: CustodyArm
  readonly lowBefore: CustodyArm
  readonly exposure: CustodyArm
  readonly anonControl: CustodyArm
}

/**
 * The raw-wire readings custody needs, supplied by `read-disclosure-effect.ts` (required members only; this module
 * never imports it back, so the effect files stay acyclic).
 */
export interface PrivateReadWire {
  /** The arm's whole JSON response as a codec document (anything else `unobserved`). */
  readonly document: (arm: CustodyArm) => CodecDocument
  /** Only `false` rules out that the response shows `needle` (raw, decoded or escaped). */
  readonly shows: (arm: CustodyArm, needle: string) => boolean
  /** Whether the request sent `needle`; `null` is never ruled out. */
  readonly sends: (arm: CustodyArm, needle: string) => boolean | null
  readonly served: (arm: CustodyArm) => boolean
  readonly denied: (arm: CustodyArm) => boolean
  readonly anonymous: (arm: CustodyArm) => boolean
}

export type PrivateReadReject =
  | 'exposure_anonymous'
  | 'anon_not_anonymous'
  | 'privileged_unserved'
  | 'entity_unbound'
  | 'trivial_leaf'
  | 'baseline_exposed'
  | 'baseline_not_denied_or_masked'
  | 'exposure_unserved'
  | 'exposure_echoes_value'
  | 'exposure_entity_unbound'
  | 'exposure_unread'
  | 'exposure_scalar_mismatch'
  | 'anon_exposed'
  | 'value_held_by_non_owner'
  | 'targets_share_entity'
  | 'constant_projection'

/** One custodied entity: its bound handle and the private leaf the viewer was served. */
export interface CustodiedLeak {
  readonly handle: EntityHandle
  readonly leaf: CodecLeaf
}
export type PrivateReadCustody =
  | { readonly ok: true; readonly leak: CustodiedLeak }
  | { readonly ok: false; readonly reason: PrivateReadReject }

const rejected = (reason: PrivateReadReject): PrivateReadCustody =>
  Object.freeze({ ok: false, reason })

/** Canonical text of a leaf (`42` and `"42"` share it, so a coerced copy still vetoes). */
const leafText = (leaf: CodecLeaf): string => (leaf.kind === 'null' ? 'null' : String(leaf.value))

/** Exact typed scalar equality (`number` and `string` never coerce). */
function sameScalar(a: CodecLeaf, b: CodecLeaf): boolean {
  if (a.kind === 'null' || b.kind === 'null') return a.kind === b.kind
  return a.kind === b.kind && a.value === b.value
}
/** Coercion-closed equality: a leaf `"42"` and a leaf `42` are one constant. */
function looselySame(a: CodecLeaf, b: CodecLeaf): boolean {
  if (a.kind === 'null' || b.kind === 'null') return a.kind === b.kind
  return String(a.value) === String(b.value)
}
const sameHandle = (a: EntityHandle, b: EntityHandle): boolean =>
  a.kind === b.kind && a.value === b.value

/** R4: the viewer's canonical read withholds the leaf (wire-denied, or the same bound entity with it absent). */
function viewerWithholds(
  wire: PrivateReadWire,
  site: DisclosureReadSite,
  arm: CustodyArm,
  leak: CustodiedLeak,
): PrivateReadReject | null {
  if (wire.shows(arm, leafText(leak.leaf))) return 'baseline_exposed'
  if (wire.denied(arm)) return null
  if (!wire.served(arm)) return 'baseline_not_denied_or_masked'
  const bound = entityBoundAt({ path: site.entityPath, handle: leak.handle }, wire.document(arm))
  return bound.ok ? null : 'entity_unbound'
}

/**
 * R2 (non-owner-only taint): whether any projected exchange off the custodian's wire-bound principal sent or was
 * served `text`. Exempt: the cited `exposures` (the disclosure itself), the custodian's read, and exchanges `bind`
 * attests share the custodian's principal; every other fact (an unprojectable one included) is a non-owner sight.
 */
function nonOwnerHeld(
  p: FactEvidenceProjection,
  wire: PrivateReadWire,
  custodian: CustodyArm,
  exposures: ReadonlySet<string>,
  text: string,
): boolean {
  return p.facts.some(fact => {
    // The custodian's own read is its custody (`bind` never binds an arm to itself).
    if (exposures.has(fact.exchangeId) || fact.exchangeId === custodian.fact.exchangeId)
      return false
    const arm = p.arm(fact)
    if (arm === null) return true
    const owner = p.view.bind(custodian.ref, arm.ref, ['principal'], { baseline: null })
    if (!('kind' in owner)) return false
    return wire.sends(arm, text) !== false || wire.shows(arm, text)
  })
}

/**
 * R1-R5 for one entity: the custodied leak the viewer was served, or the first unmet rule's reason. `exposures` are
 * every exposure exchange the effect cites (exempt from R2's taint).
 */
export function evaluatePrivateReadCustody(
  p: FactEvidenceProjection,
  wire: PrivateReadWire,
  sites: { readonly privileged: DisclosureReadSite; readonly exposure: DisclosureReadSite },
  t: ProjectionDisclosureTarget,
  exposures: ReadonlySet<string>,
): PrivateReadCustody {
  if (wire.anonymous(t.exposure)) return rejected('exposure_anonymous')
  if (!wire.anonymous(t.anonControl)) return rejected('anon_not_anonymous')
  if (!wire.served(t.privileged)) return rejected('privileged_unserved')
  const priv = wire.document(t.privileged)
  const bound = bindCreatedEntity(priv, sites.privileged.entityPath)
  if (!bound.ok) return rejected('entity_unbound')
  const read = readCodecPath(priv, sites.privileged.fieldPath)
  if (!read.ok) return rejected('privileged_unserved')
  if (read.leaf.kind !== 'string' && read.leaf.kind !== 'number') return rejected('trivial_leaf')
  const leak: CustodiedLeak = Object.freeze({ handle: bound.binding.handle, leaf: read.leaf })
  const text = leafText(leak.leaf)
  const withheld = viewerWithholds(wire, sites.privileged, t.lowBefore, leak)
  if (withheld !== null) return rejected(withheld)
  if (!wire.served(t.exposure)) return rejected('exposure_unserved')
  if (wire.sends(t.exposure, text) !== false) return rejected('exposure_echoes_value')
  const exposed = wire.document(t.exposure)
  if (!entityBoundAt({ path: sites.exposure.entityPath, handle: leak.handle }, exposed).ok)
    return rejected('exposure_entity_unbound')
  const shown = readCodecPath(exposed, sites.exposure.fieldPath)
  if (!shown.ok) return rejected('exposure_unread')
  if (!sameScalar(shown.leaf, leak.leaf)) return rejected('exposure_scalar_mismatch')
  if (wire.shows(t.anonControl, text)) return rejected('anon_exposed')
  if (nonOwnerHeld(p, wire, t.privileged, exposures, text))
    return rejected('value_held_by_non_owner')
  return Object.freeze({ ok: true, leak })
}

/** R6: `leak` is a new entity with a leaf no earlier custodied entity shares (coercion-closed). */
export function custodyDistinct(
  earlier: readonly CustodiedLeak[],
  leak: CustodiedLeak,
): PrivateReadReject | null {
  if (earlier.some(l => sameHandle(l.handle, leak.handle))) return 'targets_share_entity'
  if (earlier.some(l => looselySame(l.leaf, leak.leaf))) return 'constant_projection'
  return null
}
