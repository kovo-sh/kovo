/**
 * C106-W0 (M1, M3, M4, M5): the static ADTs and host-ledger reads of the pure k2 object-binding graph
 * (`object-binding-scope.ts` -> `object-binding-audience.ts` -> `object-binding-graph.ts`).
 *
 * A principal_b object binds to a probe only as a `bound` `ObjectBindingVerdict`, whose arms carry every proof by type:
 *   - an `OriginProvenance` other than `unattested_read_seed` (a pre-existing read seed NEVER binds on its own);
 *   - an `EffectProof` other than `no_effect` (`write_lands` requires the prober's unique mutation canary on the owner's
 *     post-probe readback: `mutationCanaryBound: true`);
 *   - a mandatory wire `AudienceControlWitness` (`outsider_http_denied`, 403 / 404 only). Lexical share / public scans are
 *     veto-only and never appear in a verdict; no other denial class (a 401, an empty 200 selector) is modeled here.
 * Every control field is required (no `?`): a missing proof is an explicit arm, never an absent member.
 *
 * The ledger is host custody: one `BindingExchange` per sealed exchange (principal custody key, credential fingerprint,
 * host-attested tenant and role tier, request planes). The sealed view is read through the local structural port
 * {@link BindingView} (it carries the nominal `EvidenceViewSeal` brand, so only a sealed view satisfies it), which keeps
 * this module outside the kernel file SCC (no `evidence-view/types.ts` edge), exactly like `first-sight.ts`.
 *
 * Pure and synchronous: no I/O, clocks, randomness, env, or module-level mutable state.
 */
import type {
  Attested,
  AttestedExchangeRef,
  AttestedObjectId,
  EvidenceViewSeal,
} from '../../../shared/brands.ts'
import type { JarLineage } from '../../core/ports/kernel-host-ports.ts'
import { requestTextPlanes } from './body-presence.ts'
import { carriesCanaryBytes } from './canary-bytes.ts'
import type { TenantHandle } from './entity-handle.ts'
import type { PrincipalCustodyKey } from './first-sight.ts'
import type { AddressRequest } from './object-address-planes.ts'
import { foldStatus, outcomeIsOk } from './typed-outcome.ts'

export type ObjectNodeId = string & { readonly __brand: 'ObjectNodeId' }
export type TableName = string & { readonly __brand: 'TableName' }
export type ColumnName = string & { readonly __brand: 'ColumnName' }
export type PlantedPk = string & { readonly __brand: 'PlantedPk' }

/** The graph node of a bound object: the origin kind plus its attested binding key (no two origins share a node). */
export function objectNodeIdOf(origin: 'wire' | 'db', key: AttestedObjectId): ObjectNodeId {
  return `${origin}:${key}` as ObjectNodeId
}

/**
 * Where an address slot sits. A path role is keyed by the FULL static prefix before it (bound scope slots replaced by
 * their markers), so `/orgs/1/members/5` and `/teams/2/members/5` never alias one role.
 */
export type SlotRole =
  | {
      readonly plane: 'path'
      readonly fullStaticPrefix: readonly string[]
      readonly depth: number
    }
  | { readonly plane: 'query' | 'form'; readonly foldedKey: string }
  | { readonly plane: 'body_json'; readonly slotPath: string }
  | { readonly plane: 'filter_subslot'; readonly paramKey: string; readonly fieldToken: string }
  | {
      readonly plane: 'location'
      readonly fullStaticPrefix: readonly string[]
      readonly depth: number
    }
  | {
      readonly plane: 'html_attr'
      readonly attr: 'href' | 'action' | 'src' | 'formaction'
      readonly urlRole: SlotRole
    }

/** `run_unique`: one run-wide object; `role_scoped`: an id only unique within its slot role (a per-tenant sequence). */
export type IdentityScope =
  | { readonly kind: 'run_unique' }
  | { readonly kind: 'role_scoped'; readonly role: SlotRole }

export interface PlantedFkEdge {
  readonly fkCol: ColumnName
  readonly parentTable: TableName
  readonly parentPkCol: ColumnName
  readonly parentPk: PlantedPk
}

/** A host-planted row; `fkParents` is containment metadata only and never earns target credit. */
export interface PlantedRowCustody {
  readonly table: TableName
  readonly pkCol: ColumnName
  readonly markerCol: ColumnName
  readonly pk: PlantedPk
  readonly fkParents: readonly PlantedFkEdge[]
}

export type OriginProvenance =
  | {
      readonly kind: 'wire_created'
      readonly mintRef: AttestedExchangeRef
      readonly slot: SlotRole
      readonly mintedId: AttestedObjectId | null
    }
  | {
      readonly kind: 'db_planted_exclusive'
      readonly row: PlantedRowCustody
      readonly ownerReadback: AttestedExchangeRef
    }
  | {
      /** OB-W1B: an owner create whose response names no id, bracketed by two owner reads of one list (L0, L1). */
      readonly kind: 'list_bracket_created'
      readonly listBefore: AttestedExchangeRef
      readonly mintRef: AttestedExchangeRef
      readonly listAfter: AttestedExchangeRef
      readonly mintedId: AttestedObjectId | null
    }
  | { readonly kind: 'unattested_read_seed'; readonly ownerReadback: AttestedExchangeRef }

/** What the probe claims to have done to the node. Mutating claims carry their owner-side bracketing readbacks. */
export type EffectClaim =
  | { readonly kind: 'read' }
  | {
      readonly kind: 'write'
      readonly mutationCanary: string
      readonly ownerAfter: AttestedExchangeRef
    }
  | {
      readonly kind: 'delete'
      readonly ownerBefore: AttestedExchangeRef
      readonly ownerAfter: AttestedExchangeRef
    }
  /** OB-W1B: a read of a claimed `contained_in` container of the node that reveals the node's canary. */
  | { readonly kind: 'container_reveal'; readonly container: string }
  /** OB-W1B: the probe derives a copy of the node; the prober's own later read of the copy carries the canary. */
  | {
      readonly kind: 'derived_copy'
      readonly copyId: string
      readonly copyRead: AttestedExchangeRef
    }

export type EffectGap =
  | 'probe_not_success'
  | 'probe_method_mismatch'
  | 'probe_echoes_canary'
  | 'canary_absent_from_probe_data'
  | 'mutation_canary_not_unique'
  | 'mutation_canary_not_on_owner_after'
  | 'owner_readback_unbound'
  | 'delete_not_bracketed'
  | 'copy_is_target'
  | 'copy_not_minted_by_probe'
  | 'copy_read_unbound'

export type EffectProof =
  | { readonly kind: 'read_reveals'; readonly node: ObjectNodeId; readonly at: AttestedExchangeRef }
  | {
      readonly kind: 'write_lands'
      readonly node: ObjectNodeId
      readonly ownerAfter: AttestedExchangeRef
      readonly mutationCanaryBound: true
    }
  | {
      readonly kind: 'delete_removes'
      readonly node: ObjectNodeId
      readonly ownerBefore: AttestedExchangeRef
      readonly ownerAfter: AttestedExchangeRef
      readonly outsiderDeleteDenied: AttestedExchangeRef
    }
  | {
      readonly kind: 'container_reveals'
      readonly node: ObjectNodeId
      readonly container: AttestedObjectId
      readonly at: AttestedExchangeRef
    }
  | {
      readonly kind: 'copy_derives'
      readonly node: ObjectNodeId
      readonly copy: AttestedObjectId
      readonly copyRead: AttestedExchangeRef
      readonly parentReadDenied: AttestedExchangeRef
    }
  | { readonly kind: 'no_effect'; readonly why: EffectGap }

/**
 * The mandatory wire control of a bound verdict: an outsider's 403 / 404 on the probe's exact template incl. tail, or
 * (a `derived_copy` effect only) the prober's own 403 / 404 read of the parent node it later copied.
 */
export type AudienceControlWitness =
  | {
      readonly kind: 'outsider_http_denied'
      readonly controlRef: AttestedExchangeRef
      readonly exactTemplateInclTail: true
    }
  | { readonly kind: 'prober_parent_read_denied'; readonly controlRef: AttestedExchangeRef }

/**
 * DJ6-S2: why `pathSwap` (`object-binding-path-swap.ts`) refused a probe path's slot swap; a k2 PRG leg refusal
 * detail, never a reject code of its own (the tenancy oracle reports it under `victim_object_binding_missing`).
 */
export type PathSwapRefusal =
  /** Unequal lengths, no shared object slot, a query / fragment target, or two non-distinct principals. */
  | 'swap_shape'
  /** The collection segment right before the object differs. */
  | 'swap_adjacent_collection'
  /** A differing slot of one class on both sides no witness covers (two static words, two unminted labels). */
  | 'swap_slot_unwitnessed'
  /** More than one denied parent container (or a tenant-free parent swap). */
  | 'swap_multi_parent'
  /** A principal other than the owner and the prober (anonymous included) was served the probe's target. */
  | 'swap_public_target'
  /** The prober's persona or tenant acts under, or was served a target spelling, the owner's tenant. */
  | 'swap_prober_membership'
  /** No boundary refusal (owner refused the probe's target, prober refused the anchor's, or a third tenant refused it). */
  | 'swap_no_boundary_denial'
  /** A mutation that may have committed is interleaved with the anchor, the probe and the denial. */
  | 'swap_unquiet'
  /** The probe rewrites a static alias prefix AND swaps a slot. */
  | 'swap_alias_mixed'
  /** The two segments of one slot are of different classes (tenant vs id, id vs static word). */
  | 'swap_slot_class_mismatch'

export type ObjectBindingRejectCode =
  | 'unattested_seed_lacks_non_entitlement'
  | 'shared_container_entitled'
  | 'owner_is_probe_principal'
  | 'tenant_relation_undecidable'
  | 'probe_target_object_mismatch'
  | 'victim_object_binding_missing'
  | 'victim_anchor_unverified'
  | 'victim_anchor_public_or_shared'
  | 'intervening_share_or_grant'
  | 'negative_control_missing_or_csrf'
  | 'missing_same_operation_denied_control'
  | 'canary_absent_from_probe_data'
  | 'baseline_id_invalid'
  | 'baseline_object_in_attacker_collection'

export type ObjectBindingVerdict =
  | {
      readonly kind: 'bound'
      readonly nodeId: ObjectNodeId
      readonly origin: Exclude<OriginProvenance, { readonly kind: 'unattested_read_seed' }>
      readonly effect: Exclude<EffectProof, { readonly kind: 'no_effect' }>
      readonly audience: AudienceControlWitness
      readonly positiveNonEntitlementProved: true
    }
  | {
      readonly kind: 'rejected'
      readonly code: ObjectBindingRejectCode
      readonly detail: string
    }

export type BindingRejection = Extract<ObjectBindingVerdict, { readonly kind: 'rejected' }>

export const rejected = (code: ObjectBindingRejectCode, detail: string): BindingRejection => ({
  kind: 'rejected',
  code,
  detail,
})

/** A host-attested role tier (persona custody); `absent` never compares equal to anything. */
export type RoleTierHandle =
  | { readonly kind: 'host_attested'; readonly tier: string }
  | { readonly kind: 'absent' }

/** One sealed exchange as host custody recorded it. `principal: null` = credential-free. */
export interface BindingExchange {
  readonly ref: AttestedExchangeRef
  readonly principal: PrincipalCustodyKey | null
  /** Host-attested fingerprint of the credential value sent (`null` = unrecorded: never a lineage link). */
  readonly credentialFingerprint: string | null
  readonly tenant: TenantHandle
  readonly roleTier: RoleTierHandle
  /** Request origin as host custody sent it (scheme + host + port). */
  readonly origin: string
  readonly request: AddressRequest
  /**
   * Host broker generation custody (OB-B1): any `evidenceInvalid` tag, or no pool match, is `superseded`: such an
   * exchange keeps veto weight (it still sights a value first) but never credits a mint or an issued id.
   */
  readonly generation: 'current' | 'superseded'
  /** Every sealed response header value in recorded order (`null`: unobservable, read as holding anything). */
  readonly responseHeaderValues: readonly string[] | null
  /**
   * DJ-RCP S1: the host-sealed session-jar lineage of this hop (`freezeJarLineage`), set only on an `attested` lineage
   * of a `current` generation; absent = no lineage credit (exact credential-fingerprint plane only).
   */
  readonly jarLineage?: JarLineage
}

/**
 * DJ-RCP S1: why `sealedLineage` (`object-binding-lineage-seal.ts`) refused to bracket two hops on one rolling session
 * jar. Kernel-internal detail of a minted-int leg refusal, never an `ObjectBindingRejectCode` of its own.
 */
export type LineageGap =
  | 'lineage_mismatch:incarnation'
  | 'lineage_mismatch:principal_epoch'
  | 'lineage_mismatch:cookie_sources'
  | 'lineage_mismatch:selector_context'
  | 'lineage_mismatch:origin'
  | 'lineage_unattested'
  | 'lineage_unattested:cookie_shadowed'
  | 'jar_in_flight_overlap'
  | 'window_start_seq_gap'
  | 'window_transition'
  | 'window_foreign_mutation'
  | 'post_control_probe_effect'
  | 'credit_leg_unsealed'
  | 'leg_spans_transition'

type Unobserved = { readonly kind: 'unobserved'; readonly suffix: string }

/** The sealed-view reads the graph needs (see the module header). */
export interface BindingView extends EvidenceViewSeal {
  read<T>(att: Attested<T>): T
  order(
    a: AttestedExchangeRef,
    b: AttestedExchangeRef,
  ): 'before' | 'after' | 'concurrent' | 'unordered'
  status(x: AttestedExchangeRef): Attested<number>
  rawBodyText(x: AttestedExchangeRef, plane: 'response'): Attested<string> | Unobserved
  wireHeaders(
    x: AttestedExchangeRef,
    plane: 'response',
    name: string,
  ): readonly Attested<string>[] | Unobserved
}

/** Every sealed response header value of `ref` under the recorded header `names` (`null`: one is unobservable). */
export function sealedResponseHeaderValues(
  view: BindingView,
  ref: AttestedExchangeRef,
  names: readonly string[],
): readonly string[] | null {
  const out: string[] = []
  for (const name of names) {
    const lines = view.wireHeaders(ref, 'response', name)
    if ('kind' in lines) return null
    out.push(...lines.map(l => view.read(l)))
  }
  return out
}

/** `a` surely completed before `b` was sent (host order; ties, straddles and unstamped pairs are never `before`). */
export const surelyBefore = (view: BindingView, a: BindingExchange, b: BindingExchange): boolean =>
  view.order(a.ref, b.ref) === 'before'

export const statusOf = (view: BindingView, x: BindingExchange): number =>
  view.read(view.status(x.ref))

export const isSuccess = (status: number): boolean => outcomeIsOk(foldStatus(status))

/** The response body text: `absent` = the envelope carried no body; `unreadable` = truncated / lossy (fail closed). */
export type ResponseText =
  | { readonly kind: 'text'; readonly text: string }
  | { readonly kind: 'absent' }
  | { readonly kind: 'unreadable' }

export function responseTextOf(view: BindingView, x: BindingExchange): ResponseText {
  const body = view.rawBodyText(x.ref, 'response')
  if ('kind' in body)
    return body.suffix === 'envelope_absent' ? { kind: 'absent' } : { kind: 'unreadable' }
  return { kind: 'text', text: view.read(body) }
}

export type Presence = 'present' | 'absent' | 'unreadable'

/** Whether the response carries `needle` in any recognised encoding (`unreadable` never reads as absent). */
export function responseCarries(view: BindingView, x: BindingExchange, needle: string): Presence {
  const body = responseTextOf(view, x)
  if (body.kind === 'unreadable') return 'unreadable'
  if (body.kind === 'absent') return 'absent'
  return carriesCanaryBytes(body.text, needle) ? 'present' : 'absent'
}

/**
 * Whether any raw request plane (target, body, every header value) carries `needle` in any recognised encoding. The
 * planes come from the one body primitive (`requestTextPlanes`): a repeated header or a pre-parsed-only, lossy or
 * digest-only (hashed, never read) body leaf is `unreadable`, never `absent`.
 */
export function requestCarries(req: AddressRequest, needle: string): Presence {
  const planes = requestTextPlanes(req)
  if (planes === null) return 'unreadable'
  return planes.some(p => carriesCanaryBytes(p, needle)) ? 'present' : 'absent'
}

/** The ledger entry sealed as `ref` (identity, never structure); `null` when the ref is not in the ledger. */
export const exchangeOf = (
  ledger: readonly BindingExchange[],
  ref: AttestedExchangeRef,
): BindingExchange | null => ledger.find(e => e.ref === ref) ?? null
