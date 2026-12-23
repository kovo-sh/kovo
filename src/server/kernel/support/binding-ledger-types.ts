/**
 * OB-W1D: the pure sealed host binding-ledger value types (`layer: kernel`, type-only). The verify-layer ledger
 * (`prove-binding-ledger.ts`) produces and re-exports them; the kernel input (`TenancyCanaryInput.bindingLedger`) and
 * the KIS replay hydration carry the identical sealed value, so the kernel never imports `src/server/verify/**`.
 * No runtime code: every observation is re-checked by the host ledger before it is sealed.
 */
import type { SealedPlantedRow } from '../../../domain/persona.ts'
import type { DbOwnerCreateSpan } from '../causal/db-row-diff-types.ts'
import type { PrincipalCustodyKey } from './first-sight.ts'

/** A host order span of one exchange (`sentOrder < doneOrder`, both host stamps). */
export interface HostOrderSpan {
  readonly exchangeId: string
  readonly sentOrder: number
  readonly doneOrder: number
}

/** A request plane that carried a lineage value. */
export type LineagePlane = 'target' | 'body' | 'header'

/** One sealed host observation. Every exchange id names a host-recorded, host-stamped exchange. */
export type BindingObservation =
  | { readonly kind: 'owner_create'; readonly owner: PrincipalCustodyKey; readonly create: string }
  | {
      readonly kind: 'owner_readback'
      readonly owner: PrincipalCustodyKey
      readonly create: string
      readonly readback: string
    }
  | {
      readonly kind: 'bracket_span'
      readonly owner: PrincipalCustodyKey
      readonly listBefore: string
      readonly create: string
      readonly listAfter: string
    }
  | {
      readonly kind: 'id_lineage'
      readonly owner: PrincipalCustodyKey
      readonly value: string
      readonly mintedIn: string
      readonly carriedBy: string
      readonly planes: readonly LineagePlane[]
    }
  | {
      readonly kind: 'containment_edge'
      readonly owner: PrincipalCustodyKey
      readonly container: string
      readonly containerId: string
      readonly child: string
    }
  | {
      readonly kind: 'planted_row_custody'
      readonly holders: readonly PrincipalCustodyKey[]
      readonly row: SealedPlantedRow
      readonly readback: string
    }
  | {
      /** DB-BINDING S1: the host's DB span around the owner's create and the probe (`db-row-create-binding.ts`). */
      readonly kind: 'db_create_span'
      readonly owner: PrincipalCustodyKey
      readonly create: string
      readonly probe: string
      readonly span: DbOwnerCreateSpan
    }

/** What a host caller claims; the ledger re-derives the principal and every wire fact itself. */
export type BindingObservationClaim =
  | { readonly kind: 'owner_create'; readonly create: string }
  | { readonly kind: 'owner_readback'; readonly create: string; readonly readback: string }
  | {
      readonly kind: 'bracket_span'
      readonly listBefore: string
      readonly create: string
      readonly listAfter: string
    }
  | {
      readonly kind: 'id_lineage'
      readonly value: string
      readonly mintedIn: string
      readonly carriedBy: string
    }
  | {
      readonly kind: 'containment_edge'
      readonly container: string
      readonly containerId: string
      readonly child: string
    }
  | { readonly kind: 'planted_row_custody'; readonly plaintext: string; readonly readback: string }
  | { readonly kind: 'db_create_span'; readonly span: DbOwnerCreateSpan }

export type BindingLedgerRefusalCode =
  | 'exchange_unknown'
  | 'exchange_id_ambiguous'
  | 'unstamped_host_order'
  | 'stale_generation'
  | 'principal_not_host_attested'
  | 'method_mismatch'
  | 'status_mismatch'
  | 'principal_mismatch'
  | 'not_host_ordered'
  | 'create_unrecorded'
  | 'bracket_plane_mismatch'
  | 'lineage_value_unseen'
  | 'lineage_value_not_fresh'
  | 'lineage_unrecorded'
  | 'planted_row_unknown'
  | 'planted_row_unsealed'
  | 'planted_custody_disagreement'
  | 'planted_marker_sent_by_non_holder'
  | 'duplicate_observation'

export interface BindingLedgerRefusal {
  readonly claim: BindingObservationClaim
  readonly code: BindingLedgerRefusalCode
  readonly detail: string
}

/** One recorded observation; `anchor` is its latest-completing cited exchange (its host order position). */
export interface BindingLedgerEntry {
  readonly observation: BindingObservation
  readonly anchor: HostOrderSpan
}

/** The sealed stream: entries in deterministic host order, every refusal in record order; deep-frozen. */
export interface SealedBindingLedger {
  readonly entries: readonly BindingLedgerEntry[]
  readonly refusals: readonly BindingLedgerRefusal[]
}

/** One raw request header line as sent on the wire (HAR 1.2 `{ name, value }`, recorded order). */
export interface WireHeaderLine {
  readonly name: string
  readonly value: string
}

/**
 * Host custody of one ledger-cited exchange: its host order span, the host-attested principal (`null`: none, e.g. a
 * lineage carrier another party sent), the sender's host role tier (`actorRole`, never a script role tag), the raw
 * request headers as sent on the wire, and the host credential fingerprint.
 */
export interface SealedBindingPrincipal {
  readonly span: HostOrderSpan
  readonly principal: PrincipalCustodyKey | null
  readonly roleTier: string | null
  readonly wireHeaders: readonly WireHeaderLine[]
  readonly credentialFingerprint: string | null
}

/** The sealed host binding ledger: the observation stream plus the custody of every exchange it cites (host order). */
export interface SealedHostBindingLedger extends SealedBindingLedger {
  readonly principals: readonly SealedBindingPrincipal[]
}
