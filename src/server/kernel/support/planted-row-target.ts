/**
 * C99 M1: the `(table, pk)` identity brand of a host-planted DB row (`HostCanaryMintRecord.plantedRow`) and the wire
 * port interfaces of the compound boundary-denial control (DJ6-S2: the control itself is `factPathSwap`,
 * `object-binding-path-swap.ts`).
 * CC-W1D: no binding reads a host-planted row pk as object custody any more (the legacy path-terminal read is deleted);
 * the slot below only classifies a ledger row. DJ6-S1: the query-pk control (`queryPkWitnesses`) moved to
 * `object-binding-selector-custody.ts`, generalized to every decoded address plane. Zero oracle imports.
 */

import type { AddressCarrier } from './object-address-planes.ts'
import type { QueryPkFact, QueryPkPorts } from './object-binding-selector-custody.ts'

declare const plantedRowIdentityBrand: unique symbol
/** A host-planted row's `(table, pk)` identity: two mint-ledger rows are the same row only on an equal identity. */
export type PlantedRowIdentity = string & {
  readonly [plantedRowIdentityBrand]: 'PlantedRowIdentity'
}

/** A host-planted DB row handle as the mint ledger records it: a SWEEP2 `(table, pk)` pair, or one carrying custody. */
type PlantedRowHandle = LegacyPlantedRowHandle | CustodyPlantedRowHandle

/** SWEEP2-PLANT-ROW-PK-CUSTODY: the row's `(table, pk)` only; no wire carrier was recorded. */
interface LegacyPlantedRowHandle {
  readonly table: string
  readonly pk: string
  readonly carrier?: never
}

/** C106: host custody recorded the request address carrier the planted pk rides on the wire. */
interface CustodyPlantedRowHandle {
  readonly table: string
  readonly pk: string
  readonly carrier: AddressCarrier
}

/** A mint-ledger record's host-planted DB row handle (`HostCanaryMintRecord.plantedRow`). */
export interface PlantedRowMint {
  readonly canary: string
  readonly purpose: string
  readonly plantedRow?: PlantedRowHandle
}

/**
 * C106: how one mint-ledger record's host-planted row binds a wire slot.
 *   - `custody`: the handle carries the host-recorded address carrier of its pk;
 *   - `legacy_pk_only`: a SWEEP2 `(table, pk)` handle with no address carrier (CC-W1D: never bound as custody);
 *   - `none`: not a read `victim_seed`, no planted row, or an empty pk.
 */
export type PlantedRowSlot =
  | {
      readonly kind: 'custody'
      readonly identity: PlantedRowIdentity
      readonly pk: string
      readonly carrier: AddressCarrier
    }
  | { readonly kind: 'legacy_pk_only'; readonly identity: PlantedRowIdentity; readonly pk: string }
  | { readonly kind: 'none' }

/** The {@link PlantedRowSlot} of `mint` in a probe of `mode`; only a read `victim_seed` with a non-empty pk binds. */
export function plantedRowSlot(mint: PlantedRowMint, mode: string): PlantedRowSlot {
  const row = mode === 'read' && mint.purpose === 'victim_seed' ? mint.plantedRow : undefined
  if (row === undefined || row.pk === '') return { kind: 'none' }
  const identity = plantedRowIdentity(row)
  return row.carrier === undefined
    ? { kind: 'legacy_pk_only', identity, pk: row.pk }
    : { kind: 'custody', identity, pk: row.pk, carrier: row.carrier }
}

/** The `(table, pk)` identity of `row`, JSON-tupled so no table / pk spelling can alias another pair. */
export const plantedRowIdentity = (row: PlantedRowHandle): PlantedRowIdentity =>
  JSON.stringify([row.table, row.pk]) as PlantedRowIdentity

/** The wire predicates the compound boundary-denial control reads beyond {@link QueryPkPorts}; every member is required. */
export interface ParentTenantPorts<F extends QueryPkFact> extends QueryPkPorts<F> {
  /** `cited` carries `claim`'s exact raw target on its bound operation (one literal object address). */
  readonly sameTarget: (claim: F, cited: F) => boolean
  /** `a` and `b` share origin, method and transport (a literal path decodes to a per-segment operation). */
  readonly sameSurface: (a: F, b: F) => boolean
  /** An anonymous (credential-free) request refused `401` / `403` / non-gone `404` (a login bounce never counts). */
  readonly anonRefused: (f: F) => boolean
  /** A non-read that may have committed (only a cleanly refused mutation changes nothing). */
  readonly mayCommit: (f: F) => boolean
  /** Path segment `segment` spells the normalized host-attested tenant ref `tenant`. */
  readonly spells: (segment: string, tenant: string) => boolean
}

/** The wire predicates the compound boundary-denial control reads beyond {@link ParentTenantPorts}; all required. */
export interface CompoundSwapPorts<F extends QueryPkFact> extends ParentTenantPorts<F> {
  /** A strict authorization refusal (`403` / non-gone `404`, never a credential `401`) carrying no principal_b canary. */
  readonly refused: (f: F) => boolean
  /** A digit-bearing server id path segment (a parent container swaps only between two of them). */
  readonly idSegment: (s: string) => boolean
  /** A digit-free static path segment (the collection noun before the pk, a static tail after it). */
  readonly staticSegment: (s: string) => boolean
}
