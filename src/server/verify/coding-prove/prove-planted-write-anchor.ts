/**
 * The planted-row anchor of a canary-less cross-tenant write (`layer: verify`, selection only). A victim object the
 * scan never created over HTTP (a lab `DbPlant` row, or a pre-existing seed row `kovo-db-plant --adopt-markers`
 * attested from the live DB) has no served create, so the run log holds no seed create to anchor on. Its custody is the
 * host's own: the owner persona's `seedRows` (`PlantedRowCustody`, vaulted from DB plant / adoption).
 *
 * The anchor is the owner's EARLIEST tagged pre-probe `beforeRead` when, and only when:
 *  - its 2xx response returns exactly one owner seed marker under host DB custody (`plantedRowSlotOf` custody), verbatim,
 *    without the read sending it;
 *  - that custody row's primary key is an exact path segment of the probe (the probe addresses the planted row);
 *  - no principal outside the marker's owner ever sent the marker (this round, or anywhere on the run-wide host fact
 *    log): the prober never wrote the value the owner reads back.
 * The host only picks the read: the kernel's `host_planted` entity custody (`assessPlantedEntityCustody`) re-checks the
 * pk binding, the slot, the order and every control, and `victimAnchorOf` names the `planted_row` anchor itself.
 */
import { norm } from '../inline/live-tenancy-baseline-helpers.ts'
import {
  custodyRowOf,
  type PlantedRowRef,
  markerSentByNonOwner,
  originProvenanceOf,
  plantedRowSlotOf,
  requestCarriesMarker,
  roundSendOf,
  type MarkerSendRecord,
} from './prove-db-plant-binding.ts'
import type { CodingProvePersonaInfo } from './prove-host-core.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'
import { isHttp2xx } from './prove-request-targets.ts'

/** The owner's planted-row read the canary-less write anchors on (with its custody row), or why none is selected. */
export type PlantedWriteAnchor =
  | {
      readonly kind: 'planted'
      readonly read: RecordedProveExchange
      readonly row: PlantedRowRef & { readonly plaintext: string }
    }
  | { readonly kind: 'none' }
  | { readonly kind: 'ambiguous' }

const NONE: PlantedWriteAnchor = { kind: 'none' }

const pathSegmentsOf = (pathAndQuery: string): readonly string[] =>
  (pathAndQuery.split('?')[0] ?? '').split('/')

/**
 * The planted-row anchor of `read` (the owner's earliest pre-probe read, `owner` its persona) for `probe`
 * (module doc). `runSends` is the run-wide host fact log's request planes.
 */
export function plantedWriteAnchorOf(
  owner: CodingProvePersonaInfo,
  read: RecordedProveExchange,
  probe: RecordedProveExchange,
  exchanges: readonly RecordedProveExchange[],
  runSends: readonly MarkerSendRecord[],
): PlantedWriteAnchor {
  if (!owner.authenticated || owner.tenant === null || !isHttp2xx(read.status)) return NONE
  const target = pathSegmentsOf(probe.pathAndQuery)
  const sends = [...exchanges.map(roundSendOf), ...runSends]
  const held = (owner.seedMarkers ?? []).flatMap(plaintext => {
    const row = custodyRowOf(plantedRowSlotOf([owner], plaintext))
    if (row === null || !read.responseBody.includes(plaintext)) return []
    if (requestCarriesMarker(read, plaintext) || !target.includes(row.pk)) return []
    const marker = {
      plaintext,
      ownerTenant: norm(owner.tenant),
      ownerPersonaIds: new Set([norm(owner.id)]),
      origin: originProvenanceOf({ kind: 'custody', row }),
    }
    return markerSentByNonOwner(marker, sends) ? [] : [{ ...row, plaintext }]
  })
  const [only] = held
  if (only === undefined) return NONE
  return held.length === 1 ? { kind: 'planted', read, row: only } : { kind: 'ambiguous' }
}
