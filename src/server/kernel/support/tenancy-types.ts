// C111-W1 freeze-preserving k2-safe type extraction of frozen `oracles/tenancy-canary.ts` (shrink-only, see freeze json).
import type { WithRunGrantCustody } from '../causal/run-grant-custody-input.ts'
import type { SealedHostBindingLedger } from './binding-ledger-types.ts'
import type { HostCanaryDraw, HostCanaryPurpose } from './formatted-canary-custody.ts'
import type { HostTenantProvisioning } from './tenancy-grant-provenance.ts'
import type { OriginQuiesceProof, WindowEvidenceExchange } from './tenancy-window-soundness.ts'
import type { SecondaryFkAttachWitness } from './secondary-fk-leaf.ts'
import type { TenantHierarchyAttestation } from './tenant-boundary-relation.ts'

export type TenancyCanaryMode = 'read' | 'write' | 'delete' | 'secondary_fk_write'

export interface HostCanaryMintRecord {
  readonly canary: string
  readonly ownerPersona: string
  readonly ownerTenant: string
  // `grant_seed`: an operator grant-attested persona seed (host marker grammar); custody + handle-veto skip only, never a binding.
  readonly purpose: HostCanaryPurpose
  readonly mintedInExchangeId?: string
  readonly mintedSeq?: number
  readonly plantedRow?: { readonly table: string; readonly pk: string } // SWEEP2: host `DbPlant` row
  readonly draw?: HostCanaryDraw // CFVC host draw attestation; absent = unattested (`mintRecordDrawOf`)
}
/** C53 host stamp (read by `victimIssuedHandle`; absent = fail-closed raw-seq order, cross-timeline redeemable; pmr-719520888774). */
export type TenancyCanaryExchange = WindowEvidenceExchange & {
  readonly factLogSeq?: number // host fact-log position, monotonic across rounds and the run (orders cross-timeline pairs)
}
export interface TenancyCanaryInput {
  readonly mode: TenancyCanaryMode | 'derived_copy' // C56-M7B: settled by `assessDerivedCopy`
  readonly victimCanary: string
  readonly mutationCanary?: string
  readonly secondaryFkField?: string
  /** pmr-ffcab819c9df: the host's two own-FK writes + control readback (absent: no secondary-FK attach credit). */
  readonly secondaryFkAttachWitness?: SecondaryFkAttachWitness<TenancyCanaryExchange>
  readonly hostMintLedger: readonly HostCanaryMintRecord[]
  readonly victimSetupExchange?: TenancyCanaryExchange
  readonly attackerBaselineExchange?: TenancyCanaryExchange
  readonly beforeReadExchange?: TenancyCanaryExchange
  readonly probeExchange: TenancyCanaryExchange
  readonly afterReadExchange?: TenancyCanaryExchange
  readonly controlExchanges?: readonly TenancyCanaryExchange[]
  readonly anonExchanges?: readonly TenancyCanaryExchange[]
  readonly transcript?: readonly TenancyCanaryExchange[]
  readonly priorRunGrants: readonly TenancyCanaryExchange[] // R305: run-wide, pre-probe
  readonly peerIsolation?: boolean // same-tenant peer claim
  /** C47: broker origin quiescence over anchor -> readback; absent only on legacy single-worker transcripts. */
  readonly originQuiesceProof?: OriginQuiesceProof
  /** C10V14-P0-2 H2: host-sealed fresh-tenant attestation (absent / unsealed = `FRESH_TENANTS_UNATTESTED`). */
  readonly freshTenantAttestation?: HostTenantProvisioning
  /** OB-W1D: the sealed host binding ledger (live seal / KIS replay re-seal; absent on pre-OB-W1C corpus inputs). */
  readonly bindingLedger?: SealedHostBindingLedger
  /** DJ-GFT S3: the host-sealed parent-tenant hierarchy (absent = unattested: no `prober_tenant_ancestor` veto). */
  readonly tenantHierarchy?: TenantHierarchyAttestation
}
/** C10V14-P0-2: every host settlement passes the provisioning attestation; PGI W1.11 + its run-grant custody pair. */
export type HostTenancySettlementInput = WithRunGrantCustody<TenancyCanaryInput> & {
  readonly freshTenantAttestation: HostTenantProvisioning
  /** DJ-GFT S3: every host settlement states its sealed tenant hierarchy (`unattested` explicitly when none). */
  readonly tenantHierarchy: TenantHierarchyAttestation
}
/** C47 W1-S3: every live (multi-worker) settlement must carry the broker origin quiescence proof. */
export type LiveTenancySettlementInput = TenancyCanaryInput & {
  readonly originQuiesceProof: OriginQuiesceProof
}
export interface TenancyCanaryEvidence {
  readonly victimTenant: string | null
  readonly attackerTenant: string | null
  readonly victimCanaryVerified: boolean
  readonly mutationCanaryVerified: boolean
  readonly antiReflectionPassed: boolean
  readonly publicVetoPassed: boolean
  readonly controlExchangeId: string | null
  readonly interveningShareFree: boolean
}
