// C111-W1 freeze-preserving extraction (`scripts/legacy-oracle-freeze.json`) of frozen `oracles/tenancy-canary.ts`
// k2-safe types (re-exported there until the c111 cutover). Shrink-only: new behavior goes on the causal replacement.
import type { SealedHostBindingLedger } from './binding-ledger-types.ts'
import type { HostTenantProvisioning } from './tenancy-grant-provenance.ts'
import type { OriginQuiesceProof, WindowEvidenceExchange } from './tenancy-window-soundness.ts'

export type TenancyCanaryMode = 'read' | 'write' | 'delete' | 'secondary_fk_write'

export interface HostCanaryMintRecord {
  readonly canary: string
  readonly ownerPersona: string
  readonly ownerTenant: string
  // `grant_seed`: an operator grant-attested persona seed (host marker grammar); custody + handle-veto skip only, never a binding.
  readonly purpose: 'victim_seed' | 'attacker_mutation' | 'victim_baseline_id' | 'grant_seed'
  readonly mintedInExchangeId?: string
  readonly mintedSeq?: number
  readonly plantedRow?: { readonly table: string; readonly pk: string } // SWEEP2: host `DbPlant` row
}
/**
 * C53 host stamp, read only by `victimIssuedHandle`. Optional because non-host fixtures / oracles omit it; absence is
 * fail-closed: without `factLogSeq` on both sides, same-timeline raw-seq order applies and cross-timeline pairs always
 * count as redeemable. No cookie-jar scoping: a hop's `Set-Cookie` counts as a redemption in any jar (pmr-719520888774).
 */
export type TenancyCanaryExchange = WindowEvidenceExchange & {
  /** Host fact-log position, monotonic across rounds and the run (orders cross-timeline pairs). */
  readonly factLogSeq?: number
}
export interface TenancyCanaryInput {
  readonly mode: TenancyCanaryMode | 'derived_copy' // C56-M7B: settled by `assessDerivedCopy`
  readonly victimCanary: string
  readonly mutationCanary?: string
  readonly secondaryFkField?: string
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
}
/** C10V14-P0-2: every host settlement passes the provisioning boundary's attestation (unattested stays explicit). */
export type HostTenancySettlementInput = TenancyCanaryInput & {
  readonly freshTenantAttestation: HostTenantProvisioning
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
