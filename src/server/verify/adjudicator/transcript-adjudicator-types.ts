/**
 * Shared public type surface for the host transcript adjudicator & declarative experiment broker
 * (re-exported verbatim from `transcript-adjudicator.ts`).
 */
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import type { HostFactLog } from '../../host-fact-log.ts'
import type { HostSignedTranscript } from '../../composite-receipt.ts'
import type {
  BoundKernel,
  HostCanaryMintRecord,
  IntraTenantRolePremise,
} from '../../kernel/index.ts'
import type { ProtocolTransport } from '../../protocol/operation-ir.ts'
import type { ReplayProofReceiptRow } from '../../storage/schema.ts'
import type { TerminalOraclePolicyContext } from '../../terminal-oracle-registry.ts'
import type { RecordedRequestExchange } from '../../core/ports/recorded-exchange.ts'
import type {
  DynamicPremiseEvalHook,
  LiveDynamicDenialWitness,
  LiveTenancyOracleId,
  LiveTenancyVerifyMode,
} from '../inline/live-tenancy-verifier.ts'
import type { V11KisSink, V11OracleClaim } from './v11-claim-adjudicator.ts'

export type AdjudicatorBugClass =
  | 'authz_tenancy'
  | 'authz_rbac'
  | 'authz_anon'
  | 'ssrf_oast'
  | 'xss_dom'
  | 'injection_file_read'
  | 'open_redirect'
  | 'race_state'
  | 'auto'

export type ExperimentArmRole =
  | 'victim_setup'
  | 'privileged_control'
  | 'attacker_baseline'
  | 'before_readback'
  | 'probe'
  | 'after_readback'
  | 'anon_control'
  | 'denied_control'
  | 'oast_inject'
  | 'browser_witness'
  | 'race_burst'

/** Shared declarative probe arm (used identically by `--no-llm` and agentic so `agentic >= --no-llm` by construction). */
export interface ExperimentArm {
  readonly role: ExperimentArmRole
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly query?: Readonly<Record<string, string>>
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: string
  readonly principalId?: string
  readonly derivedCredentialId?: string
  readonly raceCount?: number
  readonly waitForSelector?: string
}

export interface ExperimentPlan {
  readonly bugClass: AdjudicatorBugClass
  readonly origin: string
  readonly operationKey?: string
  readonly vulnClassHint?: string
  readonly mode?: LiveTenancyVerifyMode
  readonly arms: readonly ExperimentArm[]
  readonly flowCanary?: string // byte-level flow_canary
  /** Clean replay count required before confirming live experiments (default: 2). */
  readonly replayCount?: number
  readonly hostMintLedger?: readonly HostCanaryMintRecord[]
  readonly hostRolePremises?: readonly IntraTenantRolePremise[]
  readonly autoChoreograph?: boolean
  readonly privilegedWitnessCandidates?: readonly ExperimentArm[]
  readonly baselineCollectionCandidates?: readonly ExperimentArm[]
  readonly victimSeedCandidates?: readonly ExperimentArm[]
}

/** Typed missing-evidence slots replacing ad-hoc prose substring maps across tool/choreo layers. */
export type MissingFactSlot =
  | 'privileged_control'
  | 'before_after_readback'
  | 'anon_denied_control'
  | 'victim_anchor'
  | 'attacker_baseline'
  | 'victim_seed'
  | 'after_readback'
  | 'denied_control'
  | 'role_restriction_premise'
  | 'role_mutation_effect'
  | 'terminal_impact'
  | 'state_transition_control'
  | 'economic_conservation_readback'
  | 'attacker_provenance_control'
  | 'preflight_replay'
  | 'oast_callback'
  | 'browser_execution_witness'
  | 'successful_probe'
  | 'secondary_fk_premise'

export interface AdjudicateTranscriptInput {
  readonly bugClass?: AdjudicatorBugClass
  readonly oracleHint?: LiveTenancyOracleId
  readonly mode?: LiveTenancyVerifyMode
  readonly vulnClassHint?: string
  readonly factLog?: HostFactLog | null
  readonly hostTranscript?: HostSignedTranscript | null
  readonly onSecondaryFkScanTruncated?: (counter: string) => void // scan-budget truncation sink (RSC Flight props projection)
  readonly runId?: string
  readonly recordedExchanges?: readonly RecordedRequestExchange[]
  /** R305-GRANT-01: run-wide host-recorded exchanges outside this proof (kernel `priorRunGrants` veto candidates). */
  readonly priorRunExchanges?: readonly RecordedRequestExchange[]
  readonly personas?: ReadonlyMap<string, ResolvedPersona>
  readonly terminalExchangeId?: string
  readonly ownerExchangeId?: string
  readonly controlExchangeId?: string
  readonly hostMintLedger?: readonly HostCanaryMintRecord[]
  /** C11: plan-scoped mint ledger forwarded cleanly to the tenancy/v11 adjudicator with zero run-wide shadowing. */
  readonly scopedMintLedger?: readonly HostCanaryMintRecord[]
  readonly hostRolePremises?: readonly IntraTenantRolePremise[]
  readonly liveDenialWitnesses?: readonly LiveDynamicDenialWitness[]
  readonly onDynamicPremiseEvaluated?: DynamicPremiseEvalHook
  readonly policyContext?: TerminalOraclePolicyContext
  readonly kernel?: BoundKernel
  /** Host-recorded origin per exchangeId from the SAME capture as `hostTranscript` (signed entries carry none) — fills receipt `target.origin`. */ readonly exchangeOrigins?: ReadonlyMap<
    string,
    string
  >
  /** Recall v11 explicit K2a / K3 / K4 / AntiAbuseParity / flow_canary claim (exchange-id pointers only; facts are host-derived). */
  readonly v11Claim?: V11OracleClaim
  /** C3-P1 diagnostic KIS sink forwarded to `evaluateV11Claim` (best-effort; never changes the verdict). */ readonly kisSink?: V11KisSink
}

export interface TranscriptAdjudicationOutcome {
  readonly confirmed: boolean
  readonly adjudicatorPath:
    | 'tenancy_canary'
    | 'intra_tenant_rbac_bfla'
    | 'single_hop_kernel'
    | 'v8_family_kernel'
    | 'field_scope_rls'
    | 'identity_binding'
    | 'anti_abuse_parity'
    | 'flow_canary'
    | 'none'
  readonly oracleId: string
  readonly vulnClass: string
  readonly transport: ProtocolTransport | 'unknown'
  readonly operationKey: string | null
  readonly reason: string
  readonly rejectedBy: string | null
  readonly missingFact: MissingFactSlot | null
  readonly recoveryHint?: string
  readonly exchangeIds: readonly string[]
  readonly oobEventIds: readonly string[]
  readonly browserTraceIds: readonly string[]
  readonly receiptRow?: ReplayProofReceiptRow
  readonly evidence: Readonly<Record<string, string | number | boolean>>
  readonly replayVerifiedCount?: number
  readonly autoChoreographed?: boolean
  readonly choreographedSteps?: readonly string[]
}

export interface ExperimentBrokerTransport {
  sendHttp(arm: ExperimentArm): Promise<{
    readonly exchangeId: string
    readonly status: number
    readonly headers?: Readonly<Record<string, string>>
    readonly body?: string
    readonly json?: unknown
  }>
  sendRace?(arm: ExperimentArm): Promise<
    ReadonlyArray<{
      readonly exchangeId: string
      readonly status: number
      readonly headers?: Readonly<Record<string, string>>
      readonly body?: string
      readonly json?: unknown
    }>
  >
}
