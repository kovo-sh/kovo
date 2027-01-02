/**
 * Plain record types that receipts, the host fact log and the exporters share: host-minted challenge stamps, OOB callbacks,
 * browser traces, async polls and verification results. Types only; nothing here mints, signs or judges.
 */
import type { CausalEdgeKind, ReplayMode } from './receipt-schemas.ts'

/** The custody tier a host-forwarded OOB receipt was confirmed under, and the probe that carried its token. */
export interface OobReceiptCustodyBoundary {
  readonly tier:
    | 'response_secret_readback'
    | 'internal_imds_boundary'
    | 'internal_service_boundary'
    | 'internal_redirect_boundary'
  readonly probeExchangeId: string
}

export type NonceOracleId =
  | 'timing'
  | 'redirect'
  | 'boolean'
  | 'expression'
  | 'canary'
  | 'webhook_key'

export interface NonceBinding {
  readonly runId: string
  readonly oracleId: NonceOracleId
  readonly armRole?: string | null
  readonly origin?: string | null
  readonly method?: string | null
  readonly route?: string | null
  readonly param?: string | null
  readonly exchangeId?: string | null
}

export interface NonceStamp {
  readonly stampId: string
  readonly runId: string
  readonly oracleId: NonceOracleId
  readonly armRole: string | null
  readonly origin: string | null
  readonly method: string | null
  readonly route: string | null
  readonly param: string | null
  readonly exchangeId: string | null
  readonly payloadDigest: string
  readonly mac: string
  readonly mintedAtMs: number
}

/**
 * Typed non-confirmation / remediation failure codes emitted by proof oracles and consumed
 * by `retest-health.ts` (replacing regexes over English `verification.reason` prose).
 */
export type OracleFailureCode =
  | 'remediation_boolean_no_delta'
  | 'remediation_timing_no_separation'
  | 'remediation_mutation_idempotent'
  | 'remediation_balance_conserved'
  | 'remediation_access_denied'
  | 'composite_stage_rejected'
  | 'receipt_unbuildable'
  | 'oracle_disagreement'

export type ExpressionConstructFamily = 'ssti' | 'cmdi' | 'sqli' | 'expression'

export interface HostMintedExpressionChallenge {
  readonly challengeId: string
  readonly family: ExpressionConstructFamily
  readonly operandA: number
  readonly operandB: number
  readonly operator: '*' | '+'
  readonly expectedOutput: string
  readonly expressionSyntax: string
  readonly mintedAtMs: number
  readonly nonceStamp?: NonceStamp
}

export type TimingConstructFamily = 'sqli' | 'nosqli' | 'cmdi' | 'timing'

export interface HostMintedTimingChallenge {
  readonly challengeId: string
  readonly family: TimingConstructFamily
  readonly delayMs: number
  readonly controlDelayMs: 0
  readonly delayToken: string
  readonly controlToken: string
  readonly mintedAtMs: number
  readonly nonceStamp?: NonceStamp
}

export interface HostMintedRedirectCanary {
  readonly canaryId: string
  readonly host: string
  readonly mintedAtMs: number
  readonly nonceStamp?: NonceStamp
}

/** A random inline webhook key only the host drew: no receiver can hold it as a secret it issued. */
export interface HostMintedWebhookKey {
  readonly challengeId: string
  readonly key: string
  readonly mintedAtMs: number
  readonly nonceStamp: NonceStamp
}

/** One durable OOB delivery promoted by the relay (host-observed, not model-supplied). */
export interface ReceiptOobEvent {
  /** Durable `pending_oob` subscription id. */
  id: string
  callbackId?: string
  canaryId?: string
  token?: string
  targetOrigin?: string | null
  delivered: boolean
  stage?: 'immediate' | 'late'
  receivedAtMs: number
  injectedAtMs?: number
  latencyMs?: number
  hostSignature?: string
  callbackSignature?: string
  /** R3-05: host-forwarded K4 boundary tier (confirmed `evaluateOobCustody` only). */
  custodyBoundary?: OobReceiptCustodyBoundary
  /** C80-SF: host-signed `egress_exfil` echo digest plane (covered by `callbackSignature`; digests only). */
  echoDigests?: ReceiptOobEchoDigests
}

/** One watched run secret a broker callback echoed pre-redaction: its kind and sha256 only (never raw bytes). */
export interface ReceiptOobSecretEcho {
  readonly secretKind: string
  readonly secretSha256: string
}

/** C80-SF: the broker's run-scoped attestation of one callback and its digest-only watched-secret echoes. */
export interface ReceiptOobEchoDigests {
  /** Run whose broker records the callback was drained from. */
  readonly tokenRunId: string
  /** The callback's lab egress preamble HMAC attested `tokenRunId`. */
  readonly hmacVerified: boolean
  readonly echoes: readonly ReceiptOobSecretEcho[]
  /** Audit 11 #1: the broker echo scan read the whole callback (`whole`) or a capture bound cut it (`cut`). */
  readonly echoScan: 'whole' | 'cut'
}

export interface ReceiptBrowserTrace {
  id: string
  origin: string
  /** Observed sink/behaviour names (dom_xss, postmessage, storage_write, ...). */
  sinks?: readonly string[]
}

export interface ReceiptVerification {
  confirmed: boolean
  vulnClass: string
  /** Rule family used to validate the receipt. */
  rule:
    | 'impact'
    | 'oob'
    | 'timing'
    | 'boolean'
    | 'status_differential'
    | 'browser'
    | 'redirect'
    | 'conserved_balance'
    | 'auth_bypass'
    | 'webhook'
    | 'none'
  /** Closed-union host-emitted non-confirmation code (R3-14). Never sourced from worker/target prose. */
  failureCode?: OracleFailureCode
  reason: string
  observed: string
  expected: string
  evidence?: Record<string, unknown>
}

export interface HostSignedBase {
  emittedCapabilities?: readonly string[]
  correlationIds?: readonly string[]
  hostSignature?: string
}
interface HostDigestRecord extends HostSignedBase {
  observedValueDigests?: readonly string[]
}
export interface HostCryptoAttestation {
  derivedFromCapabilityId: string
  derivedCapabilityId?: string
  alg: string
  artifactDigest: string
  timestampMs: number
}
export interface HostOobEvent extends ReceiptOobEvent, HostDigestRecord {}
export interface HostBrowserTrace extends ReceiptBrowserTrace, HostDigestRecord {
  timestampMs?: number
  actorPersona?: string | null
}
export interface HostAsyncPollRecord extends HostDigestRecord {
  id: string
  triggerExchangeId?: string
  tTriggerMs: number
  tObservedMs: number
  converged: boolean
  entityId?: string
}
export interface VerifiedEdgeResult {
  edgeIndex: number
  kind: CausalEdgeKind
  fromHopId: string
  toHopId: string
  verified: boolean
  reason: string
  evidence?: Record<string, unknown>
}
export type CompositeFailureStage =
  | 'schema'
  | 'dag_topology'
  | 'transcript_integrity'
  | 'edge_binding'
  | 'attacker_provenance'
  | 'replay_mode'
  | 'terminal_impact'
export interface CompositeReceiptVerification {
  confirmed: boolean
  chainId: string
  terminalVulnClass: string
  replayMode: ReplayMode
  modeBVerified: boolean
  hopCount: number
  verifiedEdges: VerifiedEdgeResult[]
  reason: string
  failedStage?: CompositeFailureStage
  rejectedBy?: string | null
  missingEvidence?: string[]
  terminalOracleFamily?: string | null
  terminalEndpoint?: string | null
  terminalOrigin?: string | null
  terminalVerification?: ReceiptVerification
  evidence?: Record<string, unknown>
}
