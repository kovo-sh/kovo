/**
 * Portable ProofReceipt export — public bundle/record/option types (split from `receipt-export.ts`).
 */
import type { KeyLike, KeyObject } from 'node:crypto'
import type {
  CanonicalSeverity,
  FindingBackingKind,
  FindingDisposition,
} from '../../../findings-view.ts'
import type { VerifiedReplaySpecSummary } from '../../../replay-spec.ts'
import type { CompositeReceiptVerification } from '../../core/receipts/receipt-records.ts'
import type {
  CausalEdgeKind,
  CompositeProofReceipt,
  HopSurface,
  ReplayMode,
} from '../../core/receipts/receipt-schemas.ts'
import type { CoverageGapReport } from './coverage-gaps/coverage-gaps.ts'
import type { CompositeRetestClass } from '../../../shared/composite-retest-meta.ts'
import type { PortableCoverageSummary } from '../../../shared/coverage-summary.ts'
import type { UnfinishedChecks } from '../../../shared/unfinished-checks.ts'
import type { ProofReceipt } from '../../core/receipts/receipt-schemas.ts'
import type { NamedSecret } from '../../redact.ts'
import type { brokerExchanges } from '../../storage/schema.ts'

export type ReceiptBundleAlgorithm = 'hmac-sha256' | 'ed25519'

export type ReceiptBundleSignOptions =
  | { algorithm: 'hmac-sha256'; secret: string | Buffer; keyId?: string }
  | { algorithm: 'ed25519'; privateKey: KeyLike | string | Buffer; keyId?: string }

export interface PortableTranscriptSlice {
  exchangeId: string
  origin: string
  finalOrigin: string
  method: string
  pathAndQuery: string
  personaHandle: string | null
  status: number
  mediaType: string
  reqHeaders: Record<string, string>
  respHeaders: Record<string, string>
  bodyPreview: string
  bodySha256: string
  durationMs: number
  capturedAt: string
}

export interface PortableReproducerStep {
  method: string
  origin: string
  pathAndQuery: string
  personaHandle: string | null
  headers: Record<string, string>
  observedStatus: number
  body?: string | null
}

export interface PortablePatchRetestProof {
  retestId: string
  verdict: 'reproduced' | 'fixed' | 'inconclusive'
  summary: string
  exchangeIds: string[]
  testedAt: string
  compositeVerdict?: CompositeRetestClass
  patchBrokeHopId?: string | null
}

export interface PortableReceiptRecord {
  findingId: string
  title: string
  severity: string
  effectiveSeverity: CanonicalSeverity
  cwe: string | null
  status: string
  disposition: FindingDisposition
  backingKind: FindingBackingKind
  origin: string
  replaySpecId: string | null
  proofKind: string | null
  proofRuntime: string | null
  proofScriptSha256: string | null
  verifiedReplaySpec?: VerifiedReplaySpecSummary & { vulnClass?: string | null }
  receipt: ProofReceipt | null
  verification: {
    confirmed: boolean
    vulnClass: string
    rule: string
    reason: string
    /** `null` when Kovo stored no observation of its own; the claim is in `receipt.claimedDelta`. */
    observed: string | null
    expected: string
  }
  transcriptSlices: PortableTranscriptSlice[]
  reproducer: {
    vulnClass: string
    targetOrigin: string
    steps: PortableReproducerStep[]
    commandHint: string
  }
  patchRetests: PortablePatchRetestProof[]
  recordSha256: string
}

export interface CompositeReceiptExportInput {
  findingId?: string | null
  title?: string | null
  severity?: string | null
  cwe?: string | null
  receipt: CompositeProofReceipt
  verification?: Partial<
    Pick<CompositeReceiptVerification, 'confirmed' | 'modeBVerified' | 'reason' | 'verifiedEdges'>
  >
  /** Optional actor persona handles keyed by hopId when known outside broker_exchanges. */
  hopActors?: Readonly<Record<string, string | null>>
  /** Optional hopId where a post-patch DAG retest broke the chain. */
  patchBrokeHopId?: string | null
  /** Optional post-patch retest verdict if retested. */
  patchRetestVerdict?: 'reproduced' | 'fixed' | 'inconclusive' | null
  /** Optional structured multi-hop composite verdict (`fixed` | `still_vulnerable` | `inconclusive` | `precondition_changed`). */
  compositeVerdict?: CompositeRetestClass | null
}

/** One reading of the composite half of a persisted `replay_specs.proof_receipt`; damage is never read as absence. */
export type StoredCompositeProof =
  | { readonly kind: 'absent' }
  | {
      readonly kind: 'decoded'
      readonly receipt: CompositeProofReceipt
      readonly verification: NonNullable<CompositeReceiptExportInput['verification']> | null
      readonly hopActors: Readonly<Record<string, string | null>>
    }
  | { readonly kind: 'undecodable'; readonly issues: readonly string[] }

/** A persisted composite proof that failed to decode: every export names it instead of omitting the chain silently. */
export interface UndecodableCompositeProof {
  readonly findingId: string
  readonly replaySpecId: string
  /** `path: message` per schema issue, unredacted: each export surface scrubs under its own policy. */
  readonly issues: readonly string[]
}

/** A retest artifact that could not be read: the composite verdict and the broken hop it may hold are missing. */
export interface UnreadableRetestArtifact {
  readonly findingId: string
  readonly retestId: string
  readonly artifactId: string
  /** The file-system error code, such as `EACCES`. */
  readonly code: string
}

export interface PortableCompositeHopSummary {
  hopId: string
  order: number
  surface: HopSurface
  actor: string | null
  origin: string
  method: string | null
  pathAndQuery: string | null
  param: string | null
  claimedDelta: string
  exchangeIds: string[]
  oobEventIds: string[]
  browserTraceIds: string[]
  producedCapabilities: string[]
  consumedCapabilities: string[]
  entityId: string | null
}

export interface PortableCompositeEdgeBinding {
  kind: CausalEdgeKind
  fromHopId: string
  toHopId: string
  verified: boolean | null
  bindingDetail: {
    capabilityHandle?: string
    valueDigest?: string
    sourceExchangeId?: string
    targetExchangeId?: string
    sourceCapabilityId?: string
    derivedCapabilityId?: string
    alg?: string
    entityId?: string
    ablationExchangeIds?: string[]
    mutationKind?: string
    correlationId?: string
    channel?: 'poll_convergence' | 'oob_relay' | 'browser_trace' | 'async_job'
    oobEventId?: string
    browserTraceId?: string
    pollRecordId?: string
  }
}

export interface PortableCompositeReceiptRecord {
  chainId: string
  findingId: string | null
  title: string | null
  severity: string | null
  cwe: string | null
  terminalVulnClass: string
  replayMode: ReplayMode
  confirmed: boolean
  modeBVerified: boolean
  verificationReason: string | null
  hopCount: number
  hops: PortableCompositeHopSummary[]
  causalEdges: PortableCompositeEdgeBinding[]
  terminalImpact: {
    terminalHopId: string
    claimedImpact: string
    preChainControlExchangeIds: string[]
    postChainReadbackExchangeIds: string[]
    /** Foreign-owner text-export readbacks (dedicated kernel channel); omitted when none, keeping legacy digests stable. */
    textExportCorroborationExchangeIds?: string[]
    modeAFailureExchangeId: string | null
  }
  patchBrokeHopId: string | null
  patchRetestVerdict: 'reproduced' | 'fixed' | 'inconclusive' | null
  compositeVerdict?: CompositeRetestClass | null
  transcriptSlices: PortableTranscriptSlice[]
  recordSha256: string
}

export interface ProofReceiptExportPayload {
  schemaVersion: 1
  exportedAt: string
  runId: string
  tenantId: string
  zdrRedacted: boolean
  receiptCount: number
  findingsSummary?: {
    reportable: number
    confirmed: number
    advisories: number
    suppressed: number
    excluded: number
  }
  records: PortableReceiptRecord[]
  compositeReceipts?: PortableCompositeReceiptRecord[]
  /** Confirmed findings' stored composite proofs that failed to decode; omitted when none, keeping digests stable. */
  undecodableCompositeReceipts?: UndecodableCompositeProof[]
  /** Confirmed findings' retest artifacts that could not be read; omitted when none, keeping digests stable. */
  unreadableRetestArtifacts?: UnreadableRetestArtifact[]
  coverageGaps: CoverageGapReport
  /** C39-W0-E plain host coverage summary of the run's latest report (counts only; absent on legacy reports). */
  coverageSummary?: PortableCoverageSummary
  /** Which checks a complete run could not finish; omitted for every other run. */
  unfinishedChecks?: UnfinishedChecks
}

export interface SignedProofReceiptBundle {
  payload: ProofReceiptExportPayload
  payloadSha256: string
  algorithm: ReceiptBundleAlgorithm
  keyId?: string
  signature: string
}

export interface ExportRunReceiptOptions {
  /** When supplied, strictly enforces tenant isolation before reading run data. */
  tenantId?: string
  /** Scrub PII (emails, SSNs, cards, phones) in addition to credentials. Defaults to ZDR env setting. */
  zdr?: boolean
  /** Cryptographic signing configuration. Defaults to HMAC-SHA256 keyed by workspace session/env secret. */
  signing?: ReceiptBundleSignOptions
  /** Actor recorded in the append-only tenant audit log. */
  actor?: string
  /** Optional multi-hop CompositeProofReceipt records to bundle alongside single-hop receipts. */
  compositeReceipts?: readonly CompositeReceiptExportInput[]
  now?: number
}

export interface ReceiptSigningKeyPair {
  privateKey: KeyObject
  publicKey: KeyObject
  keyId: string
  privateKeyPath: string
  publicKeyPath: string
}

export interface BuildPortableCompositeContext {
  secrets?: readonly NamedSecret[]
  zdr?: boolean
  exchangesById?: ReadonlyMap<string, typeof brokerExchanges.$inferSelect>
}
