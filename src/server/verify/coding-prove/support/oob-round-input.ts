/**
 * P2-2B-5: the host's assembled OOB round (`assembleOobCustodyFromTrace` + `bindStoredTriggerLineage`), the custody the
 * causal producer (`prove-causal-oob-producer.ts`) maps onto the `oob_custody` causal request. Host data only: no
 * verdict is ever computed from it here; `kernel.evaluateCausalProof` settles every round.
 */
import type {
  OobAddressClass,
  OobCarrierWriter,
  OobDirectInternalEvidence,
  OobTriggerEvidence,
} from '../../../kernel/support/oob-custody-trigger.ts'

export type {
  OobAddressClass,
  OobTriggerEvidence,
} from '../../../kernel/support/oob-custody-trigger.ts'

/** One host collector receipt attributed to an arm's token. */
export interface OobCollectorHit {
  readonly token: string
  readonly tokenRunId: string
  /** Collector listener protocol (`http`, `https`, `tcp`, `dns`, ...). */
  readonly protocol: string
  /** Host collector's own HMAC check over the token's run / exchange / origin binding. */
  readonly hmacVerified: boolean
  readonly receivedAtMs: number
}

/** One request arm that carried a host-minted OOB token in `carrierSlot`. */
export interface OobCarrierArm extends OobCarrierWriter {
  readonly exchangeId: string
  /** `live` = fetchable carrier (probe); `inert` = non-fetching carrier of the same slot (control twin). */
  readonly carrierRole: 'live' | 'inert'
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  readonly carrierSlot: string
  readonly token: string
  readonly startedAtMs: number
  readonly endedAtMs: number
  /** Collector watch for this arm's token closed at this time (all hits up to it are in `oobHits`). */
  readonly observedUntilMs: number
  readonly oobHits: readonly OobCollectorHit[]
}

/** Host canary-broker receipt for an SSRF companion canary (`readback_served` / `internal_hit` / `imds_hit`, ...). */
export interface OobBoundaryReceipt {
  readonly token: string
  readonly tokenRunId: string
  readonly receiptKind: string
  readonly protocol: string
  readonly receivedAtMs: number
  /** Broker-attested sha256 hex of the served secret (`responseSecretSha256` / `imdsCanaryTokenSha256`). */
  readonly servedSecretSha256: string
}

/** Boundary-tier custody: host transcript planes of probe / control plus broker receipts. */
export interface OobBoundaryEvidence extends OobDirectInternalEvidence {
  /** Tier A: host-held 128-bit hex `responseSecret` + broker `readback_served` / internal-sentinel `internal_hit`. */
  readonly readback?: {
    readonly responseSecret: string
    readonly receipt: OobBoundaryReceipt
  } | null
  /** Tier B: `imds_hit` / `internal_hit` on probe sentinel token(s), + probe-token 3xx `redirect_served` receipts. */
  readonly imdsReceipts?: readonly OobBoundaryReceipt[]
  /** Raw host address-class facts (the kernel classifies them with its closed `attestOobAddressClass`). */
  readonly addressClass?: OobAddressClass | null
  /** Every request plane of the probe (line, headers, body) as host-recorded. */
  readonly probeRequestText: string
  readonly probeResponseBody: string
  readonly controlRequestText: string
  readonly controlResponseBody: string
  /** Tier A async 2-step: the probe's `afterRead` readback exchange(s), started at/after the probe was sent. */
  readonly probeReadback?: OobProbeReadback | null
}

/** Host span (earliest start .. latest end) and planes of the probe's 2-step readback; body not in the probe plane. */
export interface OobProbeReadback {
  readonly startedAtMs: number
  readonly endedAtMs: number
  readonly requestText: string
  readonly responseText: string
}

/** One assembled OOB round: the live probe, its inert control twin, broker boundary custody and trigger lineage. */
export interface OobCustodyInput {
  readonly vulnClass: string
  readonly runId: string
  readonly hmacKey: string | Uint8Array
  readonly graceMs?: number
  readonly probe: OobCarrierArm
  readonly inertControl?: OobCarrierArm | null
  /** Tokens already spent as proof by earlier verdicts (replay ledger). */
  readonly consumedTokens?: ReadonlySet<string>
  /** Tier A / Tier B custody; absent = blind external callback (the kernel never confirms it). */
  readonly boundary?: OobBoundaryEvidence | null
  /** Stored (create -> trigger) lineage; absent = first order. */
  readonly trigger?: OobTriggerEvidence | null
}

/** The assembled round as one `oob_custody` custody request (the causal producer arms and settles its input). */
export interface OobCustodyRequest {
  readonly family: 'oob_custody'
  readonly input: OobCustodyInput
}

/** The closed class set the causal `oob_callback` leaf settles (any other mode: `null`, never a guess). */
export function oobCustodyClass(mode: string): 'ssrf' | 'xxe' | 'blind_oob' | null {
  switch (mode) {
    case 'ssrf':
    case 'xxe':
    case 'blind_oob':
      return mode
    default:
      return null
  }
}
