/**
 * Engine-neutral shared contracts: the HTTP egress request/response shapes, raw-capture side table, and the
 * Plane-1 pre-swarm handoff/stream types, and the engine turn/fact/run-result contracts the live seam
 * (`live-adapters.ts`, `coding-swarm/`) and its turn sources share.
 */
import type { HostDerivedJws } from '../core/ports/host-derived-jws.ts'
import { createHash } from 'node:crypto'
import type {
  ForkHopSession,
  RuntimeJarSnapshotHandle,
  RuntimeResponseBinaryCustody,
  RuntimeResponseHeaderCustody,
  RuntimeWireRequestAttestation,
} from '../core/ports/kovo-scan-runtime.ts'
import type { PersonaSessionStamp } from '../core/ports/persona-session-stamp.ts'
import type { JarLineage } from '../core/ports/kernel-host-ports.ts'
import type { NamedSecret } from '../redact.ts'
import type { Result } from '../core/fx/result.ts'
import type { LlmCallOverBudget } from '../core/ports/llm-spend.ts'
import type { ProviderFailureError } from '../runtime/llm/provider-core-errors.ts'
import type { TurnToolChoice } from '../runtime/llm/provider-wire-capabilities.ts'
import type { SwarmStopReason } from './coding-swarm/types.ts'
import type { SecurityInvariantKind } from './engine-types.ts'
import type { ProviderCircuitRouterSnapshot } from '../runtime/llm/provider-circuit.ts'
import type { InvestigatorAction, Option7ToolMixCounts } from './tools/index.ts'

export type ContextMessageRole = 'system' | 'user' | 'assistant' | 'tool'

/** One turn-driver context message (system prompt, dossier, assistant turn, or tool result). */
export interface ContextMessage {
  readonly role: ContextMessageRole
  readonly content: string
  readonly name?: string
}

/** The provider wire one assistant turn was served on (pi-ai `{ api, provider, model }` + endpoint `baseUrl`). */
export interface TurnWireOrigin {
  readonly api: string
  readonly provider: string
  readonly model: string
  readonly baseUrl: string
}

/**
 * One provider reasoning block of a served assistant turn, verbatim as the wire codec parsed it (pi-ai
 * `ThinkingContent`): readable thinking, the opaque provider signature (Anthropic `signature`, a `responses` reasoning
 * item, OpenRouter `reasoning_details` / `reasoning_content` field), and the safety-redaction bit. Never clipped or
 * edited: a signed block only round-trips byte-identical.
 */
export interface AssistantReasoningBlock {
  readonly thinking: string
  readonly signature: string | null
  readonly redacted: boolean
}

/** A served turn's verbatim reasoning plus the wire that produced it (signatures validate only on that wire). */
export interface AssistantReasoning {
  readonly wire: TurnWireOrigin
  readonly blocks: readonly AssistantReasoningBlock[]
}

/** Deterministic SHA-256 digest over the serialized message sequence (KV-prefix byte-identity contract). */
export function hashContextPrefix(messages: readonly ContextMessage[]): string {
  const serialized = JSON.stringify(
    messages.map(message => [message.role, message.name ?? '', message.content]),
  )
  return createHash('sha256').update(serialized, 'utf8').digest('hex')
}

export type NonProbeArm = 'setup' | 'control'

/**
 * One in-memory multipart/form-data part on the engine seam: exactly one of `value` (UTF-8 text) or `contentBase64`
 * (raw binary bytes, sent verbatim as a `Buffer` on the wire). Never a host filesystem path.
 */
export interface EngineMultipartPart {
  readonly name: string
  readonly value?: string
  readonly contentBase64?: string
  readonly filename?: string
  readonly contentType?: string
}

export interface EngineHttpRequest {
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly headers: Readonly<Record<string, string>>
  readonly query?: Readonly<Record<string, string>>
  readonly body?: string
  /** Structured multipart body (mutually exclusive with `body` / `bodyBase64`). */
  readonly multipartParts?: readonly EngineMultipartPart[]
  /** Raw non-UTF-8 request body as canonical base64 (mutually exclusive with `body` / `multipartParts`). */
  readonly bodyBase64?: string
  /** Isolated cookie/CSRF jar key (`explore:N`, prove rounds): exchanges sharing a key share one jar. */
  readonly session?: string
  readonly principalId?: string
  readonly arm?: NonProbeArm
}

export interface EngineHttpResponse {
  readonly status: number
  readonly exchangeId: string
  readonly headers?: Readonly<Record<string, string>>
  readonly bodyText?: string
  /** The URL that answered, when the broker followed a redirect to it; absent = the requested URL answered. */
  readonly landedUrl?: string
  /** True when the broker cut the body at its response-size cap (live broker transport). */
  readonly bodyTruncated?: boolean
  /** Broker binary custody (`responseBinaryCustodyOf`); absent = none captured. */
  readonly binaryCustody?: RuntimeResponseBinaryCustody
  /** Redacted response trailer fields (`responseTrailersOf`); absent = none arrived. */
  readonly trailers?: Readonly<Record<string, string>>
  /** Reader-attested raw header custody (`responseHeaderCustodyOf`); absent = unattested. */
  readonly headerCustody?: RuntimeResponseHeaderCustody
  /**
   * Broker-attested wire credential fingerprint of an authenticated persona hop (`BrokerExchangeResult`
   * `credentialFingerprint`); absent = no attested persona credential rode the wire (anonymous / unattested hop).
   */
  readonly credentialFingerprint?: string
  /**
   * DJ-RCP FIX2: the broker's sealed session-jar lineage of this hop, present only beside an attested
   * `credentialFingerprint` (`responseCredentialAttestationOf`); absent = legacy / unattested, never synthesized.
   */
  readonly jarLineage?: JarLineage
  /** The broker's opaque handle on the jar entries this persona read presented; absent = not snapshotted. */
  readonly jarSnapshot?: RuntimeJarSnapshotHandle
  /** The broker's opaque handle on the JWT it sent for `authMutation`; absent = it changed none. */
  readonly derivedJws?: HostDerivedJws
  /** The broker's reading of the session a fork-dialed hop rode (`responseForkSessionOf`); absent = a live hop. */
  readonly forkSession?: ForkHopSession
  /** DJ-RCP FIX2 (CE-13/CE-21): the broker cut at least one raw response `Set-Cookie` line; absent = no cut attested. */
  readonly responseSetCookieHeaderTruncated?: boolean
  /** Broker-attested wire request facts (`responseWireRequestAttestationOf`); absent = unattested. */
  readonly wireRequest?: RuntimeWireRequestAttestation
  /** Broker-observed local socket address the exchange egressed from; absent = unattested. */
  readonly egressIp?: string
  /** The broker's stale-generation tag (`responseEvidenceInvalidOf`); absent = no tag. */
  readonly evidenceInvalid?: 'stale_generation'
  /** The broker's doubt that the persona was signed in on the fork that refused it (`responseSessionDoubtOf`). */
  readonly sessionDoubt?: true
  /** The broker's session stamp (`responsePersonaSessionOf`); absent = the hop was not judged. */
  readonly personaSession?: PersonaSessionStamp
  readonly stateMutated?: boolean
  readonly crossTenantData?: boolean
  readonly durationMs?: number
}

export type Option7HttpTransport = (req: EngineHttpRequest) => Promise<EngineHttpResponse>

export type RawResponseCapture = {
  readonly body: string
  readonly headers: Readonly<Record<string, string>>
  readonly secrets?: readonly NamedSecret[]
  /** DJ-AFL S3b: the broker's raw outbound `Cookie` under host `rawCookieCustody` only (fact-log request plane). */
  readonly requestCookie?: string | null
}

const RAW_CAPTURES = new WeakMap<EngineHttpResponse, RawResponseCapture>()

export function attachRawCapture(
  res: EngineHttpResponse,
  raw: RawResponseCapture | null,
): EngineHttpResponse {
  if (raw) RAW_CAPTURES.set(res, raw)
  return res
}

/** Host-only read of the pre-heuristic-redaction capture attached to a live response (`null` when none). */
export function readRawCapture(res: EngineHttpResponse): RawResponseCapture | null {
  return RAW_CAPTURES.get(res) ?? null
}

export interface Option7TurnRequest {
  /** The turn's session-key segment + telemetry label (`v9SessionKey`). */
  readonly asset: { readonly assetId: string }
  readonly branchId: string
  /** 0-based turn of the `branchId` conversation. */
  readonly turn: number
  /**
   * The conversation this one opens with a byte-identical copy of: its provider cache shard and serving profile are reused,
   * and the wire of the calls it served is known. Absent: a conversation of its own.
   */
  readonly forkedFromBranchId?: string
  readonly messages: readonly ContextMessage[]
  readonly toolNames: readonly string[]
  /** Whether this turn must call a tool (absent = `auto`, the wire default). */
  readonly toolChoice?: TurnToolChoice
  readonly signal?: AbortSignal
  readonly settlesResults?: boolean
}

/** Why a turn has no reply. A failure nothing typed explains, and a bug of ours, are thrown. */
export type TurnFailure =
  /** The run ended (`metrics.terminationReason` says why), or the caller stopped this turn. */
  | { readonly kind: 'stopped' }
  /** What is left of the budget does not pay for this turn; a smaller one may still go. */
  | LlmCallOverBudget
  /** Every model profile it was sent to failed. */
  | { readonly kind: 'provider_failed'; readonly failure: ProviderFailureError }

/** A served turn has at least one action: a reply without tool calls carries the settle brand. */
export type TurnResult = Result<readonly InvestigatorAction[], TurnFailure>

export type Option7TurnDriver = (request: Option7TurnRequest) => Promise<TurnResult>

export interface Option7ConfirmedFinding {
  readonly findingId: string
  readonly assetId: string
  readonly invariantKind: SecurityInvariantKind
  readonly principalId: string
  readonly draftId: string
  readonly summary: string
  readonly terminal: {
    readonly origin: string
    readonly method: string
    readonly path: string
    readonly impactTier: string
  }
  readonly verifierReason: string
}

/**
 * The swarm run's measured transcript/coverage summary: emitted verbatim as the `v9.option7.completed` `swarm` detail
 * (`turnsUsed > 0 => durableTranscriptTurns > 0` is the Layer-1 durable-transcript flip-gate invariant).
 */
export interface SwarmRunResult {
  readonly runId: string
  readonly turnsUsed: number
  readonly durableTranscriptTurns: number
  readonly transcriptInvariantOk: boolean
  readonly originsVisited: readonly string[]
  readonly originsQuarantined: readonly string[]
  readonly originsUncovered: readonly string[]
  readonly peakConcurrency: number
}

/** The engine run result the live seam reports through `onComplete` (projected by `coding-swarm/index.ts`). */
export interface Option7RunResult {
  readonly runId: string
  readonly forksCreated: number
  readonly prefixCachePreservedCount: number
  readonly negativeCacheHits: number
  readonly raceBurstsExecuted: number
  readonly autoCompiledDrafts: number
  readonly confirmedFindings: readonly Option7ConfirmedFinding[]
  readonly policyDenials: number
  readonly toolCounts: Option7ToolMixCounts
  readonly authXRaySummary: {
    readonly filesScanned: number
    readonly totalRoutes: number
    readonly asymmetryCount: number
    readonly highSeverityAsymmetryCount: number
    readonly crossServiceEdgeCount: number
    readonly guardConsistencyRatio: number
    readonly briefChars: number
    readonly error?: string
  } | null
  readonly circuitBreakerSnapshot: ProviderCircuitRouterSnapshot
  readonly turnsExecuted: number
  /** The engine's ONE stop reason; `null`: it reported none. */
  readonly stopReason: SwarmStopReason | null
  readonly notes: readonly string[]
  readonly swarm: SwarmRunResult
}
