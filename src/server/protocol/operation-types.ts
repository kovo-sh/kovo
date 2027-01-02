/**
 * Shared Universal Operation IR types (C63-W0C): the zero-runtime leaf every `./codecs/*` module, `operation-args.ts`
 * and `operation-ir.ts` import, so `src/server/protocol/` stays acyclic. `operation-ir.ts` re-exports every type here,
 * so external callers keep importing from `operation-ir.ts`. Types only — no runtime values.
 */
import type { AuthDenialKind } from '../core/http/auth-denial-codes.ts'
import type { CanonicalOperationKey } from './operation-key-serializer.ts'
import type { QueryPlane, WireBodyReading } from './wire-payload.ts'

export type GraphqlWsSubprotocol = 'graphql-transport-ws' | 'subscriptions-transport-ws'

/** GraphQL-over-WS facts of a decoded WS request: its subprotocol and the operation ids it opened (request order, unique). */
export interface GraphqlWsOperation {
  readonly subprotocol: GraphqlWsSubprotocol
  readonly operationIds: readonly string[]
}

export type ProtocolTransport =
  | 'rest'
  | 'graphql'
  | 'trpc'
  | 'next-action'
  | 'jsonrpc'
  | 'ws'
  | 'socketio'
/**
 * c60-dcb4c49ebf: a request's three-valued state effect (`classifyRequestStateEffect`); `unknown` is neither a proven
 * read nor a proven write, so every caller picks its own fail-closed polarity.
 */
export type RequestStateEffect = 'read' | 'write' | 'unknown'

/**
 * recall-992d87b2df (public-veto links only): a batch request with its failed calls' inputs removed, rewriting the tRPC
 * GET `input` query member or the raw request body.
 */
export type FailedCallInputScrub =
  | { readonly kind: 'query'; readonly pathAndQuery: string }
  | { readonly kind: 'body'; readonly requestBody: string }

/** What the target itself stated: the only outcomes a codec may classify off a status, code, message or frame. */
export type TargetOutcome = 'ok' | 'denied' | 'not_found' | 'invalid' | 'error'
/** A {@link TargetOutcome}, or `host_ceiling`: the host stopped reading, so the target's own answer is unknown. */
export type SemanticOutcome = TargetOutcome | HostCeilingFacts['outcome']

/** Canonical logical operation identity. `origin` is carried for routing but excluded from {@link formatOperationKey}. */
export interface OperationKey {
  readonly origin: string
  readonly transport: ProtocolTransport
  readonly method: string
  readonly pathTemplate: string
  readonly opId: string
}

export interface ArgSlot {
  readonly name: string
  readonly location: 'path' | 'query' | 'body' | 'header'
  readonly valueType: string
}

/** Why a decoded operation names no single exact request. */
export type OpaqueOperationReason =
  | 'oversized_body'
  | 'json_duplicate_key'
  | 'batch_overflow'
  | 'invalid_batch_member'
  | 'graphql_truncated'
  | 'graphql_persisted_unidentified'
  | 'url_body_carrier_conflict'
  | 'socketio_malformed'
  | 'socketio_oversized'
  | 'socketio_binary'
  | 'ws_unknown_frame'

/** Whether the codec read the whole operation. Two `opaque` operations never name one operation, whatever their key. */
export type OperationFidelity =
  | { readonly kind: 'exact' }
  | { readonly kind: 'opaque'; readonly reason: OpaqueOperationReason }

/** One member of a JSON-RPC request, in wire order; `rpcIdKey` correlates its reply (`''` = notification). */
export type JsonRpcDecodedCall =
  | {
      readonly kind: 'call'
      readonly method: string
      readonly rpcIdKey: string
      readonly opId: string
    }
  | { readonly kind: 'invalid_member'; readonly rpcIdKey: string }

/**
 * The JSON-RPC batches of a WebSocket request direction: none, only whole ones, or some batch that carries an undecodable
 * member or overflows (`refused_batch`: the whole reply fails closed).
 */
export type WsBatchIntegrity = 'single' | 'valid_batch' | 'refused_batch'

/**
 * Every operation a server could route a WebSocket direction by: routing member -> op id (`<frame>.<member>` in a
 * multi-frame conversation). Public-veto side only: a match keeps a veto and never credits a claim.
 */
export type WsTypeCandidates = ReadonlyMap<string, string>

/** What a WebSocket request direction carries; its reply direction classifies by the same framing. */
export type WsFraming = { readonly typeCandidates: WsTypeCandidates } & (
  | { readonly kind: 'generic' }
  | { readonly kind: 'graphql_ws'; readonly graphqlWs: GraphqlWsOperation }
  | {
      readonly kind: 'jsonrpc_ws'
      /** Every JSON-RPC call of every frame, in order. */
      readonly calls: readonly JsonRpcDecodedCall[]
      readonly batchIntegrity: WsBatchIntegrity
    }
)

/**
 * What the REST codec read of a request body. `args` holds only the `fields` reading, so a body of any other shape is
 * named here instead of looking like a request that sent none.
 */
export type RestBodyRead =
  /** No body, or a blank one. */
  | { readonly kind: 'none' }
  /** A JSON object, form or multipart body: every field is in `args`. */
  | { readonly kind: 'fields' }
  /** A JSON array or scalar root. */
  | { readonly kind: 'document'; readonly value: unknown }
  | {
      readonly kind: 'unread'
      readonly reason:
        | 'other_media_type'
        | 'malformed_json'
        | 'json_duplicate_key'
        | 'multipart_undecodable'
        | 'oversized'
    }

/** The closed per-transport facts of a decoded request, discriminated on `transport`. */
export type OperationFacts =
  | { readonly transport: 'rest'; readonly bodyRead: RestBodyRead }
  | {
      readonly transport: 'graphql'
      readonly isBatch: boolean
      readonly subOperations: readonly string[]
      readonly overflow: boolean
    }
  | {
      readonly transport: 'trpc'
      readonly isBatch: boolean
      /** Router mount (every path segment before the procedure list), case-folded. */
      readonly routerMount: string
      readonly procedures: readonly string[]
      readonly subOperations: readonly string[]
    }
  | {
      readonly transport: 'next-action'
      readonly actionId: string
      readonly actionSource: 'header' | 'form_field'
    }
  | {
      readonly transport: 'jsonrpc'
      readonly isBatch: boolean
      /** The decoded calls (a prefix when `overflowTotal` is set). */
      readonly calls: readonly JsonRpcDecodedCall[]
      /** Calls the batch really carried when it overflows the decode bound, else `null`. */
      readonly overflowTotal: number | null
    }
  | { readonly transport: 'ws'; readonly framing: WsFraming }
  | {
      readonly transport: 'socketio'
      readonly isBatch: boolean
      readonly subOperations: readonly string[]
      /** ACK id of each Socket.IO packet (`''` = none asked); empty for Engine.IO-level traffic. */
      readonly ackIds: readonly string[]
      readonly overflow: boolean
    }

interface DecodedOperationBase {
  /** Write-only serialized id: never parsed back for structure (read {@link OperationFacts} / `fidelity`). */
  readonly opId: string
  readonly isReadOperation: boolean
  readonly fidelity: OperationFidelity
  readonly args: Readonly<Record<string, unknown>>
  readonly argSlots: readonly ArgSlot[]
}

/** Canonical decoded request: the closed 7-transport union. */
export type DecodedOperation = DecodedOperationBase &
  OperationFacts & {
    /** Canonical serialized key ({@link formatOperationKey}); never contains the origin or concrete id values. */
    readonly operationKey: CanonicalOperationKey
    readonly key: OperationKey
  }

/**
 * {@link DecodedOperation} plus the transport-blind batch view, present on every arm and derived once in
 * `decodeProtocolRequest`: the protocol-state oracles read `isBatch` without narrowing on the transport.
 */
export type DecodedRequest = DecodedOperation & {
  readonly isBatch?: boolean
  readonly subOperations?: readonly string[]
}

/** The one fact a denial rests on, minted where the codec reads it off the wire. */
export type DenialEvidence =
  | { readonly kind: AuthDenialKind; readonly basis: 'http_status' }
  | { readonly kind: 'unauthenticated'; readonly basis: 'auth_redirect' }
  | {
      readonly kind: AuthDenialKind
      readonly basis: 'rsc_auth_denial'
      /** A 403 row that only says "Unauthorized": `unauthenticated`, unless the caller's session is proven live. */
      readonly refusesLiveSession: boolean
    }
  | {
      readonly kind: AuthDenialKind
      readonly basis: 'structured_code'
      readonly canonicalCode: string
      /** `false` for a numeric code or error-object status hint: a status is no code-table entry (C107-SIGNOFF: a). */
      readonly isTableCode: boolean
    }
  | {
      readonly kind: AuthDenialKind
      readonly basis: 'message_code'
      readonly canonicalCode: string
    }
  | { readonly kind: AuthDenialKind; readonly basis: 'transport_envelope' }

/** Why a reply is an `error` when no wire signal says so. */
export type ErrorCause = 'duplicate_key' | 'batch_arity'

/** The outcome of one reply, frame or batch item, with exactly the facts that outcome has. */
export type OutcomeFacts =
  | { readonly outcome: 'ok' }
  | { readonly outcome: 'denied'; readonly denial: DenialEvidence }
  | {
      readonly outcome: 'not_found'
      readonly basis: 'http_status' | 'structured_code' | 'text'
    }
  | { readonly outcome: 'invalid' }
  | { readonly outcome: 'error'; readonly errorCause?: ErrorCause }

/**
 * L1-06: a `2xx` JSON or Flight reply past a host read ceiling. The limit is ours, so it states nothing about the target: never an
 * `ok` (no credit), and never an `error` or a denial either (a large served record is no refusal).
 */
export interface HostCeilingFacts {
  readonly outcome: 'host_ceiling'
  readonly ceiling: 'json_oversized' | 'flight_oversized'
}

interface DecodedData {
  readonly hasSubstantiveData: boolean
  readonly dataPayload?: unknown
}
/** The decode of a reply (or frame) the host read: what the target stated, beside its data. */
export type TargetResponseDecode = OutcomeFacts & DecodedData
/** One codec's decode of one JSON reading of a reply. */
export type CodecResponseDecode = TargetResponseDecode | (HostCeilingFacts & DecodedData)

/**
 * Data beside the outcome: `partial_beside_error` is a multiplexed envelope carrying an error slot and data;
 * `served_beside_refusal` is a 2xx REST record beside a refusing error member (it vetoes, never credits a refusal).
 */
export type EnvelopeDataState = 'none' | 'clean' | 'partial_beside_error' | 'served_beside_refusal'

type DeniedDecode = Extract<CodecResponseDecode, { readonly outcome: 'denied' }>
/** Canonical decoded reply, discriminated directly on `outcome`. */
export type DecodedResponse = (
  | Exclude<CodecResponseDecode, DeniedDecode>
  | (DeniedDecode & {
      /** The whole 2xx envelope is one typed refusal with no surviving data (`classifyTypedDenialEnvelope`). */
      readonly cleanTypedEnvelope: boolean
    })
) & {
  readonly transport: ProtocolTransport
  readonly dataState: EnvelopeDataState
}

/** Raw request as investigators / brokers record it (`path` may carry a query string; `body` text or parsed JSON). */
export interface ProtocolRequestInput {
  readonly origin?: string | undefined
  readonly method?: string
  readonly path: string
  readonly query?: Readonly<Record<string, string>>
  readonly headers?: Readonly<Record<string, string>> | undefined
  readonly body?: unknown
}

export interface ProtocolResponseInput {
  readonly status: number
  readonly headers?: Readonly<Record<string, string>> | undefined
  readonly body?: string | undefined
  readonly json?: unknown
}

/** Normalized request handed to codecs (lowercased headers, unfolded query, lossless body). */
export interface ProtocolRequestView {
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  readonly query: QueryPlane
  readonly headers: Readonly<Record<string, string>>
  readonly body: WireBodyReading
}

/** Normalized reply: its body may have two JSON readings, each decoded as its own {@link ProtocolResponseView}. */
export interface ProtocolResponseEnvelope {
  readonly status: number
  readonly headers: Readonly<Record<string, string>>
  readonly body: WireBodyReading
}

/** One JSON reading of a reply, as codecs decode it. */
export interface ProtocolResponseView {
  readonly status: number
  readonly headers: Readonly<Record<string, string>>
  readonly bodyText?: string | undefined
  readonly json?: unknown
}

/** One codec's request decode; `method` / `pathTemplate` override the wire values in the {@link OperationKey}. */
export type CodecRequestMatch<T extends ProtocolTransport = ProtocolTransport> =
  DecodedOperationBase &
    Extract<OperationFacts, { readonly transport: T }> & {
      readonly method?: string
      readonly pathTemplate?: string
    }
