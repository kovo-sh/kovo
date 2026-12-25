/**
 * Shared Universal Operation IR types (C63-W0C): the zero-runtime leaf every `./codecs/*` module, `operation-args.ts`
 * and `operation-ir.ts` import, so `src/server/protocol/` stays acyclic. `operation-ir.ts` re-exports every type here,
 * so external callers keep importing from `operation-ir.ts`. Types only — no runtime values.
 */
import type { AuthDenialKind } from '../core/http/auth-denial-codes.ts'
import type { CanonicalOperationKey } from './operation-key-serializer.ts'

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

export type SemanticOutcome = 'ok' | 'denied' | 'not_found' | 'invalid' | 'error'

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

export interface DecodedRequest {
  readonly transport: ProtocolTransport
  readonly opId: string
  /** Canonical serialized key ({@link formatOperationKey}); never contains the origin or concrete id values. */
  readonly operationKey: CanonicalOperationKey
  readonly key: OperationKey
  readonly isReadOperation: boolean
  readonly isBatch?: boolean
  readonly subOperations?: string[]
  /** JSON-RPC per-call id keys in request order (`''` = notification) for id-based batch response correlation. */
  readonly rpcIds?: readonly string[]
  /** GraphQL-over-WS subprotocol + opened operation ids: the response classifies by that subprotocol's grammar. */
  readonly graphqlWs?: GraphqlWsOperation
  readonly args: Record<string, unknown>
  readonly argSlots: ArgSlot[]
}

export interface DecodedResponse {
  readonly transport: ProtocolTransport
  readonly outcome: SemanticOutcome
  readonly denialReason?: string
  /** The denial's structural kind when the codec read it off the wire itself (Flight): its reason label names no status. */
  readonly denialKind?: AuthDenialKind
  readonly hasSubstantiveData: boolean
  readonly dataPayload?: unknown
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

/** Normalized request view handed to codecs (lowercased headers, merged query, parsed JSON body). */
export interface ProtocolRequestView {
  readonly origin: string
  readonly method: string
  readonly pathTemplate: string
  readonly query: Readonly<Record<string, string>>
  readonly headers: Readonly<Record<string, string>>
  readonly hasDuplicateQueryKey?: boolean
  /**
   * Repeated query keys whose copies carry differing values (first-wins and last-wins readings disagree), each mapped to
   * every copy in wire order; never empty. `query` keeps only the last-wins fold, so a codec judges each copy here.
   */
  readonly conflictingQueryCopies?: Readonly<Record<string, readonly string[]>>
  /** JSON-looking body over the parse bound: decoded as an explicit `#oversized_body` operation, never a silent REST fallback. */
  readonly oversizedBody?: boolean
  readonly bodyText?: string | undefined
  readonly bodyJson?: unknown
}

export interface ProtocolResponseView {
  readonly status: number
  readonly headers: Readonly<Record<string, string>>
  readonly bodyText?: string
  readonly json?: unknown
}

/** Codec request decode before the IR assembles the {@link OperationKey}; `method`/`pathTemplate` override the wire values. */
export interface CodecRequestMatch {
  readonly opId: string
  readonly isReadOperation: boolean
  readonly isBatch?: boolean
  readonly subOperations?: string[]
  readonly rpcIds?: readonly string[]
  readonly graphqlWs?: GraphqlWsOperation
  readonly args: Record<string, unknown>
  readonly argSlots: ArgSlot[]
  readonly method?: string
  readonly pathTemplate?: string
}

export type CodecResponseDecode = Omit<DecodedResponse, 'transport'>
