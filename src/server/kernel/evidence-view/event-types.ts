/**
 * C95 K2-W0-A: transport-agnostic sealed `EvidenceEvent` vocabulary (types only, zero runtime).
 *
 * An event is the seal's projection of one admitted host exchange onto the facts every kernel judgement reads
 * regardless of wire transport: whether its request custody is complete, the operation the codec observed, the
 * object the operation addresses, and a typed projection of its response wire body. `event-seal.ts` builds events only
 * from values the seal (`seal.ts`, the one raw-custody reader) hands it; `delta.ts` judges observed deltas over them.
 */
import type { CanonicalOperationKey } from '../../protocol/operation-key-serializer.ts'
import type { DecodedRequest, ProtocolTransport } from '../../protocol/operation-ir.ts'

/**
 * Request-side custody of one event. Anything but `recorded` leaves every request-reading judgement unobserved: an
 * absent request, a body kept only pre-parsed, or a carrier that never recorded the request header plane.
 */
export type EventRequestCustody = 'recorded' | 'absent' | 'pre_parsed_lossy' | 'headers_unrecorded'

/** The operation the protocol codec decoded from the raw request (`undecoded` = no codec named one). */
export type EventOperation =
  | {
      readonly kind: 'decoded'
      readonly transport: ProtocolTransport
      readonly operationKey: CanonicalOperationKey
      readonly isReadOperation: boolean
    }
  | { readonly kind: 'undecoded' }

/** Non-REST transports: the object is named by the operation's positional argument slots, not by the request path. */
export type PositionalTransport = Exclude<ProtocolTransport, 'rest'>

/**
 * The object one operation addresses. REST addresses it by its exact request-target resource key; GraphQL /
 * JSON-RPC / WS / tRPC / server-action operations address it positionally: the canonical operation key plus the
 * codec's ordered `argSlots` values (a shared endpoint path never addresses an object on these transports).
 */
export type EventObjectAddress =
  | { readonly kind: 'rest_resource'; readonly resourceKey: string }
  | {
      readonly kind: 'positional_handle'
      readonly transport: PositionalTransport
      readonly operationKey: CanonicalOperationKey
      /** Key-sorted canonical JSON of `[location, name, value]` per codec arg slot, in slot order. */
      readonly handle: string
    }
  | {
      readonly kind: 'unaddressed'
      readonly reason: 'request_unrecorded' | 'operation_undecodable' | 'handle_undecodable'
    }

/**
 * Typed projection of a response wire body. Only a complete 2xx raw-wire JSON body projects to `json`; an HTML document
 * and a redirect (the first leg of a POST-redirect-GET) are kept behind their own typed variants so no JSON judgement
 * ever reads them as an empty or equal JSON state.
 */
export type EventPayload =
  | {
      readonly kind: 'json'
      /** Key-sorted canonical JSON of the decoded body. */
      readonly canonical: string
      /** The decoded body (depth-bounded: its canonical form exists). */
      readonly value: unknown
    }
  | { readonly kind: 'html_document' }
  | { readonly kind: 'redirect' }
  | {
      readonly kind: 'unobserved'
      readonly reason:
        | 'status_not_ok'
        | 'envelope_incomplete'
        | 'body_undecodable'
        | 'depth_exceeded'
    }

/** One sealed, transport-agnostic evidence event (one admitted host exchange). */
export interface EvidenceEvent {
  readonly kind: 'exchange'
  readonly request: EventRequestCustody
  readonly operation: EventOperation
  readonly address: EventObjectAddress
  readonly payload: EventPayload
}

/** How the seal's raw-wire JSON decode of a response body settled. */
export type EventBodyDecode =
  | { readonly kind: 'decoded'; readonly value: unknown }
  | { readonly kind: 'incomplete' }
  | { readonly kind: 'undecodable' }

/** The folded response status class (`redirect` = a 3xx leg, e.g. the first leg of a POST-redirect-GET). */
export type EventStatusClass = 'ok' | 'redirect' | 'not_ok'

/**
 * What the seal hands the event sealer for one exchange: facts it decoded from its own raw custody (the evidence
 * firewall and the kernel sublayer DAG keep raw custody reads and the support codecs behind `seal.ts`).
 */
export interface EventSealInput {
  readonly request: EventRequestCustody
  /** The protocol codec's decode of a `recorded` request (`null` = undecoded, or request custody not recorded). */
  readonly operation: DecodedRequest | null
  /** Exact resource key of the request-target (read only for a REST operation). */
  readonly resourceKey: string
  readonly status: EventStatusClass
  readonly body: EventBodyDecode
  /** The recorded response header lines, in wire order (`null` = never recorded). */
  readonly responseHeaders: readonly (readonly [string, string])[] | null
}

/** The seal's ports into the event sealer: its custody read of one handle and the kernel's canonical JSON form. */
export interface EventSealPorts<P extends object> {
  readonly admit: (handle: P) => EventSealInput
  /** Key-sorted canonical JSON (`null` = past the canonical depth ceiling: fails closed). */
  readonly canonical: (value: unknown) => string | null
}
