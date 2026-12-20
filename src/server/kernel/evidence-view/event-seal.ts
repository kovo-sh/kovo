/**
 * C95 K2-W0-A: the generalized event seal. Pure, sync, zero-I/O; per-view state is closure-scoped.
 *
 * `sealEvidenceEventView` projects each admitted exchange onto one transport-agnostic `EvidenceEvent`
 * (`event-types.ts`) from the facts `seal.ts` decodes from its own raw custody and hands it (`EventSealPorts`), so
 * this module reads no sealed exchange and imports no kernel support codec. The object address is the REST resource
 * key or, on every other transport, the codec's positional argument slots (`operation-ir.ts`); the wire-body projection
 * keeps HTML documents and redirects behind typed variants. No regex, no wordlist, no heuristic.
 */
import type { DecodedRequest } from '../../protocol/operation-ir.ts'
import type {
  EventObjectAddress,
  EventOperation,
  EventPayload,
  EventSealInput,
  EventSealPorts,
  EvidenceEvent,
} from './event-types.ts'

function operationOf(op: DecodedRequest | null): EventOperation {
  if (op === null) return { kind: 'undecoded' }
  return {
    kind: 'decoded',
    transport: op.transport,
    operationKey: op.operationKey,
    isReadOperation: op.isReadOperation,
  }
}

/**
 * REST: the exact request-target resource key. Every other transport: the operation key plus the codec's arg slot
 * values in slot order (positional handle custody); an arg tree past the canonical depth ceiling fails closed.
 */
function addressOf(
  input: EventSealInput,
  canonical: EventSealPorts<object>['canonical'],
): EventObjectAddress {
  if (input.request !== 'recorded') return { kind: 'unaddressed', reason: 'request_unrecorded' }
  const op = input.operation
  if (op === null) return { kind: 'unaddressed', reason: 'operation_undecodable' }
  if (op.transport === 'rest') return { kind: 'rest_resource', resourceKey: input.resourceKey }
  const handle = canonical(op.argSlots.map(s => [s.location, s.name, op.args[s.name] ?? null]))
  if (handle === null) return { kind: 'unaddressed', reason: 'handle_undecodable' }
  return {
    kind: 'positional_handle',
    transport: op.transport,
    operationKey: op.operationKey,
    handle,
  }
}

/** The one recorded `content-type` line names an HTML document (more than one line names nothing). */
function namesHtmlDocument(lines: EventSealInput['responseHeaders']): boolean {
  const types = (lines ?? []).filter(([name]) => name.trim().toLowerCase() === 'content-type')
  if (types.length !== 1) return false
  const media = types[0]![1].split(';')[0]!.trim().toLowerCase()
  return media === 'text/html'
}

/** Typed response projection: only a complete 2xx raw-wire JSON body is a `json` state. */
function payloadOf(
  input: EventSealInput,
  canonical: EventSealPorts<object>['canonical'],
): EventPayload {
  if (input.status === 'redirect') return { kind: 'redirect' }
  if (input.status === 'not_ok') return { kind: 'unobserved', reason: 'status_not_ok' }
  switch (input.body.kind) {
    case 'incomplete':
      return { kind: 'unobserved', reason: 'envelope_incomplete' }
    case 'decoded': {
      const text = canonical(input.body.value)
      if (text === null) return { kind: 'unobserved', reason: 'depth_exceeded' }
      return { kind: 'json', canonical: text, value: input.body.value }
    }
    case 'undecodable':
      return namesHtmlDocument(input.responseHeaders)
        ? { kind: 'html_document' }
        : { kind: 'unobserved', reason: 'body_undecodable' }
    default:
      return assertNeverBody(input.body)
  }
}

function assertNeverBody(b: never): never {
  throw new TypeError(`unknown event body decode ${JSON.stringify(b)}`)
}

/** One view's event projector: `eventOf` seals each handle once (identity-keyed, scoped to the view). */
export interface EvidenceEventView<P extends object> {
  readonly eventOf: (handle: P) => EvidenceEvent
}

/**
 * Seal a per-view event projector over the seal's ports. It memoizes by handle identity, so a view projects every
 * exchange at most once and never shares state across views.
 */
export function sealEvidenceEventView<P extends object>(
  ports: EventSealPorts<P>,
): EvidenceEventView<P> {
  const events = new WeakMap<P, EvidenceEvent>()
  return Object.freeze({
    eventOf: (handle: P): EvidenceEvent => {
      const known = events.get(handle)
      if (known !== undefined) return known
      const input = ports.admit(handle)
      const event: EvidenceEvent = {
        kind: 'exchange',
        request: input.request,
        operation: operationOf(input.request === 'recorded' ? input.operation : null),
        address: addressOf(input, ports.canonical),
        payload: payloadOf(input, ports.canonical),
      }
      events.set(handle, Object.freeze(event))
      return event
    },
  })
}
