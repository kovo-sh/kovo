/**
 * The one lossless reading of a recorded request body's wire text, shared by the confirmation kernel (sealed custody
 * views) and prove-host. `JSON.parse` folds a repeated key last-wins; here that body is its own variant, so a reader
 * must decide what two readings mean (the kernel: unobserved; token custody: every occurrence) and never folds one in.
 *
 * Whether a body was sent, kept only pre-parsed or cut is a custody question the caller answers before it holds text.
 * Pure and synchronous: no I/O, clocks, randomness, or module-level mutable state.
 */
import { parseWireJsonText, type WireJson } from '../core/json/wire-json.ts'

export type RequestPayload =
  /** One JSON document with one reading; every container of `wire.value` is frozen. */
  | { readonly kind: 'json_unique'; readonly wire: Extract<WireJson, { kind: 'unique' }> }
  /** One JSON document that repeats an object key: `orderedJsonReading(wire)` keeps every occurrence. */
  | {
      readonly kind: 'json_duplicate_key'
      readonly wire: Extract<WireJson, { kind: 'duplicate_key' }>
    }
  /** No JSON reading: another grammar (form, multipart, frames), empty, malformed, cut, or past the decode ceiling. */
  | { readonly kind: 'not_json' }

export function requestPayloadOf(text: string): RequestPayload {
  const wire = parseWireJsonText(text)
  switch (wire.kind) {
    case 'unique':
      freezeContainers(wire.value)
      return { kind: 'json_unique', wire }
    case 'duplicate_key':
      return { kind: 'json_duplicate_key', wire }
    case 'invalid_or_truncated':
      return { kind: 'not_json' }
    default:
      return assertNeverWireJson(wire)
  }
}

/** A reader can never mutate attested JSON (explicit stack: no native-stack depth bound). */
function freezeContainers(root: unknown): void {
  const stack: unknown[] = [root]
  while (stack.length > 0) {
    const node = stack.pop()
    if (typeof node !== 'object' || node === null) continue
    Object.freeze(node)
    for (const child of Object.values(node)) stack.push(child)
  }
}

function assertNeverWireJson(wire: never): never {
  throw new Error(`wire-payload: unhandled wire JSON reading ${JSON.stringify(wire)}`)
}
