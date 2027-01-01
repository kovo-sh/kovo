/**
 * JSON-pointer PATHS (RFC 6901) of the binding-token leaves of one recorded response body (`layer: verify`): every
 * string leaf the kernel's own `isBindingLeafToken` classifies as a binding handle (high-entropy token / dynamic
 * resource id). Values are never returned, so a pointer list is safe to render to a worker after a confirmation
 * (`engine/coding-swarm/seam-confirmed-escalation.ts`). Iterative walk over the already capture-bounded body: no cap of
 * its own; a body that is not one unambiguous complete JSON document (truncated, HTML, repeated key) yields no pointer.
 */
import { creditReading, parseWireJsonText } from '../../core/json/wire-json.ts'
import { isBindingLeafToken } from '../../kernel/receipts/composite-receipt-1.ts'

/** RFC 6901 reference token escaping; a key that is itself a binding token (a map keyed by id) is a value: `*`. */
const pointerToken = (key: string): string =>
  isBindingLeafToken(key) ? '*' : key.replace(/~/g, '~0').replace(/\//g, '~1')

/** JSON pointers of every string leaf of `body` passing `isBindingLeafToken` (iterative walk; values never kept). */
export function bindingLeafPointersOf(body: string | null): string[] {
  if (body === null) return []
  // Lossless decode: a truncated, malformed or repeated-key body (ambiguous reading) contributes no pointer.
  const reading = creditReading(parseWireJsonText(body))
  if (reading === null) return []
  const root = reading.value
  const out: string[] = []
  const stack: { readonly value: unknown; readonly pointer: string }[] = [
    { value: root, pointer: '' },
  ]
  while (stack.length > 0) {
    const { value, pointer } = stack.pop()!
    if (typeof value === 'string') {
      if (isBindingLeafToken(value)) out.push(pointer)
    } else if (value !== null && typeof value === 'object') {
      const entries = Array.isArray(value)
        ? value.map((v, i) => [String(i), v] as const)
        : Object.entries(value)
      for (let i = entries.length - 1; i >= 0; i--) {
        const [key, child] = entries[i]!
        stack.push({ value: child, pointer: `${pointer}/${pointerToken(key)}` })
      }
    }
  }
  return out
}
