/**
 * How a stored `store -> trigger` schedule's trigger reads name what they read (`layer: kernel` k2; pure, sync, zero-I/O).
 *  - `fixed`: every trigger is one identical decoded request;
 *  - `created_object`: every store allocates a new object, so ONE trigger leaf (`slot`) carries that step's created id.
 *
 * The host claims only WHERE the id sits (`source` in the store answer, `slot` in the trigger), never its value: each
 * step's id is re-derived here from that step's own sealed store answer and must equal the trigger's slot leaf, and every
 * other trigger leaf is identical across the round. The trigger therefore carries nothing the target did not itself
 * answer to that step's store. An id that repeats the operand or canary words of its step's OWN pair would carry that
 * pair's polarity into the trigger request, so it fails closed (`created_id_overlaps_operand`). A word of another pair
 * says nothing about this pair's independently drawn orientation, and an ordinary numeric id can equal one by chance. An
 * id the target derives from the stored value in any other way (a content hash) still tells it nothing its own store did
 * not, so the schedule's orientation bound (`STORED_SCHEDULE_PAIR_FLOOR`) is unchanged.
 */
import { parseWireJsonText } from '../../../core/json/wire-json.ts'
import { unicodeTokens } from '../../../core/text/unicode-tokens.ts'
import { decodeComponentOrNull } from '../../wire-leaves.ts'

/** Where a store answer names its created object: an RFC 6901 pointer into its JSON, or a `Location` path segment. */
export type CreatedIdSource =
  | { readonly kind: 'json_pointer'; readonly path: string }
  | { readonly kind: 'location_segment'; readonly index: number }
export type StoredTriggerBinding =
  | { readonly kind: 'fixed' }
  | { readonly kind: 'created_object'; readonly source: CreatedIdSource; readonly slot: string }

/** One store answer as the binding reads it: its whole text and its created `Location`'s path segments (`null`: none). */
export interface CreatedIdReading {
  readonly text: string
  readonly locationPath: readonly string[] | null
}
interface TriggerRequest {
  readonly method: string
  readonly route: string
  readonly operation: string
  readonly leaves: readonly { readonly path: string; readonly value: string }[]
}
/** One step past the response plane: its whole store answer and its decoded trigger request. */
export interface BoundTriggerStep {
  readonly store: CreatedIdReading
  readonly trigger: TriggerRequest
}
export type CreatedIdMiss =
  | 'created_id_unresolved'
  | 'trigger_variance'
  | 'created_id_overlaps_operand'

function assertNeverBinding(x: never): never {
  throw new Error(`stored-trigger-binding: unhandled ${JSON.stringify(x)}`)
}

/** The decoded path segments of a created `Location` target; `null` when one holds a malformed escape. */
export function locationPathOf(target: URL): readonly string[] | null {
  const segments = target.pathname.slice(1).split('/').map(decodeComponentOrNull)
  return segments.every(s => s !== null) ? segments : null
}

/** The exact wire spelling of the string / number at `pointer`; `null`: absent, another type, or an ambiguous document. */
function jsonScalarAt(text: string, pointer: string): string | null {
  const doc = parseWireJsonText(text)
  if (doc.kind !== 'unique' || !pointer.startsWith('/')) return null
  let node = doc.value
  for (const raw of pointer.slice(1).split('/')) {
    const key = raw.replaceAll('~1', '/').replaceAll('~0', '~')
    if (node === null || typeof node !== 'object' || !Object.hasOwn(node, key)) return null
    // An array's own `length` is no element.
    if (Array.isArray(node) && key !== String(Number(key))) return null
    node = (node as Record<string, unknown>)[key]
  }
  if (typeof node === 'string') return node
  return typeof node === 'number' ? (doc.exactNumerals.get(pointer) ?? String(node)) : null
}

/** The created id a store answer names at `source`; `null` when it names none there (never an empty id). */
export function createdIdOf(source: CreatedIdSource, store: CreatedIdReading): string | null {
  switch (source.kind) {
    case 'json_pointer':
      return jsonScalarAt(store.text, source.path) || null
    case 'location_segment':
      return store.locationPath?.[source.index] || null
    default:
      return assertNeverBinding(source)
  }
}

/** The one trigger leaf allowed to differ between steps (`null`: none). */
export function triggerSlotOf(binding: StoredTriggerBinding): string | null {
  switch (binding.kind) {
    case 'fixed':
      return null
    case 'created_object':
      return binding.slot
    default:
      return assertNeverBinding(binding)
  }
}

/** Whether every trigger is one request outside the binding's slot, which each carries exactly once. */
export function triggersAgree(
  binding: StoredTriggerBinding,
  triggers: readonly TriggerRequest[],
): boolean {
  const slot = triggerSlotOf(binding)
  const keyOf = (r: TriggerRequest): string =>
    JSON.stringify([
      r.method,
      r.route,
      r.operation,
      r.leaves
        .filter(l => l.path !== slot)
        .map(l => JSON.stringify([l.path, l.value]))
        .sort(),
    ])
  return (
    new Set(triggers.map(keyOf)).size === 1 &&
    (slot === null || triggers.every(r => r.leaves.filter(l => l.path === slot).length === 1))
  )
}

/**
 * The operands step `k`'s id must not repeat: the base, plus (an injected step) both arms and the canary of its own pair.
 * Steps are the two baselines, then pair `j` at `2 + 2j, 3 + 2j`; `operands` is the base, every pair's true and false
 * value, then every pair's canary. Any other layout fails closed: the id is read against every operand.
 */
function ownOperands(k: number, stepCount: number, operands: readonly string[]): readonly string[] {
  const pairs = (stepCount - 2) / 2
  if (!Number.isInteger(pairs) || operands.length !== 1 + 3 * pairs) return operands
  if (k < 2) return operands.slice(0, 1)
  const j = Math.floor((k - 2) / 2)
  return [0, 1 + 2 * j, 2 + 2 * j, 1 + 2 * pairs + j].map(at => operands[at]!)
}

/**
 * Re-derives every step's created id and checks the trigger that followed it; `null` = the binding holds. `operands` are
 * the round's slot values and host canaries, in `ownOperands` order.
 */
export function createdIdMiss(
  binding: StoredTriggerBinding,
  steps: readonly BoundTriggerStep[],
  operands: readonly string[],
): CreatedIdMiss | null {
  switch (binding.kind) {
    case 'fixed':
      return null
    case 'created_object': {
      for (const [k, { store, trigger }] of steps.entries()) {
        const id = createdIdOf(binding.source, store)
        if (id === null) return 'created_id_unresolved'
        if (trigger.leaves.find(l => l.path === binding.slot)?.value !== id)
          return 'trigger_variance'
        const own = ownOperands(k, steps.length, operands)
        const words = new Set(own.flatMap(unicodeTokens))
        if (own.includes(id) || unicodeTokens(id).some(w => words.has(w)))
          return 'created_id_overlaps_operand'
      }
      return null
    }
    default:
      return assertNeverBinding(binding)
  }
}
