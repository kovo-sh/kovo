/**
 * What one step's response body served, and whether that reading proves a value absent.
 */

import {
  parseWireJsonText,
  readSpelledLeaf,
  spelledJsonReading,
} from '../../core/json/wire-json.ts'
import { decodeRawWireJson, frameResponseWireBody } from '../evidence-view/wire-completeness.ts'
import { isSuccessStatus } from './non-public-wire-stage.ts'
import type { ImpactStep } from '../ir/oracle-invariants-types.ts'
import { type LeafReading, leaves, NO_LEAVES, normVal } from '../../proof-kernel/owner-binding.ts'

/** RFC 9110 15.3.7: a `206 Partial Content` slice never proves a value absent from the whole representation. */
const HTTP_PARTIAL_CONTENT = 206
const isPartialControl = (step: ImpactStep): boolean =>
  step.status !== null && Math.floor(step.status) === HTTP_PARTIAL_CONTENT

/**
 * Decode raw wire JSON from `step.body` framed exactly as the host seals `step.json` (`frameResponseWireBody` over the
 * step's own method / status / target / header planes): a broker cut mark, a declared-length mismatch, interim or
 * bodiless framing all read as a cut envelope; an unread status is never a complete body.
 */
export function decodeStepBodyJson(step: ImpactStep) {
  if (typeof step.body !== 'string') return null
  const trimmed = step.body.trim()
  if (trimmed.length === 0) return null
  // An unread status frames under no RFC 9110 rule: the capture flag dominates, so it never reads as complete.
  const framed =
    step.status === null
      ? frameResponseWireBody(step.body, undefined, stepResponseFrame(step, 0), true)
      : frameResponseWireBody(step.body, undefined, stepResponseFrame(step, step.status), false)
  return { trimmed, decoded: decodeRawWireJson(framed) }
}

/** The step's final-hop frame, read with the host's own plane mapping (`HostFactLog.toImpactStep` drops empty planes). */
const stepResponseFrame = (step: ImpactStep, status: number) => ({
  method: step.method.toUpperCase(),
  status,
  target: step.pathAndQuery ?? step.route ?? '/',
  requestHeaders: Object.entries(step.requestHeaders ?? {}),
  responseHeaders: Object.entries(step.responseHeaders ?? {}),
})

/** QA-05ED S6a: a body repeating a key (two readings) or not completely framed has no single reading, whatever `json` says. */
export function stepBodyAmbiguous(step: ImpactStep): boolean {
  const raw = decodeStepBodyJson(step)
  return (
    raw !== null &&
    !raw.decoded.ok &&
    (raw.decoded.reason === 'json_duplicate_key' || raw.decoded.reason === 'envelope_truncated')
  )
}

/** A served body with no single reading (cut, or repeating a key) proves no value absent, like a walk past the budget. */
export const servedLeaves = (st: ImpactStep): LeafReading => {
  if (!isSuccessStatus(st.status)) return NO_LEAVES
  const reading = leaves(st.json)
  return stepBodyAmbiguous(st) ? { kind: 'exhausted', seen: reading.seen } : reading
}
export const valuesOf = (reading: LeafReading): string[] => reading.seen.map(([, v]) => v)

/**
 * Every value carried by a complete, unique-key wire JSON text: scalar leaves (both verbatim wire numerals such as
 * 64-bit IDs or fixed-scale decimals and their JS number readings), object keys, and any JSON document embedded in a
 * string leaf. Returns `null` (fail closed as `unread`) when an embedded JSON string repeats a key or exceeds the
 * registered walk ceiling. The stack is explicit, so neither size nor depth hides a value.
 */
function wholeWireJsonValues(text: string): Set<string> | null {
  const root = parseWireJsonText(text)
  if (root.kind !== 'unique') return null
  const out = new Set<string>(),
    stack: unknown[] = [spelledJsonReading(root)]
  while (stack.length > 0) {
    const node = stack.pop()
    if (node === null || node === undefined) continue
    if (typeof node === 'boolean') {
      out.add(node ? 'true' : 'false')
      continue
    }
    if (typeof node === 'string') {
      const leaf = readSpelledLeaf(node)
      if (leaf === null) return null
      const { valueType, spelling } = leaf
      out.add(normVal(spelling))
      if (valueType === 'json_number') {
        out.add(normVal(String(Number(spelling))))
        continue
      }
      const trimmed = spelling.trim()
      const lead = trimmed[0]
      if (lead === '{' || lead === '[' || lead === '"') {
        const inner = parseWireJsonText(trimmed)
        if (inner.kind === 'unique') stack.push(spelledJsonReading(inner))
        else if (inner.kind === 'duplicate_key' || inner.reason === 'budget_exceeded') return null
      } else if (
        (lead === '-' || (lead !== undefined && lead >= '0' && lead <= '9')) &&
        (trimmed.includes('.') || trimmed.includes('e') || trimmed.includes('E'))
      ) {
        // A fixed-scale decimal or exponent string ("120.50") also matches its lossless JSON number ("120.5");
        // lossy numerals ("9007199254740993") have exactNumerals.size > 0 and stay exact so neighbors never collide.
        const inner = parseWireJsonText(trimmed)
        if (
          inner.kind === 'unique' &&
          typeof inner.value === 'number' &&
          inner.exactNumerals.size === 0
        )
          out.add(normVal(String(inner.value)))
      }
      continue
    }
    if (Array.isArray(node)) {
      for (const item of node) stack.push(item)
    } else if (typeof node === 'object') {
      for (const [key, child] of Object.entries(node)) {
        out.add(normVal(key))
        stack.push(child)
      }
    }
  }
  return out
}

/** What a control was served: every value (`whole`), or a body that may hold any value beside the ones read (`unread`). */
export type ControlReading =
  | { readonly kind: 'whole'; readonly values: ReadonlySet<string> }
  | { readonly kind: 'unread' }

const EMPTY_CONTROL: ControlReading = Object.freeze({ kind: 'whole', values: new Set<string>() })

/**
 * Counter-evidence reading of a control. A listing past the leaf-walk budget is still complete on the wire, so its raw
 * body is read to the end: a record in its tail counts as served, and a listing that lacks a value proves it absent, on
 * whatever route. A route comparison could do neither: a search or a dashboard serves the records of other collections.
 * A cut, partial (`206`) or repeated-key body, or an over-budget record with no whole raw body behind it, stays `unread`
 * (fail closed).
 */
export function controlReading(st: ImpactStep): ControlReading {
  if (!isSuccessStatus(st.status)) return EMPTY_CONTROL
  if (isPartialControl(st)) return { kind: 'unread' }
  const raw = decodeStepBodyJson(st)
  if (raw !== null) {
    if (raw.decoded.ok) {
      const wire = wholeWireJsonValues(raw.trimmed)
      return wire === null ? { kind: 'unread' } : { kind: 'whole', values: wire }
    }
    if (raw.decoded.reason === 'json_duplicate_key' || raw.decoded.reason === 'envelope_truncated')
      return { kind: 'unread' }
  }
  const bounded = leaves(st.json)
  return bounded.kind === 'complete'
    ? { kind: 'whole', values: new Set(valuesOf(bounded)) }
    : { kind: 'unread' }
}
