/**
 * What one step's response body served, and whether that reading proves a value absent.
 */

import { decodeRawWireJson, frameResponseWireBody } from '../evidence-view/wire-completeness.ts'
import { isSuccessStatus } from './non-public-wire-stage.ts'
import type { ImpactStep } from '../ir/oracle-invariants-types.ts'
import { type LeafReading, leaves, NO_LEAVES, normVal } from '../../proof-kernel/owner-binding.ts'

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

/** Every scalar leaf of a decoded body. The stack is explicit and the body finite, so neither size nor depth hides one. */
function wholeValues(root: unknown): Set<string> {
  const out = new Set<string>(),
    stack: unknown[] = [root]
  while (stack.length > 0) {
    const node = stack.pop()
    if (node === null || node === undefined) continue
    if (typeof node === 'object') for (const child of Object.values(node)) stack.push(child)
    else out.add(normVal(String(node)))
  }
  return out
}

/** What a control was served: every value (`whole`), or a body that may hold any value beside the ones read (`unread`). */
export type ControlReading =
  | { readonly kind: 'whole'; readonly values: ReadonlySet<string> }
  | { readonly kind: 'unread' }

/**
 * Counter-evidence reading of a control. A listing past the leaf-walk budget is still complete on the wire, so its raw
 * body is read to the end: a record in its tail counts as served, and a listing that lacks a value proves it absent, on
 * whatever route. A route comparison could do neither: a search or a dashboard serves the records of other collections.
 * A cut or repeated-key body, or an over-budget record with no whole raw body behind it, stays `unread` (fail closed).
 */
export function controlReading(st: ImpactStep): ControlReading {
  const bounded = servedLeaves(st),
    values = new Set(valuesOf(bounded))
  if (bounded.kind === 'complete') return { kind: 'whole', values }
  const raw = decodeStepBodyJson(st)
  if (raw === null || !raw.decoded.ok) return { kind: 'unread' }
  for (const v of wholeValues(raw.decoded.value)) values.add(v)
  return { kind: 'whole', values }
}
