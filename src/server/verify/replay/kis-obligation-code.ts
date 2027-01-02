/**
 * The one text spelling of a kernel obligation miss in a KIS verdict reason (`layer: verify`, pure): the cause kind, then
 * every closed fact the kernel put on that cause, then the spec's own leaf code. Exchange ids are left out: the
 * capsule cites them already, and the reason of one failure must read the same across runs.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type {
  ObligationCause,
  ObligationFact,
  ObligationMiss,
  ObligationUnsat,
} from '../../kernel/primitives/obligation-types.ts'

const factCode = (f: ObligationFact): string => `${f.kind}:${f.suffix}`
/** `unjudged`: the bind failed before it read any dimension. */
const missCode = (m: ObligationMiss): string => `${m.dimension ?? 'unjudged'}:${factCode(m.fact)}`

function causeCode(c: ObligationCause): string {
  switch (c.kind) {
    case 'arm_unsealed':
      return `${c.kind}:${c.arm}:${factCode(c.fact)}`
    case 'not_before':
      return `${c.kind}:${c.relation}`
    case 'unbound':
      return `${c.kind}:${missCode(c.miss)}`
    case 'not_whole':
      return `${c.kind}:${c.envelope}:${c.body === 'observed' ? c.body : factCode(c.body)}`
    case 'intruder':
      return `${c.kind}:${c.placement}`
    case 'no_delta':
      return `${c.kind}:${c.why.kind === 'miss' ? missCode(c.why) : c.why.kind}`
    case 'control_not_contrasted': {
      const reading = c.reading.kind === 'miss' ? missCode(c.reading) : c.reading.kind
      return `${c.kind}:${c.dimension}:${reading}`
    }
    case 'dose_mismatch': {
      const stray = c.stray === null ? '' : `:stray_${c.stray.placement}`
      return `${c.kind}:expected_${c.expected}:observed_${c.observed}${stray}`
    }
    case 'premise_unmet':
      return `${c.kind}:${causeCode(c.facet)}`
    default:
      return assertNever(c, 'ObligationCause')
  }
}

/** `obligation:<cause kind>:<cause facts> code=<leaf code>`, e.g. `obligation:not_before:concurrent code=probe_order`. */
export const obligationMissCode = (u: Pick<ObligationUnsat<string>, 'cause' | 'code'>): string =>
  `obligation:${causeCode(u.cause)} code=${u.code}`
