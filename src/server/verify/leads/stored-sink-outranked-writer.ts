/**
 * The one stored browser execution Tier 1 refuses that Tier 2 may still review: a privileged writer's stored input ran as
 * script in the browser of a principal who strictly outranks that writer. Tier 1 cannot tell an escaping defect from an
 * intended markup editor, so its `xss_stored_privileged_writer` veto stands; only the source can.
 *
 * Pure and synchronous over one sealed capsule; it opens a review on a sealed execution and never settles a verdict.
 */
import { evaluateSnapshot } from '../replay/kis-evaluate-snapshot.ts'
import { configRankOrderOf } from '../replay/kis-config-roles.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { dominatesOnWire } from '../policy-corroboration/wire-facts.ts'
import { assertNever } from '../../../shared/run-status.ts'

/**
 * The viewer strictly outranks the writer, inside one tenant. The configured ladder decides where both principals are on
 * it; the recorded wire decides where one is not. A wire that ranks the writer above the viewer overrules either.
 */
function isWriterOutranked(s: KernelInputSnapshotV1, write: KisFact, view: KisFact): boolean {
  if (dominatesOnWire(s, write.actorPersona, view)) return false
  const order = configRankOrderOf(s, view, write)
  switch (order) {
    case 'above':
      return true
    case 'not_above':
    case 'other_tenant':
      return false
    case 'undeclared':
      return dominatesOnWire(s, view.actorPersona, write)
    default:
      return assertNever(order, 'ConfigRankOrder')
  }
}

/** The recorded exchanges of one stored execution, by exchange id. */
export interface StoredExecutionRefs {
  readonly write: string
  /** The viewer's page load that ran the script. */
  readonly probe: string
  /** The viewer's earlier load of the same page, before the write: it ran nothing. */
  readonly control: string
}

/**
 * The round whose only defect is its writer's privilege (`null`: any other): the writer is outranked by the viewer, and the unchanged
 * kernel confirms the same sealed round once its writer reads `low`. The veto runs before the clean-twin checks, so its
 * code alone says nothing about them: this replay is what shows a real execution beside a silent, independent twin.
 */
export function outrankedStoredExecutionOf(s: KernelInputSnapshotV1): StoredExecutionRefs | null {
  if (s.causal === undefined) return null
  const request = s.causal
  if (request.family !== 'browser_exec' || request.delivery !== 'authorized_stored_write')
    return null
  const { sinkCustody } = request
  if (sinkCustody.execution.kind !== 'stored' || sinkCustody.execution.writer !== 'privileged')
    return null
  const [write, view] = [request.write, request.probe].map(id =>
    s.facts.find(f => f.exchangeId === id),
  )
  if (write === undefined || view === undefined || !isWriterOutranked(s, write, view)) return null
  const execution = { kind: 'stored', writer: 'low' } as const
  const causal = { ...request, sinkCustody: { ...sinkCustody, execution } }
  return evaluateSnapshot({ ...s, causal })?.confirmed === true
    ? { write: request.write, probe: request.probe, control: request.controlTwin }
    : null
}

export const isOutrankedStoredExecution = (s: KernelInputSnapshotV1): boolean =>
  outrankedStoredExecutionOf(s) !== null
