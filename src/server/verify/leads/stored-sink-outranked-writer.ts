/**
 * The one stored browser execution Tier 1 refuses that Tier 2 may still review: the stored input of a privileged writer, or
 * of one with no declared privilege, ran as script in the browser of another principal whom that writer does not strictly
 * outrank (a peer included). Tier 1 cannot tell an escaping defect from an intended markup editor, so its
 * `xss_stored_privileged_writer` and `xss_stored_writer_undeclared` vetoes stand; only the source can.
 *
 * Pure and synchronous over one sealed capsule; it opens a review on a sealed execution and never settles a verdict.
 */
import { evaluateSnapshot } from '../replay/kis-evaluate-snapshot.ts'
import { configRankOrderOf } from '../replay/kis-config-roles.ts'
import type { KernelInputSnapshotV1, KisFact } from '../replay/kernel-input-snapshot.ts'
import { dominatesOnWire, principalOf } from '../policy-corroboration/wire-facts.ts'
import { assertNever } from '../../../shared/run-status.ts'

/**
 * Whether the host shows that the writer strictly outranks the viewer: such a writer publishes to its own audience (an
 * admin's announcement). The recorded wire decides first, then the configured ladder, which orders one tenant only. A
 * writer declared privileged beside a viewer of no known rank counts as higher, unless the wire ranks the viewer above.
 */
function writerOutranksViewer(
  s: KernelInputSnapshotV1,
  write: KisFact,
  view: KisFact,
  writer: RefusedWriter,
): boolean {
  if (dominatesOnWire(s, write.actorPersona, view)) return true
  const order = configRankOrderOf(s, write, view)
  switch (order) {
    case 'above':
      return !dominatesOnWire(s, view.actorPersona, write)
    case 'not_above':
      return false
    case 'other_tenant':
      // A principal of no known tenant is not shown to be of another one.
      return [write, view].some(f => principalOf(s, f).tenant === null)
    case 'undeclared':
      return writer === 'privileged' && !dominatesOnWire(s, view.actorPersona, write)
    default:
      return assertNever(order, 'ConfigRankOrder')
  }
}

/** The writers whose stored execution the kernel refuses for who they are, whatever ran. */
type RefusedWriter = 'privileged' | 'undeclared'

/** The recorded exchanges of one stored execution, by exchange id. */
export interface StoredExecutionRefs {
  readonly write: string
  /** The viewer's page load that ran the script. */
  readonly probe: string
  /** The viewer's earlier load of the same page, before the write: it ran nothing. */
  readonly control: string
}

/**
 * The round whose only defect is its writer's privilege (`null`: any other): another principal, whom the writer does not
 * outrank, ran the script, and the unchanged kernel confirms the same sealed round once its writer reads `low`. The veto runs before the clean-twin checks, so its
 * code alone says nothing about them: this replay is what shows a real execution beside a silent, independent twin.
 */
export function crossPrincipalStoredExecutionOf(
  s: KernelInputSnapshotV1,
): StoredExecutionRefs | null {
  if (s.causal === undefined) return null
  const request = s.causal
  if (request.family !== 'browser_exec' || request.delivery !== 'authorized_stored_write')
    return null
  const { sinkCustody } = request
  if (sinkCustody.execution.kind !== 'stored') return null
  const { writer } = sinkCustody.execution
  if (writer !== 'privileged' && writer !== 'undeclared') return null
  const [write, view] = [request.write, request.probe].map(id =>
    s.facts.find(f => f.exchangeId === id),
  )
  if (write === undefined || view === undefined) return null
  // Its own script in its own browser harms nobody, and an unrecorded writer or viewer may be the same one.
  const [author, reader] = [write.actorPersona, view.actorPersona]
  if (author === null || reader === null || author === reader) return null
  if (writerOutranksViewer(s, write, view, writer)) return null
  const execution = { kind: 'stored', writer: 'low' } as const
  const causal = { ...request, sinkCustody: { ...sinkCustody, execution } }
  return evaluateSnapshot({ ...s, causal })?.confirmed === true
    ? { write: request.write, probe: request.probe, control: request.controlTwin }
    : null
}

export const isCrossPrincipalStoredExecution = (s: KernelInputSnapshotV1): boolean =>
  crossPrincipalStoredExecutionOf(s) !== null
