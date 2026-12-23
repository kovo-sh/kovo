/**
 * The seam kernel port's auxiliary run writes: failure events and durable source leads. Each one reports on work that is
 * already settled, so a failing store is counted and never thrown into the worker whose round or lead it describes.
 */
import type { RuntimeSourceLead } from '../../core/ports/kovo-scan-runtime.ts'
import type { SeamKernelState } from './seam-kernel-port.ts'

/** Append one run event; a store that refuses it is counted `<kind>_event_unwritten`. */
export function recordSeamEvent(
  st: SeamKernelState,
  kind: string,
  message: string,
  detail: Record<string, unknown>,
): void {
  try {
    st.seam.storage.event(st.runId, kind, message, detail)
  } catch {
    st.bump(`${kind}_event_unwritten`) // the store itself is down: the counter still reports it
  }
}

/** One worker source lead -> the run's durable board (auxiliary to every verdict: a refusal is counted + evented). */
export function persistSourceLead(st: SeamKernelState, lead: RuntimeSourceLead): void {
  const runtime = st.seam.swarmRuntime
  const detail = { workerId: lead.workerId, mode: lead.mode, source: lead.source }
  const lost = (kind: string, extra: Record<string, unknown> = {}): void => {
    st.bump(kind)
    recordSeamEvent(st, kind, 'Source lead not persisted', { ...detail, ...extra })
  }
  if (!runtime) return lost('coding_swarm.source_lead.unbound')
  try {
    runtime.persistSwarmLead(lead)
  } catch (err) {
    const error = err instanceof Error ? err.message : String(err)
    return lost('coding_swarm.source_lead.persist_failed', { error })
  }
  st.bump('coding_swarm.source_lead.persisted')
}
