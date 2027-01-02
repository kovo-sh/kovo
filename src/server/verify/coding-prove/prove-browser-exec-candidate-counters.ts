/**
 * Counters of a render sweep's post-write candidates that supplied no verdict (`layer: verify`): each page the sweep never
 * reached, and each render whose final URL drifted from its pre-write clean twin.
 */
import type { RenderSweepCandidate } from './prove-browser-render-sweep.ts'

const SWEEP_COUNTER = 'coding_prove.browser_render_sweep'

export function countSweepCandidates(
  candidates: readonly RenderSweepCandidate[],
  emitCounter: (name: string) => void,
): void {
  for (const c of candidates) {
    if (c.kind === 'not_visited') emitCounter(`${SWEEP_COUNTER}.page_unreached`)
    if (c.kind !== 'inconclusive' || c.reason !== 'final_url_mismatch' || c.drift === null) continue
    emitCounter(`${SWEEP_COUNTER}.twin_parity_drift.${c.drift.dimension}`)
  }
}
