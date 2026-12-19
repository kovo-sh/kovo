/**
 * Pure R3-05 `header_contract` / `open_redirect` browser navigation carrier dispatch (kernel support leaf: zero I/O,
 * fail-closed).
 *
 * A 2xx document that navigates by script is never read statically: the only proof is a live host transcript of the
 * exact sealed variant and control arms. A `live_nav` carrier (two live WireTap page leases) is judged by
 * `liveNavWitnessError` (`redirect-live-nav.ts`); a `live_submit_nav` carrier (two live script pages, post-submit) by
 * `liveSubmitNavWitnessError` (`redirect-live-submit-nav.ts`). Any other shape is malformed (never a partial read).
 */
import type { WitnessedWireExchange } from '../evidence-view/wire-leaf-primitives.ts'
import { liveNavWitnessError, type LiveNavGap, type LiveNavWitness } from './redirect-live-nav.ts'
import {
  liveSubmitNavWitnessError,
  type LiveSubmitNavGap,
  type LiveSubmitNavWitness,
} from './redirect-live-submit-nav.ts'

export type BrowserNavWitnessGap = LiveNavGap | LiveSubmitNavGap

/**
 * The open-redirect browser carrier: a live two-lease transcript of the sealed arms (`live_nav`), or a live
 * post-submit transcript of two script pages (`live_submit_nav`).
 */
export type BrowserNavCarrier = LiveNavWitness | LiveSubmitNavWitness

const isRecord = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object'

/**
 * `null` when `w` proves the variant arm navigated top-level to exactly `canary` and the control arm never did;
 * otherwise the first failed obligation. `canary` is the kernel-normalized minted canary origin.
 */
export function browserNavWitnessError(
  w: unknown,
  canary: string,
  variant: WitnessedWireExchange,
  control: WitnessedWireExchange,
): BrowserNavWitnessGap | null {
  if (isRecord(w) && w.kind === 'live_nav') return liveNavWitnessError(w, canary, variant, control)
  if (isRecord(w) && w.kind === 'live_submit_nav')
    return liveSubmitNavWitnessError(w, canary, variant, control)
  return 'redirect_browser_nav_witness_malformed'
}
