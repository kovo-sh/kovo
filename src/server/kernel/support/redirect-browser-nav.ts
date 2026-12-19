/**
 * Pure R3-05 `header_contract` / `open_redirect` browser navigation carrier (kernel support leaf: zero I/O, fail-closed).
 *
 * A 2xx document that navigates by script is never read statically: the only proof is a host-sealed isolated Chromium
 * witness that rendered the exact sealed variant and control responses (fresh context each, every byte of egress
 * intercepted) and recorded each arm's first top-level navigation attempt. The witness binds to the exact sealed variant
 * and control exchange ids (never replayable across exchanges); the variant's first navigation must target the exact
 * host-minted canary origin over http(s) with no userinfo, and the control must never attempt a navigation to it.
 * A `live_nav` carrier (two live WireTap page leases) is judged by `liveNavWitnessError` (`redirect-live-nav.ts`); a
 * `live_submit_nav` carrier (two live script pages, post-submit) by `liveSubmitNavWitnessError`
 * (`redirect-live-submit-nav.ts`).
 */
import {
  normalizeWireOrigin,
  type WitnessedWireExchange,
} from '../evidence-view/wire-leaf-primitives.ts'
import {
  isHostVerifiedExchangeWitness,
  type HostVerifiedExchangeWitness,
} from './host-exchange-witness.ts'
import { liveNavWitnessError, type LiveNavGap, type LiveNavWitness } from './redirect-live-nav.ts'
import {
  liveSubmitNavWitnessError,
  type LiveSubmitNavGap,
  type LiveSubmitNavWitness,
} from './redirect-live-submit-nav.ts'

/** Host record of one isolated Chromium render of the sealed variant and control responses. */
export interface BrowserNavWitness {
  readonly kind: 'attested_nav'
  readonly hostWitness: HostVerifiedExchangeWitness
  readonly engine: 'chromium'
  readonly isolated: true
  /** Origin of the variant render's first top-level navigation attempt (`null` = it never navigated). */
  readonly variantNavOrigin: string | null
  /** Exact URL of that first navigation attempt (`null` = none). */
  readonly variantNavUrl: string | null
  /** Origin of the control render's first top-level navigation attempt (`null` = none). */
  readonly controlNavOrigin: string | null
  /** Whether ANY top-level navigation attempt of the control render targeted the canary origin. */
  readonly controlNavigatedToCanary: boolean
  /** `signedExchangeId` of the sealed variant / control exchange the host rendered. */
  readonly variantExchangeRef: string
  readonly controlExchangeRef: string
}

export type BrowserNavWitnessGap =
  | 'redirect_browser_nav_witness_malformed'
  | 'redirect_browser_nav_witness_not_host_witnessed'
  | 'redirect_browser_nav_witness_not_isolated_chromium'
  | 'redirect_browser_nav_witness_ref_mismatch'
  | 'redirect_browser_control_navigates_to_canary'
  | 'redirect_browser_variant_no_navigation'
  | 'redirect_browser_nav_not_canary_origin'
  | LiveNavGap
  | LiveSubmitNavGap

/**
 * The open-redirect browser carrier: a sealed two-render witness (`attested_nav`), a live two-lease transcript of the
 * sealed arms (`live_nav`), or a live post-submit transcript of two script pages (`live_submit_nav`).
 */
export type BrowserNavCarrier = BrowserNavWitness | LiveNavWitness | LiveSubmitNavWitness

const isRecord = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === 'object'
const optionalString = (v: unknown): boolean => v === null || typeof v === 'string'

/** The canary origin a credential-free absolute http(s) navigation URL lands on; `null` for anything else. */
function navigationOrigin(raw: string): string | null {
  const u = URL.parse(raw)
  if (!u || (u.protocol !== 'http:' && u.protocol !== 'https:') || u.username || u.password)
    return null
  return normalizeWireOrigin(u.origin)
}

/**
 * `null` when `w` proves the variant render navigated top-level to exactly `canary` and the control render never did;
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
  if (
    !isRecord(w) ||
    w.kind !== 'attested_nav' ||
    !optionalString(w.variantNavOrigin) ||
    !optionalString(w.variantNavUrl) ||
    !optionalString(w.controlNavOrigin) ||
    typeof w.controlNavigatedToCanary !== 'boolean'
  )
    return 'redirect_browser_nav_witness_malformed'
  const armIds = [variant.hostWitness.signedExchangeId, control.hostWitness.signedExchangeId]
  if (
    !isHostVerifiedExchangeWitness(w.hostWitness) ||
    armIds.includes(w.hostWitness.signedExchangeId)
  )
    return 'redirect_browser_nav_witness_not_host_witnessed'
  if (w.engine !== 'chromium' || w.isolated !== true)
    return 'redirect_browser_nav_witness_not_isolated_chromium'
  if (w.variantExchangeRef !== armIds[0] || w.controlExchangeRef !== armIds[1])
    return 'redirect_browser_nav_witness_ref_mismatch'
  if (
    w.controlNavigatedToCanary !== false ||
    (typeof w.controlNavOrigin === 'string' && normalizeWireOrigin(w.controlNavOrigin) === canary)
  )
    return 'redirect_browser_control_navigates_to_canary'
  if (typeof w.variantNavUrl !== 'string' || typeof w.variantNavOrigin !== 'string')
    return 'redirect_browser_variant_no_navigation'
  const landed = navigationOrigin(w.variantNavUrl)
  return landed !== null && landed === canary && normalizeWireOrigin(w.variantNavOrigin) === landed
    ? null
    : 'redirect_browser_nav_not_canary_origin'
}
