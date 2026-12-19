/**
 * Pure R3-05 `header_contract` / `open_redirect` LIVE browser navigation carrier (kernel support leaf: zero I/O,
 * fail-closed). Gap 2B W1-K-LiveNav.
 *
 * The host drives two live Chromium page leases (variant arm, control arm) through the WireTap: each arm loads its
 * sealed entry exchange, then replays the same scripted non-entry actions, while the lease's `WireTapNavLedger` records
 * every refused root-document navigation attempt with the lease state it happened in (document sequence, raw user
 * activation, host-produced responses before it). The witness confirms a script-driven 2xx redirect only when:
 *   - both arms are distinct, host-sealed and bound to the exact sealed variant / control exchanges, each on its own
 *     forked session jar (a shared jar lets one arm's state steer the other);
 *   - the non-entry action transcripts are byte-identical (the entry request is the ONLY difference between arms, so
 *     an action smuggling the canary, e.g. an encoded `fill()`, into one arm never confirms);
 *   - the control arm never attempted ANY navigation (top-level, popup or frame) touching the canary host;
 *   - the variant arm's FIRST root navigation attempt is a top-level main-frame document navigation (never a popup or
 *     child frame) leaving the sealed entry document itself (document 1: never the initial `about:blank`, never a later
 *     document a scripted click-through or in-grant hop committed), with ZERO host interventions before it (no
 *     host-produced response could have steered the page), from an UNACTIVATED document (no scripted input verb ran on
 *     it: a link or button interstitial is not an automatic redirect), to a credential-free (no userinfo) absolute
 *     http(s) URL on exactly the canary origin.
 */
import {
  normalizeWireOrigin,
  type WitnessedWireExchange,
} from '../evidence-view/wire-leaf-primitives.ts'
import {
  isHostVerifiedExchangeWitness,
  type HostVerifiedExchangeWitness,
} from './host-exchange-witness.ts'

/** Chromium frame fact of a refused request: only the root page's main-frame document load is `top_level_document`. */
export type LiveNavFrame =
  | { readonly kind: 'top_level_document'; readonly method: string }
  | { readonly kind: 'not_top_level_document' }

/** One refused navigation attempt of an arm's root page, as the lease's nav ledger stamped it. */
interface LiveRootNavAttempt {
  /** The full refused URL (userinfo, path, query and fragment retained). */
  readonly url: string
  /** WHATWG origin of `url` as the WireTap parsed it (`'null'` when opaque or unparseable). */
  readonly origin: string
  readonly userinfo: boolean
  readonly navigation: LiveNavFrame
  /** Sequence of the root document the attempt left (0 = the initial `about:blank`, 1 = the entry document). */
  readonly documentSeq: number
  readonly activation: 'unactivated' | 'user_activated'
  /** Host-produced responses the lease observed strictly before this attempt. */
  readonly hostInterventionsBeforeNav: number
}

/** One live page lease (one arm). */
interface LiveNavArm {
  /** `signedExchangeId` of the sealed entry exchange the arm's root page loaded. */
  readonly exchangeRef: string
  /** Host id of the arm's forked session jar. */
  readonly jarRef: string
  /** The arm's scripted non-entry actions, canonically serialized by the host, in order. */
  readonly actions: readonly string[]
  /** Every refused root navigation attempt of the arm's lease, in ledger order. */
  readonly rootNavAttempts: readonly LiveRootNavAttempt[]
}

/** Host record of a live two-arm WireTap navigation transcript. */
export interface LiveNavWitness {
  readonly kind: 'live_nav'
  readonly hostWitness: HostVerifiedExchangeWitness
  readonly engine: 'chromium'
  readonly variant: LiveNavArm
  readonly control: LiveNavArm
}

export type LiveNavGap =
  | 'redirect_browser_nav_witness_malformed'
  | 'redirect_browser_nav_witness_not_host_witnessed'
  | 'redirect_browser_nav_witness_not_isolated_chromium'
  | 'redirect_browser_nav_witness_ref_mismatch'
  | 'redirect_arm_action_mismatch'
  | 'redirect_browser_control_navigates_to_canary'
  | 'redirect_browser_variant_no_navigation'
  | 'redirect_browser_host_intervened'
  | 'redirect_requires_interstitial_user_activation'
  | 'redirect_browser_nav_userinfo_ambiguous'
  | 'redirect_browser_nav_not_canary_origin'

/** The ledger's sequence of the first committed root document: the arm's sealed entry exchange. */
export const ENTRY_DOCUMENT = 1

export const isRecord = (v: unknown): v is Record<string, unknown> =>
  v !== null && typeof v === 'object'
export const isRef = (v: unknown): v is string => typeof v === 'string' && v !== ''
export const isCount = (v: unknown): v is number => Number.isSafeInteger(v) && (v as number) >= 0

export function isFrame(v: unknown): v is LiveNavFrame {
  if (!isRecord(v)) return false
  return v.kind === 'top_level_document'
    ? typeof v.method === 'string'
    : v.kind === 'not_top_level_document'
}

function isAttempt(v: unknown): v is LiveRootNavAttempt {
  return (
    isRecord(v) &&
    typeof v.url === 'string' &&
    typeof v.origin === 'string' &&
    typeof v.userinfo === 'boolean' &&
    isFrame(v.navigation) &&
    isCount(v.documentSeq) &&
    (v.activation === 'unactivated' || v.activation === 'user_activated') &&
    isCount(v.hostInterventionsBeforeNav)
  )
}

function isArm(v: unknown): v is LiveNavArm {
  return (
    isRecord(v) &&
    isRef(v.exchangeRef) &&
    isRef(v.jarRef) &&
    Array.isArray(v.actions) &&
    v.actions.every(a => typeof a === 'string') &&
    Array.isArray(v.rootNavAttempts) &&
    v.rootNavAttempts.every(isAttempt)
  )
}

const sameActions = (a: readonly string[], b: readonly string[]): boolean =>
  a.length === b.length && a.every((x, i) => x === b[i])

/** The attempt names the canary host by its recorded origin or by its URL (any scheme, port or userinfo). */
export function touchesCanary(
  a: Pick<LiveRootNavAttempt, 'url' | 'origin'>,
  canary: string,
): boolean {
  const u = URL.parse(a.url)
  return (
    normalizeWireOrigin(a.origin) === canary ||
    (u !== null && u.hostname === new URL(canary).hostname)
  )
}

/** The binding every live carrier shares: the jar / entry / action fields of one arm lease. */
type LiveArmBinding = Pick<LiveNavArm, 'exchangeRef' | 'jarRef' | 'actions'>

/**
 * Obligations every live two-lease carrier shares (`null` when all hold): host-sealed under its own id (never an arm
 * exchange's), Chromium with distinct per-arm jars, arms bound to the exact sealed variant / control exchange ids, and
 * byte-identical non-entry action transcripts.
 */
export function liveArmBindingError(
  w: {
    readonly hostWitness: unknown
    readonly engine: unknown
    readonly variant: LiveArmBinding
    readonly control: LiveArmBinding
  },
  variant: WitnessedWireExchange,
  control: WitnessedWireExchange,
): LiveNavGap | null {
  const armIds = [variant.hostWitness.signedExchangeId, control.hostWitness.signedExchangeId]
  if (
    !isHostVerifiedExchangeWitness(w.hostWitness) ||
    armIds.includes(w.hostWitness.signedExchangeId)
  )
    return 'redirect_browser_nav_witness_not_host_witnessed'
  if (w.engine !== 'chromium' || w.variant.jarRef === w.control.jarRef)
    return 'redirect_browser_nav_witness_not_isolated_chromium'
  if (w.variant.exchangeRef !== armIds[0] || w.control.exchangeRef !== armIds[1])
    return 'redirect_browser_nav_witness_ref_mismatch'
  if (!sameActions(w.variant.actions, w.control.actions)) return 'redirect_arm_action_mismatch'
  return null
}

/**
 * `null` when the attempt is a credential-free (flag and URL) absolute http(s) navigation landing on exactly `canary`
 * by both its URL and its recorded origin; otherwise the failed obligation.
 */
export function canaryLandingError(
  nav: Pick<LiveRootNavAttempt, 'url' | 'origin' | 'userinfo'>,
  canary: string,
): 'redirect_browser_nav_userinfo_ambiguous' | 'redirect_browser_nav_not_canary_origin' | null {
  const u = URL.parse(nav.url)
  if (nav.userinfo || (u !== null && (u.username !== '' || u.password !== '')))
    return 'redirect_browser_nav_userinfo_ambiguous'
  return u !== null &&
    (u.protocol === 'http:' || u.protocol === 'https:') &&
    normalizeWireOrigin(u.origin) === canary &&
    normalizeWireOrigin(nav.origin) === canary
    ? null
    : 'redirect_browser_nav_not_canary_origin'
}

/**
 * `null` when `w` proves the variant arm's live root page navigated itself, unprompted and unsteered by the host, to
 * exactly `canary` while the control arm (same actions, own jar) never touched it; otherwise the first failed
 * obligation. `canary` is the kernel-normalized minted canary origin.
 */
export function liveNavWitnessError(
  w: unknown,
  canary: string,
  variant: WitnessedWireExchange,
  control: WitnessedWireExchange,
): LiveNavGap | null {
  if (!isRecord(w) || w.kind !== 'live_nav' || !isArm(w.variant) || !isArm(w.control))
    return 'redirect_browser_nav_witness_malformed'
  const bound = liveArmBindingError(
    { hostWitness: w.hostWitness, engine: w.engine, variant: w.variant, control: w.control },
    variant,
    control,
  )
  if (bound !== null) return bound
  if (w.control.rootNavAttempts.some(a => touchesCanary(a, canary)))
    return 'redirect_browser_control_navigates_to_canary'
  const nav = w.variant.rootNavAttempts[0]
  if (
    nav === undefined ||
    nav.navigation.kind !== 'top_level_document' ||
    nav.documentSeq !== ENTRY_DOCUMENT
  )
    return 'redirect_browser_variant_no_navigation'
  if (nav.hostInterventionsBeforeNav !== 0) return 'redirect_browser_host_intervened'
  if (nav.activation !== 'unactivated') return 'redirect_requires_interstitial_user_activation'
  return canaryLandingError(nav, canary)
}
