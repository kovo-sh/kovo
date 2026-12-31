/**
 * Pure R3-05 `header_contract` / `open_redirect` LIVE post-submit script navigation carrier (kernel support leaf: zero
 * I/O, fail-closed). Gap 2B Track 5A.
 *
 * A login page at `/login?next=<url>` posts its form by `fetch()` and, on the 2xx answer, runs
 * `window.location = next`. The script drove two plain Playwright pages (variant entry carrying the canary, control
 * entry not) through the same fills and clicks; each lease's ledger stamped, on ONE lease clock, every delivered 2xx
 * submit (`xhr` / `fetch`, non-GET) response, every later input verb, and every refused root navigation attempt with
 * Chromium's own `Page.frameRequestedNavigation` classification. The navigation follows user input, so the document is
 * activated: instead of `unactivated`, this carrier proves the response, not the click, started it. It confirms only when:
 *   - both arms are bound like every live carrier (`liveArmBindingError`: own seal, Chromium, distinct jars, exact arm
 *     ids, byte-identical non-entry actions) and no action names the canary host (the entry is its only carrier);
 *   - the control arm never attempted ANY navigation touching the canary host;
 *   - the variant's FIRST refused root attempt is a top-level main-frame document navigation leaving the entry document
 *     (document 1), refused because its origin is off-grant, with zero host interventions before it, that Chromium
 *     reports as `script_initiated` (never a link click, form submission, refresh or interstitial);
 *   - its latest submit response delivered strictly before it (`deliveredAtSeq < navAtSeq`) is a same-origin (as the
 *     entry) `xhr_fetch` non-GET 2xx with ZERO input verbs after its delivery (nothing the script did after the answer
 *     could have started the navigation);
 *   - the control delivered the same submits (method, origin, path, initiator) up to and including that one, its own
 *     copy 2xx with zero inputs after it (only the entry differs: the control's form succeeded and it stayed in-grant);
 *   - the attempt is a credential-free absolute http(s) URL on exactly the canary origin.
 * Each arm may name the round-committed exchanges its own lease brokered (`leaseExchangeRefs`, never the entry): the
 * round admits them only by `liveSubmitLeaseOwner` and per-exchange host checks in the oracle (`header-contract.ts`);
 * a hop whose credential binding moved off the entry's is admitted only by `leaseCookieRebind`.
 */
import type { WitnessedWireExchange } from '../evidence-view/wire-leaf-primitives.ts'
import { normalizeWireOrigin } from '../evidence-view/wire-leaf-primitives.ts'
import { isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import type { WireCredentialAtom } from '../../core/ports/kernel-host-ports.ts'
import { sealWireAuthCustody, type SealedWireAuthCustody } from './evidence-binding-types.ts'
import type { HostVerifiedExchangeWitness } from './host-exchange-witness.ts'
import {
  canaryLandingError,
  ENTRY_DOCUMENT,
  isCount,
  isFrame,
  isRecord,
  isRef,
  liveArmBindingError,
  touchesCanary,
  type LiveNavFrame,
  type LiveNavGap,
} from './redirect-live-nav.ts'

/** Chromium's classification of how a root navigation began (`unattested` = no CDP fact for it). */
type NavRequested =
  | 'script_initiated'
  | 'anchor_click'
  | 'form_submission'
  | 'refresh'
  | 'interstitial'
  | 'other'
  | 'unattested'

/** Closed-union guard of {@link NavRequested}. */
function isRequested(v: unknown): v is NavRequested {
  switch (v) {
    case 'script_initiated':
    case 'anchor_click':
    case 'form_submission':
    case 'refresh':
    case 'interstitial':
    case 'other':
    case 'unattested':
      return true
    default:
      return false
  }
}

/** One refused navigation attempt of an arm's root page, on the lease clock. */
interface LiveSubmitNavAttempt {
  readonly url: string
  readonly origin: string
  readonly userinfo: boolean
  readonly navigation: LiveNavFrame
  /** Sequence of the root document the attempt left (1 = the entry document). */
  readonly documentSeq: number
  readonly hostInterventionsBeforeNav: number
  /** Lease-clock sequence of the attempt. */
  readonly navAtSeq: number
  readonly requested: NavRequested
  /** `off_grant` = refused only because its origin is outside the grant; anything else the host refused it for. */
  readonly refusal: 'off_grant' | 'host_refused'
}

/** One delivered submit response of an arm's lease, on the lease clock (`outcome`: the host's 2xx classification). */
interface LiveSubmitResponse {
  readonly method: string
  readonly origin: string
  /** URL path (no query). */
  readonly path: string
  readonly initiator: 'xhr_fetch'
  readonly outcome: 'ok' | 'failed'
  readonly deliveredAtSeq: number
  /** Script input verbs the lease ran after the delivery. */
  readonly inputsAfterDelivery: number
}

interface LiveSubmitNavArm {
  /** Run-recorded id of the entry exchange the arm's root page committed (the sealed arm's `signedExchangeId`). */
  readonly exchangeRef: string
  readonly jarRef: string
  readonly actions: readonly string[]
  readonly rootNavAttempts: readonly LiveSubmitNavAttempt[]
  readonly submitResponses: readonly LiveSubmitResponse[]
  /**
   * Run-recorded ids of every other round-committed exchange the arm's own lease brokered (bootstrap XHRs, the submit,
   * in-lease navigations; never the entry). Absent = `[]` (no lease exchange is admitted into the round).
   */
  readonly leaseExchangeRefs?: readonly string[]
}

/** Host record of two live script-page leases (variant, control) driven through the same post-entry actions. */
export interface LiveSubmitNavWitness {
  readonly kind: 'live_submit_nav'
  readonly hostWitness: HostVerifiedExchangeWitness
  readonly engine: 'chromium'
  readonly variant: LiveSubmitNavArm
  readonly control: LiveSubmitNavArm
}

export type LiveSubmitNavGap =
  | LiveNavGap
  | 'redirect_live_submit_canary_in_actions'
  | 'redirect_live_submit_nav_not_off_grant'
  | 'redirect_live_submit_nav_not_script_initiated'
  | 'redirect_live_submit_no_submit_response'
  | 'redirect_live_submit_input_after_delivery'
  | 'redirect_live_submit_control_mismatch'

function isAttempt(v: unknown): v is LiveSubmitNavAttempt {
  return (
    isRecord(v) &&
    typeof v.url === 'string' &&
    typeof v.origin === 'string' &&
    typeof v.userinfo === 'boolean' &&
    isFrame(v.navigation) &&
    isCount(v.documentSeq) &&
    isCount(v.hostInterventionsBeforeNav) &&
    isCount(v.navAtSeq) &&
    isRequested(v.requested) &&
    (v.refusal === 'off_grant' || v.refusal === 'host_refused')
  )
}

function isSubmit(v: unknown): v is LiveSubmitResponse {
  return (
    isRecord(v) &&
    isRef(v.method) &&
    typeof v.origin === 'string' &&
    typeof v.path === 'string' &&
    v.initiator === 'xhr_fetch' &&
    (v.outcome === 'ok' || v.outcome === 'failed') &&
    isCount(v.deliveredAtSeq) &&
    isCount(v.inputsAfterDelivery)
  )
}

function isArm(v: unknown): v is LiveSubmitNavArm {
  return (
    isRecord(v) &&
    isRef(v.exchangeRef) &&
    isRef(v.jarRef) &&
    Array.isArray(v.actions) &&
    v.actions.every(a => typeof a === 'string') &&
    Array.isArray(v.rootNavAttempts) &&
    v.rootNavAttempts.every(isAttempt) &&
    Array.isArray(v.submitResponses) &&
    v.submitResponses.every(isSubmit) &&
    (v.leaseExchangeRefs === undefined ||
      (Array.isArray(v.leaseExchangeRefs) && v.leaseExchangeRefs.every(isRef)))
  )
}

/** Lease refs of an arm (absent = none). */
const leaseRefsOf = (a: LiveSubmitNavArm): readonly string[] => a.leaseExchangeRefs ?? []

/** The arms' lease refs are disjoint and never name an arm's entry or the witness (`hostWitness`) itself. */
function leaseRefsDisjoint(
  variant: LiveSubmitNavArm,
  control: LiveSubmitNavArm,
  hostWitness: unknown,
): boolean {
  const own = new Set([variant.exchangeRef, control.exchangeRef])
  if (isRecord(hostWitness) && typeof hostWitness.signedExchangeId === 'string')
    own.add(hostWitness.signedExchangeId)
  const v = new Set(leaseRefsOf(variant))
  return (
    [...v].every(id => !own.has(id)) && leaseRefsOf(control).every(id => !own.has(id) && !v.has(id))
  )
}

/**
 * The arm whose lease brokered round exchange `id` (`null`: neither). Only for a witness `liveSubmitNavWitnessError`
 * accepted; the oracle still checks each such exchange is held under its id, rides the arm's principal and credential
 * (or `leaseCookieRebind` explains the move), and was sent strictly after the arm's entry completed.
 */
export function liveSubmitLeaseOwner(
  w: LiveSubmitNavWitness,
  id: string,
): 'variant' | 'control' | null {
  if (leaseRefsOf(w.variant).includes(id)) return 'variant'
  return leaseRefsOf(w.control).includes(id) ? 'control' : null
}

/** Atom identity: carrier, name and run-scoped value HMAC. */
const atomKey = (a: Pick<WireCredentialAtom, 'carrier' | 'name' | 'valueHmac'>): string =>
  JSON.stringify([a.carrier, a.name, a.valueHmac])

/** The persona binding; a renewed session is named by what its cookies descend from, never by the cookies themselves. */
function bindingKey(
  b: NonNullable<SealedWireAuthCustody>['hostPersonaBinding'],
): readonly unknown[] {
  if (b.kind === 'unbound') return [b.kind]
  if (b.kind === 'persona') return [b.kind, b.personaHandle, [...b.atomHmacs].sort()]
  const scopes = [...b.cookieScopes].sort()
  return [b.kind, b.personaHandle, [...b.rootHmacs].sort(), b.jarId, scopes]
}

/** Everything of a sealed custody but its cookie pairs: non-cookie atoms, persona binding, withheld liveness atom. */
function nonCookieKey(c: NonNullable<SealedWireAuthCustody>): string {
  return JSON.stringify([
    c.wireCredentialAtoms
      .filter(a => a.carrier !== 'cookie')
      .map(atomKey)
      .sort(),
    bindingKey(c.hostPersonaBinding),
    c.livenessAblatedAtomHmac,
  ])
}

/**
 * A lease hop `hop` of the arm entered by `entry` that rides a credential binding other than the entry's rides it only
 * because of cookies the arm's own lease minted. `mints` are the arm's own lease hops, on its principal, that completed
 * strictly after the entry completed and strictly before `hop` was sent (the caller orders them on the host clock).
 * Read only from the host-sealed broker wire-auth custody (`sealWireAuthCustody`: run-scoped HMAC atoms; live headers
 * redact every cookie value, so no header text is read): the hop's non-cookie credential atoms, persona binding and
 * withheld liveness atom equal the entry's; at least one cookie pair differs; every cookie pair the entry lacked is a
 * `minted` `Set-Cookie` (exact name and value HMAC) of a mint; and every entry cookie pair the hop no longer carries
 * had its name set or cleared by a mint. Unprojected custody on the entry or the hop explains nothing (`false`); an
 * unprojected mint mints nothing.
 */
export function leaseCookieRebind(
  entry: WitnessedWireExchange,
  hop: WitnessedWireExchange,
  mints: readonly WitnessedWireExchange[],
): boolean {
  const a = sealWireAuthCustody(entry.wireAuthCustody),
    e = sealWireAuthCustody(hop.wireAuthCustody)
  if (a === null || e === null || nonCookieKey(a) !== nonCookieKey(e)) return false
  const cookies = (c: NonNullable<SealedWireAuthCustody>) =>
    new Set(c.wireCredentialAtoms.filter(x => x.carrier === 'cookie').map(atomKey))
  const had = cookies(a),
    has = cookies(e)
  const sets = mints.flatMap(
    m => sealWireAuthCustody(m.wireAuthCustody)?.setCookieTransitions ?? [],
  )
  const minted = new Set(
    sets.flatMap(t => (t.kind === 'minted' ? [atomKey({ carrier: 'cookie', ...t })] : [])),
  )
  const named = new Set(sets.map(t => t.name))
  const added = [...has].filter(k => !had.has(k)),
    dropped = a.wireCredentialAtoms.filter(x => x.carrier === 'cookie' && !has.has(atomKey(x)))
  return (
    added.length + dropped.length > 0 &&
    added.every(k => minted.has(k)) &&
    dropped.every(x => named.has(x.name))
  )
}

/** Percent-decoding passes an action transcript is read through (nested encodings beyond it count as naming). */
const MAX_DECODE_PASSES = 4

/** The text names `host` raw or under repeated percent-decoding; an undecodable text counts as naming it. */
function namesHost(text: string, host: string): boolean {
  let t = text.toLowerCase()
  for (let pass = 0; pass < MAX_DECODE_PASSES; pass++) {
    if (t.includes(host)) return true
    let next: string
    try {
      next = decodeURIComponent(t)
    } catch {
      // Fail closed: a malformed escape is never read as canary-free.
      return true
    }
    if (next === t) return false
    t = next.toLowerCase()
  }
  // Still encoding after every pass: fail closed.
  return true
}

/** Request identity of a submit (never its outcome, clock or inputs). */
const submitKey = (s: LiveSubmitResponse): string =>
  JSON.stringify([s.method.toUpperCase(), normalizeWireOrigin(s.origin), s.path, s.initiator])

/**
 * `null` when `w` proves the variant's live root page, after the script's identical inputs, navigated itself by script
 * to exactly `canary` on the answer of a same-origin submit, while the control (same inputs, same submits, own jar)
 * never touched it; otherwise the first failed obligation. `canary` is the kernel-normalized minted canary origin.
 */
export function liveSubmitNavWitnessError(
  w: unknown,
  canary: string,
  variant: WitnessedWireExchange,
  control: WitnessedWireExchange,
): LiveSubmitNavGap | null {
  if (!isRecord(w) || w.kind !== 'live_submit_nav' || !isArm(w.variant) || !isArm(w.control))
    return 'redirect_browser_nav_witness_malformed'
  if (!leaseRefsDisjoint(w.variant, w.control, w.hostWitness))
    return 'redirect_browser_nav_witness_malformed'
  const bound = liveArmBindingError(
    { hostWitness: w.hostWitness, engine: w.engine, variant: w.variant, control: w.control },
    variant,
    control,
  )
  if (bound !== null) return bound
  const host = new URL(canary).hostname.toLowerCase()
  if (w.variant.actions.some(a => namesHost(a, host)))
    return 'redirect_live_submit_canary_in_actions'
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
  if (nav.refusal !== 'off_grant') return 'redirect_live_submit_nav_not_off_grant'
  if (nav.requested !== 'script_initiated') return 'redirect_live_submit_nav_not_script_initiated'
  const k = w.variant.submitResponses.findLastIndex(s => s.deliveredAtSeq < nav.navAtSeq)
  const submit = w.variant.submitResponses[k]
  if (
    submit === undefined ||
    isReplaySafeReadMethod(submit.method) ||
    normalizeWireOrigin(submit.origin) === null ||
    normalizeWireOrigin(submit.origin) !== normalizeWireOrigin(variant.origin) ||
    submit.outcome !== 'ok'
  )
    return 'redirect_live_submit_no_submit_response'
  if (submit.inputsAfterDelivery !== 0) return 'redirect_live_submit_input_after_delivery'
  const controlSubmits = w.control.submitResponses
  const twin = controlSubmits[k]
  if (
    twin === undefined ||
    !w.variant.submitResponses
      .slice(0, k + 1)
      .every((s, i) => submitKey(s) === submitKey(controlSubmits[i]!)) ||
    twin.outcome !== 'ok' ||
    twin.inputsAfterDelivery !== 0
  )
    return 'redirect_live_submit_control_mismatch'
  return canaryLandingError(nav, canary)
}
