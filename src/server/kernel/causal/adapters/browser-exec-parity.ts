/**
 * P2-2B-Pre-3k: `browser_exec` sink custody parity (`layer: kernel` k2; pure, sync, zero-I/O, zero-LLM, zero-regex).
 * The legacy oracle's Playwright witness model as one veto-only gate the causal adapter runs on an evaluator discharge
 * (never a confirm); page / origin identity is read off the SEALED probe frame load and the sealed write's custody:
 *  - nonce (`c56-h2`): `>= 22` chars / `>= 10` distinct base64url fires only on `isolated_binding`; a compact `12..21` /
 *    `>= 8`-distinct one only when host-minted (`mintedByHost`) and only on the alias `isolated_short_binding`;
 *  - navigation: binding installed and invoked; one witness on the tier's channel with the exact nonce, from the frame
 *    load's origin, inside the probe navigation's window;
 *  - executing contexts (`gen10-w1` / `peel4`): every tuple present (`omitted === 0`), each runtime and frame origin the
 *    frame load's (a sandboxed `about:srcdoc` runs opaque `"null"`; an unsandboxed one inherits the sealed top
 *    document), and one frame renders the probe page;
 *  - execution: reflected carries the nonce on the navigation, stored never does (nor does any URL its page committed or
 *    any executing frame's URL, fragment included, in any encoding); clean twin installed, silent, inert;
 *  - stored writer: `low`, or `anon` whose sealed write carried zero broker credential atoms (never `privileged` /
 *    `undeclared`); the sealed write's request carries the witnessed sink nonce verbatim (`c60-79499b0bb3`);
 *  - load binding: each navigation's host-recorded document load is the sealed arm cited for it (probe: the executing
 *    frame load, twin: the clean-twin load), so the Playwright custody and the sealed arms describe one page visit;
 *  - document credentials: the executing frame load carried no credential header but `Cookie`: a browser attaches no
 *    bearer token or API key to a document it loads, so a page served only for one never runs in a victim's browser;
 *  - cross-origin message (DJ-CBR-1a): the veto-only `messageGate` (`browser-message-parity.ts`) over the host's sealed
 *    `postMessage` receipts of the probe and its clean twin.
 */
import { RFC_REQUEST_CREDENTIAL_HEADERS } from '../../../core/http/credential-headers.ts'
import { sinkNoncePlaneMayCarry } from '../../../core/http/sink-nonce-plane.ts'
import type { FactExchange } from '../../fact-graph/types.ts'
import { pageOfHttpUrl, pageRoute } from '../../support/browser-page-route.ts'
import { normalizeHttpOrigin } from '../../support/host-exchange-witness.ts'
import type { EffectRejectCode } from '../effects/effect-module-contract.ts'
import { messageGate, type SealedMessageDelivery } from './browser-message-parity.ts'

/** One binding call the host's isolated Playwright `exposeBinding` sink recorded. */
export interface BrowserSinkWitness {
  /** Host-recorded call channel (`isolated_binding` / `isolated_short_binding`; never `dialog`, `console`, ...). */
  readonly context: string
  readonly nonce: string
  readonly origin: string
  readonly navigationId: string
  readonly observedAtMs: number
}

/** One host-verified binding callback's executing context (`runtimeOrigin`: Chromium `self.origin`, `null`: unread). */
export interface BrowserExecutingContext {
  readonly frameUrl: string
  readonly runtimeOrigin: string | null
}

/** One host-driven browser navigation with the sink binding (possibly) installed. */
export interface BrowserNavigation {
  readonly navigationId: string
  /** Host WireTap custody: the sealed exchange id of this navigation's top-level document load. */
  readonly frameLoad: string
  readonly startedAtMs: number
  readonly endedAtMs: number
  readonly bindingInstalled: boolean
  /** Host observed ANY call of the sink binding during this navigation. */
  readonly bindingInvoked: boolean
  /** Host-computed: the navigation request itself carried the sink nonce. */
  readonly carriesNonce: boolean
  /**
   * Every URL this navigation committed, fragments included (never the page's own current URL, which its script may
   * rewrite). `undefined`: a capsule sealed before the host relayed them, which `carriesNonce` alone judges.
   */
  readonly committedUrls: readonly string[] | undefined
  readonly witnesses: readonly BrowserSinkWitness[]
  /** Every verified callback's tuple; `omitted` = tuples a ceiling dropped (only `0` attests). */
  readonly executingContexts: {
    readonly tuples: readonly BrowserExecutingContext[]
    readonly omitted: number
  }
}

/** Host-declared privilege of the stored writer (`anon` only with broker-attested zero wire credentials). */
export type BrowserWriterPrivilege = 'anon' | 'low' | 'privileged' | 'undeclared'

export type BrowserExecution =
  | { readonly kind: 'stored'; readonly writer: BrowserWriterPrivilege }
  | { readonly kind: 'reflected' }
  | { readonly kind: 'dom' }
  /** DJ-CBR-1a: the nonce reached the executing frame only as a cross-site `postMessage`'s data. */
  | { readonly kind: 'cross_origin_message'; readonly message: SealedMessageDelivery }

/** The host's browser sink custody of one probe navigation and its clean twin. */
export interface BrowserSinkCustody {
  /** `mintedByHost`: the run's host mint ledger minted this exact nonce (never caller-chosen). */
  readonly mint: { readonly nonce: string; readonly mintedByHost: boolean }
  readonly execution: BrowserExecution
  readonly probe: BrowserNavigation
  readonly twin: BrowserNavigation
}

const NONCE_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-'
const CHANNEL = { default: 'isolated_binding', compact: 'isolated_short_binding' } as const
const MOVE = 'attest_executing_frame'

type NonceTier = keyof typeof CHANNEL | 'weak'
/** `default`: 22..128 chars / >= 10 distinct; `compact`: 12..21 chars (>= 72 bits) / >= 8 distinct. */
function sinkNonceTier(nonce: unknown): NonceTier {
  if (typeof nonce !== 'string' || nonce.length < 12 || nonce.length > 128) return 'weak'
  for (const ch of nonce) if (!NONCE_ALPHABET.includes(ch)) return 'weak'
  const distinct = new Set(nonce).size
  if (nonce.length >= 22) return distinct >= 10 ? 'default' : 'weak'
  return distinct >= 8 ? 'compact' : 'weak'
}
const miss = (rejectCode: EffectRejectCode, reason: string) =>
  ({
    ok: false,
    confirmed: false,
    rejectCode,
    unsat: { ok: false, kind: 'adapter', family: 'browser_exec', reason, nextMove: MOVE },
  }) as const
/** A typed veto, structurally the adapter's `CausalAdapterFail` (a gate miss naming the re-attest move). */
export type BrowserParityFail = ReturnType<typeof miss>
const unwitnessed = (reason: string) => miss('causal_effect_unwitnessed', reason)
const uncontrolled = (reason: string) => miss('causal_boundary_uncontrolled', reason)
const okMs = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v > 0
const navShapeOk = (v: Partial<BrowserNavigation> | null): v is BrowserNavigation =>
  typeof v?.navigationId === 'string' &&
  typeof v.frameLoad === 'string' &&
  okMs(v.startedAtMs) &&
  okMs(v.endedAtMs) &&
  v.endedAtMs >= v.startedAtMs &&
  [v.bindingInstalled, v.bindingInvoked, v.carriesNonce].every(b => typeof b === 'boolean') &&
  Array.isArray(v.witnesses)

/** Witness stages in order: the furthest stage any witness reached names the miss (`null`: one witness attests). */
const WITNESS_STAGES = [
  'witness_not_isolated_binding',
  'witness_nonce_mismatch',
  'witness_origin_mismatch',
  'witness_out_of_navigation',
] as const

function witnessStage(
  w: unknown,
  nav: BrowserNavigation,
  nonce: string,
  origin: string,
  channel: string,
): number {
  if (typeof w !== 'object' || w === null) return 0
  const x = w as Partial<BrowserSinkWitness>
  if (x.context !== channel) return 0
  if (x.nonce !== nonce) return 1
  if (normalizeHttpOrigin(x.origin) !== origin) return 2
  const inWindow =
    okMs(x.observedAtMs) && x.observedAtMs >= nav.startedAtMs && x.observedAtMs <= nav.endedAtMs
  return x.navigationId === nav.navigationId && inWindow ? WITNESS_STAGES.length : 3
}

/** Executing-context custody: every tuple attested, on the frame load's origin, one on the probe page. */
function contextGate(nav: BrowserNavigation, frameLoad: FactExchange): BrowserParityFail | null {
  const ctx: unknown = nav.executingContexts
  if (typeof ctx !== 'object' || ctx === null) return unwitnessed('executing_context_unattested')
  const { tuples, omitted } = ctx as Partial<BrowserNavigation['executingContexts']>
  if (!Array.isArray(tuples) || tuples.length === 0 || omitted !== 0)
    return unwitnessed('executing_context_unattested')
  const top = pageOfHttpUrl(`${frameLoad.origin}${frameLoad.pathAndQuery}`)
  if (top === null) return unwitnessed('executing_context_unattested')
  let onPage = false
  for (const t of tuples as readonly unknown[]) {
    const c = (typeof t === 'object' && t !== null ? t : {}) as Partial<BrowserExecutingContext>
    if (typeof c.runtimeOrigin !== 'string' || typeof c.frameUrl !== 'string')
      return unwitnessed('executing_context_unattested')
    const frame = c.frameUrl === 'about:srcdoc' ? top : pageOfHttpUrl(c.frameUrl)
    if (normalizeHttpOrigin(c.runtimeOrigin) !== top.origin || frame?.origin !== top.origin)
      return unwitnessed('executing_context_origin_mismatch')
    onPage ||= pageRoute(frame.pathTemplate) === top.pathTemplate
  }
  return onPage ? null : unwitnessed('executing_frame_off_page')
}

/**
 * The sealed document load carried a credential header a browser never attaches to a navigation: one the broker attests
 * (whatever its name), one in its wire-auth custody, or a raw `Authorization` whose custody was never recorded.
 */
function carriesNonCookieAuth(load: FactExchange): boolean {
  const sent = Object.keys(load.requestHeaders).map(name => name.toLowerCase())
  const atoms = load.wireAuthCustody?.wireCredentialAtoms ?? []
  return [
    ...load.attestedAuthHeaders,
    ...atoms.filter(a => a.carrier === 'header').map(a => a.name),
    ...RFC_REQUEST_CREDENTIAL_HEADERS.filter(name => sent.includes(name)),
  ].some(name => name.trim().toLowerCase() !== 'cookie')
}

/** The sealed stored write and its sealed request planes' verbatim host-token test (target, header value, raw body). */
export interface SealedSinkWrite {
  readonly fact: FactExchange
  readonly carries: (token: string) => boolean
}

/** The sealed arms the custody is judged against (`write`: stored only). */
export interface SealedSinkArms {
  readonly frameLoad: FactExchange
  readonly twinLoad: FactExchange
  readonly write: SealedSinkWrite | null
}

/** Broker custody attests the sealed write carried zero credential atoms and bound no persona. */
const credentialFree = (write: FactExchange): boolean =>
  write.wireAuthCustody !== null &&
  write.wireAuthCustody.wireCredentialAtoms.length === 0 &&
  write.wireAuthCustody.hostPersonaBinding.kind === 'unbound'
type WriterGate = (write: FactExchange) => BrowserParityFail | null
const undeclared: WriterGate = () => uncontrolled('xss_stored_writer_undeclared')
/** Exhaustive host-declared writer privilege gate (a declared `low` or a wire-attested credential-free writer). */
const WRITER_GATE: { readonly [K in BrowserWriterPrivilege]: WriterGate } = {
  anon: w => (credentialFree(w) ? null : uncontrolled('anon_writer_credentialed')),
  low: () => null,
  privileged: () => uncontrolled('xss_stored_privileged_writer'),
  undeclared,
}
/**
 * D17: a URL the viewer's page committed, or an executing frame's, may hand the page the nonce (`location.hash` never
 * reaches the wire), so the stored copy is not proven to be what ran. `contextGate` already admitted every frame URL.
 */
function storedUrlGate(nav: BrowserNavigation, nonce: string): BrowserParityFail | null {
  const committed: unknown = nav.committedUrls ?? []
  if (!Array.isArray(committed) || !committed.every(u => typeof u === 'string'))
    return unwitnessed('sink_custody_malformed')
  const urls = [...committed, ...nav.executingContexts.tuples.map(t => t.frameUrl)]
  return urls.some(u => sinkNoncePlaneMayCarry(u, nonce))
    ? unwitnessed('stored_render_carries_payload')
    : null
}

/**
 * The execution arm's navigation payload and, stored only, the host-declared writer privilege. Only a stored execution
 * cites a sealed write (a reflected / DOM probe is the same principal's navigation, never a stored-write boundary).
 */
function armGate(
  c: BrowserSinkCustody,
  write: SealedSinkWrite | null,
  origin: string,
): BrowserParityFail | null {
  const x: BrowserExecution = c.execution
  if (x.kind !== 'stored' && write !== null)
    return miss('causal_spec_malformed', 'execution_write_mismatch')
  switch (x.kind) {
    case 'reflected':
      return c.probe.carriesNonce ? null : unwitnessed('reflected_navigation_lacks_payload')
    case 'dom':
      return null
    case 'cross_origin_message': {
      const veto = messageGate(x.message, c.mint.nonce, origin, c.probe, c.twin)
      return veto === null ? null : miss(veto.rejectCode, veto.reason)
    }
    case 'stored': {
      if (write === null) return miss('causal_spec_malformed', 'execution_write_mismatch')
      if (c.probe.carriesNonce) return unwitnessed('stored_render_carries_payload')
      const urls = storedUrlGate(c.probe, c.mint.nonce)
      if (urls !== null) return urls
      // c60-79499b0bb3: the witnessed nonce is the one the sealed write planted, never an unrelated host mint.
      if (!write.carries(c.mint.nonce)) return unwitnessed('stored_write_lacks_sink_nonce')
      // A replayed capsule's unknown privilege reads as `undeclared` (a string own key only: never a prototype member,
      // never a non-string such as `['low']` that property-key coercion would read as `low`).
      const known = typeof x.writer === 'string' && Object.hasOwn(WRITER_GATE, x.writer)
      return (known ? WRITER_GATE[x.writer] : undeclared)(write.fact)
    }
    default:
      return assertNever(x)
  }
}

/**
 * Veto-only `browser_exec` sink custody gate over the probe's sealed executing frame load, the sealed clean-twin load
 * (and, stored, the sealed write). `null` only when every legacy witness-model guard holds; the evaluator discharge still
 * decides.
 */
export function browserSinkGate(
  c: BrowserSinkCustody,
  arms: SealedSinkArms,
): BrowserParityFail | null {
  const { frameLoad, twinLoad, write } = arms
  if (typeof c !== 'object' || c === null || typeof c.mint !== 'object' || c.mint === null)
    return unwitnessed('sink_custody_malformed')
  const tier = sinkNonceTier(c.mint.nonce)
  if (tier === 'weak') return unwitnessed('sink_nonce_weak')
  if (tier === 'compact' && c.mint.mintedByHost !== true)
    return unwitnessed('compact_nonce_not_host_minted')
  const { probe, twin } = c
  const origin = normalizeHttpOrigin(frameLoad.origin)
  if (!navShapeOk(probe) || !navShapeOk(twin) || origin === null || typeof c.execution !== 'object')
    return unwitnessed('sink_custody_malformed')
  if (probe.frameLoad !== frameLoad.exchangeId) return unwitnessed('probe_frame_load_unbound')
  if (carriesNonCookieAuth(frameLoad)) return unwitnessed('browser_doc_non_cookie_auth_header')
  if (!probe.bindingInstalled) return unwitnessed('probe_binding_absent')
  if (!probe.bindingInvoked || probe.witnesses.length === 0)
    return unwitnessed('binding_not_invoked')
  let best = 0
  for (const w of probe.witnesses)
    best = Math.max(best, witnessStage(w, probe, c.mint.nonce, origin, CHANNEL[tier]))
  const stage = WITNESS_STAGES[best]
  if (stage !== undefined) return unwitnessed(stage)
  const exec = contextGate(probe, frameLoad) ?? armGate(c, write, origin)
  if (exec !== null) return exec
  if (twin.navigationId === probe.navigationId) return uncontrolled('clean_twin_not_independent')
  if (!twin.bindingInstalled) return uncontrolled('clean_twin_binding_absent')
  if (twin.carriesNonce) return uncontrolled('clean_twin_injected')
  // DJ-CBR-1a: a message twin is the host's replay of the embedder with the nonce swapped for an inert mint, so its
  // binding may fire with that inert token (a rejected call); it never presents the nonce (no witness).
  const inertCallsAdmitted = c.execution.kind === 'cross_origin_message'
  if (twin.witnesses.length !== 0 || (twin.bindingInvoked && !inertCallsAdmitted))
    return uncontrolled('clean_twin_fired')
  // c60-79499b0bb3: the silent Playwright twin is the visit whose document load is the sealed clean-twin arm.
  return twin.frameLoad === twinLoad.exchangeId ? null : uncontrolled('clean_twin_load_unbound')
}

function assertNever(x: never): never {
  throw new TypeError(`unknown browser_exec arm ${JSON.stringify(x)}`)
}
