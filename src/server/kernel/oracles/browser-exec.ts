/**
 * `browser-exec` oracle (pure, sync, fail-closed) for `xss_stored` / `xss_reflected` / `xss_dom`.
 *
 * Confirms only a witness from the host's isolated Playwright `exposeBinding` sink: binding invoked from the
 * isolated-binding context with the per-run host-minted nonce, from the target origin, during the probe navigation.
 * Raw HTML reflection, dialog/alert hooks, wrong nonce or foreign frame origin never confirm. A clean (uninjected) twin
 * of the same page, binding installed, must fire ZERO sink calls (rules out page scripts calling the binding). Stored
 * XSS also needs write -> later render in a separate browser context whose navigation did not carry the variant input, by a
 * viewer persona DISTINCT from the writer (a self-render proves no cross-principal execution), with the clean twin
 * rendered by that same viewer.
 *
 * Executing context (C55-K5-BROWSER-RUNTIME-ORIGIN): EVERY host-verified binding callback of the probe carries its
 * Chromium-attested `(frameUrl, runtimeOrigin)` tuple (none omitted); each runtime and frame origin must be the target
 * origin (`CSP: sandbox` / `<iframe sandbox>` documents, sandboxed `about:srcdoc` included, run in opaque `"null"`) and
 * one frame must render the probe page; a target-origin `about:srcdoc` frame inherits the probe's WireTap top document.
 * Every tuple presented the exact run nonce, so another target-origin frame (a same-origin child preview) is more
 * execution, never a substitute: a probe whose only executing frames are other pages still rejects. The clean twin's
 * WireTap top-level document load must be a 2xx of the probe page (the silent twin rendered the executing document).
 *
 * Page identity is the route (`pageRoute`, `support/browser-page-route.ts`): two served objects of one route are one
 * page, exactly as two `/:id` objects already are. Stored XSS also needs the host-declared writer privilege:
 * only a declared `low` writer, or an `anon` writer whose write the broker attests carried zero credential material,
 * plants content; a `privileged` author (intentional HTML / SVG / template authoring) or an `undeclared` one never does.
 *
 * Compact nonce (C56-H2-BROWSER-COMPACT): a 12..21-char (>= 72-bit) base64url sink nonce confirms ONLY when the host
 * attests it minted that nonce (`sinkNonce.mintedByHost === true`, from the run's host mint ledger; never
 * caller-chosen) AND the confirming witness came through the run's collision-checked host-minted 2-char alias binding
 * (`isolated_short_binding`); every other gate (origin, navigation, window, silent clean twin) is unchanged. Nonces
 * of >= 22 chars take the default path exactly as before (long-binding `isolated_binding` channel only).
 */
import { isHttp2xx } from '../fact-graph/predicates.ts'
import { pageOfHttpUrl, pageRoute, type BrowserPage } from '../support/browser-page-route.ts'
import { bindEvidence, evidenceBindingRejectSuffix } from '../support/evidence-binding.ts'
import { normalizeHttpOrigin } from './sca-corroborated-cve.ts'

export type BrowserExecVulnClass = 'xss_stored' | 'xss_reflected' | 'xss_dom'

/** One binding call recorded by the host sink. */
export interface BrowserSinkWitness {
  readonly nonce: string
  /** Origin of the frame that invoked the binding. */
  readonly origin: string
  /**
   * Host-recorded call channel: only `isolated_binding` (default nonce) or `isolated_short_binding` (the run's
   * collision-checked 2-char alias; compact host-minted nonce only) can confirm (not `dialog`, `console`, ...).
   */
  readonly context: string
  readonly bindingInvoked: boolean
  readonly navigationId: string
  readonly observedAtMs: number
}

/** One host-verified binding callback's executing context, read from the invoking frame by the host. */
export interface BrowserExecutingContext {
  /** Host-read URL of the invoking frame. */
  readonly frameUrl: string
  /** Chromium-attested `self.origin` of the executing context (`"null"` = opaque; `null` = never read). */
  readonly runtimeOrigin: string | null
}

/** Every verified callback's executing context; `omitted` = verified callbacks whose tuple a ceiling dropped. */
export interface BrowserExecutingContexts {
  readonly tuples: readonly BrowserExecutingContext[]
  readonly omitted: number
}

/** WireTap record of a navigation's brokered top-level document load (the rendered, non-3xx document). */
export interface BrowserDocumentLoad {
  readonly finalUrl: string
  readonly status: number
}

/** Host-declared privilege of the stored-XSS writer (`anon` only with broker-attested zero wire credentials). */
export type BrowserWriterPrivilege = 'anon' | 'low' | 'privileged' | 'undeclared'

/** One host-driven browser navigation with the sink binding (possibly) installed. */
export interface BrowserNavigation {
  readonly navigationId: string
  readonly browserContextId: string
  readonly persona: string | null
  readonly origin: string
  readonly pathTemplate: string
  readonly startedAtMs: number
  readonly endedAtMs: number
  /** Host installed the isolated sink binding before any page script ran. */
  readonly bindingInstalled: boolean
  /** Host observed ANY call of the sink binding during this navigation (well-formed or not). */
  readonly bindingInvoked: boolean
  /** Host-computed: the navigation request (URL incl. fragment, body, headers) itself carried the sink nonce. */
  readonly carriesNonce: boolean
  readonly witnesses: readonly BrowserSinkWitness[]
  /** Probe: required. Absent / incomplete executing-context custody fails closed. */
  readonly executingContexts?: BrowserExecutingContexts | null
  /** Clean twin: required. Absent fails closed. */
  readonly documentLoad?: BrowserDocumentLoad | null
}

/** The state-changing write that planted a stored variant input (stored XSS only). */
export interface BrowserWriteStep {
  readonly exchangeId: string
  readonly browserContextId: string
  readonly persona: string | null
  readonly completedAtMs: number
  /** Required for confirmation; absent reads as `undeclared` (fail closed). */
  readonly writerPrivilege?: BrowserWriterPrivilege
}

export interface BrowserExecInput {
  readonly vulnClass: string
  readonly runId: string
  readonly targetOrigin: string
  readonly sinkNonce: {
    readonly runId: string
    readonly nonce: string
    /**
     * Host-attested: the run's host mint ledger minted this exact nonce (never caller-chosen). Required `true` for a
     * compact nonce; absent / `false` keeps the default `NONCE_MIN_CHARS` floor.
     */
    readonly mintedByHost?: boolean
  }
  readonly probe: BrowserNavigation
  readonly cleanTwin?: BrowserNavigation | null
  readonly write?: BrowserWriteStep | null
  /** Informational only: variant-input text reflected in markup. Never sufficient on its own. */
  readonly reflectedInMarkup?: boolean
}

export type BrowserExecReasonCode =
  | 'confirmed'
  | 'xss_unsupported_class'
  | 'xss_malformed_input'
  | 'xss_nonce_run_mismatch'
  | 'xss_weak_nonce'
  | 'xss_probe_binding_absent'
  | 'xss_raw_reflection_only'
  | 'xss_no_sink_witness'
  | 'xss_not_isolated_binding'
  | 'xss_binding_not_invoked'
  | 'xss_nonce_mismatch'
  | 'xss_origin_mismatch'
  | 'xss_witness_out_of_navigation'
  | 'xss_reflected_navigation_lacks_payload'
  | 'xss_missing_clean_twin'
  | 'xss_clean_twin_not_same_page'
  | 'xss_clean_twin_origin_unbound'
  | 'xss_clean_twin_origin_unobserved'
  | 'xss_clean_twin_binding_absent'
  | 'xss_clean_twin_injected'
  | 'xss_clean_twin_fired'
  | 'xss_clean_twin_persona_mismatch'
  | 'xss_stored_missing_write'
  | 'xss_stored_persona_missing'
  | 'xss_stored_self_render'
  | 'xss_stored_same_context'
  | 'xss_stored_not_after_write'
  | 'xss_stored_render_carries_payload'
  | 'xss_executing_context_unattested'
  | 'xss_executing_context_origin_mismatch'
  | 'xss_executing_frame_off_page'
  | 'xss_clean_twin_document_unattested'
  | 'xss_clean_twin_document_mismatch'
  | 'xss_stored_privileged_writer'
  | 'xss_stored_writer_undeclared'

export interface BrowserExecVerdict {
  readonly oracle: 'browser_exec'
  readonly confirmed: boolean
  readonly reasonCode: BrowserExecReasonCode
  readonly reason: string
  readonly navigationId: string | null
  readonly cleanTwinNavigationId: string | null
}

const SUPPORTED_CLASSES: ReadonlySet<string> = new Set(['xss_stored', 'xss_reflected', 'xss_dom'])
const NONCE_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-'
const NONCE_MIN_CHARS = 22
const NONCE_MAX_CHARS = 128 // stay under MAX_FIELD_CHARS
const NONCE_MIN_DISTINCT = 10
/** Compact host-minted nonce floor: 12 base64url chars = 72 bits. */
const NONCE_COMPACT_MIN_CHARS = 12
const NONCE_COMPACT_MIN_DISTINCT = 8
const DEFAULT_CHANNEL = 'isolated_binding'
const COMPACT_CHANNEL = 'isolated_short_binding'
const MAX_WITNESSES = 64
const MAX_FIELD_CHARS = 2048

/** Witness-stage ordering: the furthest stage any witness reached decides the rejection reason. */
const WITNESS_STAGES: readonly BrowserExecReasonCode[] = Object.freeze([
  'xss_not_isolated_binding',
  'xss_binding_not_invoked',
  'xss_nonce_mismatch',
  'xss_origin_mismatch',
  'xss_witness_out_of_navigation',
  'confirmed',
])

const WITNESS_REASONS: Readonly<Record<string, string>> = Object.freeze({
  xss_not_isolated_binding:
    'sink call did not come through the isolated binding (dialog/console/DOM text claims)',
  xss_binding_not_invoked: 'witness records no binding invocation (reflection without execution)',
  xss_nonce_mismatch: 'sink call carried a nonce other than the per-run host-minted sink nonce',
  xss_origin_mismatch: 'sink call came from a frame outside the target origin',
  xss_witness_out_of_navigation:
    'sink call is not bound to the probe navigation or its time window',
})

function verdict(
  reasonCode: BrowserExecReasonCode,
  reason: string,
  navigationId: string | null = null,
  cleanTwinNavigationId: string | null = null,
): BrowserExecVerdict {
  return Object.freeze({
    oracle: 'browser_exec' as const,
    confirmed: reasonCode === 'confirmed',
    reasonCode,
    reason,
    navigationId,
    cleanTwinNavigationId,
  })
}

const okText = (v: unknown): v is string =>
  typeof v === 'string' && v.length > 0 && v.length <= MAX_FIELD_CHARS
const okMs = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v > 0

/** `default` = the unchanged >= 22-char floor; `compact` = 12..21 chars (needs host mint + short channel). */
type NonceTier = 'default' | 'compact' | 'weak'

function nonceTier(nonce: string): NonceTier {
  if (nonce.length < NONCE_COMPACT_MIN_CHARS || nonce.length > NONCE_MAX_CHARS) return 'weak'
  for (const ch of nonce) if (!NONCE_ALPHABET.includes(ch)) return 'weak'
  const distinct = new Set(nonce).size
  if (nonce.length >= NONCE_MIN_CHARS) return distinct >= NONCE_MIN_DISTINCT ? 'default' : 'weak'
  return distinct >= NONCE_COMPACT_MIN_DISTINCT ? 'compact' : 'weak'
}

function navShapeOk(n: BrowserNavigation | null | undefined): n is BrowserNavigation {
  if (!n || typeof n !== 'object') return false
  if (!okText(n.navigationId) || !okText(n.browserContextId) || !okText(n.pathTemplate))
    return false
  if (
    normalizeHttpOrigin(n.origin) === null ||
    !okMs(n.startedAtMs) ||
    !okMs(n.endedAtMs) ||
    n.endedAtMs < n.startedAtMs
  )
    return false
  if (
    typeof n.bindingInstalled !== 'boolean' ||
    typeof n.bindingInvoked !== 'boolean' ||
    typeof n.carriesNonce !== 'boolean'
  )
    return false
  return Array.isArray(n.witnesses) && n.witnesses.length <= MAX_WITNESSES
}

function witnessStage(
  w: BrowserSinkWitness,
  nav: BrowserNavigation,
  nonce: string,
  origin: string,
  channel: string,
): BrowserExecReasonCode {
  if (!w || typeof w !== 'object' || w.context !== channel) return 'xss_not_isolated_binding'
  if (w.bindingInvoked !== true) return 'xss_binding_not_invoked'
  if (w.nonce !== nonce) return 'xss_nonce_mismatch'
  if (normalizeHttpOrigin(w.origin) !== origin) return 'xss_origin_mismatch'
  const inWindow =
    okMs(w.observedAtMs) && w.observedAtMs >= nav.startedAtMs && w.observedAtMs <= nav.endedAtMs
  if (w.navigationId !== nav.navigationId || !inWindow) return 'xss_witness_out_of_navigation'
  return 'confirmed'
}

/** Stored-XSS persistence: write first, then a separate browser context renders it without carrying the variant input. */
function storedSeparation(input: BrowserExecInput): BrowserExecVerdict | null {
  const { write, probe } = input
  const nav = probe.navigationId
  if (
    !write ||
    typeof write !== 'object' ||
    !okText(write.exchangeId) ||
    !okText(write.browserContextId) ||
    !okMs(write.completedAtMs)
  ) {
    return verdict('xss_stored_missing_write', 'stored XSS needs the planting write step', nav)
  }
  if (!okText(write.persona) || !okText(probe.persona)) {
    return verdict(
      'xss_stored_persona_missing',
      'stored XSS needs both the writer and the viewer persona',
      nav,
    )
  }
  if (write.persona === probe.persona) {
    return verdict(
      'xss_stored_self_render',
      'the writer rendered its own stored content; no second principal executed it',
      nav,
    )
  }
  if (write.browserContextId === probe.browserContextId) {
    return verdict(
      'xss_stored_same_context',
      'render reused the writer browser context; persistence is not shown',
      nav,
    )
  }
  if (probe.startedAtMs < write.completedAtMs) {
    return verdict(
      'xss_stored_not_after_write',
      'render navigation started before the write completed',
      nav,
    )
  }
  if (probe.carriesNonce) {
    return verdict(
      'xss_stored_render_carries_payload',
      'render navigation itself carried the payload (reflection, not storage)',
      nav,
    )
  }
  return null
}

const pageOfUrl = (raw: unknown): BrowserPage | null => (okText(raw) ? pageOfHttpUrl(raw) : null)

/**
 * Executing-context custody of the probe and the clean twin's document load: every verified callback ran in a
 * Chromium-attested target-origin context, at least one on the probe page, and the twin's WireTap document is a 2xx of
 * that page.
 */
function executionContextCustody(
  probe: BrowserNavigation,
  twin: BrowserNavigation,
  origin: string,
): BrowserExecVerdict | null {
  const nav = probe.navigationId
  const tid = twin.navigationId
  const ctx = probe.executingContexts
  if (
    !ctx ||
    typeof ctx !== 'object' ||
    !Array.isArray(ctx.tuples) ||
    ctx.tuples.length === 0 ||
    ctx.tuples.length > MAX_WITNESSES ||
    ctx.omitted !== 0
  ) {
    return verdict(
      'xss_executing_context_unattested',
      'probe callbacks lack complete executing-context custody (every verified callback tuple)',
      nav,
      tid,
    )
  }
  const [page, top] = [pageRoute(probe.pathTemplate), probe.documentLoad?.finalUrl]
  let onPage = 0
  for (const t of ctx.tuples) {
    if (!t || typeof t !== 'object' || t.runtimeOrigin === null || !okText(t.runtimeOrigin)) {
      return verdict(
        'xss_executing_context_unattested',
        'a probe callback has no Chromium-attested runtime origin',
        nav,
        tid,
      )
    }
    const frame = pageOfUrl(t.frameUrl === 'about:srcdoc' ? top : t.frameUrl)
    if (normalizeHttpOrigin(t.runtimeOrigin) !== origin || frame?.origin !== origin) {
      return verdict(
        'xss_executing_context_origin_mismatch',
        'a probe callback executed outside the target origin (sandboxed / opaque or foreign context)',
        nav,
        tid,
      )
    }
    if (frame.pathTemplate === page) onPage++
  }
  if (onPage === 0) {
    return verdict(
      'xss_executing_frame_off_page',
      'no probe callback executed in a frame of the probe page (only frames of other pages)',
      nav,
      tid,
    )
  }
  const load = twin.documentLoad
  const doc = load && typeof load === 'object' ? pageOfUrl(load.finalUrl) : null
  if (!load || doc === null || !isHttp2xx(load.status)) {
    return verdict(
      'xss_clean_twin_document_unattested',
      'clean twin has no WireTap 2xx top-level document load',
      nav,
      tid,
    )
  }
  if (doc.origin !== origin || doc.pathTemplate !== page) {
    return verdict(
      'xss_clean_twin_document_mismatch',
      'clean twin document is not the page the probe payload executed in',
      nav,
      tid,
    )
  }
  return null
}

/** Stored XSS writer privilege: only a declared `low` or wire-attested credential-free `anon` writer plants content. */
function storedWriterPrivilege(input: BrowserExecInput, tid: string): BrowserExecVerdict | null {
  const nav = input.probe.navigationId
  const privilege = input.write?.writerPrivilege
  if (privilege === 'privileged') {
    return verdict(
      'xss_stored_privileged_writer',
      'a privileged writer authored the rendered content (intentional HTML / template authoring)',
      nav,
      tid,
    )
  }
  if (privilege !== 'low' && privilege !== 'anon') {
    return verdict(
      'xss_stored_writer_undeclared',
      'stored writer privilege is not host-declared low or wire-attested anonymous',
      nav,
      tid,
    )
  }
  return null
}

/** Pure synchronous browser execution verdict over a probe navigation and its clean twin. */
export function evaluateBrowserExec(input: BrowserExecInput): BrowserExecVerdict {
  if (!input || typeof input !== 'object' || !SUPPORTED_CLASSES.has(String(input.vulnClass))) {
    return verdict(
      'xss_unsupported_class',
      'browser-exec covers xss_stored, xss_reflected and xss_dom only',
    )
  }
  const origin = normalizeHttpOrigin(input.targetOrigin)
  const mint = input.sinkNonce
  const probe = input.probe
  if (
    !okText(input.runId) ||
    origin === null ||
    !mint ||
    typeof mint !== 'object' ||
    typeof mint.nonce !== 'string'
  ) {
    return verdict(
      'xss_malformed_input',
      'runId, targetOrigin or sinkNonce is missing or malformed',
    )
  }
  if (mint.runId !== input.runId)
    return verdict('xss_nonce_run_mismatch', 'sink nonce was minted for a different run')
  const tier = nonceTier(mint.nonce)
  if (tier === 'weak')
    return verdict('xss_weak_nonce', 'sink nonce is too short, low-entropy or outside base64url')
  if (tier === 'compact' && mint.mintedByHost !== true) {
    return verdict(
      'xss_weak_nonce',
      'compact sink nonce is not attested as host-minted for this run',
    )
  }
  const channel = tier === 'compact' ? COMPACT_CHANNEL : DEFAULT_CHANNEL
  if (!navShapeOk(probe) || normalizeHttpOrigin(probe.origin) !== origin) {
    return verdict(
      'xss_malformed_input',
      'probe navigation is malformed or not on the target origin',
    )
  }
  const nav = probe.navigationId
  if (!probe.bindingInstalled)
    return verdict(
      'xss_probe_binding_absent',
      'sink binding was not installed on the probe navigation',
      nav,
    )

  if (probe.witnesses.length === 0 || !probe.bindingInvoked) {
    return input.reflectedInMarkup === true
      ? verdict(
          'xss_raw_reflection_only',
          'payload reflected in markup but the sink binding never executed',
          nav,
        )
      : verdict(
          'xss_no_sink_witness',
          'no sink binding call was observed on the probe navigation',
          nav,
        )
  }
  let best = -1
  for (const w of probe.witnesses)
    best = Math.max(
      best,
      WITNESS_STAGES.indexOf(witnessStage(w, probe, mint.nonce, origin, channel)),
    )
  const code = WITNESS_STAGES[best] ?? 'xss_not_isolated_binding'
  if (code !== 'confirmed')
    return verdict(code, WITNESS_REASONS[code] ?? 'sink witness rejected', nav)

  if (input.vulnClass === 'xss_reflected' && !probe.carriesNonce) {
    return verdict(
      'xss_reflected_navigation_lacks_payload',
      'reflected XSS navigation did not carry the payload',
      nav,
    )
  }
  if (input.vulnClass === 'xss_stored') {
    const rejected = storedSeparation(input)
    if (rejected) return rejected
  }

  const twin = input.cleanTwin
  if (twin === null || twin === undefined) {
    return verdict(
      'xss_missing_clean_twin',
      'no clean-twin navigation; page scripts calling the sink cannot be excluded',
      nav,
    )
  }
  if (!navShapeOk(twin))
    return verdict('xss_malformed_input', 'clean-twin navigation is malformed', nav)
  const tid = twin.navigationId
  const twinOrigin = bindEvidence([{ dimension: 'origin', claim: origin, citation: twin.origin }]) // C-BIND-2D
  if (!twinOrigin.bound) {
    const code =
      evidenceBindingRejectSuffix(twinOrigin) === 'origin_unbound'
        ? 'xss_clean_twin_origin_unbound'
        : 'xss_clean_twin_origin_unobserved'
    return verdict(code, 'clean twin is not a navigation of the target origin', nav, tid)
  }
  if (pageRoute(twin.pathTemplate) !== pageRoute(probe.pathTemplate) || tid === nav) {
    return verdict(
      'xss_clean_twin_not_same_page',
      'clean twin is not an independent navigation of the same page',
      nav,
      tid,
    )
  }
  if (input.vulnClass === 'xss_stored' && twin.persona !== probe.persona) {
    return verdict(
      'xss_clean_twin_persona_mismatch',
      'stored clean twin was not rendered by the probe viewer persona',
      nav,
      tid,
    )
  }
  if (!twin.bindingInstalled) {
    return verdict(
      'xss_clean_twin_binding_absent',
      'clean twin lacked the sink binding, so zero calls proves nothing',
      nav,
      tid,
    )
  }
  if (twin.carriesNonce)
    return verdict('xss_clean_twin_injected', 'clean twin carried the payload', nav, tid)
  if (twin.bindingInvoked || twin.witnesses.length !== 0) {
    return verdict(
      'xss_clean_twin_fired',
      'clean twin also invoked the sink (page script, not the payload)',
      nav,
      tid,
    )
  }
  const custody = executionContextCustody(probe, twin, origin)
  if (custody) return custody
  if (input.vulnClass === 'xss_stored') {
    const writer = storedWriterPrivilege(input, tid)
    if (writer) return writer
  }
  return verdict(
    'confirmed',
    'isolated sink binding fired with the run nonce on the target origin; clean twin stayed silent',
    nav,
    tid,
  )
}
