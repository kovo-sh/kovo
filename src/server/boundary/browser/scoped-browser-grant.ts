/**
 * `ScopedBrowser` grant binder: binds the run `Grant` (narrowed to the approved origins) to a hardware-bounded
 * `BrowserPort` lease pool and projects each rendered visit into the secret-free `RuntimeBrowserVisitResult`
 * shape (`visitPage` / `runSession`). Every request still rides the broker-proxied `ScopedBrowser` (scope policy,
 * C-8 attestor); this module only owns lease lifetime and the credential-free projection.
 */
import { availableParallelism } from 'node:os'

import { ANONYMOUS_PERSONA, canonicalPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import { resolveHostComputePoolConcurrency } from '../../core/budgets/run-safety-budgets-llm.ts'
import type {
  RuntimeBrowserHydration,
  RuntimeBrowserNonceDom,
  RuntimeBrowserSubresources,
  RuntimeBrowserScratch,
  RuntimeBrowserStep,
  RuntimeBrowserVisitOptions,
  RuntimeBrowserVisitResult,
} from '../../core/ports/kovo-scan-runtime.ts'
import { assertNever } from '../../../shared/run-status.ts'
import { redact, redactExactValues } from '../../redact.ts'
import { personaSecrets } from '../custody/vault.ts'
import type { VisitExchangeSink } from './wire-tap-page-response.ts'
import type { Grant } from '../transport/broker.ts'
import { capturedBodyText } from '../transport/broker-response-custody.ts'
import type { LoginUniverse } from '../../broker-session-isolation.ts'
import type { RuntimeForkDial } from '../../core/ports/kovo-scan-runtime-http.ts'
import { createBoundedBrowserPort, isCanonicalHttpOrigin, type BrowserPort } from './port.ts'
import { mintExecutionAttestationNonce } from './scoped-browser.ts'
import { emitHydrationTelemetry } from './scoped-browser-hydration-csp.ts'
import type {
  BrowserActionOutcome,
  BrowserExecutionAttestation,
  BrowserInteractiveAction,
  BrowserJsChunk,
  BrowserVisitResult,
} from './scoped-browser-types.ts'
import { openBrowserScratchVisit, type BrowserScratchVisit } from './har-scratch-sink.ts'
import { isXhrRecord, type BrowserQuiesceOf } from './wire-tap.ts'
import type { BrowserRequestGuard } from './wire-tap-request-guard.ts'
import type {
  HostScopedLivePage,
  LiveCaptureSinks,
  LiveJarBinding,
  LivePageEmulation,
  LivePageEntry,
  LivePageSession,
} from './scoped-browser-live-page-types.ts'
import { scrubDocumentLoad } from './browser-session-hydration.ts'

/** Visit options of the bound grant: the runtime options plus an optional caller-minted C-8 attestation nonce. */
export interface ScopedBrowserVisitOptions extends RuntimeBrowserVisitOptions {
  /**
   * Caller-minted C-8 nonce (>= `MIN_CALLER_ATTESTATION_NONCE_CHARS`) the payload under test presents through the
   * host binding; implies `attest`. A caller can only embed a nonce it knew BEFORE the visit, so a host-minted one
   * (plain `attest: true`) can never be presented by a script-planted payload.
   */
  readonly attestationNonce?: string
  /** Origin quiesce admission of every subrequest (a proof round's held leases); see {@link withBrowserQuiesce}. */
  readonly quiesceOf?: BrowserQuiesceOf
  /** The one lab fork the visit lives in (absent: the live target); set by {@link withBrowserQuiesce}. */
  readonly forkDial?: RuntimeForkDial
  /** Pre-send per-request WireTap guard of this visit (the render sweep's safety fence); never defaulted. */
  readonly requestGuard: BrowserRequestGuard
}

/** Options of one live page lease; every field is required (no silent default guard, admission or signal). */
export interface ScopedBrowserLivePageOptions {
  /** Owning round / lease signal: its abort tears the page (and its Chromium) down. */
  readonly signal: AbortSignal
  /** The live target, or the one lab fork the whole page lives in. */
  readonly universe: LoginUniverse
  /** Subrequest origin admission ({@link HOP_LEASE_ONLY} outside a proof round; set by {@link withBrowserQuiesce}). */
  readonly quiesceOf: BrowserQuiesceOf
  /** Pre-send per-request WireTap guard (kind `unguarded` when no fence applies). */
  readonly requestGuard: BrowserRequestGuard
  /** Live (`navigate`, script pages) or host-sealed (`sealed`, a rendered proof arm) root entry document. */
  readonly entry: LivePageEntry
  /** The jar the page's hops ride: its own `lease` jar, or a proof `round`'s jar + exchange ledger tap. */
  readonly jar: LiveJarBinding
  /** The host-minted nonces so far (`LivePageRequest.dialogNonces`): read at the first `goto`, never when the page opens. */
  readonly dialogNonces: () => readonly string[]
  /** Told each time the page wanted to change data in the lab's Firestore (`LivePageRequest.onHeldBack`). */
  readonly onHeldBack: (reason: string) => void
  readonly emulation: LivePageEmulation
  readonly capture: LivePageCapture
}

/** A live page's explore capture: a visit's own HAR, wire-index and script-chunk files, or none (a proof round). */
export type LivePageCapture =
  | { readonly kind: 'none' }
  | { readonly kind: 'scratch'; readonly scratch: RuntimeBrowserScratch }

/**
 * `persona` is a configured run persona handle or an unauthenticated alias (`canonicalPersonaId` -> `anonymous`); the
 * latter drives the visit with NO persona, so zero credentials attach. It still labels archived script chunks.
 */
export interface ScopedBrowserRuntime {
  visitPage(
    persona: string,
    url: string,
    opts: ScopedBrowserVisitOptions,
  ): Promise<RuntimeBrowserVisitResult>
  runSession(
    persona: string,
    url: string,
    steps: readonly RuntimeBrowserStep[],
    opts: ScopedBrowserVisitOptions,
  ): Promise<RuntimeBrowserVisitResult>
  /**
   * A long-lived real Playwright page bound to `persona`'s host-custodied jar and the approved origins. It holds one
   * lease-pool slot until its `close()` or the `opts.signal` abort tears it down.
   */
  openLivePage(persona: string, opts: ScopedBrowserLivePageOptions): Promise<HostScopedLivePage>
}

/** Counter emitted once per in-scope browser-loaded script chunk persisted into the run-shared bundle archive. */
const JS_CHUNK_ARCHIVED_COUNTER = 'browser.js_chunk.archived'

/** Per-visit WireTap chunk sink over the round's run-shared bundle archive (`/kovo-shared/bundles/`). */
interface JsChunkArchiveSink {
  readonly onChunk: (chunk: BrowserJsChunk) => void
  /** Rethrows the first archive write failure (the WireTap never lets a sink error break the page). */
  settle(): void
}

/**
 * Archive every in-scope script chunk the visit loads (entry bundles AND lazy / dynamically imported ones) through the
 * same content-addressed writer `kovo.fetchPageBundles` uses, so identical bodies share one `rg`-able file. A chunk
 * clipped by the WireTap's chunk ceiling is archived `bodyTruncated` and counted; an off-scope chunk is counted, never
 * archived; a write failure is held and fails the visit on {@link JsChunkArchiveSink.settle}, never swallowed.
 */
function openJsChunkArchiveSink(
  scratch: RuntimeBrowserScratch,
  persona: string,
  allowed: ReadonlySet<string>,
  scrub: (text: string) => string,
): JsChunkArchiveSink {
  let failure: { readonly error: unknown } | null = null
  return {
    onChunk: chunk => {
      if (failure) return
      if (!allowed.has(chunk.origin)) {
        scratch.onCounter?.('browser.js_chunk.off_scope')
        return
      }
      try {
        const upstreamTruncated = chunk.body.kind === 'truncated'
        scratch.bundles.save({
          kind: 'js',
          body: scrub(capturedBodyText(chunk.body)),
          url: scrub(chunk.url),
          persona,
          upstreamTruncated,
        })
        scratch.onCounter?.(JS_CHUNK_ARCHIVED_COUNTER)
        if (upstreamTruncated) scratch.onCounter?.('browser.js_chunk.truncated')
      } catch (error) {
        failure = { error }
      }
    },
    settle() {
      if (failure) throw failure.error
    },
  }
}

/** Same floor the host attestor applies; a shorter caller nonce fails fast (never a silent host re-mint). */
export const MIN_CALLER_ATTESTATION_NONCE_CHARS = 16

/** The visit's C-8 nonce: the caller-minted one, else a fresh host mint on `attest`, else none. */
function visitAttestationNonce(opts: ScopedBrowserVisitOptions): string | null {
  const supplied = opts.attestationNonce
  if (supplied === undefined) return opts.attest ? mintExecutionAttestationNonce() : null
  if (supplied.trim() !== supplied || supplied.length < MIN_CALLER_ATTESTATION_NONCE_CHARS) {
    throw new TypeError(
      `browser attestationNonce must be >= ${MIN_CALLER_ATTESTATION_NONCE_CHARS} chars without surrounding whitespace`,
    )
  }
  return supplied
}

export interface ScopedBrowserGrantOptions {
  readonly port: BrowserPort
  readonly grant: Grant
  /** Canonical approved origins; the bound grant can read nothing else. */
  readonly allowedOrigins: readonly string[]
  /** Concurrent leases; defaults to the registered host-compute lane width for this host's cores. */
  readonly maxConcurrent?: number
  /**
   * Run exchange recorder: every brokered visit exchange (request-body projection included) persists through it and
   * its host id lands on the visit's `exchangeIds`. Unbound (`undefined`) only for grant binders with no run store.
   */
  readonly onExchange?: VisitExchangeSink
}

function toAction(step: RuntimeBrowserStep): BrowserInteractiveAction {
  switch (step.kind) {
    case 'click':
      return { type: 'click', selector: step.selector }
    case 'hover':
      return { type: 'hover', selector: step.selector }
    case 'fill':
      return { type: 'fill', selector: step.selector, value: step.value }
    case 'selectOption':
      return { type: 'select_option', selector: step.selector, value: step.value }
    case 'navigate':
      return { type: 'navigate', url: step.url }
    case 'domSnapshot':
      return { type: 'dom_snapshot' }
    case 'setInputFiles':
      // In-memory payloads only; the visit's pre-flight `validateVisitActions` screens them before any launch.
      return { type: 'set_input_files', selector: step.selector, files: step.files }
    case 'waitForXhr':
      return {
        type: 'wait_for_xhr',
        ...(step.urlPattern !== undefined ? { urlPattern: step.urlPattern } : {}),
        ...(step.timeoutMs !== undefined ? { timeoutMs: step.timeoutMs } : {}),
      }
    case 'waitForSelector':
      return {
        type: 'wait_for_selector',
        selector: step.selector,
        ...(step.timeoutMs !== undefined ? { timeoutMs: step.timeoutMs } : {}),
      }
  }
}

/** A `dom_snapshot` outcome's redacted HTML (`data.html`), else `null`. */
function snapshotHtml(outcome: BrowserActionOutcome): string | null {
  const html = outcome.type === 'dom_snapshot' && outcome.ok ? outcome.data?.html : undefined
  return typeof html === 'string' ? html : null
}

/**
 * Same-origin XHR records the script does not see: the visit report's registered `xhrRequests` window overflow
 * plus in-report records outside the approved origins (`offScope`). Never a silent drop.
 */
function exchangesOmittedOf(r: BrowserVisitResult, offScope: number): number {
  const w = r.listTruncation?.xhrRequests
  return offScope + (w ? Math.max(0, w.total - w.shown) : 0)
}

/** Seam Edge E7: one per verified C-8 callback whose executing-context origin was read host-side. */
const RUNTIME_ORIGIN_ATTESTED_COUNTER = 'scoped_browser.runtime_origin_attested'

/**
 * Verified C-8 callbacks past the attestor's registered tuple ceiling (`HOST_EXECUTION_ATTESTATION_BUDGETS`): counted
 * in `callbackCount` but carrying no tuple. Emitted as {@link ATTESTATION_CALLBACKS_TRUNCATED_COUNTER}, never silent.
 */
const ATTESTATION_CALLBACKS_TRUNCATED_COUNTER = 'scoped_browser.attestation_callbacks_truncated'

/**
 * Verified C-8 callbacks whose new sink tag arrived past the attestor's registered tag ceiling and was dropped from
 * `attestedSinks` (and so from the verified `trace.sinks`). Emitted as {@link ATTESTATION_SINK_TAGS_TRUNCATED_COUNTER}.
 */
const ATTESTATION_SINK_TAGS_TRUNCATED_COUNTER = 'scoped_browser.attestation_sink_tags_truncated'

/** Verified callbacks the attestor counted past its tuple ceiling (truncation telemetry, never a silence read). */
function attestationCallbacksOmitted(a: BrowserExecutionAttestation | undefined): number {
  return a?.callbacks ? Math.max(0, a.callbackCount - a.callbacks.length) : 0
}

/**
 * Secret-scrubbed passive subresource gate facts (URLs and origins only; counts, sizes and digests are host facts).
 * Pinned hrefs are parsed from the pre-redaction bytes Chromium executes, so they also pass heuristic `redact()`
 * (a `?token=` the broker's projection would have redacted never leaves through diagnostics).
 */
function scrubSubresources(
  s: RuntimeBrowserSubresources,
  scrub: (text: string) => string,
): RuntimeBrowserSubresources {
  const egress = (text: string) => redact(scrub(text))
  return {
    documentBytes: s.documentBytes,
    denied: s.denied.map(d => ({ origin: egress(d.origin), count: d.count })),
    pinned: s.pinned.map(p => ({ href: egress(p.href), sha256: p.sha256 })),
    heldBack: s.heldBack.map(h => ({ reason: egress(h.reason), count: h.count })),
    ...(s.deniedInitiators
      ? { deniedInitiators: s.deniedInitiators.map(d => ({ ...d, origin: egress(d.origin) })) }
      : {}),
  }
}

/**
 * The visit's host-observed hydration outcome, relayed per closed visit outcome (never reduced to counters): only a
 * `quiesced` visit was observed settled, so the silent attestation binding of any other is no refutation downstream.
 */
function hydrationOutcomeOf(
  r: BrowserVisitResult,
  scrub: (text: string) => string,
): RuntimeBrowserHydration {
  switch (r.kind) {
    case 'quiesced': {
      const q = r.hydration.quiescence
      return { kind: r.kind, cycles: q.cycles, elapsedMs: q.elapsedMs }
    }
    case 'dom_idle_network_unobserved': {
      const q = r.hydration.quiescence
      return {
        kind: r.kind,
        cycles: q.cycles,
        reason: redact(scrub(q.reason)),
        elapsedMs: q.elapsedMs,
      }
    }
    case 'budget_exhausted': {
      const q = r.hydration.quiescence
      return {
        kind: r.kind,
        cycles: q.cycles,
        inflightRequests: q.inflightRequests,
        elapsedMs: q.elapsedMs,
      }
    }
    case 'unreadable': {
      const q = r.hydration.quiescence
      return { kind: r.kind, reason: redact(scrub(q.reason)), elapsedMs: q.elapsedMs }
    }
    default:
      return assertNever(r, 'BrowserVisitResult')
  }
}

/** The armed visit's CSP tallies, relayed as the host read them (`unarmed`: nothing was watched, so nothing is said). */
function cspOf(
  { csp }: BrowserVisitResult['hydration'],
  scrub: (text: string) => string,
): Pick<RuntimeBrowserVisitResult, 'csp'> {
  switch (csp.kind) {
    case 'unarmed':
      return {}
    case 'unavailable':
      return { csp: { kind: csp.kind, reason: redact(scrub(csp.reason)) } }
    case 'observed':
      return { csp }
    default:
      return assertNever(csp, 'BrowserCspTelemetry')
  }
}

const scrubNonceDom = (
  nonceDom: RuntimeBrowserNonceDom,
  scrub: (text: string) => string,
): RuntimeBrowserNonceDom =>
  nonceDom.kind === 'found' ? { ...nonceDom, excerpt: scrub(nonceDom.excerpt) } : nonceDom

/** A live page's pool slot that failed to release: surfaced, never swallowed. */
function reportLiveLeaseCloseFailure(error: unknown): void {
  console.warn(
    `live page lease release failed: ${error instanceof Error ? error.message : String(error)}`,
  )
}

/** One live lease's open capture files; `finish` closes them once and rethrows a failed write on every call. */
interface OpenLiveCapture {
  readonly sinks: LiveCaptureSinks
  readonly noteExchange: (exchangeId: string) => void
  readonly finish: () => void
  /** Drop the files of a page that never opened. */
  readonly release: () => void
}

function openLiveCapture(
  capture: LivePageCapture,
  persona: string,
  allowed: ReadonlySet<string>,
  scrub: (text: string) => string,
): OpenLiveCapture {
  if (capture.kind === 'none') {
    const none = (): void => undefined
    return { sinks: { kind: 'none' }, noteExchange: none, finish: none, release: none }
  }
  const { scratch } = capture
  const visit = openBrowserScratchVisit(scratch, { scrub, onCounter: scratch.onCounter })
  const chunks = openJsChunkArchiveSink(scratch, persona, allowed, scrub)
  const exchangeIds: string[] = []
  let outcome:
    | { readonly failed: false }
    | { readonly failed: true; readonly error: unknown }
    | null = null
  const close = (): NonNullable<typeof outcome> => {
    try {
      visit.close(exchangeIds)
      chunks.settle()
      return { failed: false }
    } catch (error) {
      return { failed: true, error }
    }
  }
  return {
    sinks: { kind: 'scratch', onCapturedFrame: visit.onFrame, onJsChunk: chunks.onChunk },
    noteExchange: id => void exchangeIds.push(id),
    finish: () => {
      outcome ??= close()
      if (outcome.failed) throw outcome.error
    },
    release: visit.release,
  }
}

export function bindScopedBrowserGrant(options: ScopedBrowserGrantOptions): ScopedBrowserRuntime {
  if (options.allowedOrigins.length === 0 || !options.allowedOrigins.every(isCanonicalHttpOrigin)) {
    throw new TypeError(
      'bindScopedBrowserGrant: allowedOrigins must be non-empty canonical http(s) origins',
    )
  }
  const allowed = new Set(options.allowedOrigins)
  const base = options.grant
  const grant: Grant = { ...base, canRead: origin => allowed.has(origin) && base.canRead(origin) }
  const secrets = [...(base.personas ? personaSecrets(base.personas) : []), ...(base.secrets ?? [])]
  const scrub = (text: string) => redactExactValues(text, secrets)
  const width =
    options.maxConcurrent ??
    resolveHostComputePoolConcurrency(availableParallelism()).maxConcurrency
  const pool = createBoundedBrowserPort(options.port, width)

  const project = (
    r: BrowserVisitResult,
    scratch: BrowserScratchVisit | null,
    stepKinds: readonly RuntimeBrowserStep['kind'][],
    onCounter: RuntimeBrowserScratch['onCounter'],
  ): RuntimeBrowserVisitResult => {
    const xhr = r.xhrRequests.filter(isXhrRecord)
    const inScope = xhr.filter(x => allowed.has(x.origin))
    const domHtml = scrub(r.domSnippet)
    const callbacks = (r.attestation?.callbacks ?? []).map(c => ({
      frameUrl: scrub(c.frameUrl),
      runtimeOrigin: c.runtimeOrigin,
      attestedAtMs: c.attestedAt,
      channel: c.channel,
    }))
    const runtimeAttested = callbacks.filter(c => c.runtimeOrigin !== null).length
    if (runtimeAttested > 0) onCounter?.(RUNTIME_ORIGIN_ATTESTED_COUNTER, runtimeAttested)
    const callbacksOmitted = attestationCallbacksOmitted(r.attestation)
    if (callbacksOmitted > 0) onCounter?.(ATTESTATION_CALLBACKS_TRUNCATED_COUNTER, callbacksOmitted)
    const sinkTagsOmitted = r.attestation?.sinkTagsOmitted ?? 0
    if (sinkTagsOmitted > 0) onCounter?.(ATTESTATION_SINK_TAGS_TRUNCATED_COUNTER, sinkTagsOmitted)
    if (onCounter) emitHydrationTelemetry(r.hydration, onCounter)
    // The visit's own WireTap-attested top-level document load (walked before egress sanitization), grant-scrubbed.
    const documentLoad = r.documentLoad ? scrubDocumentLoad(r.documentLoad, scrub) : undefined
    return {
      status: r.status,
      finalUrl: scrub(r.finalUrl),
      title: scrub(r.title),
      domText: domHtml,
      domHtml,
      domHtmlTruncated: r.domSnippetTruncated === true,
      ...(r.nonceDom ? { nonceDom: scrubNonceDom(r.nonceDom, scrub) } : {}),
      ...cspOf(r.hydration, scrub),
      exchangesOmitted: exchangesOmittedOf(r, xhr.length - inScope.length),
      exchanges: inScope.map(x => ({
        method: x.method,
        url: scrub(x.url),
        status: x.status,
        ...(x.mediaType ? { mediaType: x.mediaType } : {}),
        ...(x.bodyPreview !== undefined ? { bodyPreview: scrub(x.bodyPreview) } : {}),
        // Scrubbed request template (operation key, protocol header values, body template) of the captured frame.
        ...scratch?.takeRequestTemplate(x.method, scrub(x.url)),
      })),
      console: r.consoleMessages.map(m => ({ type: m.type, text: scrub(m.text) })),
      steps: (r.actionResults ?? []).map((a, i) => {
        const html = snapshotHtml(a)
        if (html !== null && !scratch) throw new Error('browser domSnapshot requires a scratch dir')
        const kind = stepKinds[i]
        if (kind === undefined) {
          throw new Error(
            `browser returned step outcome ${i} for ${stepKinds.length} requested steps`,
          )
        }
        return {
          // Echo the caller's canonical camelCase `step.kind`, never the internal snake_case action type.
          kind,
          ok: a.ok,
          ...(a.detail ? { detail: scrub(a.detail) } : {}),
          ...(html !== null && scratch ? { path: scratch.writeDomSnapshot(i, html) } : {}),
        }
      }),
      c8Attested: r.attestation?.verified === true,
      c8Attestation: r.attestation
        ? {
            binding:
              r.attestation.binding.kind === 'attached'
                ? r.attestation.binding
                : { ...r.attestation.binding, detail: scrub(r.attestation.binding.detail) },
            verified: r.attestation.verified === true,
            callbackCount: r.attestation.callbackCount,
            rejectedAttempts: r.attestation.rejectedAttempts,
            frameOrigin: r.attestation.frameOrigin,
            attestedAtMs: r.attestation.attestedAt,
            callbacks,
            shortAlias: r.attestation.shortAlias,
            priorNonceCalls: r.attestation.priorNonceCalls,
          }
        : null,
      ...(documentLoad ? { documentLoad } : {}),
      hydration: hydrationOutcomeOf(r, scrub),
      ...(r.subresources ? { subresources: scrubSubresources(r.subresources, scrub) } : {}),
      // The visit's `<visitId>.meta.json` sidecar joins its JSONL to every exchange id the broker recorded for it.
      ...(scratch ? { har: scratch.close(r.exchangeIds) } : {}),
    }
  }

  const visit = async (
    persona: string,
    rawUrl: string,
    steps: readonly RuntimeBrowserStep[],
    opts: ScopedBrowserVisitOptions,
  ): Promise<RuntimeBrowserVisitResult> => {
    const url = new URL(rawUrl)
    if (!grant.canRead(url.origin))
      throw new Error(`browser refused off-scope origin ${url.origin}`)
    const attestationNonce = visitAttestationNonce(opts)
    // A round's remaining time is fractional; `AbortSignal.timeout` takes whole milliseconds alone.
    const timeoutMs = opts.timeoutMs ? Math.ceil(opts.timeoutMs) : undefined
    const signals = [opts.signal, timeoutMs ? AbortSignal.timeout(timeoutMs) : undefined]
    const signal = AbortSignal.any(signals.filter((s): s is AbortSignal => s !== undefined))
    // The unauthenticated persona has no vault entry: it must reach the visit as NO persona (zero credentials, `kovo.http`
    // parity), never as a handle the WireTap would hand the broker to resolve (BrokerDenied aborts every request).
    const credentialed = canonicalPersonaId(persona) === ANONYMOUS_PERSONA ? null : persona
    const scope = {
      allowedOrigins: [...allowed],
      scopePolicy: base.scopePolicy,
      ...(credentialed !== null ? { persona: credentialed } : {}),
    }
    const scratch = opts.scratch
      ? openBrowserScratchVisit(opts.scratch, { scrub, onCounter: opts.scratch.onCounter })
      : null
    const chunks = opts.scratch
      ? openJsChunkArchiveSink(opts.scratch, persona, allowed, scrub)
      : null
    try {
      await using lease = await pool.open(scope, signal)
      const result = await lease.browser.visitPage(
        {
          // The run the visit's hops, jar, operation ledger rows and events are scoped to.
          runId: base.scopePolicy?.runId ?? null,
          origin: url.origin,
          // The fragment rides the navigation (client-side routers and fragment-fed DOM sinks read it).
          pathAndQuery: `${url.pathname}${url.search}${url.hash}`,
          ...(credentialed !== null ? { persona: credentialed } : {}),
          ...(timeoutMs ? { timeoutMs } : {}),
          ...(attestationNonce !== null ? { attestationNonce } : {}),
          ...(opts.quiesceOf ? { quiesceOf: opts.quiesceOf } : {}),
          ...(opts.forkDial ? { forkDial: opts.forkDial } : {}),
          requestGuard: opts.requestGuard,
          ...(steps.length > 0 ? { actions: steps.map(toAction) } : {}),
          ...(scratch ? { onCapturedFrame: scratch.onFrame } : {}),
          ...(chunks ? { onJsChunk: chunks.onChunk } : {}),
          ...(options.onExchange ? { onExchange: options.onExchange } : {}),
        },
        grant,
        lease.signal,
      )
      chunks?.settle()
      return project(
        result,
        scratch,
        steps.map(st => st.kind),
        opts.scratch?.onCounter,
      )
    } finally {
      // Releases the JSONL fd on the error path too (no-op once `project` closed it); never masks the visit error.
      scratch?.release()
    }
  }

  const openLivePage = async (
    persona: string,
    opts: ScopedBrowserLivePageOptions,
  ): Promise<HostScopedLivePage> => {
    opts.signal.throwIfAborted()
    const credentialed = canonicalPersonaId(persona) === ANONYMOUS_PERSONA ? null : persona
    const lease = await pool.open(
      {
        allowedOrigins: [...allowed],
        scopePolicy: base.scopePolicy,
        ...(credentialed !== null ? { persona: credentialed } : {}),
      },
      opts.signal,
    )
    let session: LivePageSession
    let capture: OpenLiveCapture | null = null
    try {
      const files = openLiveCapture(opts.capture, persona, allowed, scrub)
      capture = files
      const { onExchange } = options
      session = await lease.browser.openLivePage(
        {
          persona: credentialed,
          // The run the page's hops, forked jar, operation ledger rows and nav-ledger events are scoped to.
          runId: base.scopePolicy?.runId ?? null,
          universe: opts.universe,
          quiesceOf: opts.quiesceOf,
          requestGuard: opts.requestGuard,
          dialogNonces: opts.dialogNonces,
          onHeldBack: opts.onHeldBack,
          onExchange:
            onExchange === undefined
              ? null
              : (exchange, raw) => {
                  const id = onExchange(exchange, raw)
                  if (id) files.noteExchange(id)
                  return id
                },
          scrub,
          entry: opts.entry,
          jar: opts.jar,
          emulation: opts.emulation,
          capture: files.sinks,
        },
        grant,
        lease.signal,
      )
    } catch (error) {
      try {
        capture?.release()
      } finally {
        await lease.close()
      }
      throw error
    }
    const { finish } = capture
    // However the page ends (script close, lease / round abort, owner teardown), its files close and its slot is released.
    session.closed
      .then(() => lease.close())
      .then(finish)
      .catch(reportLiveLeaseCloseFailure)
    return Object.freeze({
      ...session.page,
      close: async () => {
        await session.page.close()
        await lease.close()
        finish()
      },
      navCustody: session.navCustody,
    })
  }

  return Object.freeze({
    openLivePage,
    visitPage: (persona: string, url: string, opts: ScopedBrowserVisitOptions) =>
      visit(persona, url, [], opts),
    runSession: (
      persona: string,
      url: string,
      steps: readonly RuntimeBrowserStep[],
      opts: ScopedBrowserVisitOptions,
    ) => visit(persona, url, steps, opts),
  })
}

/**
 * `runtime` opened for one page of a proof round: its subrequests enter the broker on `quiesceOf` (the round's held
 * origin leases), so the round's own page never queues behind the round's exclusive hold, and the whole page lives in
 * `universe` (the live target, or the round's one lab fork).
 */
export function withBrowserQuiesce(
  runtime: ScopedBrowserRuntime,
  quiesceOf: BrowserQuiesceOf,
  universe: LoginUniverse,
): ScopedBrowserRuntime {
  const inRound = (opts: ScopedBrowserVisitOptions): ScopedBrowserVisitOptions => ({
    ...opts,
    quiesceOf,
    ...(universe.kind === 'fork' ? { forkDial: universe.dial } : {}),
  })
  return Object.freeze({
    openLivePage: (persona: string, opts: ScopedBrowserLivePageOptions) =>
      runtime.openLivePage(persona, { ...opts, quiesceOf, universe }),
    visitPage: (persona: string, url: string, opts: ScopedBrowserVisitOptions) =>
      runtime.visitPage(persona, url, inRound(opts)),
    runSession: (
      persona: string,
      url: string,
      steps: readonly RuntimeBrowserStep[],
      opts: ScopedBrowserVisitOptions,
    ) => runtime.runSession(persona, url, steps, inRound(opts)),
  })
}
