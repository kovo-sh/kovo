/**
 * `ScopedBrowser` grant binder: binds the run `Grant` (narrowed to the approved origins) to a hardware-bounded
 * `BrowserPort` lease pool and projects each rendered visit into the secret-free `RuntimeBrowserVisitResult`
 * shape (`visitPage` / `runSession`). Every request still rides the broker-proxied `ScopedBrowser` (scope policy,
 * wire placeholders, C-8 attestor); this module only owns lease lifetime and the credential-free projection.
 */
import { availableParallelism } from 'node:os'

import { ANONYMOUS_PERSONA, canonicalPersonaId } from '../../core/auth/unauthenticated-persona.ts'
import { resolveHostComputePoolConcurrency } from '../../core/budgets/run-safety-budgets-llm.ts'
import type {
  RuntimeBrowserDocumentHop,
  RuntimeBrowserDocumentLoad,
  RuntimeBrowserSubresources,
  RuntimeBrowserScratch,
  RuntimeBrowserStep,
  RuntimeBrowserVisitOptions,
  RuntimeBrowserVisitResult,
} from '../../core/ports/kovo-scan-runtime.ts'
import { redactExactValues } from '../../redact.ts'
import { personaSecrets } from '../custody/vault.ts'
import type { BrokerExchangeResult, Grant } from '../transport/broker.ts'
import { createBoundedBrowserPort, isCanonicalHttpOrigin, type BrowserPort } from './port.ts'
import { mintExecutionAttestationNonce } from './scoped-browser.ts'
import type {
  BrowserActionOutcome,
  BrowserInteractiveAction,
  BrowserJsChunk,
  BrowserVisitResult,
} from './scoped-browser-types.ts'
import { openBrowserScratchVisit, type BrowserScratchVisit } from './har-scratch-sink.ts'
import { isXhrRecord, type BrowserQuiesceOf } from './wire-tap.ts'

/** Opaque wire-vault placeholders (`BROWSER_PLACEHOLDER_MARKER` family) are handles, never script-visible. */
const WIRE_PLACEHOLDER_RE = /kovo_ph_(?:ck|auth|hdr)_[0-9a-f]+/g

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
}

/**
 * `persona` is a configured run persona handle or an unauthenticated alias (`canonicalPersonaId` -> `anonymous`); the
 * latter drives the visit with NO persona, so zero credentials attach. It still labels archived script chunks.
 */
export interface ScopedBrowserRuntime {
  visitPage(
    persona: string,
    url: string,
    opts?: ScopedBrowserVisitOptions,
  ): Promise<RuntimeBrowserVisitResult>
  runSession(
    persona: string,
    url: string,
    steps: readonly RuntimeBrowserStep[],
    opts?: ScopedBrowserVisitOptions,
  ): Promise<RuntimeBrowserVisitResult>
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
        const upstreamTruncated = chunk.truncated
        scratch.bundles.save({
          kind: 'js',
          body: scrub(chunk.body),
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
  readonly onExchange?: (exchange: BrokerExchangeResult) => string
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

function attestationCallbacksOmitted(r: BrowserVisitResult): number {
  const a = r.attestation
  return a?.callbacks ? Math.max(0, a.callbackCount - a.callbacks.length) : 0
}

/** A brokered document hop's `Location` target (resolved like the WireTap's 3xx passthrough), else `null`. */
function locationOf(hop: BrokerExchangeResult, hopUrl: URL): URL | null {
  const raw = Object.entries(hop.respHeaders).find(([k]) => k.toLowerCase() === 'location')?.[1]
  if (!raw || !URL.canParse(raw, hopUrl)) return null
  return new URL(raw, hopUrl)
}

/** Secret-scrubbed passive subresource gate facts (URLs and origins only; counts, sizes and digests are host facts). */
function scrubSubresources(
  s: RuntimeBrowserSubresources,
  scrub: (text: string) => string,
): RuntimeBrowserSubresources {
  return {
    documentBytes: s.documentBytes,
    denied: s.denied.map(d => ({ origin: scrub(d.origin), count: d.count })),
    pinned: s.pinned.map(p => ({ href: scrub(p.href), sha256: p.sha256 })),
  }
}

/**
 * The visit's top-level document load from its brokered exchanges: the WireTap keeps document 3xx responses so
 * Chromium follows each `Location` as a fresh brokered GET; the chain is walked hop by hop from the requested URL
 * (each hop consumes one distinct exchange, so it is bounded by the visit's exchange list). `undefined` when the
 * requested URL itself was never brokered.
 */
function documentLoadOf(
  exchanges: readonly BrokerExchangeResult[],
  requested: URL,
  scrub: (text: string) => string,
): RuntimeBrowserDocumentLoad | undefined {
  const used = new Set<BrokerExchangeResult>()
  const hops: RuntimeBrowserDocumentHop[] = []
  let target: URL | null = requested
  while (target !== null) {
    const pathAndQuery: string = `${target.pathname}${target.search}`
    const origin: string = target.origin
    const hop: BrokerExchangeResult | undefined = exchanges.find(
      e =>
        !used.has(e) &&
        e.method === 'GET' &&
        e.origin === origin &&
        e.pathAndQuery === pathAndQuery,
    )
    if (!hop) break
    used.add(hop)
    hops.push({ url: scrub(`${hop.origin}${hop.pathAndQuery}`), status: hop.status })
    target = hop.status >= 300 && hop.status < 400 ? locationOf(hop, target) : null
  }
  const first = hops[0]
  const last = hops.at(-1)
  if (!first || !last) return undefined
  return { url: first.url, finalUrl: last.url, status: last.status, hops }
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
  const scrub = (text: string) =>
    redactExactValues(text, secrets).replace(WIRE_PLACEHOLDER_RE, '[redacted]')
  const width =
    options.maxConcurrent ??
    resolveHostComputePoolConcurrency(availableParallelism()).maxConcurrency
  const pool = createBoundedBrowserPort(options.port, width)

  const project = (
    r: BrowserVisitResult,
    requested: URL,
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
    }))
    const runtimeAttested = callbacks.filter(c => c.runtimeOrigin !== null).length
    if (runtimeAttested > 0) onCounter?.(RUNTIME_ORIGIN_ATTESTED_COUNTER, runtimeAttested)
    const callbacksOmitted = attestationCallbacksOmitted(r)
    if (callbacksOmitted > 0) onCounter?.(ATTESTATION_CALLBACKS_TRUNCATED_COUNTER, callbacksOmitted)
    const sinkTagsOmitted = r.attestation?.sinkTagsOmitted ?? 0
    if (sinkTagsOmitted > 0) onCounter?.(ATTESTATION_SINK_TAGS_TRUNCATED_COUNTER, sinkTagsOmitted)
    // Hand-built visit results (port doubles) may carry no exchange list: no brokered document = no `documentLoad`.
    const documentLoad = Array.isArray(r.exchanges)
      ? documentLoadOf(r.exchanges, requested, scrub)
      : undefined
    return {
      status: r.status,
      finalUrl: scrub(r.finalUrl),
      title: scrub(r.title),
      domText: domHtml,
      domHtml,
      domHtmlTruncated: r.domSnippetTruncated === true,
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
            verified: r.attestation.verified === true,
            callbackCount: r.attestation.callbackCount,
            rejectedAttempts: r.attestation.rejectedAttempts,
            frameOrigin: r.attestation.frameOrigin,
            attestedAtMs: r.attestation.attestedAt,
            callbacks,
            shortAlias: r.attestation.shortAlias,
          }
        : null,
      ...(documentLoad ? { documentLoad } : {}),
      ...(r.subresources ? { subresources: scrubSubresources(r.subresources, scrub) } : {}),
      ...(scratch ? { har: scratch.close() } : {}),
    }
  }

  const visit = async (
    persona: string,
    rawUrl: string,
    steps: readonly RuntimeBrowserStep[],
    opts: ScopedBrowserVisitOptions = {},
  ): Promise<RuntimeBrowserVisitResult> => {
    const url = new URL(rawUrl)
    if (!grant.canRead(url.origin))
      throw new Error(`browser refused off-scope origin ${url.origin}`)
    const attestationNonce = visitAttestationNonce(opts)
    const signals = [opts.signal, opts.timeoutMs ? AbortSignal.timeout(opts.timeoutMs) : undefined]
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
          origin: url.origin,
          // The fragment rides the navigation (client-side routers and fragment-fed DOM sinks read it).
          pathAndQuery: `${url.pathname}${url.search}${url.hash}`,
          ...(credentialed !== null ? { persona: credentialed } : {}),
          ...(opts.timeoutMs ? { timeoutMs: opts.timeoutMs } : {}),
          ...(attestationNonce !== null ? { attestationNonce } : {}),
          ...(opts.quiesceOf ? { quiesceOf: opts.quiesceOf } : {}),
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
        url,
        scratch,
        steps.map(st => st.kind),
        opts.scratch?.onCounter,
      )
    } finally {
      // Releases the JSONL fd on the error path too (no-op once `project` closed it); never masks the visit error.
      scratch?.release()
    }
  }

  return Object.freeze({
    visitPage: (persona: string, url: string, opts?: ScopedBrowserVisitOptions) =>
      visit(persona, url, [], opts),
    runSession: (
      persona: string,
      url: string,
      steps: readonly RuntimeBrowserStep[],
      opts?: ScopedBrowserVisitOptions,
    ) => visit(persona, url, steps, opts),
  })
}

/**
 * `runtime` opened for one proof round: every visit's subrequests enter the broker on `quiesceOf` (the round's held
 * origin leases), so the round's own page never queues behind the round's exclusive hold.
 */
export function withBrowserQuiesce(
  runtime: ScopedBrowserRuntime,
  quiesceOf: BrowserQuiesceOf,
): ScopedBrowserRuntime {
  return Object.freeze({
    visitPage: (persona: string, url: string, opts?: ScopedBrowserVisitOptions) =>
      runtime.visitPage(persona, url, { ...opts, quiesceOf }),
    runSession: (
      persona: string,
      url: string,
      steps: readonly RuntimeBrowserStep[],
      opts?: ScopedBrowserVisitOptions,
    ) => runtime.runSession(persona, url, steps, { ...opts, quiesceOf }),
  })
}
