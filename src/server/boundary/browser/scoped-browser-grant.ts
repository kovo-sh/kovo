/**
 * `ScopedBrowser` grant binder: binds the run `Grant` (narrowed to the approved origins) to a hardware-bounded
 * `BrowserPort` lease pool and projects each rendered visit into the secret-free `KovoScanRuntime['browser']`
 * `visitPage` / `runSession` shapes. Every request still rides the broker-proxied `ScopedBrowser` (scope policy,
 * wire placeholders, C-8 attestor); this module only owns lease lifetime and the credential-free projection.
 */
import { availableParallelism } from 'node:os'

import { resolveHostComputePoolConcurrency } from '../../core/budgets/run-safety-budgets-llm.ts'
import type {
  KovoScanRuntime,
  RuntimeBrowserStep,
  RuntimeBrowserVisitOptions,
  RuntimeBrowserVisitResult,
} from '../../core/ports/kovo-scan-runtime.ts'
import { redactExactValues } from '../../redact.ts'
import { personaSecrets } from '../custody/vault.ts'
import type { Grant } from '../transport/broker.ts'
import { createBoundedBrowserPort, isCanonicalHttpOrigin, type BrowserPort } from './port.ts'
import { mintExecutionAttestationNonce } from './scoped-browser.ts'
import type {
  BrowserActionOutcome,
  BrowserInteractiveAction,
  BrowserVisitResult,
} from './scoped-browser-types.ts'
import { openBrowserScratchVisit, type BrowserScratchVisit } from './har-scratch-sink.ts'
import { isXhrRecord } from './wire-tap.ts'

/** Opaque wire-vault placeholders (`BROWSER_PLACEHOLDER_MARKER` family) are handles, never script-visible. */
const WIRE_PLACEHOLDER_RE = /kovo_ph_(?:ck|auth|hdr)_[0-9a-f]+/g

export type ScopedBrowserRuntime = Required<
  Pick<KovoScanRuntime['browser'], 'visitPage' | 'runSession'>
>

export interface ScopedBrowserGrantOptions {
  readonly port: BrowserPort
  readonly grant: Grant
  /** Canonical approved origins; the bound grant can read nothing else. */
  readonly allowedOrigins: readonly string[]
  /** Concurrent leases; defaults to the registered host-compute lane width for this host's cores. */
  readonly maxConcurrent?: number
}

function toAction(step: RuntimeBrowserStep): BrowserInteractiveAction {
  switch (step.kind) {
    case 'click':
      return { type: 'click', selector: step.selector }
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
    scratch: BrowserScratchVisit | null,
  ): RuntimeBrowserVisitResult => ({
    status: r.status,
    finalUrl: scrub(r.finalUrl),
    title: scrub(r.title),
    domText: scrub(r.domSnippet),
    exchanges: r.xhrRequests
      .filter(x => isXhrRecord(x) && allowed.has(x.origin))
      .map(x => ({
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
      return {
        kind: a.type,
        ok: a.ok,
        ...(a.detail ? { detail: scrub(a.detail) } : {}),
        ...(html !== null && scratch ? { path: scratch.writeDomSnapshot(i, html) } : {}),
      }
    }),
    c8Attested: r.attestation?.verified === true,
    ...(scratch ? { har: scratch.close() } : {}),
  })

  const visit = async (
    persona: string,
    rawUrl: string,
    steps: readonly RuntimeBrowserStep[],
    opts: RuntimeBrowserVisitOptions = {},
  ): Promise<RuntimeBrowserVisitResult> => {
    const url = new URL(rawUrl)
    if (!grant.canRead(url.origin))
      throw new Error(`browser refused off-scope origin ${url.origin}`)
    const signals = [opts.signal, opts.timeoutMs ? AbortSignal.timeout(opts.timeoutMs) : undefined]
    const signal = AbortSignal.any(signals.filter((s): s is AbortSignal => s !== undefined))
    const scope = { allowedOrigins: [...allowed], scopePolicy: base.scopePolicy, persona }
    const scratch = opts.scratch
      ? openBrowserScratchVisit(opts.scratch, { scrub, onCounter: opts.scratch.onCounter })
      : null
    try {
      await using lease = await pool.open(scope, signal)
      const result = await lease.browser.visitPage(
        {
          origin: url.origin,
          pathAndQuery: `${url.pathname}${url.search}`,
          persona,
          ...(opts.timeoutMs ? { timeoutMs: opts.timeoutMs } : {}),
          ...(opts.attest ? { attestationNonce: mintExecutionAttestationNonce() } : {}),
          ...(steps.length > 0 ? { actions: steps.map(toAction) } : {}),
          ...(scratch ? { onCapturedFrame: scratch.onFrame } : {}),
        },
        grant,
        lease.signal,
      )
      return project(result, scratch)
    } finally {
      // Releases the JSONL fd on the error path too (no-op once `project` closed it); never masks the visit error.
      scratch?.release()
    }
  }

  return Object.freeze({
    visitPage: (persona: string, url: string, opts?: RuntimeBrowserVisitOptions) =>
      visit(persona, url, [], opts),
    runSession: (
      persona: string,
      url: string,
      steps: readonly RuntimeBrowserStep[],
      opts?: RuntimeBrowserVisitOptions,
    ) => visit(persona, url, steps, opts),
  })
}
