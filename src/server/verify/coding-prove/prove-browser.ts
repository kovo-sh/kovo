/**
 * `kovo.browser` sandbox bridge (`layer: verify`): rendered DOM / XHR inspection for proof and explore scripts over
 * the host's broker-proxied `ScopedBrowser` runtime port. Scripts name a persona HANDLE and an in-scope URL; this
 * module validates both fail-closed BEFORE any browser lease opens, never sees or returns credential material
 * (the port projection is header-free and secret-scrubbed), and returns a frozen, plain-data copy. C-8 attestation:
 * a script that plants a payload BEFORE the visit mints its own `attestationNonce`, embeds
 * `__kovoAttestExecution(nonce)` in that payload and passes the same nonce here; `c8Attested` is true only when the
 * rendered page presented it through the host binding from the approved origin.
 *
 *   await kovo.browser.visit(persona, url, { attest?, attestationNonce?, timeoutMs? })
 *   await kovo.browser.session(persona, url, [step, ...])   // see SESSION_USAGE for the step kinds
 *
 * Every same-origin XHR/fetch the page issued is reported to `onCapturedExchange` (wire-catalog seeding) and counted
 * in `wire_catalog.from_browser`; every visit counts `coding_prove.browser.visits`. With a bound scratch dir every
 * captured wire frame (4xx/5xx and request bodies included) lands, redacted, in `har.path` (one JSONL record per
 * frame, `browser.har_scratch.frames_written`) and each `domSnapshot` step returns its rendered-DOM file `path`.
 * Every frame's scrubbed request template (codec-decoded `operationKey`, headers with credential values redacted, body
 * template) is appended to the run-shared `har.wireIndex` (`/kovo-shared/wire-index.jsonl`,
 * `browser.wiretap_ops_indexed`) and rides its exchange, so multiplexed RPC calls never collapse into `POST /page`.
 */
import type {
  RuntimeBrowserExchange,
  RuntimeBrowserScratch,
  RuntimeBrowserStep,
  RuntimeBrowserVisitResult,
} from '../../core/ports/kovo-scan-runtime.ts'
import { isCanonicalHttpOrigin } from '../../boundary/browser/port.ts'
import {
  MIN_CALLER_ATTESTATION_NONCE_CHARS,
  type ScopedBrowserRuntime,
} from '../../boundary/browser/scoped-browser-grant.ts'
import { KOVO_EXECUTION_ATTESTATION_BINDING } from '../../boundary/browser/scoped-browser.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'

const VISIT_USAGE =
  'await kovo.browser.visit(persona, url, { attest?: boolean, attestationNonce?: string, timeoutMs?: number }) — ' +
  `attestationNonce (>= ${MIN_CALLER_ATTESTATION_NONCE_CHARS} unpredictable chars, implies attest) is the value your ` +
  `planted payload passes to ${KOVO_EXECUTION_ATTESTATION_BINDING}(nonce); c8Attested reports whether it executed`
const SESSION_USAGE =
  "await kovo.browser.session(persona, url, [{ kind: 'fill' | 'selectOption', selector, value } | " +
  "{ kind: 'click', selector } | { kind: 'waitForSelector', selector, timeoutMs? } | " +
  "{ kind: 'waitForXhr', urlPattern?, timeoutMs? } | { kind: 'navigate', url } | { kind: 'domSnapshot' }])"

export type ProveBrowserPort = ScopedBrowserRuntime

export interface ProveBrowserVisitOptions {
  readonly attest?: boolean
  /** Script-minted C-8 nonce its planted payload presents to the host binding (implies `attest`). */
  readonly attestationNonce?: string
  readonly timeoutMs?: number
}

export interface ProveBrowserApi {
  visit(
    persona: string,
    url: string,
    opts?: ProveBrowserVisitOptions,
  ): Promise<RuntimeBrowserVisitResult>
  session(
    persona: string,
    url: string,
    steps: readonly RuntimeBrowserStep[],
  ): Promise<RuntimeBrowserVisitResult>
}

export interface CreateProveBrowserApiOptions {
  readonly browserPort: ProveBrowserPort
  readonly emitCounter: (name: string, delta?: number) => void
  readonly onCapturedExchange: (persona: string, exchange: RuntimeBrowserExchange) => void
  /** Canonical approved origins; a relative `url` resolves against the first. */
  readonly allowedOrigins: readonly string[]
  /** Persona handles the round may drive. */
  readonly personas: readonly string[]
  /** Round cancellation: aborting tears down any open browser lease. */
  readonly signal?: AbortSignal
  /** Explore scratch (`/kovo-scratch/browser`): per-visit HAR JSONL + DOM snapshots. Absent => no `har`. */
  readonly scratch?: Omit<RuntimeBrowserScratch, 'onCounter'>
}

function misuse(problem: string, usage: string, reasonCode = 'sandbox_api_misuse'): never {
  throw new ProveSandboxApiMisuseError(problem, usage, reasonCode)
}

function optionalTimeout(s: Record<string, unknown>, i: number): { timeoutMs?: number } {
  const t = s.timeoutMs
  if (t !== undefined && (typeof t !== 'number' || !(t > 0)))
    misuse(`steps[${i}].timeoutMs must be > 0`, SESSION_USAGE)
  return t !== undefined ? { timeoutMs: t } : {}
}

function requiredString(s: Record<string, unknown>, key: string, i: number, kind: string): string {
  const v = s[key]
  if (typeof v !== 'string' || v.length === 0)
    misuse(`steps[${i}].${key} must be a non-empty string for ${kind}`, SESSION_USAGE)
  return v
}

/**
 * Validate session steps fail-closed. `navigate` urls pass the same origin gate as the visit url (`resolveUrl`);
 * `domSnapshot` needs a bound scratch dir to land in.
 */
function validateSteps(
  raw: unknown,
  resolveUrl: (url: unknown) => string,
  hasScratch: boolean,
): RuntimeBrowserStep[] {
  if (!Array.isArray(raw) || raw.length === 0)
    misuse('steps must be a non-empty array', SESSION_USAGE)
  return raw.map((step: unknown, i): RuntimeBrowserStep => {
    const s = (step ?? {}) as Record<string, unknown>
    switch (s.kind) {
      case 'click':
        return { kind: 'click', selector: requiredString(s, 'selector', i, 'click') }
      case 'fill':
      case 'selectOption': {
        const selector = requiredString(s, 'selector', i, s.kind)
        if (typeof s.value !== 'string')
          misuse(`steps[${i}].value must be a string for ${s.kind}`, SESSION_USAGE)
        return { kind: s.kind, selector, value: s.value }
      }
      case 'waitForSelector':
        return {
          kind: 'waitForSelector',
          selector: requiredString(s, 'selector', i, 'waitForSelector'),
          ...optionalTimeout(s, i),
        }
      case 'waitForXhr': {
        const p = s.urlPattern
        if (p !== undefined && (typeof p !== 'string' || p.length === 0))
          misuse(`steps[${i}].urlPattern must be a non-empty string`, SESSION_USAGE)
        return {
          kind: 'waitForXhr',
          ...(p !== undefined ? { urlPattern: p } : {}),
          ...optionalTimeout(s, i),
        }
      }
      case 'navigate':
        return { kind: 'navigate', url: resolveUrl(s.url) }
      case 'domSnapshot':
        if (!hasScratch)
          misuse(
            'domSnapshot needs an explore scratch dir; this round has none',
            SESSION_USAGE,
            'browser_scratch_unavailable',
          )
        return { kind: 'domSnapshot' }
      default:
        return misuse(
          `steps[${i}].kind must be fill, selectOption, click, waitForSelector, waitForXhr, navigate or domSnapshot`,
          SESSION_USAGE,
        )
    }
  })
}

/** Deep-frozen plain copy of one exchange (its request template's header map and body template included). */
function plainExchange(x: RuntimeBrowserExchange): RuntimeBrowserExchange {
  return Object.freeze({
    ...x,
    ...(x.requestHeaders ? { requestHeaders: Object.freeze({ ...x.requestHeaders }) } : {}),
    ...(x.requestBody ? { requestBody: Object.freeze({ ...x.requestBody }) } : {}),
  })
}

function plainCopy(r: RuntimeBrowserVisitResult): RuntimeBrowserVisitResult {
  return Object.freeze({
    status: r.status,
    finalUrl: r.finalUrl,
    title: r.title,
    domText: r.domText,
    exchanges: Object.freeze(r.exchanges.map(plainExchange)),
    console: Object.freeze(r.console.map(m => Object.freeze({ type: m.type, text: m.text }))),
    steps: Object.freeze(r.steps.map(s => Object.freeze({ ...s }))),
    c8Attested: r.c8Attested === true,
    ...(r.har
      ? {
          har: Object.freeze({
            path: r.har.path,
            frames: r.har.frames,
            wireIndex: r.har.wireIndex,
          }),
        }
      : {}),
  })
}

export function createProveBrowserApi(options: CreateProveBrowserApiOptions): ProveBrowserApi {
  const { browserPort, emitCounter, onCapturedExchange, signal } = options
  if (options.allowedOrigins.length === 0 || !options.allowedOrigins.every(isCanonicalHttpOrigin)) {
    throw new TypeError(
      'createProveBrowserApi: allowedOrigins must be non-empty canonical http(s) origins',
    )
  }
  const allowed = new Set(options.allowedOrigins)
  const personas = new Set(options.personas)
  const base = options.allowedOrigins[0] as string

  const scratch = options.scratch
    ? Object.freeze({
        dir: options.scratch.dir,
        containerDir: options.scratch.containerDir,
        shared: options.scratch.shared,
        onCounter: emitCounter,
      })
    : undefined

  const resolveUrl = (url: unknown, usage: string): string => {
    if (typeof url !== 'string' || url.length === 0) misuse('url must be a non-empty string', usage)
    let abs: URL
    try {
      abs = new URL(url, base)
    } catch {
      return misuse('url is not a valid URL', usage)
    }
    if (abs.username || abs.password || !allowed.has(abs.origin)) {
      emitCounter('coding_prove.browser.origin_denied')
      misuse('url origin is outside the approved scope', usage, 'browser_origin_denied')
    }
    return abs.href
  }

  const resolve = (
    persona: unknown,
    url: unknown,
    usage: string,
  ): { persona: string; href: string } => {
    if (typeof persona !== 'string' || !personas.has(persona)) {
      misuse('persona must be one of the round persona handles', usage, 'browser_persona_denied')
    }
    return { persona, href: resolveUrl(url, usage) }
  }

  const record = (
    persona: string,
    result: RuntimeBrowserVisitResult,
  ): RuntimeBrowserVisitResult => {
    emitCounter('coding_prove.browser.visits')
    if (result.c8Attested) emitCounter('coding_prove.browser.c8_attested')
    for (const exchange of result.exchanges) {
      onCapturedExchange(persona, exchange)
      emitCounter('wire_catalog.from_browser')
    }
    return plainCopy(result)
  }

  return Object.freeze({
    async visit(persona: string, url: string, opts: ProveBrowserVisitOptions = {}) {
      const target = resolve(persona, url, VISIT_USAGE)
      const t = opts?.timeoutMs
      if (t !== undefined && (typeof t !== 'number' || !(t > 0)))
        misuse('timeoutMs must be > 0', VISIT_USAGE)
      const nonce: unknown = opts?.attestationNonce
      if (
        nonce !== undefined &&
        (typeof nonce !== 'string' ||
          nonce.trim() !== nonce ||
          nonce.length < MIN_CALLER_ATTESTATION_NONCE_CHARS)
      )
        misuse(
          `attestationNonce must be a string of >= ${MIN_CALLER_ATTESTATION_NONCE_CHARS} chars`,
          VISIT_USAGE,
        )
      const result = await browserPort.visitPage(target.persona, target.href, {
        ...(opts?.attest === true || nonce !== undefined ? { attest: true } : {}),
        ...(typeof nonce === 'string' ? { attestationNonce: nonce } : {}),
        ...(t !== undefined ? { timeoutMs: t } : {}),
        ...(signal ? { signal } : {}),
        ...(scratch ? { scratch } : {}),
      })
      return record(target.persona, result)
    },
    async session(persona: string, url: string, steps: readonly RuntimeBrowserStep[]) {
      const target = resolve(persona, url, SESSION_USAGE)
      const valid = validateSteps(steps, u => resolveUrl(u, SESSION_USAGE), scratch !== undefined)
      const result = await browserPort.runSession(target.persona, target.href, valid, {
        ...(signal ? { signal } : {}),
        ...(scratch ? { scratch } : {}),
      })
      return record(target.persona, result)
    },
  })
}
