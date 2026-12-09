/**
 * `kovo.browser` sandbox bridge (`layer: verify`): rendered DOM / XHR inspection for proof and explore scripts over
 * the host's broker-proxied `ScopedBrowser` runtime port. Scripts name a persona HANDLE and an in-scope URL; this
 * module validates both fail-closed BEFORE any browser lease opens, never sees or returns credential material
 * (the port projection is header-free and secret-scrubbed), and returns a frozen, plain-data copy.
 *
 *   await kovo.browser.visit(persona, url, { attest?, timeoutMs? })
 *   await kovo.browser.session(persona, url, [{ kind: 'fill' | 'click' | 'waitForSelector', selector, value? }])
 *
 * Every same-origin XHR/fetch the page issued is reported to `onCapturedExchange` (wire-catalog seeding) and counted
 * in `wire_catalog.from_browser`; every visit counts `coding_prove.browser.visits`.
 */
import type {
  KovoScanRuntime,
  RuntimeBrowserExchange,
  RuntimeBrowserStep,
  RuntimeBrowserVisitResult,
} from '../../core/ports/kovo-scan-runtime.ts'
import { isCanonicalHttpOrigin } from '../../boundary/browser/port.ts'
import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'

const VISIT_USAGE =
  'await kovo.browser.visit(persona, url, { attest?: boolean, timeoutMs?: number })'
const SESSION_USAGE =
  "await kovo.browser.session(persona, url, [{ kind: 'fill' | 'click' | 'waitForSelector', selector, value? }])"

export type ProveBrowserPort = Required<
  Pick<KovoScanRuntime['browser'], 'visitPage' | 'runSession'>
>

export interface ProveBrowserVisitOptions {
  readonly attest?: boolean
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
}

function misuse(problem: string, usage: string, reasonCode = 'sandbox_api_misuse'): never {
  throw new ProveSandboxApiMisuseError(problem, usage, reasonCode)
}

function validateSteps(raw: unknown): RuntimeBrowserStep[] {
  if (!Array.isArray(raw) || raw.length === 0)
    misuse('steps must be a non-empty array', SESSION_USAGE)
  return raw.map((step: unknown, i): RuntimeBrowserStep => {
    const s = (step ?? {}) as Record<string, unknown>
    const selector = s.selector
    if (typeof selector !== 'string' || selector.length === 0)
      misuse(`steps[${i}].selector must be a string`, SESSION_USAGE)
    if (s.kind === 'click') return { kind: 'click', selector }
    if (s.kind === 'fill') {
      if (typeof s.value !== 'string')
        misuse(`steps[${i}].value must be a string for fill`, SESSION_USAGE)
      return { kind: 'fill', selector, value: s.value }
    }
    if (s.kind === 'waitForSelector') {
      const t = s.timeoutMs
      if (t !== undefined && (typeof t !== 'number' || !(t > 0)))
        misuse(`steps[${i}].timeoutMs must be > 0`, SESSION_USAGE)
      return { kind: 'waitForSelector', selector, ...(t !== undefined ? { timeoutMs: t } : {}) }
    }
    return misuse(`steps[${i}].kind must be fill, click or waitForSelector`, SESSION_USAGE)
  })
}

function plainCopy(r: RuntimeBrowserVisitResult): RuntimeBrowserVisitResult {
  return Object.freeze({
    status: r.status,
    finalUrl: r.finalUrl,
    title: r.title,
    domText: r.domText,
    exchanges: Object.freeze(r.exchanges.map(x => Object.freeze({ ...x }))),
    console: Object.freeze(r.console.map(m => Object.freeze({ type: m.type, text: m.text }))),
    steps: Object.freeze(r.steps.map(s => Object.freeze({ ...s }))),
    c8Attested: r.c8Attested === true,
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

  const resolve = (
    persona: unknown,
    url: unknown,
    usage: string,
  ): { persona: string; href: string } => {
    if (typeof persona !== 'string' || !personas.has(persona)) {
      misuse('persona must be one of the round persona handles', usage, 'browser_persona_denied')
    }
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
    return { persona, href: abs.href }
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
      const result = await browserPort.visitPage(target.persona, target.href, {
        ...(opts?.attest === true ? { attest: true } : {}),
        ...(t !== undefined ? { timeoutMs: t } : {}),
        ...(signal ? { signal } : {}),
      })
      return record(target.persona, result)
    },
    async session(persona: string, url: string, steps: readonly RuntimeBrowserStep[]) {
      const target = resolve(persona, url, SESSION_USAGE)
      const valid = validateSteps(steps)
      const result = await browserPort.runSession(
        target.persona,
        target.href,
        valid,
        signal ? { signal } : {},
      )
      return record(target.persona, result)
    },
  })
}
