/**
 * Hosted `KovoScanRuntime` (arena) binding of the ONE production browser spine: a real `ScopedBrowser` grant-bound by
 * `bindLiveSeamBrowser` (`createBrowserPort` + `bindScopedBrowserGrant`), exactly as `seam-kernel-port.ts` binds the
 * coding prove host's `browserPort`. The SAME binding backs `rt.browser.visitPage` / `runSession` and `kovo.browser`.
 *
 * The browser's broker is {@link RuntimeSendBroker}: a `RequestBroker` whose every browser exchange rides the runtime's
 * own `send` (persona header / cookie / CSRF jars, origin budget breaker, credentialed-logout refusal, `HostFactLog`),
 * so `rt.broker`, `rt.browser` and `kovo.browser` share one egress and one persona jar — production's one-broker shape.
 * Its base transport fails closed: no browser byte can leave through a second egress path. Persona secrets never reach
 * scripts: the runtime send is persona-secret scrubbed and the grant binder redacts every projected field again.
 *
 * Absence is explicit: `{ kind: 'unavailable', reason }` (hermetic unit tests without Chromium) leaves the prove host
 * unbound so `kovo.browser` rejects with the typed `browser_unavailable` misuse; it bumps `browser.unavailable`.
 * A bound runtime bumps `browser.bound`. `dispose()` closes the run's Chromium (run-scoped, idempotent).
 */
import { createHash } from 'node:crypto'
import type { IncomingHttpHeaders } from 'node:http'
import { ScopedBrowser } from '../boundary/browser/scoped-browser.ts'
import type { ScopedBrowserRuntime } from '../boundary/browser/scoped-browser-grant.ts'
import { observed, parseSetCookies } from '../boundary/transport/broker-helpers.ts'
import {
  BrokerDenied,
  RequestBroker,
  type BrowserMirrorCookie,
  type BrokerExchangeResult,
  type BrokerHttpRequest,
  type Grant,
  type JarKeyScope,
} from '../boundary/transport/broker.ts'
import { bodyPreviewLimit } from '../boundary/transport/wire-helpers.ts'
import type { RuntimeHttpRequest, RuntimeHttpResponse } from '../core/ports/kovo-scan-runtime.ts'
import { assertNever } from '../engine/coding-swarm/seam-contracts.ts'
import { bindLiveSeamBrowser } from '../engine/live-seam-browser.ts'
import { redactExactValues, type NamedSecret } from '../redact.ts'
import { ANONYMOUS_PERSONA } from '../verify/coding-prove/persona-aliases.ts'
import type { RuntimePersonaWire } from './kovo-scan-runtime-adapter.ts'
import {
  RUNTIME_EXCHANGE_ID_HEADER,
  RUNTIME_TRUNCATED_HEADER,
} from './kovo-scan-runtime-broker-hop.ts'
import { collectCredentialNeedles } from './kovo-scan-runtime-personas.ts'

/** Operator choice for the runtime's rendered browser; `unavailable` is for hermetic hosts without Chromium only. */
export type RuntimeBrowserMode =
  | { readonly kind: 'scoped_browser' }
  | { readonly kind: 'unavailable'; readonly reason: string }

/** Secret-free, assertable binding state (`rt.browserBinding`). */
export type RuntimeBrowserBindingState =
  | { readonly kind: 'bound' }
  | { readonly kind: 'unavailable'; readonly reason: string }

export type RuntimeBrowserBinding =
  | {
      readonly kind: 'bound'
      /** The ONE grant-bound runtime: `rt.browser` visit/session AND the prove host's `browserPort`. */
      readonly port: ScopedBrowserRuntime
      dispose(): Promise<void>
    }
  | { readonly kind: 'unavailable'; readonly reason: string; dispose(): Promise<void> }

/** The runtime send every browser exchange rides (persona jars, breaker, logout refusal, fact log). */
export type RuntimeBrowserSend = (
  persona: string,
  req: RuntimeHttpRequest,
  followRedirects: boolean,
  signal: AbortSignal,
) => Promise<RuntimeHttpResponse>

export interface RuntimeBrowserDeps {
  readonly allowedOrigins: readonly string[]
  readonly personas: Readonly<Record<string, RuntimePersonaWire>>
  readonly send: RuntimeBrowserSend
  /** The persona's (round-session) cookie jar the runtime send writes (`Set-Cookie` absorption). */
  readonly personaJar: (persona: string, session: string | undefined) => ReadonlyMap<string, string>
  readonly bump: (name: string, delta?: number) => void
  readonly now: () => number
}

/** Base `RequestBroker` transport: never dialed — every browser exchange rides the runtime send. */
async function refuseDirectTransport(): Promise<never> {
  throw new BrokerDenied(
    'runtime browser broker: direct transport disabled (egress rides the runtime send)',
  )
}

/** Arena `IncomingHttpHeaders` view of a runtime response (`set-cookie` lines re-split) for the shared observers. */
function incomingHeaders(headers: Readonly<Record<string, string>>): IncomingHttpHeaders {
  const out: IncomingHttpHeaders = { ...headers }
  const setCookie = headers['set-cookie']
  if (setCookie !== undefined) out['set-cookie'] = setCookie.split('\n')
  return out
}

/**
 * `RequestBroker` facade over the runtime send, for the production `ScopedBrowser` only. `ScopedBrowser` reaches its
 * broker through `executeHttp` (WireTap), `sessionCookiesForBrowser` (SPA cookie mirror), `getRegisteredSecrets` and
 * `getStorage` (no second-order store in hosted runs: the base `undefined`).
 */
export class RuntimeSendBroker extends RequestBroker {
  readonly #deps: RuntimeBrowserDeps
  readonly #secrets: readonly NamedSecret[]
  readonly #allowed: ReadonlySet<string>

  constructor(deps: RuntimeBrowserDeps, secrets: readonly NamedSecret[]) {
    super({ transport: refuseDirectTransport })
    this.#deps = deps
    this.#secrets = secrets
    this.#allowed = new Set(deps.allowedOrigins)
  }

  override getRegisteredSecrets(): NamedSecret[] {
    return [...this.#secrets]
  }

  override async executeHttp(
    req: BrokerHttpRequest,
    grant: Grant,
    signal: AbortSignal,
  ): Promise<BrokerExchangeResult> {
    const url = new URL(`${req.origin}${req.pathAndQuery}`)
    const scoped = req.pathAndQuery.startsWith('/') && url.origin === req.origin
    if (!scoped || !this.#allowed.has(url.origin) || !grant.canRead(url.origin)) {
      grant.audit('denied', req.origin)
      throw new BrokerDenied(`runtime browser broker refused off-scope origin ${url.origin}`)
    }
    const persona = req.persona ?? ANONYMOUS_PERSONA
    const timeout = req.timeoutMs !== undefined ? AbortSignal.timeout(req.timeoutMs) : undefined
    const started = this.#deps.now()
    const res = await this.#deps.send(
      persona,
      {
        method: req.method,
        url: url.href,
        headers: req.headers ?? {},
        ...(req.body !== undefined ? { body: req.body } : {}),
        ...(req.bodyBase64 !== undefined ? { bodyBase64: req.bodyBase64 } : {}),
        ...(req.session !== undefined ? { session: req.session } : {}),
      },
      req.followRedirects === true,
      timeout ? AbortSignal.any([signal, timeout]) : signal,
    )
    this.#deps.bump('browser.wire_exchanges')
    const secrets = [...this.#secrets, ...(req.secrets ?? [])]
    const scrub = (text: string) => redactExactValues(text, secrets)
    const respHeaders = Object.fromEntries(
      Object.entries(res.headers)
        .filter(([k]) => k !== RUNTIME_EXCHANGE_ID_HEADER && k !== RUNTIME_TRUNCATED_HEADER)
        .map(([k, v]) => [k, scrub(v)]),
    )
    const raw = { status: res.status, headers: incomingHeaders(res.headers) }
    const observation = observed(req.origin, url, raw, 'public response', req.headers?.origin)
    const body = scrub(res.body)
    return {
      origin: req.origin,
      finalOrigin: url.origin,
      redirectOrigins: [],
      method: req.method,
      pathAndQuery: scrub(req.pathAndQuery),
      personaHandle: persona === ANONYMOUS_PERSONA ? null : persona,
      status: res.status,
      mediaType: observation.mediaType,
      reqHeaders: Object.fromEntries(
        Object.entries(req.headers ?? {}).map(([k, v]) => [k, scrub(v)]),
      ),
      respHeaders,
      setCookies: parseSetCookies(raw.headers),
      bodyPreview: body.slice(0, bodyPreviewLimit),
      body,
      bodySha256: createHash('sha256').update(body).digest('hex'),
      bodyBytes: Buffer.byteLength(res.body),
      bodyTruncated: res.headers[RUNTIME_TRUNCATED_HEADER] !== undefined,
      durationMs: Math.max(0, this.#deps.now() - started),
      observation,
    }
  }

  /** Non-credential jar cookies (CSRF / rotated session state) mirrored into the page; persona credentials never. */
  override sessionCookiesForBrowser(scope: JarKeyScope, origin: string): BrowserMirrorCookie[] {
    // An anonymous page mirrors its anonymous jar too (page JS reads double-submit CSRF cookies).
    const persona = scope.persona ?? scope.personaHandle ?? ANONYMOUS_PERSONA
    if (!this.#allowed.has(origin)) return []
    const wire = this.#deps.personas[persona]
    if (!wire && persona !== ANONYMOUS_PERSONA) return []
    const credentialNames = new Set(Object.keys(wire?.cookies ?? {}))
    const { hostname, protocol } = new URL(origin)
    return [...this.#deps.personaJar(persona, scope.session)]
      .filter(([name]) => !credentialNames.has(name))
      .map(([name, value]) => ({
        name,
        value,
        domain: hostname,
        path: '/',
        secure: protocol === 'https:',
        httpOnly: false,
        sameSite: 'Lax' as const,
      }))
  }
}

/** Bind the run's ONE rendered browser (or the explicit unavailable state) for a hosted runtime. */
export function createRuntimeBrowserBinding(
  mode: RuntimeBrowserMode,
  deps: RuntimeBrowserDeps,
): RuntimeBrowserBinding {
  switch (mode.kind) {
    case 'unavailable':
      deps.bump('browser.unavailable')
      return { kind: 'unavailable', reason: mode.reason, dispose: async () => undefined }
    case 'scoped_browser': {
      const secrets = collectCredentialNeedles(deps.personas).map(value => ({
        value,
        placeholder: '[redacted]',
      }))
      const browser = new ScopedBrowser(new RuntimeSendBroker(deps, secrets))
      const allowed = new Set(deps.allowedOrigins)
      const grant: Grant = {
        // The hosted runtime's grant posture (matches the runtime `kovo.ws` grant): Tier 2, scope = approved origins.
        tier: 2,
        // Env-gated (KOVO_ALLOW_LOCAL_LAB): plain-http in-scope origins render only in local-lab runs.
        allowLocalLab: true,
        secrets,
        canRead: origin => allowed.has(origin),
        audit: outcome => {
          if (outcome === 'denied') deps.bump('browser.denied')
        },
      }
      const port = bindLiveSeamBrowser(browser, grant, deps.allowedOrigins)
      if (port === null)
        throw new Error('createRuntimeBrowserBinding: ScopedBrowser binding returned null')
      deps.bump('browser.bound')
      let closing: Promise<void> | null = null
      return {
        kind: 'bound',
        port,
        dispose: () => (closing ??= browser.close()),
      }
    }
    default:
      return assertNever(mode, 'RuntimeBrowserMode')
  }
}

/** The assertable, secret-free projection of a binding. */
export function runtimeBrowserBindingState(
  binding: RuntimeBrowserBinding,
): RuntimeBrowserBindingState {
  return binding.kind === 'bound'
    ? { kind: 'bound' }
    : { kind: 'unavailable', reason: binding.reason }
}
