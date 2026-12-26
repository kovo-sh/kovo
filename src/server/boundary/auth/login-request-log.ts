/**
 * The requests one sign-in sends, for the run timeline: method, path, status and duration. It only listens. It keeps no
 * header, body or query value, and path segments shaped like an ID or a token (a mailed sign-in link) are folded.
 */
import type { HostRuntime } from '../../core/fx/host-runtime.ts'
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import type { SentRequest } from '../../observability/run-timeline-tracer.ts'
import { launchPlaywrightChromium } from '../browser/launch.ts'
import type { AuthBrowserContext, AuthBrowserDriver } from './auth-browser-driver.ts'
import type { PersonaAuthStrategyDeps } from './persona-auth-types.ts'

interface RequestEntry {
  readonly method: string
  readonly path: string
  readonly sentAt: number
  status: number | null
  endedAt: number | null
}

export class LoginRequestLog {
  readonly #clock: Pick<HostRuntime, 'monotonicNow'>
  readonly #entries: RequestEntry[] = []
  #open = true

  constructor(clock: Pick<HostRuntime, 'monotonicNow'>) {
    this.#clock = clock
  }

  /** `deps` with every credential request and sign-in browser listened to; what they do and return is unchanged. */
  observing(deps: PersonaAuthStrategyDeps): PersonaAuthStrategyDeps {
    const launchSession =
      deps.launchBrowserSession ?? (opts => launchPlaywrightChromium<AuthBrowserDriver>(opts))
    return {
      ...deps,
      credentialFetch: (url, init, ...rest) => {
        const entry = this.#sent(init.method ?? 'GET', url)
        const response = deps.credentialFetch(url, init, ...rest)
        void response.then(
          ({ status }) => this.#ended(entry, status),
          () => this.#ended(entry, null),
        )
        return response
      },
      launchBrowser: async pins => this.#watched(await deps.launchBrowser(pins)),
      launchBrowserSession: async opts => this.#watched(await launchSession(opts)),
    }
  }

  /** The sign-in is over: what it sent, in order. A session renewal through the same dependencies is not recorded. */
  close(): SentRequest[] {
    this.#open = false
    const now = this.#clock.monotonicNow()
    return this.#entries.map(({ method, path, status, sentAt, endedAt }) => ({
      ...{ method, path, status },
      durationMs: Math.max(0, (endedAt ?? now) - sentAt),
    }))
  }

  #sent(method: string, rawUrl: string): RequestEntry | null {
    const url = URL.parse(rawUrl)
    if (!this.#open || url === null || !/^https?:$/.test(url.protocol)) return null
    const entry: RequestEntry = {
      method: method.toUpperCase(),
      path: normalizeRouteTemplate(url.pathname),
      sentAt: this.#clock.monotonicNow(),
      status: null,
      endedAt: null,
    }
    this.#entries.push(entry)
    return entry
  }

  #ended(entry: RequestEntry | null | undefined, status: number | null): void {
    if (!this.#open || !entry) return
    entry.status ??= status
    entry.endedAt = this.#clock.monotonicNow()
  }

  #watched(browser: AuthBrowserDriver): AuthBrowserDriver {
    return {
      newContext: async options => {
        const context = await browser.newContext(options)
        this.#watch(context)
        return context
      },
      close: () => browser.close(),
    }
  }

  #watch(context: AuthBrowserContext): void {
    const entries = new Map<object, RequestEntry | null>()
    context.on?.('request', request => {
      entries.set(request, this.#sent(request.method?.() ?? 'GET', request.url()))
    })
    context.on?.('response', response =>
      this.#ended(entries.get(response.request()), response.status()),
    )
    for (const event of ['requestfinished', 'requestfailed'] as const)
      context.on?.(event, request => this.#ended(entries.get(request), null))
  }
}
