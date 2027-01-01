/**
 * The `kovo seed` deterministic browser port (`SeedBrowserPort`) for SPA-only onboarding steps (login / SSO / setup).
 *
 * Each recipe `browser` step runs in its own throwaway sandboxed Chromium (the shared `boundary/browser/launch.ts`
 * launcher: `chromiumSandbox: true` unless the operator sets `KOVO_INSECURE_NO_SANDBOX=1`, never a silent no-sandbox
 * retry) behind a fresh exact-origin loopback proxy (`exactOriginProxyPolicy`) admitting ONLY the lab stack's
 * host-reachable base origin (the one origin a seed lab port exposes to the host); the hardened context
 * (`newHardenedBrowserContext`) and the shared egress guards refuse every other origin, socket, and service worker.
 * The persona's jar cookies are seeded onto the lab origin first, and its cookies are handed back once the actions
 * complete.
 *
 * Teardown is deterministic: page context, browser, then proxy close in reverse acquisition order on every exit path
 * (completed, failed action, operator abort); a teardown error fails the step rather than being swallowed. Playwright
 * that cannot be loaded yields the typed `unavailable` port (browser steps fail closed as `BROWSER_UNAVAILABLE`); a
 * Chromium that cannot launch fails the step as `BROWSER_FAILED` with the launcher's own diagnostic.
 */
import {
  buildPlaywrightChromiumLaunchOptions,
  installBrowserContextEgressGuards,
  launchPlaywrightChromium,
  loadPlaywrightChromium,
  newHardenedBrowserContext,
  type BrowserGuardContext,
  type PlaywrightChromiumLaunchOptions,
} from '../../boundary/browser/launch.ts'
import { UNRECORDED_WS_TAP } from '../../boundary/browser/scoped-browser-ws-tap.ts'
import type { EgressLoopbackProxy } from '../../boundary/egress/gateway-types.ts'
import { defaultEgressBoundary } from '../../boundary/egress/spi.ts'
import { exactOriginProxyPolicy } from '../../boundary/egress/wire-target.ts'
import { assertNever } from '../../../shared/run-status.ts'
import type {
  SeedBrowserAction,
  SeedBrowserPort,
  SeedCookie,
} from '../../runtime/lab/seed-apply.ts'

/** The Playwright `Page` surface a seed browser step drives (one call per recipe action op). */
export interface SeedBrowserPage {
  goto(url: string): Promise<unknown>
  fill(selector: string, value: string): Promise<void>
  click(selector: string): Promise<void>
  waitForSelector(selector: string): Promise<unknown>
}

/** The Playwright `BrowserContext` surface: egress guards, cookie seeding / harvest, one page, close. */
export interface SeedBrowserContext extends BrowserGuardContext {
  addCookies(cookies: Array<{ name: string; value: string; url: string }>): Promise<void>
  cookies(urls: string[]): Promise<Array<{ name: string; value: string }>>
  newPage(): Promise<SeedBrowserPage>
  close(): Promise<void>
}

export interface SeedBrowser {
  newContext(options?: Record<string, unknown>): Promise<SeedBrowserContext>
  close(): Promise<void>
}

/** Host primitives the seed browser port drives (production: {@link SEED_BROWSER_HOST}). */
export interface SeedBrowserHost {
  /** Resolves the Chromium launcher; a rejection means Playwright is unavailable on this host. */
  readonly loadChromium: () => Promise<{
    launch(options: PlaywrightChromiumLaunchOptions): Promise<SeedBrowser>
  }>
  /** The exact-origin Chromium loopback proxy (no other origin, sibling port, or rebinding name is dialled). */
  readonly createProxy: (labOrigin: URL) => Promise<EgressLoopbackProxy>
}

export const SEED_BROWSER_HOST: SeedBrowserHost = {
  loadChromium: () => loadPlaywrightChromium<SeedBrowser>(),
  // A seed step writes by design, and only to its own lab stack.
  createProxy: lab =>
    defaultEgressBoundary.createLoopbackProxy({
      ...exactOriginProxyPolicy(lab, async hop => {
        if (hop.kind === 'request' && hop.url.origin !== lab.origin)
          throw new Error(`seed browser admits only ${lab.origin}`)
      }),
      labTargetOrigin: origin => origin === lab.origin,
    }),
}

const errorText = (err: unknown): string => (err instanceof Error ? err.message : String(err))

async function runAction(page: SeedBrowserPage, action: SeedBrowserAction): Promise<void> {
  switch (action.op) {
    case 'goto':
      await page.goto(action.url)
      return
    case 'fill':
      return page.fill(action.selector, action.value)
    case 'click':
      return page.click(action.selector)
    case 'wait_for':
      await page.waitForSelector(action.selector)
      return
    default:
      return assertNever(action, 'Unhandled seed browser action')
  }
}

type SeedBrowserOutcome =
  | { kind: 'completed'; cookies: readonly SeedCookie[] }
  | { kind: 'failed'; detail: string }

async function runSeedBrowserStep(
  host: SeedBrowserHost,
  launcher: Awaited<ReturnType<SeedBrowserHost['loadChromium']>>,
  lab: URL,
  req: {
    as: string
    actions: readonly SeedBrowserAction[]
    cookies: readonly SeedCookie[]
    signal: AbortSignal
  },
): Promise<SeedBrowserOutcome> {
  req.signal.throwIfAborted()
  const teardown: Array<() => Promise<void>> = []
  const teardownErrors: string[] = []
  let outcome: SeedBrowserOutcome
  let stage = 'proxy'
  let onAbort: (() => void) | null = null
  try {
    const proxy = await host.createProxy(lab)
    teardown.push(() => proxy.close())
    stage = 'launch'
    const launchOptions = buildPlaywrightChromiumLaunchOptions()
    const browser = await launchPlaywrightChromium(launchOptions, opts => launcher.launch(opts))
    teardown.push(() => browser.close())
    // Operator abort closes the browser now, rejecting whichever Playwright call is in flight.
    onAbort = () => {
      browser
        .close()
        .then(undefined, (err: unknown) => teardownErrors.push(`abort close: ${errorText(err)}`))
    }
    req.signal.addEventListener('abort', onAbort, { once: true })
    if (req.signal.aborted) onAbort()
    stage = 'context'
    const context = await newHardenedBrowserContext(browser, {
      ignoreHTTPSErrors: false,
      javaScriptEnabled: true,
      bypassCSP: false,
      serviceWorkers: 'block',
      proxy: proxy.proxyConfig,
    })
    teardown.push(() => context.close())
    await installBrowserContextEgressGuards(context, {
      blockedReason: 'kovo seed browser sockets reach the lab origin only',
      allowPlaintextWebSocket: url => `http://${url.host}` === lab.origin,
      allowWebSocket: url => url.origin === lab.origin,
      requestGate: {
        passthroughPrefixes: ['about:', 'data:', 'blob:'],
        allow: url => url.origin === lab.origin,
      },
      // A seed step writes by design, and its sockets reach the lab origin only.
      wsRelay: {
        tap: UNRECORDED_WS_TAP,
        admitClientMessage: async () => undefined,
        dial: { kind: 'open', reason: 'the seed proxy admits the lab origin alone' },
      },
    })
    const urls = [lab.origin]
    if (req.cookies.length > 0)
      await context.addCookies(
        req.cookies.flatMap(c => urls.map(url => ({ name: c.name, value: c.value, url }))),
      )
    const page = await context.newPage()
    for (const [i, action] of req.actions.entries()) {
      stage = `actions[${i}] ${action.op}`
      await runAction(page, action)
    }
    stage = 'cookies'
    const jar = new Map<string, string>()
    for (const { name, value } of await context.cookies(urls)) jar.set(name, value)
    outcome = { kind: 'completed', cookies: [...jar].map(([name, value]) => ({ name, value })) }
  } catch (err) {
    outcome = { kind: 'failed', detail: `seed browser (as ${req.as}) ${stage}: ${errorText(err)}` }
  } finally {
    if (onAbort !== null) req.signal.removeEventListener('abort', onAbort)
  }
  for (const step of teardown.reverse()) {
    try {
      await step()
    } catch (err) {
      teardownErrors.push(errorText(err))
    }
  }
  req.signal.throwIfAborted()
  if (teardownErrors.length > 0)
    return {
      kind: 'failed',
      detail: `seed browser (as ${req.as}) teardown: ${teardownErrors.join('; ')}${outcome.kind === 'failed' ? `; ${outcome.detail}` : ''}`,
    }
  return outcome
}

/**
 * The seed browser port for one lab stack's host-reachable base origin. Never rejects: a Playwright that cannot be loaded
 * is the typed `unavailable` port carrying the loader's error.
 */
export async function resolveSeedBrowserPort(
  host: SeedBrowserHost,
  labOrigin: string,
): Promise<SeedBrowserPort> {
  const lab = new URL(new URL(labOrigin).origin)
  let launcher: Awaited<ReturnType<SeedBrowserHost['loadChromium']>>
  try {
    launcher = await host.loadChromium()
  } catch (err) {
    return {
      kind: 'unavailable',
      reason: `Playwright Chromium is unavailable on this host: ${errorText(err)}`,
    }
  }
  return { kind: 'available', run: req => runSeedBrowserStep(host, launcher, lab, req) }
}
