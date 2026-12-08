/**
 * P2 black-box (URL-only) streaming multi-persona UI CRUD seeder.
 *
 * Drives one browser page per persona through a structural {@link SeederBrowserPort}:
 *   - Phase A (bootstrap): every persona loads `/` plus the seed paths; each first-seen `2xx` XHR/fetch (or non-GET form)
 *     `(method, pathTemplate)` is streamed through `onTemplate` immediately and `bootstrap` resolves.
 *   - Phase B (background): breadth rounds over each persona's page frontier, activating discovered controls.
 *     The crawl stops on a novelty plateau — the first round that adds zero new `(method, pathTemplate)` API
 *     routes AND zero new page templates — or when the frontier is exhausted. There is no click-count cap.
 *
 * Mode policy (structural only — never English label word lists):
 *   - `autonomous`: every same-origin control is executed; the ONLY guards are same-origin scope and the shared
 *     session-destructive logout predicate (`isLogoutPath`).
 *   - `supervised`: controls that can change state (buttons and non-GET forms; plain link / GET-form navigation is
 *     never judged) are executed only when the injected `safetyJudge` allows them. A judge failure denies (fail closed).
 *
 * Cross-persona access is classified through the shared `classifyAccess` + {@link PairedAccessLedger}; whenever a
 * key becomes paired-proof role restricted, a `roleDenialPair` (`authorized` persona vs `401/403` persona) streams.
 * All per-run state lives in this call's closure and is released when `done` settles (pages always closed).
 */
import { isLogoutPath } from '../../boundary/transport/session-destructive-path.ts'
import { normalizeRouteTemplate } from '../../core/url/route-template.ts'
import { accessKey, classifyAccess, PairedAccessLedger } from '../explorer/access-verdict.ts'

export type SeederMode = 'autonomous' | 'supervised'

export interface SeederPersona {
  readonly handle: string
  /** Header-auth SPAs (bearer / API key): forwarded as the browser context's `extraHTTPHeaders`. */
  readonly headers?: Readonly<Record<string, string>>
  readonly cookies?: readonly {
    readonly name: string
    readonly value: string
    readonly path?: string
  }[]
}

export type SeederControlKind = 'link' | 'button' | 'form'

export interface SeederControl {
  /** Page-local handle the browser port uses to activate the control. */
  readonly ref: string
  readonly kind: SeederControlKind
  readonly href?: string
  readonly method?: string
  readonly action?: string
  /** Visible text, passed verbatim to the safety judge and used for de-duplication only (never classified). */
  readonly label?: string
}

export interface SeederExchange {
  readonly method: string
  readonly url: string
  readonly status: number
  readonly resourceType: string
}

export interface SeederObservation {
  readonly url: string
  readonly status?: number | null
  readonly controls: readonly SeederControl[]
  readonly exchanges: readonly SeederExchange[]
}

export interface SeederPage {
  goto(url: string): Promise<SeederObservation>
  activate(control: SeederControl): Promise<SeederObservation>
  close(): Promise<void>
}

export interface SeederBrowserPort {
  openPersona(persona: SeederPersona, origin: string): Promise<SeederPage>
}

export interface SafetyJudgeContext {
  readonly persona: string
  readonly pageUrl: string
  readonly control: Omit<SeederControl, 'ref'>
}

export interface SafetyVerdict {
  readonly allow: boolean
  readonly reason?: string
}

/** Injected LLM safety judge consulted (supervised mode only) before a potentially state-changing control. */
export type LlmSafetyJudge = (ctx: SafetyJudgeContext) => Promise<SafetyVerdict>

export type SeederPhase = 'bootstrap' | 'background'

export interface CapturedTemplate {
  readonly method: string
  readonly pathTemplate: string
  readonly persona: string
  readonly status: number
  readonly phase: SeederPhase
}

export interface RoleDenialPair {
  readonly key: string
  readonly allowedPersona: string
  readonly deniedPersona: string
  readonly deniedStatus: number
}

const STREAMING_SEEDER_COUNTERS = {
  rounds: 'blackbox.seeder.rounds',
  pagesVisited: 'blackbox.seeder.pages_visited',
  controlsActivated: 'blackbox.seeder.controls_activated',
  judgeAllowed: 'blackbox.seeder.judge_allowed',
  judgeDenied: 'blackbox.seeder.judge_denied',
  judgeFailed: 'blackbox.seeder.judge_failed',
  skippedCrossOrigin: 'blackbox.seeder.skipped_cross_origin',
  skippedSessionDestructive: 'blackbox.seeder.skipped_session_destructive',
  visitFailures: 'blackbox.seeder.visit_failures',
} as const

export type StreamingSeederCounter =
  (typeof STREAMING_SEEDER_COUNTERS)[keyof typeof STREAMING_SEEDER_COUNTERS]

export interface StreamingSeederOptions {
  readonly origin: string
  readonly personas: readonly SeederPersona[]
  readonly browser: SeederBrowserPort
  readonly mode: SeederMode
  /** Required in `supervised` mode (fails fast without one). */
  readonly safetyJudge?: LlmSafetyJudge
  readonly seedPaths?: readonly string[]
  readonly onTemplate?: (tpl: CapturedTemplate) => void
  readonly onRoleDenialPair?: (pair: RoleDenialPair) => void
  readonly onCounter?: (name: StreamingSeederCounter, delta: number) => void
  readonly signal?: AbortSignal
}

export type SeederStopReason = 'novelty_plateau' | 'frontier_exhausted' | 'aborted'

export interface StreamingSeederResult {
  readonly templates: readonly CapturedTemplate[]
  readonly roleDenialPairs: readonly RoleDenialPair[]
  readonly rounds: number
  readonly stoppedReason: SeederStopReason
  readonly lastFailureKind?: string
}

export interface StreamingSeederHandle {
  /** Resolves after Phase A with the templates streamed so far; Phase B keeps running in the background. */
  readonly bootstrap: Promise<readonly CapturedTemplate[]>
  readonly done: Promise<StreamingSeederResult>
}

const CAPTURED_RESOURCE_TYPES: ReadonlySet<string> = new Set(['xhr', 'fetch'])
/** XHR/fetch calls, plus non-GET document submissions (classic multi-page form CRUD). */
function isCapturedOperation(method: string, ex: SeederExchange): boolean {
  return (
    CAPTURED_RESOURCE_TYPES.has(ex.resourceType) ||
    (ex.resourceType === 'document' && method !== 'GET')
  )
}

const DENIED_PAIR_STATUSES: ReadonlySet<number> = new Set([401, 403])

interface PersonaCrawl {
  readonly persona: SeederPersona
  readonly page: SeederPage
  readonly pageTemplates: Set<string>
  readonly activated: Set<string>
  queue: string[]
}

function sameOriginPath(raw: string | undefined, origin: string): string | null {
  if (!raw) return null
  let url: URL
  try {
    url = new URL(raw, origin)
  } catch {
    return null
  }
  if (url.origin !== origin) return null
  return `${url.pathname}${url.search}${url.hash}`
}

/** Static target of a control (link href / form action); `undefined` when the control has none. */
function controlTarget(control: SeederControl): string | undefined {
  return control.kind === 'link' ? control.href : control.action
}

/** Plain links and GET forms only navigate; buttons and non-GET forms can change server state. */
function canChangeState(control: SeederControl): boolean {
  if (control.kind === 'link') return false
  if (control.kind === 'form') return (control.method ?? 'GET').toUpperCase() !== 'GET'
  return true
}

function pageTemplateOf(pathAndQuery: string): string {
  return normalizeRouteTemplate(pathAndQuery.split(/[?#]/, 1)[0] || '/')
}

function failureKind(err: unknown): string {
  return err instanceof Error ? err.name : typeof err
}

export function startStreamingCrudSeeder(opts: StreamingSeederOptions): StreamingSeederHandle {
  if (opts.mode === 'supervised' && !opts.safetyJudge) {
    throw new Error('streaming CRUD seeder: supervised mode requires an injected safetyJudge')
  }
  const origin = new URL(opts.origin).origin
  const signal = opts.signal ?? new AbortController().signal
  const count = (name: StreamingSeederCounter, delta = 1): void => opts.onCounter?.(name, delta)
  const templates: CapturedTemplate[] = []
  const templateKeys = new Set<string>()
  const access = new PairedAccessLedger()
  const keyPersonas = new Map<
    string,
    Map<string, { authorized: boolean; deniedStatus: number | null }>
  >()
  const pairs: RoleDenialPair[] = []
  const pairKeys = new Set<string>()
  let lastFailureKind: string | undefined

  const notePairs = (key: string): void => {
    if (!access.roleRestrictedKeys(origin).has(key)) return
    const personas = [...(keyPersonas.get(key) ?? [])]
    for (const [allowedPersona, allowed] of personas) {
      if (!allowed.authorized) continue
      for (const [deniedPersona, denied] of personas) {
        if (denied.authorized || denied.deniedStatus === null) continue
        const id = `${key}\n${allowedPersona}\n${deniedPersona}`
        if (pairKeys.has(id)) continue
        pairKeys.add(id)
        const pair: RoleDenialPair = {
          key,
          allowedPersona,
          deniedPersona,
          deniedStatus: denied.deniedStatus,
        }
        pairs.push(pair)
        opts.onRoleDenialPair?.(pair)
      }
    }
  }

  /** Fold one observation: stream new 2xx API templates, classify access; returns the new-template count. */
  const absorb = (persona: string, obs: SeederObservation, phase: SeederPhase): number => {
    let fresh = 0
    for (const ex of obs.exchanges) {
      const path = sameOriginPath(ex.url, origin)
      if (path === null) continue
      const method = ex.method.toUpperCase()
      const cls = classifyAccess({ origin, requestedPathAndQuery: path, status: ex.status })
      const key = accessKey(method, path)
      access.note(origin, key, persona, cls)
      const personas =
        keyPersonas.get(key) ??
        new Map<string, { authorized: boolean; deniedStatus: number | null }>()
      keyPersonas.set(key, personas)
      const seen = personas.get(persona) ?? { authorized: false, deniedStatus: null }
      personas.set(persona, {
        authorized: seen.authorized || cls === 'authorized',
        deniedStatus: seen.deniedStatus ?? (DENIED_PAIR_STATUSES.has(ex.status) ? ex.status : null),
      })
      notePairs(key)
      if (!isCapturedOperation(method, ex) || ex.status < 200 || ex.status >= 300) continue
      const pathTemplate = normalizeRouteTemplate(path.split(/[?#]/, 1)[0] || '/')
      const tplKey = `${method} ${pathTemplate}`
      if (templateKeys.has(tplKey)) continue
      templateKeys.add(tplKey)
      fresh += 1
      const tpl: CapturedTemplate = { method, pathTemplate, persona, status: ex.status, phase }
      templates.push(tpl)
      opts.onTemplate?.(tpl)
    }
    return fresh
  }

  /** Queue an unseen same-origin page template; returns 1 when the template is new for this persona. */
  const enqueuePage = (crawl: PersonaCrawl, raw: string | undefined): number => {
    const path = sameOriginPath(raw, origin)
    if (path === null) {
      if (raw) count(STREAMING_SEEDER_COUNTERS.skippedCrossOrigin)
      return 0
    }
    if (isLogoutPath(path)) {
      count(STREAMING_SEEDER_COUNTERS.skippedSessionDestructive)
      return 0
    }
    const template = pageTemplateOf(path)
    if (crawl.pageTemplates.has(template)) return 0
    crawl.pageTemplates.add(template)
    crawl.queue.push(path)
    return 1
  }

  const visit = async (crawl: PersonaCrawl, path: string): Promise<SeederObservation | null> => {
    try {
      const obs = await crawl.page.goto(new URL(path, origin).href)
      count(STREAMING_SEEDER_COUNTERS.pagesVisited)
      return obs
    } catch (err) {
      lastFailureKind = failureKind(err)
      count(STREAMING_SEEDER_COUNTERS.visitFailures)
      return null
    }
  }

  /** Mode policy gate for one non-link control; true when it may be activated. */
  const admit = async (
    crawl: PersonaCrawl,
    pageUrl: string,
    control: SeederControl,
  ): Promise<boolean> => {
    const target = controlTarget(control)
    if (target !== undefined && target !== '') {
      const path = sameOriginPath(target, origin)
      if (path === null) {
        count(STREAMING_SEEDER_COUNTERS.skippedCrossOrigin)
        return false
      }
      if (isLogoutPath(path)) {
        count(STREAMING_SEEDER_COUNTERS.skippedSessionDestructive)
        return false
      }
    }
    if (opts.mode === 'autonomous' || !canChangeState(control)) return true
    const { ref: _ref, ...described } = control
    try {
      const verdict = await opts.safetyJudge!({
        persona: crawl.persona.handle,
        pageUrl,
        control: described,
      })
      count(
        verdict.allow
          ? STREAMING_SEEDER_COUNTERS.judgeAllowed
          : STREAMING_SEEDER_COUNTERS.judgeDenied,
      )
      return verdict.allow === true
    } catch (err) {
      lastFailureKind = failureKind(err)
      count(STREAMING_SEEDER_COUNTERS.judgeFailed)
      return false
    }
  }

  /** One Phase-B page: visit, queue its links, activate unseen admitted controls. Returns [newRoutes, newPages]. */
  const crawlPage = async (crawl: PersonaCrawl, path: string): Promise<[number, number]> => {
    const obs = await visit(crawl, path)
    if (!obs) return [0, 0]
    const who = crawl.persona.handle
    let routes = absorb(who, obs, 'background')
    let pages = 0
    const template = pageTemplateOf(path)
    for (const control of obs.controls) {
      if (signal.aborted) break
      if (control.kind === 'link') {
        pages += enqueuePage(crawl, control.href)
        continue
      }
      const identity = [
        template,
        control.kind,
        (control.method ?? '').toUpperCase(),
        control.action ?? '',
        control.label ?? '',
      ].join('\n')
      if (crawl.activated.has(identity)) continue
      crawl.activated.add(identity)
      if (!(await admit(crawl, obs.url, control))) continue
      try {
        const after = await crawl.page.activate(control)
        count(STREAMING_SEEDER_COUNTERS.controlsActivated)
        routes += absorb(who, after, 'background')
        pages += enqueuePage(crawl, after.url)
        for (const next of after.controls)
          if (next.kind === 'link') pages += enqueuePage(crawl, next.href)
        // Re-enter the page so later controls act on its original state, not on wherever this one landed.
        if (sameOriginPath(after.url, origin) !== sameOriginPath(obs.url, origin))
          await visit(crawl, path)
      } catch (err) {
        lastFailureKind = failureKind(err)
        count(STREAMING_SEEDER_COUNTERS.visitFailures)
      }
    }
    return [routes, pages]
  }

  const crawls: PersonaCrawl[] = []
  let resolveBootstrap!: (tpls: readonly CapturedTemplate[]) => void
  const bootstrap = new Promise<readonly CapturedTemplate[]>(resolve => {
    resolveBootstrap = resolve
  })

  const run = async (): Promise<StreamingSeederResult> => {
    // Phase A: fast bootstrap across every persona; templates stream as soon as each page settles.
    for (const persona of opts.personas) {
      if (signal.aborted) break
      const page = await opts.browser.openPersona(persona, origin)
      const crawl: PersonaCrawl = {
        persona,
        page,
        pageTemplates: new Set(),
        activated: new Set(),
        queue: [],
      }
      crawls.push(crawl)
      const seeds = ['/', ...(opts.seedPaths ?? [])]
      for (const seed of seeds) enqueuePage(crawl, seed)
      const bootQueue = crawl.queue
      crawl.queue = []
      for (const path of bootQueue) {
        if (signal.aborted) break
        const obs = await visit(crawl, path)
        if (!obs) continue
        absorb(persona.handle, obs, 'bootstrap')
        // Bootstrap pages are re-entered in round 1 to activate their controls.
        crawl.queue.push(path)
        for (const control of obs.controls)
          if (control.kind === 'link') enqueuePage(crawl, control.href)
      }
    }
    resolveBootstrap([...templates])

    // Phase B: background rounds until a novelty plateau or frontier exhaustion.
    let rounds = 0
    let stoppedReason: SeederStopReason = 'frontier_exhausted'
    while (!signal.aborted) {
      const work = crawls.filter(c => c.queue.length > 0)
      if (work.length === 0) break
      rounds += 1
      count(STREAMING_SEEDER_COUNTERS.rounds)
      let newRoutes = 0
      let newPages = 0
      for (const crawl of work) {
        const batch = crawl.queue
        crawl.queue = []
        for (const path of batch) {
          if (signal.aborted) break
          const [r, p] = await crawlPage(crawl, path)
          newRoutes += r
          newPages += p
        }
      }
      if (newRoutes === 0 && newPages === 0) {
        stoppedReason = 'novelty_plateau'
        break
      }
    }
    if (signal.aborted) stoppedReason = 'aborted'
    return {
      templates: [...templates],
      roleDenialPairs: [...pairs],
      rounds,
      stoppedReason,
      ...(lastFailureKind ? { lastFailureKind } : {}),
    }
  }

  const done = run().finally(async () => {
    resolveBootstrap([...templates])
    await Promise.allSettled(crawls.map(c => c.page.close()))
  })
  return { bootstrap, done }
}

/** Structural subset of a Playwright `Browser` (no runtime import: the caller owns the launched browser). */
export interface PlaywrightBrowserLike {
  newContext(options: { extraHTTPHeaders?: Record<string, string> }): Promise<PlaywrightContextLike>
}

interface PlaywrightRequestLike {
  method(): string
  resourceType(): string
  url(): string
  isNavigationRequest(): boolean
}

interface PlaywrightContextLike {
  addCookies(cookies: { name: string; value: string; url: string }[]): Promise<void>
  route(
    url: string,
    handler: (route: {
      request(): PlaywrightRequestLike
      abort(): Promise<void>
      continue(): Promise<void>
    }) => unknown,
  ): Promise<void>
  newPage(): Promise<PlaywrightPageLike>
  close(): Promise<void>
}

interface PlaywrightPageLike {
  on(
    event: 'request' | 'requestfinished' | 'requestfailed',
    cb: (req: PlaywrightRequestLike) => void,
  ): void
  on(
    event: 'response',
    cb: (res: { url(): string; status(): number; request(): PlaywrightRequestLike }) => void,
  ): void
  goto(url: string, options: { waitUntil: 'load' }): Promise<{ status(): number } | null>
  click(selector: string): Promise<void>
  waitForLoadState(state: 'load'): Promise<void>
  evaluate<R, A>(fn: (arg: A) => R, arg: A): Promise<R>
  url(): string
}

// kovo-cap: physical:BROWSER_NETWORK_QUIET_WINDOW — ms with zero in-flight requests that counts as a settled page.
const NETWORK_QUIET_MS = 300
// kovo-cap: physical:BROWSER_SETTLE_GUARD — ms after which a page with never-ending requests (long-poll) is observed as-is.
const SETTLE_GUARD_MS = 10_000
const SETTLE_POLL_MS = 25

const SEED_REF_ATTR = 'data-kovo-seed-ref'
const SEED_SUBMIT_ATTR = 'data-kovo-seed-submit'

/** Semantic fingerprint of a control: exactly the fields the safety judge and de-duplication saw (never the ref). */
type SeederControlFingerprint = Omit<SeederControl, 'ref'>

type PageControlsArgs =
  | { op: 'list' }
  | { op: 'fill'; ref: string }
  | { op: 'resolve'; ref: string; expect: SeederControlFingerprint }

/**
 * In-page control census (`list`), stale-handle check (`resolve`) and form preparation (`fill`). Runs inside the page.
 *
 * Refs are monotonic and never reused within a document: an element keeps the `data-kovo-seed-ref` it was first given,
 * and new (or cloned, attribute-duplicated) elements draw the next id from `window.__kovoSeedRefSeq`. Elements an SPA
 * inserts before already-observed controls therefore never shift the refs of the controls the crawler (and judge) saw.
 * Because a reload restarts the sequence, `resolve` additionally returns a ref only when its element's semantic
 * fingerprint equals the observed one (re-resolving to a *unique* exact match, else `null` = stale, fail closed).
 * `fill` puts benign canary values into a form's empty text-like inputs and tags its submitter (or the form itself)
 * with `data-kovo-seed-submit`, returning whether a clickable submitter exists.
 */
function pageControls(args: PageControlsArgs): unknown {
  const [refAttr, submitAttr] = ['data-kovo-seed-ref', 'data-kovo-seed-submit']
  const win: Window & { __kovoSeedRefSeq?: number } = window
  const census: { el: HTMLElement; control: Record<string, string> }[] = []
  const seen = new Set<string>()
  for (const el of document.querySelectorAll<HTMLElement>(
    'a[href], button, input[type=submit], [role=button], form',
  )) {
    // A form's own submitters are driven through the form control (`fill` + submit), never on their own.
    const isSubmitter = el instanceof HTMLButtonElement || el instanceof HTMLInputElement
    if (isSubmitter && el.type === 'submit' && el.form) continue
    let ref = el.getAttribute(refAttr)
    if (ref === null || seen.has(ref)) {
      win.__kovoSeedRefSeq = (win.__kovoSeedRefSeq ?? 0) + 1
      ref = String(win.__kovoSeedRefSeq)
      el.setAttribute(refAttr, ref)
    }
    seen.add(ref)
    const label = (
      el.innerText ||
      (isSubmitter ? el.value : '') ||
      el.getAttribute('aria-label') ||
      ''
    ).trim()
    const control: Record<string, string> =
      el instanceof HTMLAnchorElement
        ? { ref, kind: 'link', href: el.href, label }
        : el instanceof HTMLFormElement
          ? {
              ref,
              kind: 'form',
              method: (el.method || 'GET').toUpperCase(),
              action: el.action,
              label,
            }
          : { ref, kind: 'button', label }
    census.push({ el, control })
  }
  if (args.op === 'list') return census.map(c => c.control)
  if (args.op === 'resolve') {
    const keys = ['kind', 'href', 'method', 'action', 'label'] as const
    const want = args.expect as Record<string, string | undefined>
    const same = (c: Record<string, string>): boolean =>
      keys.every(k => (c[k] ?? '') === (want[k] ?? ''))
    const byRef = census.find(c => c.control.ref === args.ref)
    if (byRef && same(byRef.control)) return args.ref
    const matches = census.filter(c => same(c.control))
    return matches.length === 1 ? matches[0]!.control.ref : null
  }
  const form = census.find(c => c.control.ref === args.ref && c.el instanceof HTMLFormElement)?.el
  if (!(form instanceof HTMLFormElement)) return false
  for (const input of form.querySelectorAll<HTMLInputElement | HTMLTextAreaElement>(
    'input, textarea',
  )) {
    if (input.value || ['hidden', 'checkbox', 'radio', 'submit', 'button'].includes(input.type))
      continue
    input.value =
      input.type === 'email'
        ? 'kovo-seed@example.test'
        : input.type === 'number'
          ? '1'
          : 'kovo-seed'
  }
  const submitter = form.querySelector(
    'button:not([type]), button[type=submit], input[type=submit]',
  )
  ;(submitter ?? form).setAttribute(submitAttr, args.ref)
  return Boolean(submitter)
}

/** The observed control no longer maps to a unique live element with the same semantics; it is never clicked. */
class StaleSeederControlError extends Error {
  override readonly name = 'StaleSeederControl'
}

/** Submit a tagged form with no clickable submitter (scheduled so the evaluate returns before navigation). */
function submitTaggedForm(ref: string): void {
  const form = document.querySelector<HTMLFormElement>(`form[data-kovo-seed-submit="${ref}"]`)
  if (form) setTimeout(() => form.requestSubmit(), 0)
}

/** Real-browser {@link SeederBrowserPort}: one isolated context per persona, cross-origin + logout navigations aborted. */
export function playwrightSeederBrowser(browser: PlaywrightBrowserLike): SeederBrowserPort {
  return {
    async openPersona(persona, origin) {
      const context = await browser.newContext(
        persona.headers ? { extraHTTPHeaders: { ...persona.headers } } : {},
      )
      if (persona.cookies?.length) {
        await context.addCookies(
          persona.cookies.map(c => ({
            name: c.name,
            value: c.value,
            url: new URL(c.path ?? '/', origin).href,
          })),
        )
      }
      await context.route('**/*', route => {
        const req = route.request()
        if (!req.isNavigationRequest()) return route.continue()
        const target = new URL(req.url())
        return target.origin !== origin || isLogoutPath(target.pathname)
          ? route.abort()
          : route.continue()
      })
      const page = await context.newPage()
      let exchanges: SeederExchange[] = []
      let inflight = 0
      page.on('request', () => {
        inflight += 1
      })
      page.on('requestfinished', () => {
        inflight = Math.max(0, inflight - 1)
      })
      page.on('requestfailed', () => {
        inflight = Math.max(0, inflight - 1)
      })
      page.on('response', res => {
        const req = res.request()
        exchanges.push({
          method: req.method(),
          url: res.url(),
          status: res.status(),
          resourceType: req.resourceType(),
        })
      })
      /** Wait for `load`, then for a quiet window with zero in-flight requests (fetches fired by handlers). */
      const settle = async (): Promise<void> => {
        await page.waitForLoadState('load')
        const started = Date.now()
        let quietSince = Date.now()
        while (Date.now() - started < SETTLE_GUARD_MS) {
          await new Promise(resolve => setTimeout(resolve, SETTLE_POLL_MS))
          if (inflight > 0) quietSince = Date.now()
          else if (Date.now() - quietSince >= NETWORK_QUIET_MS) return
        }
      }
      const observe = async (status: number | null): Promise<SeederObservation> => {
        await settle()
        const controls = (await page.evaluate(pageControls, { op: 'list' })) as SeederControl[]
        const obs = { url: page.url(), status, controls, exchanges }
        exchanges = []
        return obs
      }
      return {
        async goto(url) {
          exchanges = []
          const res = await page.goto(url, { waitUntil: 'load' })
          return observe(res?.status() ?? null)
        },
        async activate(control) {
          exchanges = []
          const { ref: observedRef, ...expect } = control
          // Fail closed on a stale handle: only the element the judge/de-dup saw (same semantics) is ever clicked.
          const ref = (await page.evaluate(pageControls, {
            op: 'resolve',
            ref: observedRef,
            expect,
          })) as string | null
          if (ref === null)
            throw new StaleSeederControlError('observed control is no longer on the page')
          if (control.kind !== 'form') {
            await page.click(`[${SEED_REF_ATTR}="${ref}"]`)
          } else if (await page.evaluate(pageControls, { op: 'fill', ref })) {
            await page.click(`[${SEED_SUBMIT_ATTR}="${ref}"]`)
          } else {
            await page.evaluate(submitTaggedForm, ref)
          }
          return observe(null)
        },
        close: () => context.close(),
      }
    },
  }
}
