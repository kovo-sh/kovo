/**
 * Passive HTML affordance index: the `<form>` submissions and `<a href>` / `<area href>` links of every HTML response the
 * run already received (an explore round's archived bodies, a closed `kovo.browser` visit's captured frames), read with
 * the shared WHATWG tokenizer. It sends nothing and guesses no path.
 *
 *   - Each distinct affordance is ONE line of `/kovo-shared/html-affordances.jsonl`: control and query NAMES only (a
 *     value only as a script entry's `dispatchPairs`), same-origin as its page, static assets left out.
 *   - A form is read as the browser submits it: an empty / missing `action` is the page's own URL, any other resolves
 *     against `<base href>`, each submit control's `formaction` / `formmethod` overrides it, a missing or invalid method
 *     is `GET`, `method="dialog"` sends nothing, and a `POST`'s override carrier names its verb (`effectiveMethodOf`).
 *   - Only state-changing form operations are returned for the route ledger. Links never become owed routes, and
 *     no affordance ever opens a lead; the unsent ones are `unsent_html_affordance` rows (`route-live-frontier.ts`).
 *   - A `GET` a closed browser visit already answered `2xx` / `3xx` is kept apart (`browserFetched`): it is no longer unsent,
 *     while the ledger's sent routes, `unprobedRoutes` and `unexplored_template` never count it as an HTTP probe.
 *   - A clipped body is skipped and counted, never half-read. An explore exchange that followed a redirect records no
 *     final URL, so its page resolves against the URL it requested.
 */
import { readdirSync, readFileSync } from 'node:fs'
import { join, posix } from 'node:path'
import { BROWSER_SCRATCH_SUBDIR } from '../../boundary/browser/har-scratch-sink.ts'
import { hasStaticAssetExtension } from '../../core/discovery/harvest-route-class.ts'
import { hasMediaType } from '../../core/http/header-read.ts'
import {
  decodeHtmlWireCharRefs,
  htmlAttributeOf,
  htmlFormScopes,
  htmlTokens,
  type HtmlFormScope,
  type HtmlToken,
} from '../../core/http/html-wire-codec.ts'
import { isStateChangingMethod } from '../../core/http/method-semantics.ts'
import { dispatchPairsOf, effectiveMethodOf } from '../../core/http/request-dispatch-identity.ts'
import type { ExploreHtmlAffordances } from '../../core/ports/kovo-scan-runtime.ts'
import { appendLineShared, mkdirShared } from '../../core/scratch/shared-plane-files.ts'
import { foldHostMarkers } from '../../core/url/host-marker-path.ts'
import { redact } from '../../redact.ts'
import {
  exploreExchangesHostDir,
  type ProveExploreExchange,
} from '../../verify/coding-prove/prove-explore.ts'
import { operationShapeKeyOf } from './route-ledger-operation.ts'
import { isMissingFile } from './wire-index-tail.ts'

/** `/kovo-shared/<file>`: one JSONL line per distinct form submission or link of the whole run. */
export const HTML_AFFORDANCES_FILE = 'html-affordances.jsonl'

/** One received HTML page: its absolute URL and complete body. */
interface HtmlPage {
  readonly url: string
  readonly persona: string | null
  readonly html: string
}

interface AffordanceTarget {
  /** The effective method a submission runs (`GET` for a link). */
  readonly method: string
  /** The route ledger's own template of the target. */
  readonly pathTemplate: string
  /** One concrete target (origin + path), its query names listed beside it. */
  readonly url: string
  readonly queryNames: readonly string[]
  /** The script-entry actions a `GET` query names (`dispatchPairsOf`): shown, never part of the operation key. */
  readonly dispatchPairs: readonly string[]
  /** The page that first showed it, and who read that page. */
  readonly page: string
  readonly persona: string | null
}

export type HtmlAffordance =
  | (AffordanceTarget & { readonly kind: 'form'; readonly fields: readonly string[] })
  | (AffordanceTarget & { readonly kind: 'link' })

/** The route ledger's `(method, template)` key of one request line (`null`: unparsable). */
type RouteKeyOf = (
  method: string,
  url: string,
) => { readonly method: string; readonly pathTemplate: string } | null

/** One `GET` as a browser fetches it: its operation and the script-entry action its query names. */
export const browserFetchKeyOf = (op: string, dispatchPairs: readonly string[]): string =>
  JSON.stringify([operationShapeKeyOf(op), ...dispatchPairs])

/** One explore round's received HTML: its archived exchanges plus every closed browser visit of its scratch. */
export interface HtmlAffordanceFold {
  readonly exchanges: readonly ProveExploreExchange[]
  /** Host scratch root holding `exchanges/` and `browser/`. */
  readonly scratchDir: string
  /** The run-shared plane: its host directory and where commands read it. */
  readonly shared: { readonly dir: string; readonly containerDir: string }
}

const attr = (token: HtmlToken, name: string): string | undefined => {
  const raw = htmlAttributeOf(token, name)
  return raw === undefined ? undefined : decodeHtmlWireCharRefs(raw)
}

const typeOf = (token: HtmlToken): string => (attr(token, 'type') ?? '').trim().toLowerCase()

/** A submit button per the HTML Standard: `<input type=submit|image>`, or a `<button>` that is not `reset` / `button`. */
function isSubmitter(token: HtmlToken): boolean {
  const type = typeOf(token)
  if (token.name === 'input') return type === 'submit' || type === 'image'
  return token.name === 'button' && type !== 'reset' && type !== 'button'
}

const isControl = ({ name }: HtmlToken): boolean =>
  name === 'input' || name === 'select' || name === 'textarea' || name === 'button'

/** The controls a form owns: its contents (unless a `form` attribute names another form) and any control naming it. */
function controlsOf({ form, contents }: HtmlFormScope, tokens: readonly HtmlToken[]): HtmlToken[] {
  const id = attr(form, 'id')
  const named = (t: HtmlToken): boolean => id !== undefined && id !== '' && attr(t, 'form') === id
  return [
    ...contents.filter(t => isControl(t) && attr(t, 'form') === undefined),
    ...tokens.filter(t => !t.inTemplate && isControl(t) && named(t)),
  ]
}

/** `GET` / `POST` / `dialog` of a `method` / `formmethod` value: anything else is the invalid-value default `GET`. */
function formMethodOf(raw: string): 'GET' | 'POST' | 'dialog' {
  const method = raw.toLowerCase()
  return method === 'post' ? 'POST' : method === 'dialog' ? 'dialog' : 'GET'
}

/** The name / value pairs that decide a submission's verb: its hidden inputs and the pressed submit control. */
function carrierBodyOf(controls: readonly HtmlToken[], submitter: HtmlToken | null): string {
  const sent = controls.filter(
    t => t === submitter || (t.name === 'input' && typeOf(t) === 'hidden'),
  )
  return new URLSearchParams(
    sent.map(t => [attr(t, 'name') ?? '', attr(t, 'value') ?? '']),
  ).toString()
}

/** Every distinct same-origin affordance of one page, forms first, document order. */
export function htmlAffordancesOf(page: HtmlPage, routeKeyOf: RouteKeyOf): HtmlAffordance[] {
  const self = new URL(page.url)
  const tokens = htmlTokens(page.html)
  const baseTag = tokens.find(
    t => t.name === 'base' && !t.inTemplate && attr(t, 'href') !== undefined,
  )
  const base = (baseTag && URL.parse(attr(baseTag, 'href')!, self)) ?? self
  const shownPage = redact(foldHostMarkers(`${self.origin}${self.pathname}`))

  const targetOf = (to: URL | null, method: string): AffordanceTarget | null => {
    if (to === null || to.origin !== self.origin) return null
    const key = routeKeyOf(method, to.href)
    if (key === null) return null
    return {
      ...key,
      url: redact(foldHostMarkers(`${to.origin}${to.pathname}`)),
      queryNames: [...new Set(to.searchParams.keys())],
      dispatchPairs: method === 'GET' ? dispatchPairsOf(to) : [],
      page: shownPage,
      persona: page.persona,
    }
  }

  const out = new Map<string, HtmlAffordance>()
  const add = (a: HtmlAffordance): void => {
    if (!out.has(affordanceKeyOf(a))) out.set(affordanceKeyOf(a), a)
  }
  for (const scope of htmlFormScopes(page.html)) {
    const controls = controlsOf(scope, tokens)
    const fields = [...new Set(controls.flatMap(t => attr(t, 'name') || []))]
    const submitters = controls.filter(isSubmitter)
    for (const by of submitters.length > 0 ? submitters : [null]) {
      const override = (name: string): string | undefined =>
        by === null ? undefined : attr(by, `form${name}`)
      const wire = formMethodOf(override('method') ?? attr(scope.form, 'method') ?? '')
      if (wire === 'dialog') continue
      const action = (override('action') ?? attr(scope.form, 'action') ?? '').trim()
      const to = action === '' ? self : URL.parse(action, base)
      if (to === null) continue
      const method = effectiveMethodOf({
        method: wire,
        url: to.href,
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: carrierBodyOf(controls, by),
      })
      const target = targetOf(to, method)
      if (target !== null) add({ kind: 'form', ...target, fields })
    }
  }
  const withoutHash = (u: URL): string => u.href.split('#', 1)[0]!
  for (const token of tokens) {
    if (token.inTemplate || (token.name !== 'a' && token.name !== 'area')) continue
    const href = attr(token, 'href')
    const to = href === undefined ? null : URL.parse(href, base)
    if (to === null || withoutHash(to) === withoutHash(self)) continue
    if (hasStaticAssetExtension(to.pathname)) continue
    const target = targetOf(to, 'GET')
    if (target !== null) add({ kind: 'link', ...target })
  }
  return [...out.values()]
}

/** What makes two affordances one: kind, route shape, script-entry action and the names they send (never the page or a concrete id). */
const affordanceKeyOf = (a: HtmlAffordance): string =>
  JSON.stringify([
    a.kind,
    a.method,
    a.pathTemplate,
    a.dispatchPairs,
    [...a.queryNames].sort(),
    a.kind === 'form' ? [...a.fields].sort() : [],
  ])

const isHtml = (contentType: string): boolean => {
  const headers = { 'content-type': contentType }
  return hasMediaType(headers, 'text/html') || hasMediaType(headers, 'application/xhtml+xml')
}

/** The run-scoped affordance index (owned and disposed by the run's route ledger). */
export class HtmlAffordanceIndex {
  /** Affordances already written this run, by `affordanceKeyOf`, first-shown order. */
  private readonly written = new Map<string, HtmlAffordance>()
  /** Closed browser visits (host sidecar paths) already read. */
  private readonly visits = new Set<string>()
  /** Every `GET` a closed visit answered `2xx` / `3xx` (`browserFetchKeyOf`). */
  private readonly fetched = new Set<string>()
  private readonly target: string
  private readonly counter: (name: string, delta?: number) => void
  private readonly routeKeyOf: RouteKeyOf

  constructor(o: {
    readonly target: string
    readonly counter: (name: string, delta?: number) => void
    readonly routeKeyOf: RouteKeyOf
  }) {
    this.target = o.target
    this.counter = o.counter
    this.routeKeyOf = o.routeKeyOf
  }

  /** Every distinct affordance the run was shown, first-shown order. */
  shown(): Iterable<HtmlAffordance> {
    return this.written.values()
  }

  /** The `GET`s the run's browser already fetched (`browserFetchKeyOf`), whoever visited them. */
  browserFetched(): ReadonlySet<string> {
    return this.fetched
  }

  /** Index one round's pages: the state-changing form operations they show, and the round's counts (`null`: no HTML fact). */
  fold(f: HtmlAffordanceFold): {
    readonly writeOps: readonly string[]
    readonly shown: ExploreHtmlAffordances | null
  } {
    const visits = this.closedVisitsOf(join(f.scratchDir, BROWSER_SCRATCH_SUBDIR))
    const read = [
      ...this.exchangePagesOf(f),
      ...visits.flatMap(sidecar => this.visitPagesOf(sidecar)),
    ]
    const pages = read.flatMap(p => (p === 'clipped' ? [] : [p]))
    const clippedPages = read.length - pages.length
    if (clippedPages > 0) this.counter('html_affordance.body_clipped', clippedPages)
    const round = new Map<string, HtmlAffordance>()
    for (const page of pages)
      for (const a of htmlAffordancesOf(page, this.routeKeyOf))
        if (!round.has(affordanceKeyOf(a))) round.set(affordanceKeyOf(a), a)
    const fresh = [...round].filter(([key]) => !this.written.has(key))
    if (fresh.length > 0) {
      mkdirShared(f.shared.dir)
      const lines = fresh.map(([, a]) => JSON.stringify(a)).join('\n')
      appendLineShared(join(f.shared.dir, HTML_AFFORDANCES_FILE), lines)
      this.counter('html_affordance.indexed', fresh.length)
    }
    // Marked only once written: a failed append leaves the round's pages open to the next one.
    for (const [key, a] of fresh) this.written.set(key, a)
    for (const sidecar of visits) this.visits.add(sidecar)
    const all = [...round.values()]
    const forms = all.filter(a => a.kind === 'form')
    const writeOps = forms
      .filter(a => isStateChangingMethod(a.method))
      .map(a => `${a.method} ${a.pathTemplate}`)
    const path = posix.join(f.shared.containerDir, HTML_AFFORDANCES_FILE)
    const links = all.length - forms.length
    const shown =
      all.length + clippedPages === 0 ? null : { forms: forms.length, links, clippedPages, path }
    return { writeOps, shown }
  }

  private exchangePagesOf(f: HtmlAffordanceFold): (HtmlPage | 'clipped')[] {
    return f.exchanges.flatMap((ex): (HtmlPage | 'clipped')[] => {
      // An unarchived exchange has no body to read (the served-spec fold counts it).
      if (ex.archive === undefined || !isHtml(ex.archive.contentType)) return []
      if (ex.archive.bodyTruncated) return ['clipped']
      const url = URL.parse(ex.path, this.target)
      if (url === null) return []
      const file = join(exploreExchangesHostDir(f.scratchDir), posix.basename(ex.archive.artifact))
      try {
        return [{ url: url.href, persona: ex.persona, html: readFileSync(file, 'utf8') }]
      } catch {
        this.counter('html_affordance.body_read_error')
        return []
      }
    })
  }

  /** The `<visitId>.meta.json` sidecars not read yet: a visit writes its own only once its capture is complete. */
  private closedVisitsOf(dir: string): string[] {
    try {
      return readdirSync(dir)
        .filter(name => name.endsWith('.meta.json'))
        .map(name => join(dir, name))
        .filter(path => !this.visits.has(path))
        .sort()
    } catch (err) {
      if (!isMissingFile(err)) this.counter('html_affordance.visits_read_error')
      return []
    }
  }

  /** Record a frame's answered `GET` (any media type, a clipped body included: the request was still sent). */
  private noteFetched(r: Readonly<Record<string, unknown>>): void {
    if (r.method !== 'GET' || typeof r.url !== 'string' || typeof r.status !== 'number') return
    if (r.status < 200 || r.status >= 400) return
    const key = this.routeKeyOf(r.method, r.url)
    if (key === null) return
    const pairs = dispatchPairsOf(new URL(r.url, this.target))
    this.fetched.add(browserFetchKeyOf(`${key.method} ${key.pathTemplate}`, pairs))
  }

  /** Every HTML frame (`HarScratchRecord`) of one closed visit's JSONL; each frame's `GET` is noted as fetched. */
  private visitPagesOf(sidecar: string): (HtmlPage | 'clipped')[] {
    try {
      const jsonl = readFileSync(`${sidecar.slice(0, -'.meta.json'.length)}.jsonl`, 'utf8')
      return jsonl.split('\n').flatMap((line): (HtmlPage | 'clipped')[] => {
        if (line === '') return []
        const r = JSON.parse(line) as Readonly<Record<string, unknown>>
        this.noteFetched(r)
        if (typeof r.mediaType !== 'string' || !isHtml(r.mediaType)) return []
        if (r.responseBodyTruncated === true) return ['clipped']
        if (typeof r.url !== 'string' || typeof r.responseBody !== 'string') return []
        if (!URL.canParse(r.url)) return []
        const persona = typeof r.persona === 'string' ? r.persona : null
        return [{ url: r.url, persona, html: r.responseBody }]
      })
    } catch {
      this.counter('html_affordance.visit_read_error')
      return []
    }
  }
}
