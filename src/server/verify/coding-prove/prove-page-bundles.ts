/**
 * `kovo.fetchPageBundles(persona, pagePath, opts?)`: framework-agnostic live page / bundle inspection for sandbox
 * scripts (`layer: verify`). Resolves routes, lazy chunks, persisted-query ids or compiled action ids that no
 * Phase-0 surface listed, on demand, with zero framework vocabulary:
 *
 *   1. GET `pagePath` as `persona` through the round's brokered `kovo.get` (scope, origin and persona policy
 *      unchanged: this module never touches the wire itself);
 *   2. collect same-origin script assets structurally from the HTML: `<script src>`, `<link rel=modulepreload>`
 *      (and `rel=preload as=script`) `href`s, plus quoted `.js` / `.mjs` paths inside inline `<script>` bodies
 *      (bootstrap / streamed-payload chunks, JSON-escaped quotes included);
 *   3. GET each same-origin asset (bounded, every omission counted in the result) as the same persona;
 *   4. optionally search the page body (inline scripts included) and every fetched asset for `opts.match`,
 *      returning compact `{ url, index, snippet, bodyTruncated }` snippets, never whole bundles;
 *   5. with a bound run-shared archive (explore rounds), persist the exact-scrubbed page HTML and every fetched asset
 *      body to `/kovo-shared/bundles/<sha12>.{html,js}` and return them as `bundleFiles`, so any worker can `rg`
 *      every live client bundle the run fetched in the container.
 *
 * Same-origin is strict: an asset resolves against the page URL and is fetched only when its origin equals the
 * page's. A relative `pagePath` (the target origin) therefore only follows relative / root-relative references;
 * absolute and protocol-relative references are counted in `skippedCrossOrigin` and never requested.
 * A script RegExp is cloned into a scratch realm and run under a CPU timeout, never recompiled into the host realm.
 */
import { createContext, Script } from 'node:vm'
import { isRegExp } from 'node:util/types'

import { ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'

/** Every `opts` key `kovo.fetchPageBundles` reads; any other key (a typo like `pattern`) fails closed. */
const PAGE_BUNDLE_OPTION_KEYS: ReadonlySet<string> = new Set([
  'match',
  'maxBundles',
  'contextChars',
])
const KOVO_FETCH_PAGE_BUNDLES_USAGE =
  'await kovo.fetchPageBundles(persona, pagePath, { match?: string | RegExp, maxBundles?, contextChars? })'

// kovo-cap: physical:PAGE_BUNDLE_FETCH_GUARD — broker GETs, snippet bytes and regex CPU of ONE fetchPageBundles
// call; every omitted asset / match is counted in the result (`omittedBundles`, `omittedMatches`), never silent.
const PAGE_BUNDLE_BUDGETS = Object.freeze({
  defaultBundles: 20,
  bundleCeiling: 64,
  defaultContextChars: 80,
  contextCharsCeiling: 1024,
  snippetsPerCall: 50,
  regexScanMs: 250,
} as const)

/** Typed script-facing signature of `kovo.fetchPageBundles` (documented in the sandbox API). */
interface KovoFetchPageBundlesOptions {
  /** Literal needle or RegExp searched in the page body and every fetched asset. */
  readonly match?: string | RegExp
  /** Same-origin assets to fetch (default 20, ceiling 64); the rest are counted in `omittedBundles`. */
  readonly maxBundles?: number
  /** Characters kept on each side of a match (default 80, ceiling 1024). */
  readonly contextChars?: number
}

interface KovoPageBundleMatch {
  readonly url: string
  readonly index: number
  readonly snippet: string
  readonly bodyTruncated: boolean
}

interface KovoFetchPageBundlesResult {
  readonly status: number
  readonly pagePath: string
  readonly bodyTruncated: boolean
  /** Every unique same-origin script asset the page references, in document order. */
  readonly bundleUrls: readonly string[]
  readonly fetchedBundles: number
  readonly omittedBundles: number
  readonly skippedCrossOrigin: number
  readonly inlineScripts: number
  readonly bundles: readonly {
    readonly url: string
    readonly status: number
    readonly bytes: number
    readonly bodyTruncated: boolean
  }[]
  readonly matches: readonly KovoPageBundleMatch[]
  readonly omittedMatches: number
  /** Fetched assets whose body hit the broker's response-size cap (a match past the cap cannot be seen). */
  readonly truncatedBundles: readonly string[]
  /** Page HTML + asset bodies archived in the run-shared plane (`[]` when no archive is bound, e.g. `--prove`). */
  readonly bundleFiles: readonly KovoPageBundleFile[]
}

/** One archived body: its container-visible path, on-disk bytes, and whether it is clipped (transport or archive). */
interface KovoPageBundleFile {
  readonly url: string
  readonly path: string
  readonly bytes: number
  readonly bodyTruncated: boolean
}

/** One body to archive: what it is, where it came from (url + persona NAME) and whether the response was clipped. */
export interface PageBundleSaveInput {
  readonly kind: 'html' | 'js'
  readonly body: string
  readonly url: string
  readonly persona: string
  /** The fetched response body was already clipped upstream (before the archive's own ceiling). */
  readonly upstreamTruncated: boolean
}

/**
 * Run-shared bundle archive (`openPageBundleArchive`): persists one exact-scrubbed body, content-addressed, and appends
 * its `{url, persona, path, bytes, bodyTruncated}` line to `bundles/index.jsonl`.
 */
export interface PageBundleArchive {
  save(input: PageBundleSaveInput): Omit<KovoPageBundleFile, 'url'>
}

export type KovoFetchPageBundles = (
  persona: string,
  pagePath: string,
  opts?: KovoFetchPageBundlesOptions,
) => Promise<KovoFetchPageBundlesResult>

/** The response fields this module reads off a `kovo.get` view. */
interface PageResponseView {
  readonly status: number
  readonly body: string
  readonly bodyTruncated?: boolean
}

type GetVerb = (persona: unknown, url: unknown, opts?: unknown) => Promise<unknown>

const SCRIPT_ELEMENT_RE = /<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi
const LINK_TAG_RE = /<link\b([^>]*)>/gi
const ATTR_RE = /([^\s"'<>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g
/** A quoted (optionally JSON-escaped) absolute / root- / dot-relative `.js` / `.mjs` reference. */
const QUOTED_ASSET_RE =
  /\\?["'`]((?:https?:)?\/[^"'`\s<>\\]*?\.m?js(?:\?[^"'`\s<>\\]*)?|\.{1,2}\/[^"'`\s<>\\]*?\.m?js(?:\?[^"'`\s<>\\]*)?)\\?["'`]/g
const SENTINEL_BASE = 'http://page.kovo.invalid'

const REGEX_SCAN = new Script(
  `(() => {
    const re = new RegExp(source, flags.includes('g') ? flags : flags + 'g')
    const hits = []
    let m
    while (hits.length < limit && (m = re.exec(text)) !== null) {
      hits.push(m.index, m[0].length)
      if (m[0].length === 0) re.lastIndex += 1
    }
    return hits.join(',')
  })()`,
  { filename: 'kovo-page-bundles-match.js' },
)
const regexSourceOf = Object.getOwnPropertyDescriptor(RegExp.prototype, 'source')!.get!
const regexFlagsOf = Object.getOwnPropertyDescriptor(RegExp.prototype, 'flags')!.get!

function attrsOf(raw: string): Map<string, string> {
  const out = new Map<string, string>()
  for (const a of raw.matchAll(ATTR_RE)) {
    const name = (a[1] ?? '').toLowerCase()
    if (name && !out.has(name)) out.set(name, (a[2] ?? a[3] ?? a[4] ?? '').replaceAll('&amp;', '&'))
  }
  return out
}

/** Script asset references of `html` in document order, plus the number of inline `<script>` bodies. */
function extractPageScriptRefs(html: string): { refs: string[]; inlineScripts: number } {
  const refs: string[] = []
  let inlineScripts = 0
  for (const m of html.matchAll(SCRIPT_ELEMENT_RE)) {
    const src = attrsOf(m[1] ?? '').get('src')
    if (src) refs.push(src)
    const inline = m[2] ?? ''
    if (src || inline.trim().length === 0) continue
    inlineScripts += 1
    for (const q of inline.matchAll(QUOTED_ASSET_RE)) refs.push(q[1] ?? '')
  }
  for (const m of html.matchAll(LINK_TAG_RE)) {
    const attrs = attrsOf(m[1] ?? '')
    const rel = (attrs.get('rel') ?? '').toLowerCase().split(/\s+/)
    const scriptPreload = rel.includes('preload') && attrs.get('as')?.toLowerCase() === 'script'
    const href = attrs.get('href')
    if (href && (rel.includes('modulepreload') || scriptPreload)) refs.push(href)
  }
  return { refs: refs.filter(r => r.length > 0), inlineScripts }
}

/** Same-origin request targets for `refs` (relative page: path + query; absolute page: full href). */
function sameOriginTargets(
  pagePath: string,
  refs: readonly string[],
): { targets: string[]; crossOrigin: number } {
  const page = new URL(pagePath, SENTINEL_BASE)
  const relativePage = page.origin === new URL(SENTINEL_BASE).origin
  const targets = new Set<string>()
  let crossOrigin = 0
  for (const ref of refs) {
    let url: URL
    try {
      url = new URL(ref, page)
    } catch {
      crossOrigin += 1
      continue
    }
    if (url.origin !== page.origin || (url.protocol !== 'http:' && url.protocol !== 'https:')) {
      crossOrigin += 1
      continue
    }
    targets.add(relativePage ? `${url.pathname}${url.search}` : url.href)
  }
  return { targets: [...targets], crossOrigin }
}

function boundedInt(v: unknown, fallback: number, ceiling: number, name: string): number {
  if (v === undefined) return fallback
  if (typeof v !== 'number' || !Number.isInteger(v) || v < 0) {
    throw new ProveSandboxApiMisuseError(
      `kovo.fetchPageBundles: opts.${name} must be a non-negative integer`,
      KOVO_FETCH_PAGE_BUNDLES_USAGE,
    )
  }
  return Math.min(v, ceiling)
}

type Matcher = (text: string, limit: number) => Array<readonly [number, number]>

function matcherOf(match: unknown): Matcher | null {
  if (match === undefined) return null
  if (typeof match === 'string' && match.length > 0) {
    return (text, limit) => {
      const hits: Array<readonly [number, number]> = []
      for (let i = text.indexOf(match); i !== -1 && hits.length < limit;) {
        hits.push([i, match.length])
        i = text.indexOf(match, i + match.length)
      }
      return hits
    }
  }
  if (!isRegExp(match)) {
    throw new ProveSandboxApiMisuseError(
      'kovo.fetchPageBundles: opts.match must be a non-empty string or a RegExp',
      KOVO_FETCH_PAGE_BUNDLES_USAGE,
    )
  }
  // Host-realm getters read the cross-realm RegExp's internal slots: no script-patched accessor runs here.
  const source = String(regexSourceOf.call(match))
  const flags = String(regexFlagsOf.call(match))
  return (text, limit) => {
    let packed: string
    try {
      const ctx = createContext({ source, flags, text, limit })
      packed = String(REGEX_SCAN.runInContext(ctx, { timeout: PAGE_BUNDLE_BUDGETS.regexScanMs }))
    } catch (err) {
      throw new ProveSandboxApiMisuseError(
        `kovo.fetchPageBundles: opts.match RegExp failed or exceeded its ${PAGE_BUNDLE_BUDGETS.regexScanMs}ms scan budget (${err instanceof Error ? err.message : String(err)})`,
        KOVO_FETCH_PAGE_BUNDLES_USAGE,
        'match_regex_failed',
      )
    }
    const nums = packed.length > 0 ? packed.split(',').map(Number) : []
    const hits: Array<readonly [number, number]> = []
    for (let i = 0; i + 1 < nums.length; i += 2) hits.push([nums[i]!, nums[i + 1]!])
    return hits
  }
}

function viewOf(res: unknown): PageResponseView {
  const rec = (res ?? {}) as Partial<PageResponseView>
  return {
    status: typeof rec.status === 'number' ? rec.status : 0,
    body: typeof rec.body === 'string' ? rec.body : '',
    bodyTruncated: rec.bodyTruncated === true,
  }
}

/**
 * Build `kovo.fetchPageBundles` over the round's brokered `kovo.get` (the only wire path it ever uses); `archive` is
 * the round's run-shared bundle archive (`null` in proof rounds: nothing persisted).
 */
export function kovoFetchPageBundles(
  get: GetVerb,
  archive: PageBundleArchive | null,
): KovoFetchPageBundles {
  return async (persona, pagePath, opts) => {
    if (typeof pagePath !== 'string' || pagePath.trim().length === 0) {
      throw new ProveSandboxApiMisuseError(
        'kovo.fetchPageBundles: pagePath must be a non-empty path or same-scope URL',
        KOVO_FETCH_PAGE_BUNDLES_USAGE,
      )
    }
    if (opts !== undefined && (opts === null || typeof opts !== 'object')) {
      throw new ProveSandboxApiMisuseError(
        'kovo.fetchPageBundles: opts must be an object',
        KOVO_FETCH_PAGE_BUNDLES_USAGE,
      )
    }
    const unknownKeys = opts ? Object.keys(opts).filter(k => !PAGE_BUNDLE_OPTION_KEYS.has(k)) : []
    if (unknownKeys.length > 0) {
      throw new ProveSandboxApiMisuseError(
        `kovo.fetchPageBundles: unknown opts key(s) ${unknownKeys.join(', ')}; valid keys: ` +
          [...PAGE_BUNDLE_OPTION_KEYS].join(', '),
        KOVO_FETCH_PAGE_BUNDLES_USAGE,
      )
    }
    const b = PAGE_BUNDLE_BUDGETS
    const maxBundles = boundedInt(opts?.maxBundles, b.defaultBundles, b.bundleCeiling, 'maxBundles')
    const ctxChars = boundedInt(
      opts?.contextChars,
      b.defaultContextChars,
      b.contextCharsCeiling,
      'contextChars',
    )
    const matcher = matcherOf(opts?.match)

    const page = viewOf(await get(persona, pagePath))
    const { refs, inlineScripts } = extractPageScriptRefs(page.body)
    const { targets, crossOrigin } = sameOriginTargets(pagePath, refs)
    const chosen = targets.slice(0, maxBundles) // kovo-cap: physical:PAGE_BUNDLE_FETCH_GUARD
    const fetched = await Promise.all(
      chosen.map(async url => ({ url, view: viewOf(await get(persona, url)) })),
    )

    const matches: KovoPageBundleMatch[] = []
    let omittedMatches = 0
    const scan = (url: string, view: PageResponseView) => {
      if (!matcher) return
      const room = b.snippetsPerCall - matches.length
      // One extra hit tells "more matches exist" apart from "exactly at the budget".
      const hits = matcher(view.body, room + 1)
      for (const [index, len] of hits) {
        if (matches.length >= b.snippetsPerCall) {
          omittedMatches += 1
          continue
        }
        const start = Math.max(0, index - ctxChars)
        const end = Math.min(
          view.body.length,
          index + Math.min(len, b.contextCharsCeiling) + ctxChars,
        )
        const snippet = view.body.substring(start, end)
        matches.push({ url, index, snippet, bodyTruncated: view.bodyTruncated === true })
      }
    }
    scan(pagePath, page)
    for (const f of fetched) scan(f.url, f.view)

    const bundleFiles: KovoPageBundleFile[] = []
    const persist = (url: string, kind: 'html' | 'js', view: PageResponseView) => {
      if (!archive || view.body.length === 0) return
      const upstreamTruncated = view.bodyTruncated === true
      const saved = archive.save({ kind, body: view.body, url, persona, upstreamTruncated })
      bundleFiles.push({ url, ...saved })
    }
    persist(pagePath, 'html', page)
    for (const f of fetched) persist(f.url, 'js', f.view)

    return {
      status: page.status,
      pagePath,
      bodyTruncated: page.bodyTruncated === true,
      bundleUrls: targets,
      fetchedBundles: fetched.length,
      omittedBundles: targets.length - chosen.length,
      skippedCrossOrigin: crossOrigin,
      inlineScripts,
      bundles: fetched.map(f => ({
        url: f.url,
        status: f.view.status,
        bytes: Buffer.byteLength(f.view.body, 'utf8'),
        bodyTruncated: f.view.bodyTruncated === true,
      })),
      matches,
      omittedMatches,
      truncatedBundles: fetched.filter(f => f.view.bodyTruncated).map(f => f.url),
      bundleFiles,
    }
  }
}
