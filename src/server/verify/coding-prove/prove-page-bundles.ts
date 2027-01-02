/**
 * `kovo.fetchPageBundles(persona, pagePath, opts?)`: framework-agnostic live page / bundle inspection for sandbox
 * scripts (`layer: verify`). Resolves routes, lazy chunks, persisted-query ids or compiled action ids that no
 * Phase-0 surface listed, on demand, with zero framework vocabulary:
 *
 *   1. GET `pagePath` as `persona` through the round's brokered `kovo.http` GET (scope, origin and persona policy
 *      unchanged: this module never touches the wire itself);
 *   2. collect same-origin script assets structurally from the HTML: `<script src>`, `<link rel=modulepreload>`
 *      (and `rel=preload as=script`) `href`s, inline import-map module addresses (parsed as JSON), plus `.js` /
 *      `.mjs` paths among the JS string-literal tokens (`ts.createScanner`) of other inline `<script>` bodies
 *      (bootstrap / streamed-body chunks, JSON-escaped references inside a string literal included);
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
import type ts from 'typescript-v6'
import { compiler } from './ts-compiler.ts'

import {
  type CapturedResponseBody,
  readCompleteBrokerBody,
} from '../../boundary/transport/broker-response-custody.ts'
import type { PageBundleArchive, PageBundleFile } from '../../core/ports/kovo-scan-runtime.ts'
import { decodeHtmlAndNumericEntities } from '../../kernel/support/wire-carrier-primitives.ts'
import { htmlAttributeOf, htmlTokens, type HtmlToken } from '../../core/http/html-wire-codec.ts'
import { safeJsonParse } from '../../core/ports/store-primitives.ts'
import { personaIdOf, ProveSandboxApiMisuseError } from './prove-sandbox-api.ts'
import { isProveResponseView, type ProveResponseView } from './prove-web-response.ts'

/** Every `opts` key `kovo.fetchPageBundles` reads; any other key (a typo like `pattern`) fails closed. */
const PAGE_BUNDLE_OPTION_KEYS: Readonly<Record<'match' | 'maxBundles' | 'contextChars', true>> = {
  match: true,
  maxBundles: true,
  contextChars: true,
}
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

/** One archived body plus the url it was fetched from. */
interface KovoPageBundleFile extends PageBundleFile {
  readonly url: string
}

export type KovoFetchPageBundles = (
  user: string | { readonly id: string },
  pagePath: string,
  opts?: KovoFetchPageBundlesOptions,
) => Promise<KovoFetchPageBundlesResult>

/** The response fields this module reads off a `kovo.http` GET view: a whole body, or the broker-cut prefix. */
interface PageResponseView {
  readonly status: number
  readonly body: CapturedResponseBody
}

/** The scannable text of a captured body (a truncated capture yields its prefix; callers report the cut). */
const bodyTextOf = (body: CapturedResponseBody): string =>
  body.kind === 'complete' ? body.text : body.prefix
const isTruncated = (view: PageResponseView): boolean => view.body.kind === 'truncated'

type GetVerb = (persona: unknown, url: unknown, opts?: unknown) => Promise<unknown>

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

/**
 * Module addresses of an inline import map (HTML Standard "import maps"): every string value of `imports` and of each
 * `scopes` entry, minus package-prefix addresses (trailing `/`: not a fetchable module). Invalid JSON is an import map
 * the browser rejects, so it contributes nothing.
 */
function importMapAddresses(text: string): string[] {
  const parsed = safeJsonParse<unknown>(text, undefined)
  const record = (v: unknown): Record<string, unknown> =>
    v !== null && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {}
  const root = record(parsed)
  const maps = [record(root.imports), ...Object.values(record(root.scopes)).map(record)]
  return maps.flatMap(m =>
    Object.values(m).filter((a): a is string => typeof a === 'string' && !a.endsWith('/')),
  )
}

const isUrlTextChar = (c: string): boolean =>
  c > ' ' && c !== '"' && c !== "'" && c !== '`' && c !== '<' && c !== '>' && c !== '\\'

/** An absolute / protocol-relative / root- / dot-relative URL whose path names a `.js` / `.mjs` module, sans fragment. */
function isScriptAssetRef(value: string): boolean {
  const relative = value.startsWith('/') || value.startsWith('./') || value.startsWith('../')
  if (!relative && !value.startsWith('http://') && !value.startsWith('https://')) return false
  if (![...value].every(isUrlTextChar) || value.includes('#')) return false
  const path = value.split('?', 1)[0] ?? ''
  return path.endsWith('.js') || path.endsWith('.mjs')
}

/** A `/` at this token position starts a regex literal (no expression precedes it). */
function slashStartsRegex(previous: ts.SyntaxKind): boolean {
  const ts = compiler()
  switch (previous) {
    case ts.SyntaxKind.Identifier:
    case ts.SyntaxKind.NumericLiteral:
    case ts.SyntaxKind.BigIntLiteral:
    case ts.SyntaxKind.StringLiteral:
    case ts.SyntaxKind.NoSubstitutionTemplateLiteral:
    case ts.SyntaxKind.TemplateTail:
    case ts.SyntaxKind.RegularExpressionLiteral:
    case ts.SyntaxKind.CloseParenToken:
    case ts.SyntaxKind.CloseBracketToken:
    case ts.SyntaxKind.CloseBraceToken:
    case ts.SyntaxKind.ThisKeyword:
    case ts.SyntaxKind.TrueKeyword:
    case ts.SyntaxKind.FalseKeyword:
    case ts.SyntaxKind.NullKeyword:
    case ts.SyntaxKind.PlusPlusToken:
    case ts.SyntaxKind.MinusMinusToken:
      return false
    default:
      return true
  }
}

/**
 * Script asset references among the JS string-literal tokens of `text` (comments, regex literals and template
 * substitutions skipped). Standalone references must be URLs as written in the source. Decoded string values
 * containing quotes are re-scanned as source for streamed bodies that embed JSON-escaped quotes.
 * Each re-scan reads a strictly shorter decoded value, so the recursion terminates.
 */
function scriptStringAssets(text: string, out: string[]): void {
  const ts = compiler()
  const scanner = ts.createScanner(ts.ScriptTarget.Latest, true, ts.LanguageVariant.Standard, text)
  const braces: ('block' | 'template')[] = []
  let previous: ts.SyntaxKind = ts.SyntaxKind.Unknown
  for (let kind = scanner.scan(); kind !== ts.SyntaxKind.EndOfFileToken; kind = scanner.scan()) {
    if (
      (kind === ts.SyntaxKind.SlashToken || kind === ts.SyntaxKind.SlashEqualsToken) &&
      slashStartsRegex(previous)
    )
      kind = scanner.reScanSlashToken()
    else if (kind === ts.SyntaxKind.OpenBraceToken) braces.push('block')
    else if (kind === ts.SyntaxKind.TemplateHead) braces.push('template')
    else if (kind === ts.SyntaxKind.CloseBraceToken && braces.pop() === 'template') {
      kind = scanner.reScanTemplateToken(false)
      if (kind === ts.SyntaxKind.TemplateMiddle) braces.push('template')
    }
    if (
      !scanner.isUnterminated() &&
      (kind === ts.SyntaxKind.StringLiteral || kind === ts.SyntaxKind.NoSubstitutionTemplateLiteral)
    ) {
      const literal = scanner.getTokenText().slice(1, -1)
      if (isScriptAssetRef(literal)) out.push(literal)
      else {
        const value = scanner.getTokenValue()
        if (value.includes('"') || value.includes("'") || value.includes('`'))
          scriptStringAssets(value, out)
      }
    }
    previous = kind
  }
}

/** An attribute value as a browser reads it (character references decoded); `undefined` when absent. */
const decodedAttr = (token: HtmlToken, name: string): string | undefined => {
  const raw = htmlAttributeOf(token, name)
  return raw === undefined ? undefined : decodeHtmlAndNumericEntities(raw)
}

/**
 * Script asset references of `html` (`<script>` references in document order, then `<link>` preloads; shared WHATWG
 * codec: a reference inside a comment or a `<textarea>` is never a tag), plus the number of inline `<script>` bodies.
 */
function extractPageScriptRefs(html: string): { refs: string[]; inlineScripts: number } {
  const refs: string[] = []
  const preloads: string[] = []
  let inlineScripts = 0
  for (const token of htmlTokens(html)) {
    if (token.kind === 'rawText' && token.name === 'script') {
      const src = decodedAttr(token, 'src')
      if (src) refs.push(src)
      if (src || token.text.trim().length === 0) continue
      inlineScripts += 1
      if (decodedAttr(token, 'type')?.trim().toLowerCase() === 'importmap')
        refs.push(...importMapAddresses(token.text))
      else scriptStringAssets(token.text, refs)
    } else if (token.kind === 'tag' && token.name === 'link') {
      const rel = (decodedAttr(token, 'rel') ?? '').toLowerCase().split(/\s+/)
      const scriptPreload =
        rel.includes('preload') && decodedAttr(token, 'as')?.toLowerCase() === 'script'
      const href = decodedAttr(token, 'href')
      if (href && (rel.includes('modulepreload') || scriptPreload)) preloads.push(href)
    }
  }
  return { refs: [...refs, ...preloads].filter(r => r.length > 0), inlineScripts }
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

/** The page read off the brokered `kovo.http` Web `Response` (its `text()` body and broker `bodyTruncated` mark). */
async function viewOf(res: unknown): Promise<PageResponseView> {
  if (typeof res !== 'object' || res === null || !isProveResponseView(res))
    throw new Error('kovo.fetchPageBundles: the brokered GET returned no brokered Response')
  const view = res as ProveResponseView
  return {
    status: view.status,
    body: readCompleteBrokerBody({ body: await view.text(), bodyTruncated: view.bodyTruncated }),
  }
}

/**
 * Build `kovo.fetchPageBundles` over the round's brokered `kovo.http` GET (the only wire path it ever uses); `archive` is
 * the round's run-shared bundle archive (`null` in proof rounds: nothing persisted).
 */
export function kovoFetchPageBundles(
  get: GetVerb,
  archive: PageBundleArchive | null,
): KovoFetchPageBundles {
  return async (user, pagePath, opts) => {
    const persona = personaIdOf(user)
    if (typeof persona !== 'string' || persona.trim().length === 0) {
      throw new ProveSandboxApiMisuseError(
        'kovo.fetchPageBundles: the 1st argument must be a KovoUser or a persona id',
        KOVO_FETCH_PAGE_BUNDLES_USAGE,
      )
    }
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
    const unknownKeys = opts
      ? Object.keys(opts).filter(k => !Object.hasOwn(PAGE_BUNDLE_OPTION_KEYS, k))
      : []
    if (unknownKeys.length > 0) {
      throw new ProveSandboxApiMisuseError(
        `kovo.fetchPageBundles: unknown opts key(s) ${unknownKeys.join(', ')}; valid keys: ` +
          Object.keys(PAGE_BUNDLE_OPTION_KEYS).join(', '),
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

    const page = await viewOf(await get(persona, pagePath))
    const { refs, inlineScripts } = extractPageScriptRefs(bodyTextOf(page.body))
    const { targets, crossOrigin } = sameOriginTargets(pagePath, refs)
    const chosen = targets.slice(0, maxBundles) // kovo-cap: physical:PAGE_BUNDLE_FETCH_GUARD
    const fetched = await Promise.all(
      chosen.map(async url => ({ url, view: await viewOf(await get(persona, url)) })),
    )

    const matches: KovoPageBundleMatch[] = []
    let omittedMatches = 0
    const scan = (url: string, view: PageResponseView) => {
      if (!matcher) return
      const room = b.snippetsPerCall - matches.length
      // One extra hit tells "more matches exist" apart from "exactly at the budget".
      const text = bodyTextOf(view.body)
      const hits = matcher(text, room + 1)
      for (const [index, len] of hits) {
        if (matches.length >= b.snippetsPerCall) {
          omittedMatches += 1
          continue
        }
        const start = Math.max(0, index - ctxChars)
        const end = Math.min(text.length, index + Math.min(len, b.contextCharsCeiling) + ctxChars)
        const snippet = text.substring(start, end)
        matches.push({ url, index, snippet, bodyTruncated: isTruncated(view) })
      }
    }
    scan(pagePath, page)
    for (const f of fetched) scan(f.url, f.view)

    const bundleFiles: KovoPageBundleFile[] = []
    const persist = (url: string, kind: 'html' | 'js', view: PageResponseView) => {
      const body = bodyTextOf(view.body)
      if (!archive || body.length === 0) return
      const upstreamTruncated = isTruncated(view)
      const saved = archive.save({ kind, body, url, persona, upstreamTruncated })
      bundleFiles.push({ url, ...saved })
    }
    persist(pagePath, 'html', page)
    for (const f of fetched) persist(f.url, 'js', f.view)

    return {
      status: page.status,
      pagePath,
      bodyTruncated: isTruncated(page),
      bundleUrls: targets,
      fetchedBundles: fetched.length,
      omittedBundles: targets.length - chosen.length,
      skippedCrossOrigin: crossOrigin,
      inlineScripts,
      bundles: fetched.map(f => ({
        url: f.url,
        status: f.view.status,
        bytes: Buffer.byteLength(bodyTextOf(f.view.body), 'utf8'),
        bodyTruncated: isTruncated(f.view),
      })),
      matches,
      omittedMatches,
      truncatedBundles: fetched.filter(f => isTruncated(f.view)).map(f => f.url),
      bundleFiles,
    }
  }
}
