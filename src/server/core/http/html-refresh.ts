/**
 * The immediate refresh navigation a `2xx` answer orders the browser to make (`layer: core`, HTML Standard "shared
 * declarative refresh steps"): a `Refresh` response header, else the first `<meta http-equiv="refresh">` of the document
 * head. Pure: the raw target text is returned, and whether it is a sign-in page is the reader's judgment.
 */
import { decodeHtmlCharRefs } from './html-char-refs.ts'
import { htmlDomTokens } from './html-dom-codec.ts'

/** One refresh value: `invalid` orders no navigation; a `null` target reloads the page itself. */
type RefreshValue =
  | { readonly kind: 'invalid' }
  | { readonly kind: 'refresh'; readonly immediate: boolean; readonly target: string | null }

/** Elements a browser keeps in `<head>`; any other start tag begins the body. */
// @syntactic-regex: lexer HTML Standard 13.2.6.4.4 — start tags of the "in head" insertion mode.
const HEAD_ELEMENTS: ReadonlySet<string> = new Set([
  ...['html', 'head', 'meta', 'link', 'base', 'title', 'style', 'script', 'noscript', 'template'],
])

const INVALID: RefreshValue = { kind: 'invalid' }
const isRefreshSpace = (c: string | undefined): boolean =>
  c === ' ' || c === '\t' || c === '\n' || c === '\r' || c === '\f'

/** `<delay> (; | , | space) [url =] <target>`; a value naming only `url=<target>` has the delay omitted (0). */
function parseRefresh(value: string): RefreshValue {
  let at = 0
  const skipSpace = () => {
    while (isRefreshSpace(value[at])) at += 1
  }
  const isDigit = (c: string | undefined) => c !== undefined && c >= '0' && c <= '9'
  /** Moves past `url =` when the value names it here. */
  const skipUrlKey = (): boolean => {
    if (value.slice(at, at + 3).toLowerCase() !== 'url') return false
    const from = at
    at += 3
    skipSpace()
    if (value[at] !== '=') {
      at = from
      return false
    }
    at += 1
    skipSpace()
    return true
  }

  skipSpace()
  const delayAt = at
  while (isDigit(value[at])) at += 1
  const immediate = Number(value.slice(delayAt, at)) === 0
  while (isDigit(value[at]) || value[at] === '.') at += 1
  const delayed = at > delayAt
  if (delayed && at < value.length && !';,'.includes(value[at]!) && !isRefreshSpace(value[at]))
    return INVALID
  skipSpace()
  if (value[at] === ';' || value[at] === ',') at += 1
  skipSpace()
  if (!skipUrlKey() && !delayed) return INVALID
  const quote = value[at]
  let target = value.slice(at)
  if (quote === '"' || quote === "'") {
    const end = value.indexOf(quote, at + 1)
    target = value.slice(at + 1, end === -1 ? undefined : end)
  }
  return { kind: 'refresh', immediate, target: target.trim() || null }
}

/** The first valid refresh `<meta>` before any body content: comments, raw text and `<template>` never hold one. */
function headRefresh(html: string): RefreshValue {
  for (const token of htmlDomTokens(html).tokens) {
    if (token.inTemplate || token.kind === 'comment' || token.kind === 'endTag') continue
    if (token.kind === 'text') {
      // `trim` also drops a leading byte-order mark.
      if (token.raw.trim() !== '') return INVALID
      continue
    }
    if (!HEAD_ELEMENTS.has(token.name)) return INVALID
    if (token.name !== 'meta') continue
    const attribute = (name: string): string =>
      decodeHtmlCharRefs(token.attributes.find(a => a.name === name)?.value ?? '', 'attribute')
    if (attribute('http-equiv').toLowerCase() !== 'refresh') continue
    const refresh = parseRefresh(attribute('content'))
    if (refresh.kind === 'refresh') return refresh
  }
  return INVALID
}

/**
 * Extract the target URL of an immediate browser refresh (`delay === 0` or omitted) from a `Refresh` response header or
 * HTML `<meta http-equiv="refresh" content="0;url=...">` tag. Ignores delayed refreshes, reloads of the page itself,
 * comments, and non-head/script text via `htmlDomTokens`. The header decides when both are present, as in a browser. A
 * body declared as another media type is never read as a document.
 */
export function immediateRefreshTargetOf(
  headers: Readonly<Record<string, string | readonly string[] | undefined>>,
  body: string | null | undefined,
): string | null {
  const header = (name: string): string | undefined => {
    const value = Object.entries(headers).find(([k]) => k.toLowerCase() === name)?.[1]
    return typeof value === 'string' ? value : value?.[0]
  }
  let refresh = parseRefresh(header('refresh') ?? '')
  if (refresh.kind === 'invalid' && body) {
    const mediaType = header('content-type')?.split(';')[0]?.trim().toLowerCase()
    const isDocument =
      !mediaType || mediaType === 'text/html' || mediaType === 'application/xhtml+xml'
    if (isDocument) refresh = headRefresh(body)
  }
  return refresh.kind === 'refresh' && refresh.immediate ? refresh.target : null
}
