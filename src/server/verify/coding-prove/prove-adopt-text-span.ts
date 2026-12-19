/**
 * `adoptRecordedValue` reads over server-rendered (HTML / text) responses (`layer: verify`, selection only): the literal
 * `{ from: 'text', before, until, near? }` span, the masked response preview a content miss shows, and the
 * JSON-pointer miss facts (keys at the deepest resolved prefix, adoptable scalar pointers — paths only, never values).
 *
 * Every match is a literal (whitespace / quote-style tolerant) substring search — no parser, selector or regex built
 * from script input; `near` scopes to its enclosing element via one markup-agnostic tag scan (no tag-name table). A
 * host-minted plaintext never reaches the script: previews show minted values as their handles.
 */
import { ADOPT_RESPONSE_SNIPPET_MAX_CHARS } from '../../core/budgets/run-safety-budgets-nonauthz.ts'
import { VERIFY_PAYLOAD_MAX_LEAF_DEPTH } from '../../run-safety-budgets.ts'

/** Characters a single adopted HTML text / attribute value never spans (a wider span crossed markup or lines). */
const TEXT_SPAN_BREAKS = ['<', '>', '\n', '\r'] as const
const isSpanSpace = (c: string | undefined): boolean =>
  c === ' ' || c === '\t' || c === '\n' || c === '\r' || c === '\f'
const isSpanQuote = (c: string | undefined): boolean => c === '"' || c === "'"

/**
 * End offset of `needle` matched at `body[at]` under markup tolerance, else -1: a whitespace run in `needle` matches
 * any (possibly empty) whitespace run of `body` (re-indented / re-wrapped markup), and `"` / `'` match either quote
 * (attribute quoting style). Every other character matches literally — no parser, selector or regex built from input.
 */
function tolerantMatchEnd(body: string, needle: string, at: number): number {
  let b = at
  for (let n = 0; n < needle.length;) {
    if (isSpanSpace(needle[n])) {
      while (n < needle.length && isSpanSpace(needle[n])) n += 1
      while (b < body.length && isSpanSpace(body[b])) b += 1
      continue
    }
    const want = needle[n]
    const got = body[b]
    if (got === undefined || (want !== got && !(isSpanQuote(want) && isSpanQuote(got)))) return -1
    b += 1
    n += 1
  }
  return b
}

/** `[start, end)` of one located literal in the body. */
interface SpanRange {
  readonly start: number
  readonly end: number
}

/** Every place `needle` occurs at or after `from`, and whether locating it took markup tolerance. */
interface SpanHits {
  readonly hits: readonly SpanRange[]
  readonly tolerant: boolean
}

/**
 * Every occurrence of `needle` in `body` at or after `from`: the exact literal's occurrences when it occurs at all
 * (so the tolerant pass never widens an exact match into ambiguity), else the markup-tolerant matches
 * ({@link tolerantMatchEnd}).
 */
function spanHits(body: string, needle: string, from: number): SpanHits {
  const exact: SpanRange[] = []
  for (let at = body.indexOf(needle, from); at >= 0; at = body.indexOf(needle, at + 1))
    exact.push({ start: at, end: at + needle.length })
  if (exact.length > 0) return { hits: exact, tolerant: false }
  // A leading whitespace run matches the empty run, so it is dropped: one span never matches at several offsets.
  let lead = 0
  while (isSpanSpace(needle[lead])) lead += 1
  const core = needle.slice(lead)
  const tolerant: SpanRange[] = []
  for (let i = from; i < body.length; i += 1) {
    const end = tolerantMatchEnd(body, core, i)
    if (end >= 0) tolerant.push({ start: i, end })
  }
  return { hits: tolerant, tolerant: true }
}

/** A text-span read: the literal `before` (the pointer argument), the end delimiter, and the optional row anchor. */
export interface TextSpanRequest {
  readonly before: string
  readonly until: string
  /** The anchor text (a minted handle already resolved to its plaintext by the host), or `null` for none. */
  readonly near: string | null
}

/** One `before` occurrence with the first `until` after it: the value is `[valueStart, valueEnd)`. */
interface SpanCandidate {
  readonly start: number
  readonly valueStart: number
  readonly valueEnd: number
  readonly end: number
  readonly tailTolerant: boolean
}

const candidateOf = (body: string, head: SpanRange, until: string): SpanCandidate | null => {
  const tails = spanHits(body, until, head.end)
  const tail = tails.hits[0]
  return tail === undefined
    ? null
    : {
        start: head.start,
        valueStart: head.end,
        valueEnd: tail.start,
        end: tail.end,
        tailTolerant: tails.tolerant,
      }
}

/** Character gap between a candidate's whole `before..until` span and the anchor (0 when they touch / overlap). */
const gapTo = (c: SpanCandidate, anchor: SpanRange): number =>
  Math.max(0, anchor.start - c.end, c.start - anchor.end)

/** A candidate span's trimmed value (what the read adopts; equal values name the same thing). */
const valueOf = (body: string, c: SpanCandidate): string =>
  body.slice(c.valueStart, c.valueEnd).trim()

const isTagNameStart = (c: string | undefined): boolean =>
  c !== undefined && ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'))
const isTagNameChar = (c: string | undefined): boolean =>
  isTagNameStart(c) || (c !== undefined && ((c >= '0' && c <= '9') || c === '-' || c === ':'))

/** Offset of the `>` closing the tag whose name ends at `from` (quoted attribute values may hold `>`), else -1. */
function tagEnd(body: string, from: number): number {
  let quote: string | null = null
  for (let i = from; i < body.length; i += 1) {
    const c = body[i]
    if (quote !== null) quote = c === quote ? null : quote
    else if (isSpanQuote(c)) quote = c!
    else if (c === '>') return i
  }
  return -1
}

/**
 * `[start, end)` (open tag through close tag) of every explicitly closed markup element, from one linear tag scan.
 * Markup-agnostic (no tag-name table): a close tag pops the stack down to its nearest same-name opener, so elements
 * never closed (void / self-closing / stray `<` in script text) are dropped instead of recorded with a guessed extent.
 */
function closedElements(body: string): readonly SpanRange[] {
  const open: { readonly name: string; readonly start: number }[] = []
  const out: SpanRange[] = []
  for (let lt = body.indexOf('<'); lt >= 0; lt = body.indexOf('<', lt + 1)) {
    if (body.startsWith('<!--', lt)) {
      const close = body.indexOf('-->', lt + 4)
      if (close < 0) break
      lt = close + 2
      continue
    }
    const closing = body[lt + 1] === '/'
    const nameStart = lt + (closing ? 2 : 1)
    if (!isTagNameStart(body[nameStart])) continue
    let nameEnd = nameStart + 1
    while (isTagNameChar(body[nameEnd])) nameEnd += 1
    const gt = tagEnd(body, nameEnd)
    if (gt < 0) break
    const name = body.slice(nameStart, nameEnd).toLowerCase()
    if (closing) {
      const at = open.findLastIndex(o => o.name === name)
      if (at >= 0) {
        out.push({ start: open[at]!.start, end: gt + 1 })
        open.length = at
      }
    } else if (body[gt - 1] !== '/') open.push({ name, start: lt })
    lt = gt
  }
  return out
}

const within = (inner: SpanRange, outer: SpanRange): boolean =>
  inner.start >= outer.start && inner.end <= outer.end

/**
 * The spans a `near` region ranks: those inside the smallest closed element enclosing both the region and at least
 * one span (a repeated listing's own row / item / card, whatever its markup), else every span (plain text).
 */
function scopedSpans(
  elements: readonly SpanRange[],
  spans: readonly SpanCandidate[],
  region: SpanRange,
): readonly SpanCandidate[] {
  const scope = scopeOf(elements, spans, region)
  return scope === null ? spans : spans.filter(c => within(c, scope))
}

/** The smallest closed element enclosing `region` and at least one span, else `null` (plain text: the whole body). */
function scopeOf(
  elements: readonly SpanRange[],
  spans: readonly SpanCandidate[],
  region: SpanRange,
): SpanRange | null {
  let best: SpanRange | null = null
  for (const el of elements) {
    if (!within(region, el) || !spans.some(c => within(c, el))) continue
    if (best === null || el.end - el.start < best.end - best.start) best = el
  }
  return best
}

/**
 * The anchor hits that name a row: a hit whose span-bearing scope ({@link scopeOf}) strictly encloses another hit's
 * scope while lying outside it (a page-level flash / heading echoing the entity text, widened to `<body>`) is dropped
 * in favour of the innermost row / item carrying the anchor. Hits in sibling (non-nested) scopes are all kept, so
 * several rows carrying the anchor still fail closed on distinct values.
 */
function innermostAnchorHits(
  body: string,
  elements: readonly SpanRange[],
  spans: readonly SpanCandidate[],
  hits: readonly SpanRange[],
): readonly SpanRange[] {
  if (hits.length < 2) return hits
  const whole: SpanRange = { start: 0, end: body.length }
  const scopes = hits.map(h => scopeOf(elements, spans, h) ?? whole)
  // A hit with a minimal scope is never dropped (strict nesting), so at least one hit survives.
  return hits.filter((h, i) => {
    const outer = scopes[i]!
    return !scopes.some(
      (inner, j) =>
        j !== i &&
        within(inner, outer) &&
        inner.end - inner.start < outer.end - outer.start &&
        !within(h, inner),
    )
  })
}

/** The spans nearest one anchor hit, their distinct trimmed values, and every span at that gap (`spans` non-empty). */
function nearestTo(
  body: string,
  spans: readonly SpanCandidate[],
  anchor: SpanRange,
): {
  readonly best: SpanCandidate
  readonly values: ReadonlySet<string>
  readonly tied: readonly SpanCandidate[]
} {
  let best = spans[0]!
  let bestGap = gapTo(best, anchor)
  let values = new Set([valueOf(body, best)])
  let tied = [best]
  for (const c of spans.slice(1)) {
    const gap = gapTo(c, anchor)
    if (gap < bestGap) [best, bestGap, values, tied] = [c, gap, new Set([valueOf(body, c)]), [c]]
    else if (gap === bestGap) {
      values.add(valueOf(body, c))
      tied.push(c)
    }
  }
  return { best, values, tied }
}

/**
 * The miss for distinct values tied at one anchor: the tied `before..until` spans are named by their body offsets
 * only (never their text: a span may carry a host-minted plaintext), and the miss preview centres on their hull, so
 * the masked preview the caller renders shows the markup that differs between them.
 */
function tiedSpansMiss(body: string, exchangeId: string, tied: readonly SpanCandidate[]): SpanMiss {
  const distinct = tied.filter(
    (c, i) => tied.findIndex(o => valueOf(body, o) === valueOf(body, c)) === i,
  )
  const ranges = distinct.map(c => `${c.start}-${c.end}`).join(', ')
  const hull = {
    start: Math.min(...distinct.map(c => c.start)),
    end: Math.max(...distinct.map(c => c.end)),
  }
  return {
    msg:
      `two before..until spans sit equally near the near anchor in ${exchangeId} (tied spans at chars ${ranges} ` +
      `of ${body.length}, distinct values); lengthen before / until with the markup that differs between them`,
    focusOffset: Math.floor((hull.start + hull.end) / 2),
  }
}

/**
 * The ONE candidate span a read names: without `near`, the single occurrence of `before`; with `near`, the
 * `before..until` span nearest the anchor within its smallest enclosing element holding a span (a repeated row's own
 * value, {@link scopedSpans}). A row may repeat its anchor (link text,
 * `title`, hidden input): hits no span starts between are one region ranked as a single anchor; hits a span separates
 * must each name the same trimmed value. Distinct values tied at one anchor, or near different hits, fail closed (an
 * anchor shared by rows never picks the row whose markup happens to be shortest). Returns the {@link SpanMiss}
 * instead when the read names no value or several.
 */
function pickCandidate(
  body: string,
  req: TextSpanRequest,
  exchangeId: string,
): { readonly candidate: SpanCandidate; readonly tolerant: boolean } | SpanMiss {
  const heads = spanHits(body, req.before, 0)
  const nearHits = req.near === null ? null : spanHits(body, req.near, 0)
  const focusOffset = nearHits?.hits[0]?.start ?? heads.hits[0]?.start ?? null
  const picked = pickFromHits(body, req, exchangeId, heads, nearHits)
  return typeof picked === 'string' ? { msg: picked, focusOffset } : picked
}

/**
 * A text-span miss: the description, and the offset the masked preview centres on (the first `near` hit, else the
 * first `before` hit; `null` when neither occurs) so the worker sees the markup around the failing anchor.
 */
interface SpanMiss {
  readonly msg: string
  readonly focusOffset: number | null
}

/** {@link pickCandidate} over the already-located `before` / `near` hits: the candidate, or the miss description. */
function pickFromHits(
  body: string,
  req: TextSpanRequest,
  exchangeId: string,
  heads: SpanHits,
  anchorHits: SpanHits | null,
): { readonly candidate: SpanCandidate; readonly tolerant: boolean } | SpanMiss | string {
  if (heads.hits.length === 0)
    return `the text before the value does not occur in ${exchangeId} (even ignoring whitespace / quote style)`
  if (anchorHits === null) {
    if (heads.hits.length > 1)
      return (
        `the text before the value occurs more than once (${heads.hits.length}x) in ${exchangeId}; lengthen it to name one ` +
        "value, or anchor it on its row: { from: 'text', until, near: '<minted handle or text unique to that row>' }"
      )
    const only = candidateOf(body, heads.hits[0]!, req.until)
    if (only === null)
      return `until does not occur after the text before the value in ${exchangeId}`
    return { candidate: only, tolerant: heads.tolerant }
  }
  if (anchorHits.hits.length === 0)
    return `near occurs 0 times in ${exchangeId}; it must name the row (a minted handle)`
  const spans = heads.hits
    .map(h => candidateOf(body, h, req.until))
    .filter((c): c is SpanCandidate => c !== null)
  if (spans.length === 0)
    return `until does not occur after the text before the value in ${exchangeId}`
  const tolerant = heads.tolerant || anchorHits.tolerant
  // Each anchor region ranks only the spans of its smallest enclosing element that holds one (its own row); a
  // page-level echo of the anchor (flash banner) yields to the innermost row carrying it.
  const elements = closedElements(body)
  const anchors = innermostAnchorHits(body, elements, spans, anchorHits.hits)
  const rank = (region: SpanRange) => nearestTo(body, scopedSpans(elements, spans, region), region)
  // Hits no span starts between are one row region (a single hit always is): rank spans against their hull.
  const hull = { start: anchors[0]!.start, end: Math.max(...anchors.map(a => a.end)) }
  if (!spans.some(c => c.start > hull.start && c.start < hull.end)) {
    const one = rank(hull)
    return one.values.size > 1
      ? tiedSpansMiss(body, exchangeId, one.tied)
      : { candidate: one.best, tolerant }
  }
  // Hits a row boundary separates must each name the same value.
  const nearest = anchors.map(rank)
  const tiedAt = nearest.find(n => n.values.size > 1)
  if (tiedAt) return tiedSpansMiss(body, exchangeId, tiedAt.tied)
  const values = new Set(nearest.flatMap(n => [...n.values]))
  if (values.size > 1)
    return (
      `near occurs ${anchorHits.hits.length} times in ${exchangeId} and its occurrences sit nearest ${values.size} ` +
      'distinct values; it must name one row (a minted handle)'
    )
  return { candidate: nearest[0]!.best, tolerant }
}

/**
 * `{ from: 'text', until, near? }`: the trimmed value between `before` (the pointer argument) and the next literal
 * `until` in the recorded body — an HTML text node (`<td class="id">`, `</td>`) or attribute (`data-id="`, `"`). A
 * listing page repeats row markup, so `near` (a minted handle or literal unique to the row) picks the
 * `before..until` span nearest its occurrences inside their own row element (one value at the minimum gap,
 * {@link pickCandidate}). An exact
 * literal wins; absent one, a whitespace / quote-style tolerant match ({@link tolerantMatchEnd}) is used. A
 * missing, repeated, tied or markup-crossing span is reported through `miss` (a runtime content miss,
 * `adopt_unusable_response`) with the offset its preview centres on ({@link SpanMiss}).
 */
export function textSpanValue(
  body: string,
  req: TextSpanRequest,
  exchangeId: string,
  miss: (what: string, focusOffset: number | null) => Error,
): { readonly value: string; readonly tolerant: boolean } {
  const picked = pickCandidate(body, req, exchangeId)
  if ('msg' in picked) throw miss(picked.msg, picked.focusOffset)
  const { candidate } = picked
  const value = valueOf(body, candidate)
  if (value.length === 0 || TEXT_SPAN_BREAKS.some(c => value.includes(c)))
    throw miss(
      `the span in ${exchangeId} is empty or crosses markup / lines; tighten before / until`,
      candidate.start,
    )
  return { value, tolerant: picked.tolerant || candidate.tailTolerant }
}

/**
 * The clipped (`ADOPT_RESPONSE_SNIPPET_MAX_CHARS`, clip stated) preview of a body with every host-minted plaintext
 * replaced by its handle (`maskMinted`). When the body carries a minted value the window is centred on the first
 * one, so the worker sees the markup around its own row and can write a `before` / `until` / `near` read; otherwise
 * it is centred on `focusOffset` (a text-span miss's failing anchor / delimiter, {@link SpanMiss}) when one is given.
 */
export function maskedPreviewFacts(
  body: string,
  maskMinted: (text: string) => string,
  focusOffset: number | null,
): string {
  const masked = maskMinted(body)
  let firstMasked = 0
  while (firstMasked < masked.length && masked[firstMasked] === body[firstMasked]) firstMasked += 1
  const carries = masked !== body
  const focus = carries ? firstMasked : focusOffset
  const start =
    focus === null
      ? 0
      : Math.max(
          0,
          Math.min(
            focus - Math.floor(ADOPT_RESPONSE_SNIPPET_MAX_CHARS / 2),
            masked.length - ADOPT_RESPONSE_SNIPPET_MAX_CHARS,
          ),
        )
  const end = Math.min(masked.length, start + ADOPT_RESPONSE_SNIPPET_MAX_CHARS)
  const preview = JSON.stringify(masked.slice(start, end))
  const clip =
    start > 0
      ? ` (chars ${start}-${end} of ${masked.length})`
      : end < masked.length
        ? ` (first ${ADOPT_RESPONSE_SNIPPET_MAX_CHARS} of ${masked.length} chars)`
        : ''
  const note = carries ? ' (host-minted values shown as their handles; pass one as near)' : ''
  return ` preview=${preview}${clip}${note}`
}

const isJsonObject = (v: unknown): v is Readonly<Record<string, unknown>> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

/** RFC 6901 array index token (`0` or a decimal without leading zeros) as its number, else `null`. */
const arrayIndexOf = (seg: string): number | null => {
  const n = Number(seg)
  return Number.isInteger(n) && n >= 0 && String(n) === seg ? n : null
}

/** RFC 6901 reference token escaping (`~` -> `~0`, `/` -> `~1`). */
const pointerToken = (key: string): string => key.replaceAll('~', '~0').replaceAll('/', '~1')

/** The container a pointer prefix names: one step of an RFC 6901 walk, `undefined` when the step misses. */
const stepInto = (cur: unknown, seg: string): unknown => {
  if (Array.isArray(cur)) {
    const i = arrayIndexOf(seg)
    return i === null ? undefined : cur[i]
  }
  return isJsonObject(cur) && Object.hasOwn(cur, seg) ? cur[seg] : undefined
}

/**
 * `; keys at <prefix>: [...]` for a multi-segment pointer: the own keys (or array length) of the deepest container
 * the pointer's prefix resolves to below the root (the root's keys are already stated). Keys carrying a host-minted
 * plaintext are omitted.
 */
function deepestPrefixFacts(
  json: unknown,
  segs: readonly string[],
  carriesMintedSecret: (text: string) => boolean,
): string {
  if (segs.length < 2) return ''
  let cur = json
  let depth = 0
  for (const seg of segs) {
    const next = stepInto(cur, seg)
    if (!Array.isArray(next) && !isJsonObject(next)) break
    cur = next
    depth += 1
  }
  if (depth === 0) return ''
  const at = `/${segs.slice(0, depth).map(pointerToken).join('/')}`
  if (Array.isArray(cur)) return `; ${at} is an array of ${cur.length}`
  const keys = Object.keys(cur as Readonly<Record<string, unknown>>).filter(
    k => !carriesMintedSecret(k),
  )
  return `; keys at ${at}: [${keys.join(', ')}]`
}

/**
 * `; adoptable scalar pointers: [...]`: a breadth-first list of the JSON pointers naming a non-empty string or finite
 * number (paths only — never values), shallowest first, so a wrapped envelope's `/data/id` or `/list/0/id` is named on
 * the first miss. Arrays are walked through element 0 (rows share one shape); nesting stops at the registered
 * `VERIFY_PAYLOAD_MAX_LEAF_DEPTH`; a leaf whose value or path carries a host-minted plaintext is skipped; the list is
 * clipped at `ADOPT_RESPONSE_SNIPPET_MAX_CHARS` with the clip stated.
 */
function adoptablePointerFacts(
  json: unknown,
  carriesMintedSecret: (text: string) => boolean,
): string {
  const out: string[] = []
  let used = 0
  let clipped = false
  let depthBound = false
  const queue: { readonly node: unknown; readonly path: string }[] = [{ node: json, path: '' }]
  for (let q = 0; q < queue.length && !clipped; q += 1) {
    const { node, path } = queue[q]!
    const entries: readonly (readonly [string, unknown])[] = Array.isArray(node)
      ? node.length > 0
        ? [['0', node[0]]]
        : []
      : isJsonObject(node)
        ? Object.entries(node)
        : []
    for (const [key, child] of entries) {
      if (carriesMintedSecret(key)) continue
      const pointer = `${path}/${pointerToken(key)}`
      if (Array.isArray(child) || isJsonObject(child)) {
        if (pointer.split('/').length - 1 < VERIFY_PAYLOAD_MAX_LEAF_DEPTH)
          queue.push({ node: child, path: pointer })
        else depthBound = true
        continue
      }
      const scalar =
        typeof child === 'string'
          ? child
          : typeof child === 'number' && Number.isFinite(child)
            ? String(child)
            : ''
      if (scalar.length === 0 || carriesMintedSecret(scalar)) continue
      if (used + pointer.length > ADOPT_RESPONSE_SNIPPET_MAX_CHARS) {
        clipped = true
        break
      }
      out.push(pointer)
      used += pointer.length
    }
  }
  const notes = [
    ...(clipped ? [`clipped at ${ADOPT_RESPONSE_SNIPPET_MAX_CHARS} chars`] : []),
    ...(depthBound ? [`not walked past depth ${VERIFY_PAYLOAD_MAX_LEAF_DEPTH}`] : []),
  ]
  return `; adoptable scalar pointers: [${out.join(', ')}]${notes.length > 0 ? ` (${notes.join('; ')})` : ''}`
}

/**
 * The structural facts a JSON-pointer `adoptRecordedValue` miss appends after the root keys: the deepest resolved prefix's
 * keys ({@link deepestPrefixFacts}) and the adoptable scalar pointers ({@link adoptablePointerFacts}).
 */
export function jsonPointerMissFacts(
  json: unknown,
  segs: readonly string[],
  carriesMintedSecret: (text: string) => boolean,
): string {
  return (
    deepestPrefixFacts(json, segs, carriesMintedSecret) +
    adoptablePointerFacts(json, carriesMintedSecret)
  )
}
