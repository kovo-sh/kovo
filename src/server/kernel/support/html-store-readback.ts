/**
 * SV05-HTML-STORE-READBACK: how a `text/html` readback shows the store a write landed in, for the
 * `write_only_shared_store_alt_route` arm of `oracles/same-tenant-refused-then-done.ts` (pure, sync, zero I/O, zero
 * RegExp, no route / framework vocabulary). Two readings, one authoritative per transcript:
 *  - structured ({@link storeJsonOf}): a JSON body, or the JSON documents an HTML page embeds: the whole body, every
 *    attribute value (character references decoded) and every `<script>` body outside inert `<template>` content that
 *    decodes as ONE unique-key JSON object / array (`parseWireJsonText`), keyed `#<n>` in document order. The oracle's
 *    JSON record invariants (C') then run unchanged, and two documents never read as one collection. A repeated key or
 *    an over-ceiling document fails closed;
 *  - page ({@link isPageStore}, {@link pageStoreError}): only when the reader's three identical reads are all complete
 *    `text/html` pages whose structured reading carries none of the run's canaries. Page text binds a store only
 *    through the wire differential: no read shows a canary before its write (any encoding, `carriesCanaryBytes`), the
 *    baseline shows `peerCanary` but not `canary`, the readback shows BOTH (a flash echo that lost the peer record
 *    never binds), and no read spells a path segment the alternate dropped (`canaryByteView`: case-folded, raw or
 *    percent / entity decoded: a page that may group records by the dropped scope never binds; a page cannot prove one
 *    collection, so the scope must be absent outright).
 */
import { decodeHtmlWireCharRefs, htmlTokens } from '../../core/http/html-wire-codec.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import type { FactCustodyView } from '../evidence-view/custody-view.ts'
import type { EvidenceFactGraph, FactExchange } from '../fact-graph/types.ts'
import { leafVisitor, walkJsonBounded } from './bounded-json-walk.ts'
import { canaryByteView, carriesCanaryBytes } from './canary-bytes.ts'

type Fx = FactExchange
type V = FactCustodyView
/** A response's structured store reading: JSON, none (page text only), or ambiguous (fail closed). */
export type StoreJson =
  | { readonly kind: 'json'; readonly json: unknown }
  | { readonly kind: 'none' }
  | { readonly kind: 'ambiguous' }
const NONE: StoreJson = Object.freeze({ kind: 'none' })
const AMBIGUOUS: StoreJson = Object.freeze({ kind: 'ambiguous' })

/** The response media type is `text/html` (the `content-type` essence, case-folded). */
function htmlMedia(x: Fx): boolean {
  const k = Object.keys(x.responseHeaders).find(h => h.trim().toLowerCase() === 'content-type')
  const essence = k === undefined ? '' : x.responseHeaders[k]!.split(';')[0]!
  return essence.trim().toLowerCase() === 'text/html'
}
/** Text that may hold one embedded JSON document: the whole body, decoded attribute values, `<script>` bodies. */
function documentTexts(html: string): readonly string[] {
  const out = [html]
  for (const t of htmlTokens(html)) {
    if (t.inTemplate) continue
    for (const a of t.attributes) out.push(decodeHtmlWireCharRefs(a.value))
    if (t.kind === 'rawText' && t.name === 'script') out.push(t.text)
  }
  return out
}

/** `x`'s structured reading (`text`: its complete sealed response text). A JSON body is read exactly as before. */
export function storeJsonOf(x: Fx, text: string): StoreJson {
  if (x.responseJson !== undefined) return { kind: 'json', json: x.responseJson }
  if (!htmlMedia(x)) return NONE
  const docs: [string, unknown][] = []
  let n = 0
  for (const raw of documentTexts(text)) {
    const s = raw.trim()
    if (!(s.startsWith('{') || s.startsWith('['))) continue
    const wj = parseWireJsonText(s)
    if (wj.kind === 'duplicate_key') return AMBIGUOUS
    if (wj.kind === 'invalid_or_truncated') {
      if (wj.reason === 'budget_exceeded') return AMBIGUOUS
      continue
    }
    docs.push([`#${n++}`, wj.value])
  }
  return n === 0 ? NONE : { kind: 'json', json: Object.fromEntries(docs) }
}

/**
 * The reader's identical reads (`pre`, `base`, `rb`) are complete `text/html` pages whose structured reading carries
 * none of `canaries` (any string leaf or object key containing one): page text is their only witness. A structured
 * reading that carries one, a cut walk or an ambiguous document keeps the JSON invariants authoritative (no fallback).
 */
export function isPageStore(v: V, reads: readonly Fx[], canaries: readonly string[]): boolean {
  return reads.every(x => {
    const text = v.responseText(x)
    if (text === null || x.responseJson !== undefined || !htmlMedia(x)) return false
    const body = storeJsonOf(x, text)
    if (body.kind !== 'json') return body.kind === 'none'
    // Keys too: a canary keying a grouped object is structured evidence, never page text (R3-05).
    const carries = (s: unknown): boolean =>
      typeof s === 'string' && canaries.some(c => s.includes(c))
    let hit = false
    const onEntry = (k: string): 'descend' => {
      hit ||= carries(k)
      return 'descend'
    }
    const walk = walkJsonBounded(
      body.json,
      leafVisitor(s => (hit ||= carries(s)), { onEntry }),
    )
    return walk.kind === 'complete' && !hit
  })
}

/**
 * Page-text C' over the reader's `pre` / `base` / `rb` pages (`d` the refused write, `w` the peer write, `anon` the
 * anonymous control; `dropped` the alternate's dropped segment spellings): `null` when every page condition binds.
 */
export function pageStoreError(
  g: EvidenceFactGraph,
  v: V,
  [d, w, anon, pre, base, rb]: readonly [Fx, Fx, Fx, Fx, Fx, Fx],
  e: Readonly<{ canary: string; peerCanary: string; anonCanary: string }>,
  dropped: ReadonlySet<string>,
): string | null {
  const [tPre, tBase, tRb] = [
    v.responseText(pre),
    v.responseText(base),
    v.responseText(rb),
  ] as const
  if (tPre === null || tBase === null || tRb === null) return 'object_response_unobserved'
  // The shared byte view: raw, percent / `\u` / entity decoded and NFKC-folded, lower-cased.
  const views = [tPre, tBase, tRb].map(canaryByteView)
  if ([...dropped].some(s => views.some(t => t.includes(s.toLowerCase()))))
    return 'readback_unbound'
  const carries = (x: Fx, c: string): boolean => {
    const t = v.responseText(x)
    return t === null || carriesCanaryBytes(t, c)
  }
  if (g.exchanges.some(x => x !== w && !v.before(w, x) && carries(x, e.peerCanary)))
    return 'canary_preexisting'
  if (g.exchanges.some(x => x !== d && !v.before(d, x) && carries(x, e.canary)))
    return 'canary_preexisting'
  if (g.exchanges.some(x => x !== anon && carries(x, e.anonCanary)))
    return 'unauth_control_not_denied'
  const shows = (t: string, c: string): boolean =>
    t.includes(c) || decodeHtmlWireCharRefs(t).includes(c)
  if (!shows(tBase, e.peerCanary)) return 'missing_privileged_control'
  if (!shows(tRb, e.canary)) return 'readback_marker_not_observed'
  return shows(tRb, e.peerCanary) ? null : 'readback_unbound'
}
