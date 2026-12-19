/**
 * Wire-conservation invariants every TP-invariance transform (v1 axes, empirical `T01`-`T22`, stacks) is held to, applied
 * by the engine after a transform chain (`applyToFixture`):
 *   - `Content-Length` conservation: a rewritten request / response body gets its recorded `Content-Length` recomputed to
 *     the byte length of the new body (dropped under `Transfer-Encoding: chunked`), so no transform plants a fake
 *     length mismatch that a conservation check would reject (a polluted FN death-map row).
 *   - Host order is never permuted: every recorded exchange keeps its host stamps (`hostSeq`, clock offsets) and its
 *     relative transcript position (inserted hops never reorder recorded exchanges). A violator throws (fail closed).
 */
import type { CorpusCase, CorpusExchange } from './tp-invariance-replay.mts'
import { headerKey } from './tp-invariance-wire.mts'

const requestText = (v: unknown): string =>
  v === undefined ? '' : typeof v === 'string' ? v : JSON.stringify(v)

function recompute(h: Record<string, string>, body: string): void {
  const k = headerKey(h, 'content-length')
  if (k === undefined) return
  const te = headerKey(h, 'transfer-encoding')
  if (te !== undefined && h[te]!.toLowerCase().includes('chunked')) delete h[k]
  else h[k] = String(Buffer.byteLength(body, 'utf8'))
}

/** Recomputes `Content-Length` on every exchange whose request or response body differs from `before` (or is new). */
export function conserveContentLength(before: CorpusCase, after: CorpusCase): void {
  const prev = new Map(before.exchanges.map(ex => [ex.id, ex]))
  for (const ex of after.exchanges) {
    const old = prev.get(ex.id)
    if (old === undefined || (old.body ?? '') !== (ex.body ?? ''))
      recompute(ex.responseHeaders, ex.body ?? '')
    if (
      ex.requestHeaders !== undefined &&
      (old === undefined || requestText(old.requestJson) !== requestText(ex.requestJson))
    )
      recompute(ex.requestHeaders, requestText(ex.requestJson))
  }
}

const HOST_ORDER_FIELDS = ['hostSeq', 'startedAtOffsetMs', 'endedAtOffsetMs'] as const

/** Throws when a transform changed a recorded exchange's host stamps or permuted the recorded transcript order. */
export function assertHostOrderKept(before: CorpusCase, after: CorpusCase): void {
  const kept = new Map(after.exchanges.map(ex => [ex.id, ex]))
  const prevIds = before.exchanges.map(ex => ex.id).filter(id => kept.has(id))
  const prevSet = new Set(prevIds)
  const nextIds = after.exchanges.map(ex => ex.id).filter(id => prevSet.has(id))
  if (prevIds.join('\0') !== nextIds.join('\0'))
    throw new Error(`${before.id}: transform permuted the recorded host order`)
  for (const old of before.exchanges) {
    const now: CorpusExchange | undefined = kept.get(old.id)
    if (now === undefined) continue
    for (const f of HOST_ORDER_FIELDS)
      if (old[f] !== now[f])
        throw new Error(`${before.id}: transform rewrote host stamp ${f} of ${old.id}`)
  }
}
