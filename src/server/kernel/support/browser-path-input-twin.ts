/**
 * The clean twin of an input in one URL path segment (pure, sync, fail-closed leaf of the `browser_sink` effect).
 *
 * A client-routed page serves one document for every value of a path segment, and its own script renders the segment.
 * The plain value is then another literal path, yet the same page. It counts as one only on two sealed wire facts:
 *  - the two request targets are equal byte for byte (query included) but for ONE path segment, which holds the
 *    host-minted nonce on the probe and a plain word on the twin;
 *  - the server answered both with the same document: one status, one whole body, and the same lines of each header
 *    that decides how a browser runs those bytes. Two handlers that serve different pages never pass, and neither does
 *    a server that wrote the segment into its page.
 * A cut, lossy or absent body and an unrecorded header plane prove nothing, so they never match.
 */
import type { AttestedExchangeRef } from '../../../shared/brands.ts'
import type { EvidenceView } from '../evidence-view/types.ts'

/** One sealed document load: its view handle and the request target and status custody recorded. */
export interface SealedDocumentLoad {
  readonly ref: AttestedExchangeRef
  readonly fact: { readonly pathAndQuery: string; readonly status: number | null }
}

/** The response headers that decide whether and how a browser runs a document's bytes. */
const DOCUMENT_HEADERS = ['content-type', 'content-security-policy'] as const

const PLAIN_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-'

/** A non-empty word of unescaped URL characters that no decoder rewrites: never a dot segment, never a payload. */
const isPlainWord = (segment: string): boolean =>
  segment !== '' && [...segment].every(ch => PLAIN_ALPHABET.includes(ch))

/** A request target's path segments and its query (with the `?`), as sent. */
function targetParts(target: string): { readonly path: readonly string[]; readonly query: string } {
  const at = target.indexOf('?')
  const end = at < 0 ? target.length : at
  return { path: target.slice(0, end).split('/'), query: target.slice(end) }
}

/** The targets differ in one path segment alone: `nonce` stands in the probe's, a plain word without it in the twin's. */
function onlyInputSegmentDiffers(probe: string, twin: string, nonce: string): boolean {
  const a = targetParts(probe)
  const b = targetParts(twin)
  if (a.path.length !== b.path.length || a.query !== b.query) return false
  const differing = a.path.flatMap((segment, i) => (segment === b.path[i] ? [] : [i]))
  const [at] = differing
  if (at === undefined || differing.length !== 1) return false
  const plain = b.path[at] ?? ''
  return (a.path[at] ?? '').includes(nonce) && isPlainWord(plain) && !plain.includes(nonce)
}

/** The header's recorded lines are the same on both responses (`false`: a plane was never recorded). */
function sameHeaderLines(
  view: EvidenceView,
  a: AttestedExchangeRef,
  b: AttestedExchangeRef,
  name: string,
): boolean {
  const x = view.wireHeaders(a, 'response', name)
  const y = view.wireHeaders(b, 'response', name)
  if ('kind' in x || 'kind' in y || x.length !== y.length) return false
  return x.every((line, i) => {
    const other = y[i]
    return other !== undefined && view.read(line) === view.read(other)
  })
}

/** The server answered both loads with one whole, non-empty document. */
function sameServedDocument(
  view: EvidenceView,
  probe: SealedDocumentLoad,
  twin: SealedDocumentLoad,
): boolean {
  if (probe.fact.status !== twin.fact.status) return false
  const a = view.rawBodyText(probe.ref, 'response')
  const b = view.rawBodyText(twin.ref, 'response')
  if ('kind' in a || 'kind' in b) return false
  const document = view.read(a)
  return (
    document !== '' &&
    document === view.read(b) &&
    DOCUMENT_HEADERS.every(name => sameHeaderLines(view, probe.ref, twin.ref, name))
  )
}

/** `twin` is `probe`'s page with the input in its path made plain (origin and method are the caller's to bind). */
export const isPathInputTwin = (
  view: EvidenceView,
  probe: SealedDocumentLoad,
  twin: SealedDocumentLoad,
  nonce: string,
): boolean =>
  onlyInputSegmentDiffers(probe.fact.pathAndQuery, twin.fact.pathAndQuery, nonce) &&
  sameServedDocument(view, probe, twin)
