/**
 * Raw host fact for one explore exchange (`layer: verify`): its FULL response body (not just the clipped
 * `previewBytes` preview) carries a host-minted canary the round attributed to ANOTHER persona. Exact plaintext
 * equality against the round's owner-attributed `kovo.mint` canaries only (no wordlists, no shape guessing); a
 * marker the exchange's own request carried (URL, body or headers) is a self-reflection and never a hit.
 *
 * Advisory only: the hit is rendered as `[foreign-canary-hit: persona=<owner> offset=<bytes> snippet="..."]` so a
 * deep cross-persona leak is never hidden past the preview clip; confirmation still goes through `--prove`.
 */
import { canonicalPersonaId } from './persona-aliases.ts'
import { clipUtf8, clipUtf8Tail, PROVE_SCRIPT_IO_BUDGETS } from './prove-io-budgets.ts'

/** One round canary mint as the host records it (`ProveCanaryMint` satisfies it structurally). */
export interface ExploreCanaryMintView {
  readonly handle: string
  readonly plaintext: string
  readonly ownerPersona?: string | undefined
}

/** A canary mint the round bound to the authenticated persona whose accepted (2xx) request first carried it. */
export interface OwnedPersonaCanary {
  readonly handle: string
  readonly plaintext: string
  readonly ownerPersona: string
}

/** The recorded-exchange fields the fact reads (`ExploreRecordedExchange` satisfies it structurally). */
export interface ForeignCanaryExchangeView {
  readonly actorPersona: string
  readonly pathAndQuery: string
  readonly responseBody: string
  readonly requestBody: string | undefined
  readonly requestHeaders?: Readonly<Record<string, string>>
}

export interface ForeignCanaryHit {
  /** The persona that owns the canary (never the exchange's own actor). */
  readonly persona: string
  /** UTF-8 byte offset of the first occurrence in the raw response body. */
  readonly offset: number
  /** Exact-scrubbed context around the hit (the canary shows as its handle), bounded by `canaryHitContextBytes`. */
  readonly snippet: string
}

/** The round's owner-attributed canaries (an unattributed mint has no owner to be foreign to). */
export function ownedPersonaCanariesOf(
  canaries: readonly ExploreCanaryMintView[],
): OwnedPersonaCanary[] {
  return canaries.flatMap(c =>
    c.ownerPersona && c.plaintext
      ? [{ handle: c.handle, plaintext: c.plaintext, ownerPersona: c.ownerPersona }]
      : [],
  )
}

function snippetAround(scrubbedBody: string, handle: string): string {
  const at = scrubbedBody.indexOf(handle)
  if (at < 0) return ''
  const side = PROVE_SCRIPT_IO_BUDGETS.canaryHitContextBytes
  const before = clipUtf8Tail(scrubbedBody.slice(0, at), side)
  const after = clipUtf8(scrubbedBody.slice(at + handle.length), side).text
  return `${before}${handle}${after}`
}

/**
 * Every foreign owned canary in the exchange's full response body (one hit per canary, first occurrence).
 * `scrubbedBody` is the exchange's exact-scrubbed body the snippet is cut from, so no credential byte leaves.
 */
export function foreignCanaryHitsOf(
  ex: ForeignCanaryExchangeView,
  scrubbedBody: string,
  canaries: readonly OwnedPersonaCanary[],
): ForeignCanaryHit[] {
  if (canaries.length === 0) return []
  const actor = canonicalPersonaId(ex.actorPersona)
  const request = [ex.pathAndQuery, ex.requestBody ?? '', ...Object.values(ex.requestHeaders ?? {})]
  const echoed = (marker: string) =>
    request.some(r => r.includes(marker) || r.includes(encodeURIComponent(marker)))
  const hits: ForeignCanaryHit[] = []
  for (const c of canaries) {
    if (canonicalPersonaId(c.ownerPersona) === actor) continue
    const at = ex.responseBody.indexOf(c.plaintext)
    if (at < 0 || echoed(c.plaintext)) continue
    hits.push({
      persona: c.ownerPersona,
      offset: Buffer.byteLength(ex.responseBody.slice(0, at), 'utf8'),
      snippet: snippetAround(scrubbedBody, c.handle),
    })
  }
  return hits
}

/** `[foreign-canary-hit: persona=<owner> offset=<bytes> snippet="..."]` (snippet JSON-escaped onto one line). */
export function renderForeignCanaryHit(hit: ForeignCanaryHit): string {
  return `[foreign-canary-hit: persona=${hit.persona} offset=${hit.offset} snippet=${JSON.stringify(hit.snippet)}]`
}
