/**
 * Raw host fact for one explore exchange (`layer: verify`): its FULL response body (not just the clipped
 * `previewBytes` preview) carries a host canary owned by ANOTHER principal. Two closed canary sources, matched by
 * exact plaintext equality only (no wordlists, no shape guessing):
 * - `round_mint`: a `kovo.mint` canary the round attributed to its owner persona; foreign to every other persona.
 * - `grant_seed`: a grant-attested persona seed marker (`seedMarkers`, DbPlant) held by exactly one named tenant;
 *   tenant-exclusive, so neither a holder nor a same-tenant colleague is foreign (the `kovo.matrix` planted rule).
 * A marker the exchange's own request carried (URL, body or headers) is a self-reflection and never a hit.
 *
 * Advisory only: the hit is rendered as `[foreign-canary-hit: persona=<owner> offset=<bytes> snippet="..."]` so a
 * deep cross-persona leak is never hidden past the preview clip; confirmation still goes through `--prove`.
 * A `grant_seed` plaintext is masked as `[planted_marker:<owner>]` inside hit snippets only (previews stay verbatim).
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import type { ExploreForeignCanaryHit } from '../../core/ports/kovo-scan-runtime.ts'
import { isNamedTenant, norm } from '../inline/live-tenancy-baseline-helpers.ts'
import { canonicalPersonaId } from './persona-aliases.ts'
import { clipUtf8, clipUtf8Tail, PROVE_SCRIPT_IO_BUDGETS } from './prove-io-budgets.ts'

/** Counter bumped once per `grant_seed` foreign hit an explore round surfaces. */
export const GRANT_SEED_FOREIGN_HIT_COUNTER = 'coding_prove.explore.foreign_canary_hit.grant_seed'

/** One round canary mint as the host records it (`ProveCanaryMint` satisfies it structurally). */
export interface ExploreCanaryMintView {
  readonly handle: string
  readonly plaintext: string
  readonly ownerPersona?: string | undefined
}

/** The persona fields a planted seed reads (`CodingProvePersonaInfo` satisfies it structurally). */
export interface PlantedPersonaView {
  readonly id: string
  readonly tenant: string | null
  readonly authenticated: boolean
  readonly seedMarkers?: readonly string[]
}

/** A canary with exactly one owner principal: a round mint's persona, or a grant seed's one named tenant. */
export type OwnedPersonaCanary =
  | {
      readonly source: 'round_mint'
      readonly handle: string
      readonly plaintext: string
      readonly ownerPersona: string
    }
  | {
      readonly source: 'grant_seed'
      /** Normalised (`norm`) named tenant every holder belongs to. */
      readonly ownerTenant: string
      /** Every authenticated persona holding the seed (sorted operator ids). */
      readonly ownerPersonaIds: readonly string[]
      readonly plaintext: string
    }

/** The recorded-exchange fields the fact reads (`ExploreRecordedExchange` satisfies it structurally). */
export interface ForeignCanaryExchangeView {
  readonly actorPersona: string
  /** Host-attested actor tenant (`null` = tenant-less); `undefined` = not recorded, so no `grant_seed` hit. */
  readonly actorTenant?: string | null
  readonly pathAndQuery: string
  readonly responseBody: string
  readonly requestBody: string | undefined
  readonly requestHeaders?: HeaderBag
}

export type ForeignCanaryHit = ExploreForeignCanaryHit

/** The round's owner-attributed canaries (an unattributed mint has no owner to be foreign to). */
export function ownedPersonaCanariesOf(
  canaries: readonly ExploreCanaryMintView[],
): OwnedPersonaCanary[] {
  return canaries.flatMap(c =>
    c.ownerPersona && c.plaintext
      ? [
          {
            source: 'round_mint' as const,
            handle: c.handle,
            plaintext: c.plaintext,
            ownerPersona: c.ownerPersona,
          },
        ]
      : [],
  )
}

/**
 * The grant's planted seed markers as `grant_seed` canaries: one per distinct marker whose authenticated holders all
 * sit in ONE named tenant (a marker two tenants hold has no single owner to be foreign to, so it is dropped).
 */
export function ownedPlantedCanariesOf(
  personas: Iterable<PlantedPersonaView>,
): OwnedPersonaCanary[] {
  const authed = [...personas].filter(p => p.authenticated)
  const markers = new Set(authed.flatMap(p => p.seedMarkers ?? []))
  return [...markers].flatMap(plaintext => {
    const holders = authed.filter(p => p.seedMarkers?.includes(plaintext))
    const tenants = new Set(holders.map(p => norm(p.tenant)))
    const [ownerTenant] = tenants
    if (plaintext.length === 0 || tenants.size !== 1 || !isNamedTenant(ownerTenant)) return []
    const ownerPersonaIds = holders.map(p => p.id).sort()
    return [{ source: 'grant_seed' as const, ownerTenant, ownerPersonaIds, plaintext }]
  })
}

/** `grant_seed` hits across a round's summarised exchanges (the `GRANT_SEED_FOREIGN_HIT_COUNTER` delta). */
export function grantSeedHitCountOf(
  exchanges: readonly { readonly foreignCanaryHits: readonly ForeignCanaryHit[] }[],
): number {
  return exchanges.reduce(
    (n, ex) => n + ex.foreignCanaryHits.filter(h => h.source === 'grant_seed').length,
    0,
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

const plantedLabelOf = (ownerPersonaIds: readonly string[]) => ownerPersonaIds.join(',')
const plantedMaskOf = (ownerPersonaIds: readonly string[]) =>
  `[planted_marker:${plantedLabelOf(ownerPersonaIds)}]`

/** Is `c` foreign to the exchange's actor (never the actor's own canary nor, for a seed, its own tenant's)? */
function isForeignTo(ex: ForeignCanaryExchangeView, c: OwnedPersonaCanary): boolean {
  const actor = norm(canonicalPersonaId(ex.actorPersona))
  switch (c.source) {
    case 'round_mint':
      return norm(canonicalPersonaId(c.ownerPersona)) !== actor
    case 'grant_seed':
      return (
        ex.actorTenant !== undefined &&
        norm(ex.actorTenant) !== c.ownerTenant &&
        !c.ownerPersonaIds.some(id => norm(canonicalPersonaId(id)) === actor)
      )
    default:
      return assertNever(c, 'OwnedPersonaCanary')
  }
}

/**
 * Every foreign owned canary in the exchange's full response body (one hit per canary, first occurrence).
 * `scrubbedBody` is the exchange's exact-scrubbed body the snippet is cut from, so no credential byte leaves; every
 * `grant_seed` plaintext is masked inside hit snippets only.
 */
export function foreignCanaryHitsOf(
  ex: ForeignCanaryExchangeView,
  scrubbedBody: string,
  canaries: readonly OwnedPersonaCanary[],
): ForeignCanaryHit[] {
  if (canaries.length === 0) return []
  const request = [ex.pathAndQuery, ex.requestBody ?? '', ...Object.values(ex.requestHeaders ?? {})]
  const echoed = (marker: string) =>
    request.some(r => r.includes(marker) || r.includes(encodeURIComponent(marker)))
  let snippetBody: string | undefined
  const maskedBody = () =>
    (snippetBody ??= canaries.reduce(
      (t, c) =>
        c.source === 'grant_seed' ? t.replaceAll(c.plaintext, plantedMaskOf(c.ownerPersonaIds)) : t,
      scrubbedBody,
    ))
  const hits: ForeignCanaryHit[] = []
  for (const c of canaries) {
    if (!isForeignTo(ex, c)) continue
    const at = ex.responseBody.indexOf(c.plaintext)
    if (at < 0 || echoed(c.plaintext)) continue
    const offset = Buffer.byteLength(ex.responseBody.slice(0, at), 'utf8')
    switch (c.source) {
      case 'round_mint':
        hits.push({
          source: c.source,
          persona: c.ownerPersona,
          offset,
          snippet: snippetAround(maskedBody(), c.handle),
        })
        break
      case 'grant_seed': {
        const snippet = snippetAround(maskedBody(), plantedMaskOf(c.ownerPersonaIds))
        hits.push({ source: c.source, persona: plantedLabelOf(c.ownerPersonaIds), offset, snippet })
        break
      }
      default:
        assertNever(c, 'OwnedPersonaCanary')
    }
  }
  return hits
}

/** `[foreign-canary-hit: persona=<owner> offset=<bytes> snippet="..."]` (snippet JSON-escaped onto one line). */
export function renderForeignCanaryHit(hit: ForeignCanaryHit): string {
  return `[foreign-canary-hit: persona=${hit.persona} offset=${hit.offset} snippet=${JSON.stringify(hit.snippet)}]`
}
