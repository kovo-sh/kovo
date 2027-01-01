/**
 * Raw host fact for one explore exchange (`layer: verify`): its FULL response body (not just the clipped
 * `previewBytes` preview) carries a host canary owned by ANOTHER principal. Two closed canary sources, matched by
 * exact plaintext equality only (no wordlists, no shape guessing):
 * - `round_mint`: a `kovo.mint` canary the round attributed to its owner persona; foreign to every other persona.
 * - `grant_seed`: a grant-attested persona seed marker (`seedMarkers`, DbPlant) with one owner ({@link SeedOwnershipScope}).
 *   Held in one named tenant it is tenant-exclusive, so neither a holder nor a same-tenant colleague is foreign (the host
 *   planted-matrix rule). In an app with no tenants, a seed exactly one persona holds is foreign to everybody else.
 * The full body includes what an archive or PDF answer decodes to (`prove-explore-decoded-body.ts`).
 * A marker the exchange's own request carried (URL, body or headers) is a self-reflection and never a hit.
 *
 * Reader rank (host-declared persona roles only, `declaredPersonaRank`; an undeclared rank never orders a pair):
 * - a same-tenant outranking reader (declared privileged, rank strictly above every owner's, in the owners' one named
 *   tenant) is entitled: never a foreign hit; another tenant's admin is never entitled (no tenant ancestry is known);
 * - a same-tenant reader ranked strictly below every `grant_seed` holder is a `vertical_canary` hit (a lower-role
 *   persona read a higher-role persona's seed), rendered `[wire_fact vertical_canary] ...`, never a foreign one.
 *
 * Advisory only: the hit is rendered as `[foreign-canary-hit: persona=<owner> offset=<bytes> snippet="..."]` so a
 * deep cross-persona leak is never hidden past the preview clip; confirmation still goes through `--prove`.
 * A `grant_seed` plaintext is masked as `[planted_marker:<owner>]` inside hit snippets only (previews stay verbatim).
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { HeaderBag } from '../../core/http/header-read.ts'
import type {
  ExploreCanaryCarrier,
  ExploreForeignCanaryHit,
} from '../../core/ports/kovo-scan-runtime.ts'
import { isNamedTenant, norm } from '../inline/live-tenancy-baseline-helpers.ts'
import { canonicalPersonaId } from './persona-aliases.ts'
import { declaredPersonaPrivilege, declaredPersonaRank } from './prove-persona-privilege.ts'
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
  readonly role: string | null
  readonly authenticated: boolean
  readonly seedMarkers?: readonly string[]
}

/** Normalised canonical persona ids, the key every reader set uses. */
type ReaderIds = ReadonlySet<string>

/** Who a planted seed belongs to. */
export type SeedOwnershipScope =
  /** Every holder sits in this one named tenant (normalised): its members are never foreign. */
  | { readonly kind: 'named_tenant'; readonly tenant: string }
  /** No persona of the run has a tenant, and one persona holds the seed: every other reader is foreign. */
  | { readonly kind: 'sole_owner'; readonly personaId: string }
  /** Several tenants, or several personas of a tenantless app, hold it: nobody it could be foreign to. */
  | { readonly kind: 'unowned' }

/** The owner of a seed `holders` hold, among the run's authenticated personas. */
export function seedOwnershipScopeOf(
  holders: readonly PlantedPersonaView[],
  authed: readonly PlantedPersonaView[],
): SeedOwnershipScope {
  const [tenant, ...others] = new Set(holders.map(p => norm(p.tenant)))
  if (others.length === 0 && isNamedTenant(tenant)) return { kind: 'named_tenant', tenant }
  const [owner] = holders
  const isSole = owner !== undefined && holders.length === 1
  return isSole && !authed.some(p => isNamedTenant(p.tenant))
    ? { kind: 'sole_owner', personaId: owner.id }
    : { kind: 'unowned' }
}

/** A canary with exactly one owner: a round mint's persona, or a grant seed's {@link SeedOwnershipScope}. */
export type OwnedPersonaCanary =
  | {
      readonly source: 'round_mint'
      readonly handle: string
      readonly plaintext: string
      readonly ownerPersona: string
      /** Readers entitled by rank: same-tenant declared privileged personas outranking the owner (never foreign). */
      readonly outrankedBy: ReaderIds
    }
  | {
      readonly source: 'grant_seed'
      readonly scope: Exclude<SeedOwnershipScope, { readonly kind: 'unowned' }>
      /** Every authenticated persona holding the seed (sorted operator ids). */
      readonly ownerPersonaIds: readonly string[]
      readonly plaintext: string
      /** Readers entitled by rank: declared privileged personas of the scope outranking every holder (never foreign). */
      readonly outrankedBy: ReaderIds
      /** Readers ranked strictly below every holder, by declared tier: their read inside the scope is a `vertical_canary` hit. */
      readonly subordinates: ReadonlyMap<string, VerticalActorPrivilege>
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
type VerticalCanaryHit = Extract<ForeignCanaryHit, { readonly relation: 'vertical_canary' }>
type VerticalActorPrivilege = VerticalCanaryHit['actorPrivilege']

/** The `vertical_canary` hits among `hits` (a same-tenant lower-role read of a higher-role seed), with their tier. */
export function verticalCanaryHitsOf(hits: readonly ForeignCanaryHit[]): VerticalCanaryHit[] {
  return hits.filter((h): h is VerticalCanaryHit => h.relation === 'vertical_canary')
}

const readerIdOf = (id: string): string => norm(canonicalPersonaId(id))

/**
 * The owners' declared rank band over `personas`: `null` unless every owner is a configured persona with a declared
 * rank (an undeclared owner never orders a pair, so no reader is entitled or subordinate to it).
 */
function ownerRankBandOf(
  ownerIds: readonly string[],
  personas: readonly PlantedPersonaView[],
): { readonly min: number; readonly max: number; readonly tenant: string | null } | null {
  const owners = ownerIds.map(id => personas.find(q => readerIdOf(q.id) === readerIdOf(id)))
  const ranks = owners.map(p => (p === undefined ? null : declaredPersonaRank(p)))
  if (ranks.length === 0 || ranks.some(r => r === null)) return null
  const known = ranks as number[]
  const tenants = new Set(owners.map(p => norm(p?.tenant ?? null)))
  const [only] = tenants
  const tenant = tenants.size === 1 && isNamedTenant(only) ? only : null
  return { min: Math.min(...known), max: Math.max(...known), tenant }
}

/**
 * The rank-ordered readers of `ownerIds`: declared privileged personas above every owner, and personas below every one
 * keyed to their declared tier (a declared rank implies a `low` / `privileged` tier; any other tier fails closed).
 */
function rankedReadersOf(
  ownerIds: readonly string[],
  personas: readonly PlantedPersonaView[],
  reach: 'named_tenant' | 'tenantless_app',
): {
  readonly outrankedBy: ReaderIds
  readonly subordinates: ReadonlyMap<string, VerticalActorPrivilege>
} {
  const band = ownerRankBandOf(ownerIds, personas)
  const outrankedBy = new Set<string>()
  const subordinates = new Map<string, VerticalActorPrivilege>()
  if (band === null) return { outrankedBy, subordinates }
  const owners = new Set(ownerIds.map(readerIdOf))
  for (const p of personas) {
    const rank = declaredPersonaRank(p)
    if (rank === null || owners.has(readerIdOf(p.id))) continue
    // Rank only orders readers inside the owners' one named tenant: no tenant ancestry is modelled, so a declared
    // admin of any other tenant (sibling or "root" alike) is never entitled and its read stays a foreign hit.
    // An app with no tenants is one scope, so its declared admins are entitled.
    const isInScope =
      reach === 'tenantless_app' || (band.tenant !== null && norm(p.tenant) === band.tenant)
    const tier = declaredPersonaPrivilege(p)
    if (isInScope && rank > band.max && tier === 'privileged') outrankedBy.add(readerIdOf(p.id))
    if (rank < band.min && (tier === 'low' || tier === 'privileged'))
      subordinates.set(readerIdOf(p.id), tier)
  }
  return { outrankedBy, subordinates }
}

/** The round's owner-attributed canaries (an unattributed mint has no owner to be foreign to). */
export function ownedPersonaCanariesOf(
  canaries: readonly ExploreCanaryMintView[],
  personas: Iterable<PlantedPersonaView>,
): OwnedPersonaCanary[] {
  const roster = [...personas]
  return canaries.flatMap(c =>
    c.ownerPersona && c.plaintext
      ? [
          {
            source: 'round_mint' as const,
            handle: c.handle,
            plaintext: c.plaintext,
            ownerPersona: c.ownerPersona,
            outrankedBy: rankedReadersOf([c.ownerPersona], roster, 'named_tenant').outrankedBy,
          },
        ]
      : [],
  )
}

/**
 * The grant's planted seed markers as `grant_seed` canaries: one per distinct marker with one owner
 * ({@link seedOwnershipScopeOf}); an `unowned` marker is dropped.
 */
export function ownedPlantedCanariesOf(
  personas: Iterable<PlantedPersonaView>,
): OwnedPersonaCanary[] {
  const authed = [...personas].filter(p => p.authenticated)
  const markers = new Set(authed.flatMap(p => p.seedMarkers ?? []))
  return [...markers].flatMap((plaintext): OwnedPersonaCanary[] => {
    const holders = authed.filter(p => p.seedMarkers?.includes(plaintext))
    const scope = seedOwnershipScopeOf(holders, authed)
    if (plaintext.length === 0 || scope.kind === 'unowned') return []
    const ownerPersonaIds = holders.map(p => p.id).sort()
    const reach = scope.kind === 'sole_owner' ? 'tenantless_app' : 'named_tenant'
    const ranked = rankedReadersOf(ownerPersonaIds, authed, reach)
    return [{ source: 'grant_seed', scope, ownerPersonaIds, plaintext, ...ranked }]
  })
}

/** `grant_seed` foreign hits across a round's summarised exchanges (the `GRANT_SEED_FOREIGN_HIT_COUNTER` delta). */
export function grantSeedHitCountOf(
  exchanges: readonly { readonly foreignCanaryHits: readonly ForeignCanaryHit[] }[],
): number {
  return exchanges.reduce(
    (n, ex) =>
      n +
      ex.foreignCanaryHits.filter(h => h.relation === 'foreign_canary' && h.source === 'grant_seed')
        .length,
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

/**
 * How `c` relates to the exchange's actor: `foreign_canary` (another principal's canary), `vertical_canary` (an
 * actor of the seed's scope ranked below every holder), or `null` (the actor's own canary, its own tenant's seed, or an
 * outranking privileged reader's entitled read).
 */
function readRelationOf(
  ex: ForeignCanaryExchangeView,
  c: OwnedPersonaCanary,
):
  | { readonly relation: 'foreign_canary' }
  | Pick<VerticalCanaryHit, 'relation' | 'actorPrivilege'>
  | null {
  const actor = readerIdOf(ex.actorPersona)
  if (c.outrankedBy.has(actor)) return null
  switch (c.source) {
    case 'round_mint':
      return readerIdOf(c.ownerPersona) !== actor ? { relation: 'foreign_canary' } : null
    case 'grant_seed':
      if (ex.actorTenant === undefined) return null
      if (c.ownerPersonaIds.some(id => readerIdOf(id) === actor)) return null
      return seedReadRelationOf(c, actor, ex.actorTenant)
    default:
      return assertNever(c, 'OwnedPersonaCanary')
  }
}

/** A non-holder's read of a planted seed, in the seed's own scope. */
function seedReadRelationOf(
  c: Extract<OwnedPersonaCanary, { readonly source: 'grant_seed' }>,
  actor: string,
  actorTenant: string | null,
): ReturnType<typeof readRelationOf> {
  const actorPrivilege = c.subordinates.get(actor)
  const vertical =
    actorPrivilege === undefined ? null : { relation: 'vertical_canary' as const, actorPrivilege }
  switch (c.scope.kind) {
    case 'named_tenant':
      return norm(actorTenant) === c.scope.tenant ? vertical : { relation: 'foreign_canary' }
    case 'sole_owner':
      return vertical ?? { relation: 'foreign_canary' }
    default:
      return assertNever(c.scope, 'SeedOwnershipScope')
  }
}

/** A text of the answer the scan reads, and its exact-scrubbed form (read on a hit: the snippet is cut from it). */
export interface CanaryScanText {
  readonly carrier: ExploreCanaryCarrier
  readonly text: string
  readonly scrubbed: () => string
}

/**
 * Every foreign owned canary in the exchange's full response body, then in its `decoded` texts (one hit per canary,
 * first occurrence). `scrubbedBody` is the exchange's exact-scrubbed body the snippet is cut from, so no credential
 * byte leaves; every `grant_seed` plaintext is masked inside hit snippets only.
 */
export function foreignCanaryHitsOf(
  ex: ForeignCanaryExchangeView,
  scrubbedBody: string,
  canaries: readonly OwnedPersonaCanary[],
  decoded: readonly CanaryScanText[] = [],
): ForeignCanaryHit[] {
  if (canaries.length === 0) return []
  const request = [ex.pathAndQuery, ex.requestBody ?? '', ...Object.values(ex.requestHeaders ?? {})]
  const echoed = (marker: string) =>
    request.some(r => r.includes(marker) || r.includes(encodeURIComponent(marker)))
  const texts = [
    { carrier: 'body' as const, text: ex.responseBody, scrubbed: () => scrubbedBody },
    ...decoded,
  ]
  const masked = new Map<CanaryScanText, string>()
  const maskedOf = (view: CanaryScanText): string => {
    const done = masked.get(view)
    if (done !== undefined) return done
    const text = canaries.reduce(
      (t, c) =>
        c.source === 'grant_seed' ? t.replaceAll(c.plaintext, plantedMaskOf(c.ownerPersonaIds)) : t,
      view.scrubbed(),
    )
    masked.set(view, text)
    return text
  }
  const hits: ForeignCanaryHit[] = []
  for (const c of canaries) {
    const relation = readRelationOf(ex, c)
    if (relation === null) continue
    const view = texts.find(t => t.text.includes(c.plaintext))
    if (view === undefined || echoed(c.plaintext)) continue
    const { carrier, text } = view
    const offset = Buffer.byteLength(text.slice(0, text.indexOf(c.plaintext)), 'utf8')
    switch (c.source) {
      case 'round_mint':
        hits.push({
          relation: 'foreign_canary',
          source: c.source,
          persona: c.ownerPersona,
          carrier,
          offset,
          snippet: snippetAround(maskedOf(view), c.handle),
        })
        break
      case 'grant_seed': {
        const snippet = snippetAround(maskedOf(view), plantedMaskOf(c.ownerPersonaIds))
        const persona = plantedLabelOf(c.ownerPersonaIds)
        hits.push({ ...relation, source: c.source, persona, carrier, offset, snippet })
        break
      }
      default:
        assertNever(c, 'OwnedPersonaCanary')
    }
  }
  return hits
}

/**
 * `[foreign-canary-hit: persona=<owner> offset=<bytes> snippet="..."]`, or for a lower-role read of a higher-role seed
 * `[wire_fact vertical_canary] persona=<owner> offset=<bytes> snippet="..."` (snippet JSON-escaped onto one line). A hit
 * in a decoded text names it: `persona=<owner> in=pdf_text offset=<bytes> ...`.
 */
export function renderForeignCanaryHit(hit: ForeignCanaryHit): string {
  const where = hit.carrier === 'body' ? '' : ` in=${hit.carrier}`
  const tail = `persona=${hit.persona}${where} offset=${hit.offset} snippet=${JSON.stringify(hit.snippet)}`
  switch (hit.relation) {
    case 'foreign_canary':
      return `[foreign-canary-hit: ${tail}]`
    case 'vertical_canary':
      return `[wire_fact vertical_canary] ${tail}`
    default:
      return assertNever(hit, 'ExploreForeignCanaryHit')
  }
}
