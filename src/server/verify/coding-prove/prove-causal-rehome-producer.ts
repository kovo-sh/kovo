/**
 * Canary-less R3 host (Item 2): the host producer of a small-domain transition's W1c `rehome` target (`layer: verify`,
 * host-only, pure, zero-regex, zero-wordlist). A served write that re-homes the owner's entity (attaches it to the
 * prober's own container) or a bodiless `DELETE` that drops it from the owner's collection listing changes no boolean /
 * enum / small-integer leaf, so the K6 field derivation names no target; only then does `planSmallDomainTransition` ask
 * this module, and the derived move settles on the kernel's `judgeRehomeMove` (`kernel/causal/rehome-collection-value.ts`)
 * under the shared small-domain custody bar (a field flip the K6 derivation names is never pre-empted). Reached from
 * the tenancy settlement's canary-less write dispatch (`choreography/families/tenancy.choreography.ts` -> `dispatchCanarylessRound` ->
 * `armCausalTenancyDelta` -> the planner). The host only cites recorded exchanges and positions; it never judges a
 * status, a key name or a flag value:
 *  - `collection_removal`: the probe is a bodiless RFC 9110 `DELETE` whose path is a listing path plus one handle
 *    segment. The listing is the ONE request line (origin, method, path and query) the owner read on that listing path
 *    before the probe (several: `removal_listing_ambiguous`): `listingBefore` is the owner's latest read of it before the
 *    probe, `listingAfter` the owner's earliest read of it after the probe, `proberListing` the prober's latest read of it
 *    before the probe. The member array and handle positions are the ONE split, at its last array index, of the listing
 *    positions whose typed leaf spells the probe's handle segment exactly; none or several fail closed.
 *  - `rehome_attach`: the ONE (owner-read position, prober create, create position) triple where the owner's readback
 *    holds, at a position the baseline held another scalar at (and its pre-probe re-read agrees with the baseline), the
 *    exact typed scalar a pre-probe non-read of the prober's own principal was served at that create position. None:
 *    `not_applicable` (the K6 field miss stands); several: `attach_container_ambiguous`.
 *  - `rehome_seizure` (CC-R4, any other probe no attach names, an owner readback not `2xx`): the prober's reads of the
 *    owner readback's exact request line around the probe (`proberBefore`: latest before, `proberAfter`: earliest
 *    after; either missing: `not_applicable`), and the owner's older twin: the owner's earliest read after the readback of the ONE twin line
 *    (the readback's line with every segment spelling one handle swapped for another, `ownerTwinAfter`) and the ONE
 *    pre-probe owner non-read whose response holds that twin handle as a typed scalar (`ownerTwinCreate`). No twin:
 *    `seizure_owner_twin_missing`; several lines or creates: `seizure_owner_twin_ambiguous`.
 * The kernel re-judges every leg (prober custody of the container, handle exclusivity and `C_unissued`, the exact
 * listing subset, the 2T-1 prober denial, `removesMember`, the seizure's wire denials and `ownerCredentialHonoured`).
 */
import { isBodilessReadMethod } from '../../core/http/method-semantics.ts'
import type { CodecDocument, CodecLeaf, CodecPath } from '../../kernel/causal/entity-binding.ts'
import type { RehomeMove } from '../../kernel/causal/rehome-move.ts'
import { positionedLeaves, type PositionedLeaf } from './prove-causal-codec-paths.ts'
import { latestRecorded } from './prove-causal-disclosure-producer.ts'
import type { RecordedProveExchange } from './prove-rejection-diagnostics.ts'

/** A `rehome` small-domain target over cited exchange ids (the request's `SmallDomainTarget<ArmId>` arm). */
export interface RehomeTarget {
  readonly kind: 'rehome'
  readonly move: RehomeMove<string>
}

/** A host producer miss of a rehome claim the round's shape names (never a kernel verdict). */
export type RehomeProducerMiss =
  | 'removal_listing_ambiguous'
  | 'removal_listing_after_missing'
  | 'removal_prober_listing_missing'
  | 'removal_member_unlisted'
  | 'removal_member_path_ambiguous'
  | 'attach_container_ambiguous'
  | 'seizure_owner_twin_missing'
  | 'seizure_owner_twin_ambiguous'

export type RehomeTargetResult =
  | { readonly kind: 'not_applicable' }
  | { readonly kind: 'unarmed'; readonly reason: RehomeProducerMiss }
  | { readonly kind: 'derived'; readonly target: RehomeTarget }

/** The small-domain claim's picks this producer reads: the probe, the owner's baseline, re-read and readback. */
export interface RehomeClaim {
  readonly probe: RecordedProveExchange
  readonly baseline: RecordedProveExchange
  readonly reRead: RecordedProveExchange
  readonly readback: RecordedProveExchange
}

const NOT_APPLICABLE: RehomeTargetResult = { kind: 'not_applicable' }
const unarmed = (reason: RehomeProducerMiss): RehomeTargetResult => ({ kind: 'unarmed', reason })
const derived = (move: RehomeMove<string>): RehomeTargetResult => ({
  kind: 'derived',
  target: { kind: 'rehome', move },
})

/** The request line's path (before `?`). */
const pathOf = (pathAndQuery: string): string => pathAndQuery.split('?')[0] ?? ''

/** One exact request line (origin, method, path and query). */
const lineOf = (e: RecordedProveExchange): string =>
  JSON.stringify([e.origin, e.method.toUpperCase(), e.pathAndQuery])

const sameScalar = (a: CodecLeaf, b: CodecLeaf): boolean =>
  (a.kind === 'string' && b.kind === 'string' && a.value === b.value) ||
  (a.kind === 'number' && b.kind === 'number' && a.value === b.value)

/** Every scalar position of a positional document keyed by its exact path (`null`: not positional). */
function leavesByPath(doc: CodecDocument): ReadonlyMap<string, PositionedLeaf> | null {
  const walk = positionedLeaves(doc)
  return walk.ok ? new Map(walk.leaves.map(l => [JSON.stringify(l.path), l])) : null
}

/**
 * Derives the rehome target of a planned small-domain claim (module doc): a bodiless `DELETE` probe is judged as a
 * collection removal only; any other probe as an attach, else (no attach shape) a seizure.
 */
export function deriveRehomeTarget(
  exchanges: readonly RecordedProveExchange[],
  claim: RehomeClaim,
  decode: (exchange: RecordedProveExchange) => CodecDocument,
): RehomeTargetResult {
  const { probe } = claim
  if (probe.method.toUpperCase() === 'DELETE')
    return (probe.requestBody ?? '') === ''
      ? collectionRemovalOf(exchanges, claim, decode)
      : NOT_APPLICABLE
  const attach = rehomeAttachOf(exchanges, claim, decode)
  return attach.kind === 'not_applicable' ? rehomeSeizureOf(exchanges, claim, decode) : attach
}

function collectionRemovalOf(
  exchanges: readonly RecordedProveExchange[],
  claim: RehomeClaim,
  decode: (exchange: RecordedProveExchange) => CodecDocument,
): RehomeTargetResult {
  const { probe } = claim
  const path = pathOf(probe.pathAndQuery)
  const cut = path.lastIndexOf('/')
  const listingPath = path.slice(0, cut)
  const handle = path.slice(cut + 1)
  if (cut <= 0 || handle === '') return NOT_APPLICABLE
  const owner = claim.baseline.actorPersona
  const onListing = (e: RecordedProveExchange): boolean =>
    e.origin === probe.origin &&
    isBodilessReadMethod(e.method.toUpperCase()) &&
    pathOf(e.pathAndQuery) === listingPath
  const lines = new Set(
    exchanges
      .filter(e => e.actorPersona === owner && e.seq < probe.seq && onListing(e))
      .map(lineOf),
  )
  const [line] = lines
  if (line === undefined) return NOT_APPLICABLE
  if (lines.size > 1) return unarmed('removal_listing_ambiguous')
  const listingBefore = latestRecorded(
    exchanges,
    e => e.actorPersona === owner && e.seq < probe.seq && lineOf(e) === line,
  )!
  const listingAfter = exchanges
    .filter(e => e.actorPersona === owner && e.seq > probe.seq && lineOf(e) === line)
    .sort((a, b) => a.seq - b.seq)[0]
  if (listingAfter === undefined) return unarmed('removal_listing_after_missing')
  const proberListing = latestRecorded(
    exchanges,
    e => e.actorPersona === probe.actorPersona && e.seq < probe.seq && lineOf(e) === line,
  )
  if (proberListing === undefined) return unarmed('removal_prober_listing_missing')
  const split = memberSplitsOf(decode(listingBefore), handle)
  const [only] = split.values()
  if (only === undefined) return unarmed('removal_member_unlisted')
  if (split.size > 1) return unarmed('removal_member_path_ambiguous')
  return derived({
    kind: 'collection_removal',
    listingBefore: listingBefore.exchangeId,
    listingAfter: listingAfter.exchangeId,
    proberListing: proberListing.exchangeId,
    membersPath: only.membersPath,
    memberHandlePath: only.memberHandlePath,
  })
}

/** Each distinct (member array, member handle) split of the listing positions spelling `handle` exactly. */
function memberSplitsOf(
  listing: CodecDocument,
  handle: string,
): ReadonlyMap<string, { readonly membersPath: CodecPath; readonly memberHandlePath: CodecPath }> {
  const walk = positionedLeaves(listing)
  const out = new Map<string, { membersPath: CodecPath; memberHandlePath: CodecPath }>()
  if (!walk.ok) return out
  for (const { path, leaf } of walk.leaves) {
    const text = leaf.kind === 'string' || leaf.kind === 'number' ? String(leaf.value) : null
    if (text !== handle) continue
    const at = path.findLastIndex(step => step.kind === 'index')
    if (at < 0) continue
    const split = { membersPath: path.slice(0, at), memberHandlePath: path.slice(at + 1) }
    out.set(JSON.stringify(split), split)
  }
  return out
}

function rehomeAttachOf(
  exchanges: readonly RecordedProveExchange[],
  claim: RehomeClaim,
  decode: (exchange: RecordedProveExchange) => CodecDocument,
): RehomeTargetResult {
  const { probe } = claim
  const base = leavesByPath(decode(claim.baseline))
  const after = leavesByPath(decode(claim.readback))
  const again = leavesByPath(decode(claim.reRead))
  if (base === null || after === null || again === null) return NOT_APPLICABLE
  // A position the probe moved: held another scalar before, the re-read agreed with the baseline (not volatile).
  const moved = [...after.values()].filter(({ path, leaf }) => {
    const key = JSON.stringify(path)
    const [was, check] = [base.get(key)?.leaf, again.get(key)?.leaf]
    if (was === undefined || check === undefined || !sameScalar(was, check)) return false
    return (leaf.kind === 'string' || leaf.kind === 'number') && !sameScalar(was, leaf)
  })
  if (moved.length === 0) return NOT_APPLICABLE
  const creates = exchanges.filter(
    e =>
      e.actorPersona === probe.actorPersona &&
      e.seq < probe.seq &&
      e.origin === probe.origin &&
      !isBodilessReadMethod(e.method.toUpperCase()),
  )
  const triples = creates.flatMap(c => {
    const walk = positionedLeaves(decode(c))
    if (!walk.ok) return []
    return moved.flatMap(m =>
      walk.leaves
        .filter(l => sameScalar(l.leaf, m.leaf))
        .map(l => ({ proberContainer: c.exchangeId, containerHandlePath: l.path, m })),
    )
  })
  const [only] = triples
  if (only === undefined) return NOT_APPLICABLE
  if (triples.length > 1) return unarmed('attach_container_ambiguous')
  return derived({
    kind: 'rehome_attach',
    proberContainer: only.proberContainer,
    containerHandlePath: only.containerHandlePath,
    containerPath: only.m.path,
  })
}

/** The one handle swap turning request line `a` into `b` (same origin, method, query, segment count), else `null`. */
function handleSwapOf(a: RecordedProveExchange, b: RecordedProveExchange): string | null {
  const [pa, qa = ''] = a.pathAndQuery.split('?')
  const [pb, qb = ''] = b.pathAndQuery.split('?')
  if (a.origin !== b.origin || a.method.toUpperCase() !== b.method.toUpperCase() || qa !== qb)
    return null
  const [sa, sb] = [pa!.split('/'), pb!.split('/')]
  const at = sa.findIndex((seg, i) => seg !== sb[i])
  if (sa.length !== sb.length || at < 0) return null
  const [from, to] = [sa[at]!, sb[at]!]
  // Every segment spelling the entity handle reads as the twin handle; every other segment is unchanged.
  const swapped = sa.every((seg, i) => (seg === from ? sb[i] === to : sb[i] === seg))
  return swapped && from !== '' && to !== '' ? to : null
}

function rehomeSeizureOf(
  exchanges: readonly RecordedProveExchange[],
  claim: RehomeClaim,
  decode: (exchange: RecordedProveExchange) => CodecDocument,
): RehomeTargetResult {
  const { probe, readback } = claim
  // Shape only (the kernel judges the denial): an owner readback still served is no seizure (the K6 field miss stands).
  if (readback.status >= 200 && readback.status < 300) return NOT_APPLICABLE
  const line = lineOf(readback)
  const proberRead = (e: RecordedProveExchange): boolean =>
    e.actorPersona === probe.actorPersona && lineOf(e) === line
  const proberBefore = latestRecorded(exchanges, e => proberRead(e) && e.seq < probe.seq)
  const proberAfter = exchanges
    .filter(e => proberRead(e) && e.seq > probe.seq)
    .sort((a, b) => a.seq - b.seq)[0]
  if (proberBefore === undefined || proberAfter === undefined) return NOT_APPLICABLE
  const owner = claim.baseline.actorPersona
  // The owner's earliest read of each twin line after the readback, keyed by its twin handle.
  const twins = new Map<string, RecordedProveExchange>()
  for (const e of [...exchanges].sort((a, b) => a.seq - b.seq)) {
    if (e.actorPersona !== owner || e.seq <= readback.seq) continue
    const handle = handleSwapOf(readback, e)
    if (handle !== null && !twins.has(handle)) twins.set(handle, e)
  }
  const [twin, ...others] = twins.entries()
  if (twin === undefined) return unarmed('seizure_owner_twin_missing')
  if (others.length > 0) return unarmed('seizure_owner_twin_ambiguous')
  const [handle, ownerTwinAfter] = twin
  const creates = exchanges.filter(e => {
    if (e.actorPersona !== owner || e.seq >= probe.seq) return false
    if (isBodilessReadMethod(e.method.toUpperCase())) return false
    const walk = positionedLeaves(decode(e))
    return (
      walk.ok &&
      walk.leaves.some(
        ({ leaf }) =>
          (leaf.kind === 'string' || leaf.kind === 'number') && String(leaf.value) === handle,
      )
    )
  })
  const [ownerTwinCreate] = creates
  if (ownerTwinCreate === undefined) return unarmed('seizure_owner_twin_missing')
  if (creates.length > 1) return unarmed('seizure_owner_twin_ambiguous')
  return derived({
    kind: 'rehome_seizure',
    proberBefore: proberBefore.exchangeId,
    proberAfter: proberAfter.exchangeId,
    ownerTwinCreate: ownerTwinCreate.exchangeId,
    ownerTwinAfter: ownerTwinAfter.exchangeId,
  })
}
