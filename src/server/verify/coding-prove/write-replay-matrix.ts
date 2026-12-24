/**
 * KOVO-NEXT-P5A: the non-destructive write auto-replay matrix (`layer: verify`; selection only, the untouched kernel
 * judges every claim through the DB row-diff bracket, `prove-db-row-bracket.ts`). An explore round's live `2xx` write
 * that addressed one of its actor's OWN host-sealed rows (`sealedPlantedRowOf`: a lab plant, or an owner-FK-walk
 * adopted seed row) is a `WriteReplayCandidate`, deduplicated by `(actor, METHOD, origin + path template, address)`:
 *
 * - `pk` address: exactly ONE decoded request-target segment equals the row's primary key, no other sealed row of the
 *   same table shares that key, and no other own row (any table) is named by it: small-int keys repeat across tables, so
 *   another principal's row of another table never blocks the address; the key is an address key (`isAddressKey`):
 *   high-entropy (`isValidBaselineObjectId`, the kernel's own address judge) or a canonical small positive integer
 *   (`isSmallIntFkId`), the latter admitted only because the row itself is host-sealed DB custody (never a wire guess)
 *   and the slot is one exact segment;
 * - `parent_fk` address: exactly ONE request-target segment or JSON body leaf (a string leaf, or an integer leaf of a
 *   canonical small-int key) equals the parent key of one of the row's sealed FK edges (`fkParents`: the plant's own
 *   `DbSchemaGraph.foreignKeys` walk), never a column-name match.
 *
 * A write that names an own sealed row's key in such a slot but resolves to no unique address (several slots, several
 * rows, a shared key, a non-address key) is refused `pk_unaddressable` with its row's table / pk column, never dropped.
 *
 * Each candidate is remapped onto ANOTHER principal's sealed row, never re-sent on the row the actor's own served write
 * already touched (the kernel's run-level `db_row_diff_victim_wire_write` veto would refuse it):
 *
 * - `disposable_twin_write`: an untouched row of a round-owned disposable pool persona (preferred), the target pk swapped;
 * - `siblingReplay` (`sibling_replay`): an untouched sealed row of a shared persona, the target pk swapped;
 * - `secondary_fk_swap`: a `parent_fk` candidate whose ONE parent value is swapped for the peer row's parent on the SAME
 *   declared FK edge (`fkCol` -> `parentTable`); every other byte stays the actor's.
 *
 * A `pk` replay is sent by a clean equal-rank persona with a clean control peer when the run holds both
 * (`cleanReplaySeatsOf`, `write-replay-prober.ts`: the writer's own served write vetoes it as the prober), else by the
 * writer. A `parent_fk` replay names the writer's own row, so only the writer sends it.
 *
 * A remapped write carries a fresh `mutationCanary` in place of the explore-minted canary its body carried exactly once;
 * a write carrying no explore canary takes it in its FIRST non-key string leaf instead (`leafSlotOf`: JSON document
 * order, or form field order; a key is an address key or any sealed row / parent key), so a plain explore write is
 * replayable too: the leaf's own value is never re-sent, and the untouched DB row-diff bracket confirms only a fresh
 * canary the target actually persisted onto the peer row (a clean twin that refuses or drops it rejects). No canary and
 * no such leaf: no candidate (`no_mutation_canary_slot`). `DELETE` is never a candidate (`delete_never_autonomous`): the bracket can never seal
 * an autonomous replay's row disappearance as its own effect (CE-7, `checkAutoReplayDbDiffWindow`), so a host-sent
 * `DELETE` would only destroy a row unprovably. No replay targets a row another sealed row's FK edge anchors (a tenant
 * root / org row); every replay passes `evaluateAutoReplayCustody` on its remapped bytes, so the session custody veto
 * (`AutoReplaySessionVeto`) and the lease predicate's `DELETE` / credential / session subjects stay ironclad.
 */
import type { ExploreWriteReplay } from '../../core/ports/explore-auto-matrix.ts'
import { canonicalMethod, isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { hasMediaType } from '../../core/http/header-read.ts'
import { parseDecodedFormUrlEncodedPlane } from '../../core/http/decoded-param-plane.ts'
import { sealedPlantedRowOf, type PlantedFkEdge, type SealedPlantedRow } from '../../../domain.ts'
import { isValidBaselineObjectId } from '../../kernel/oracles/tenancy-secondary-fk.ts'
import { isSmallIntFkId } from './prove-secondary-fk-int-control.ts'
import { assertNever } from '../../run-status.ts'
import { isNamedTenant, norm } from '../inline/live-tenancy-baseline-helpers.ts'
import { personaPairTenancyOf } from './prove-grant-seed-binding.ts'
import type { CodingProvePersonaInfo } from './prove-host-core.ts'
import type { PlantedReadbackExchange } from './prove-db-plant-binding.ts'
import { isHttp2xx } from './prove-request-targets.ts'
import {
  admitAutoReplayProbe,
  evaluateAutoReplayCustody,
  type AutoReplayCustodyRefusal,
  type AutoReplayProbeRefusal,
  type AutoReplaySessionVeto,
} from './wire-replay-custody.ts'
import {
  cleanReplaySeatsOf,
  servedWritersOf,
  type ReplaySeats,
  type RunExchangeView,
  type ServedWriters,
} from './write-replay-prober.ts'

/** How a captured write addressed its actor's own sealed row. */
export type WriteReplayAddress =
  | { readonly kind: 'pk'; readonly row: SealedPlantedRow; readonly segment: number }
  | {
      readonly kind: 'parent_fk'
      readonly row: SealedPlantedRow
      readonly edge: PlantedFkEdge
      readonly slot: FkSlot
    }

/** Where a parent FK value sits on the request: one decoded path segment, or one JSON body leaf (its key path). */
type FkSlot =
  | { readonly kind: 'segment'; readonly index: number }
  | {
      readonly kind: 'json_leaf'
      readonly path: readonly (string | number)[]
      readonly leaf: JsonLeafType
    }

/** A JSON leaf's own type: a swapped value keeps it (an integer key stays a JSON number). */
type JsonLeafType = 'string' | 'number'

/** One JSON leaf spelling a key: its key path and its own type. */
interface JsonLeaf {
  readonly path: readonly (string | number)[]
  readonly leaf: JsonLeafType
}

/** One deduplicated explore write addressing a host-sealed row of its own actor. */
export interface WriteReplayCandidate {
  readonly actor: CodingProvePersonaInfo
  readonly exchange: PlantedReadbackExchange
  readonly address: WriteReplayAddress
  /** The slot the body carries exactly once: the explore-minted canary, or the host's leaf slot (`leafSlotOf`). */
  readonly canary: string
  readonly dedupKey: string
}

/** Why a candidate (or the remap of one) yields no replay row: counted, never silent. */
export type WriteReplayRefusal =
  | 'no_mutation_canary_slot'
  | 'no_untouched_peer_row'
  | 'delete_never_autonomous'
  | 'parent_anchor_row'
  | 'fk_edge_undeclared'
  | 'pk_unaddressable'
  | `probe_${AutoReplayProbeRefusal}`
  | `custody_${AutoReplayCustodyRefusal}`

/** One admitted write replay: the peer row's owner, the prober (`replay.prober`) and the remapped request. */
export interface WriteReplayRow {
  readonly owner: CodingProvePersonaInfo
  readonly url: string
  readonly endpoint: string
  readonly replay: ExploreWriteReplay
}

export interface WriteReplayPlanInput {
  /** The round's personas (`roundPersonasOf`): the sealed rows' owners and the replay's probe candidates. */
  readonly personas: readonly CodingProvePersonaInfo[]
  /** The explore round's unified wire (round exchanges + captured live `2xx` hops), in wire order. */
  readonly wire: readonly PlantedReadbackExchange[]
  /** Every exchange the run's host fact log holds so far (`[]`: none recorded beyond `wire`), for its served writers. */
  readonly run: readonly RunExchangeView[]
  /** Plaintexts of every host-minted canary of the explore round (the only body slot a fresh canary replaces). */
  readonly canaries: readonly string[]
  /** The session custody's verdict on a remapped request target (`sessionVetoOf`). */
  readonly sessionVeto: (e: Pick<PlantedReadbackExchange, 'path'>) => AutoReplaySessionVeto
}

/** The sealed row a `pk_unaddressable` write named (schema identifiers only: never the row key itself). */
export interface WriteReplayUnaddressable {
  readonly table: string
  readonly pkCol: string
}

export interface WriteReplayPlan {
  readonly rows: readonly WriteReplayRow[]
  readonly refused: readonly WriteReplayRefusal[]
  /** One entry per `pk_unaddressable` refusal, in refusal order. */
  readonly unaddressable: readonly WriteReplayUnaddressable[]
}

/** How a write's request names its actor's own sealed rows (`addressOf`). */
type AddressResolution =
  | { readonly kind: 'addressed'; readonly address: WriteReplayAddress }
  | { readonly kind: 'unaddressable'; readonly row: SealedPlantedRow }
  | { readonly kind: 'unreferenced' }

/** A sealed row's `(table, pk)` identity: a bare small-int pk repeats across tables. */
const tablePkOf = (r: SealedPlantedRow): string => `${r.table}\u0000${r.pk}`

/** A key a write's slot may address by exact equality: high-entropy, or a canonical small positive integer. */
const isAddressKey = (k: string): boolean => isValidBaselineObjectId(k) || isSmallIntFkId(k)

const sealedRowsOf = (p: CodingProvePersonaInfo): SealedPlantedRow[] =>
  (p.seedRows ?? []).flatMap(r => sealedPlantedRowOf(r) ?? [])

const decodeSegment = (s: string): string | null => {
  try {
    return decodeURIComponent(s)
  } catch {
    // A malformed escape addresses nothing (fail closed: no candidate on that segment).
    return null
  }
}

const segmentsOf = (e: PlantedReadbackExchange): (string | null)[] =>
  e.path.split('/').map(decodeSegment)

const indicesOf = <T>(xs: readonly T[], hit: (x: T) => boolean): number[] =>
  xs.flatMap((x, i) => (hit(x) ? [i] : []))

/**
 * The write's JSON body, decoded losslessly (`parseWireJsonText`): only a `unique` document whose numerals the double
 * reading carries exactly is re-serializable byte-faithfully; a repeated key, a lossy numeral or a non-JSON body
 * carries no JSON leaf slot (fail closed: a form body's parent FK is read off the path only).
 */
const jsonBodyOf = (e: PlantedReadbackExchange): unknown => {
  if (e.requestBody === undefined || e.requestBody === '') return undefined
  const wj = parseWireJsonText(e.requestBody)
  return wj.kind === 'unique' && wj.exactNumerals.size === 0 ? wj.value : undefined
}

/** Every JSON leaf of `v` spelling `value`: a string leaf equal to it, or an integer leaf of a small-int key. */
function leafPathsOf(v: unknown, value: string, at: (string | number)[] = []): JsonLeaf[] {
  if (value === '') return []
  if (typeof v === 'string') return v === value ? [{ path: at, leaf: 'string' }] : []
  if (typeof v === 'number')
    return Number.isSafeInteger(v) && isSmallIntFkId(value) && String(v) === value
      ? [{ path: at, leaf: 'number' }]
      : []
  if (Array.isArray(v)) return v.flatMap((x, i) => leafPathsOf(x, value, [...at, i]))
  if (v !== null && typeof v === 'object')
    return Object.entries(v).flatMap(([k, x]) => leafPathsOf(x, value, [...at, k]))
  return []
}

/**
 * The ONE own-row address of a write: `addressed`, else `unaddressable` (a slot names an own row's key yet no unique
 * address resolves: several slots or rows, a shared or non-address key; fail closed), else `unreferenced`. An own pk
 * named in one slot but shared within its table refuses the whole write: dropping only that hit would leave another own
 * row the same key names (another table) as a falsely unique address.
 */
function addressOf(
  e: PlantedReadbackExchange,
  own: readonly SealedPlantedRow[],
  /** Sealed rows per `(table, pk)` (`tablePkOf`), over every persona. */
  allPks: ReadonlyMap<string, number>,
): AddressResolution {
  const segments = segmentsOf(e)
  const json = jsonBodyOf(e)
  const hits: WriteReplayAddress[] = []
  let named: SealedPlantedRow | null = null
  let sharedPk = false
  for (const row of own) {
    const at = row.pk === '' ? [] : indicesOf(segments, s => s === row.pk)
    if (at.length > 0) named ??= row
    if (isAddressKey(row.pk) && at.length === 1) {
      if (allPks.get(tablePkOf(row)) === 1) hits.push({ kind: 'pk', row, segment: at[0]! })
      else sharedPk = true
    }
    for (const edge of row.fkParents) {
      const seg = edge.parentPk === '' ? [] : indicesOf(segments, s => s === edge.parentPk)
      const leaves = leafPathsOf(json, edge.parentPk)
      if (seg.length + leaves.length === 0) continue
      named ??= row
      if (!isAddressKey(edge.parentPk) || seg.length + leaves.length !== 1) continue
      const slot: FkSlot =
        seg.length === 1
          ? { kind: 'segment', index: seg[0]! }
          : { kind: 'json_leaf', path: leaves[0]!.path, leaf: leaves[0]!.leaf }
      hits.push({ kind: 'parent_fk', row, edge, slot })
    }
  }
  if (hits.length === 1 && !sharedPk) return { kind: 'addressed', address: hits[0]! }
  return named === null ? { kind: 'unreferenced' } : { kind: 'unaddressable', row: named }
}

/** The explore canary the write's body carried exactly once (`null`: none, several, or repeated). */
function canaryOf(e: PlantedReadbackExchange, canaries: readonly string[]): string | null {
  const body = e.requestBody ?? ''
  const carried = canaries.filter(c => c !== '' && body.includes(c))
  if (carried.length !== 1) return null
  const c = carried[0]!
  return body.indexOf(c) === body.lastIndexOf(c) ? c : null
}

/** The host's leaf slot spelling: ASCII word bytes only (verbatim in JSON and form bodies), never a canary itself. */
const LEAF_SLOT = 'kovo_leaf_slot'

/** The first leaf slot spelling `body` never carries (the slot must be the ONE spelling of itself in the body). */
function freshLeafSlot(body: string): string {
  let slot = LEAF_SLOT
  for (let n = 0; body.includes(slot); n++) slot = `${LEAF_SLOT}_${n}`
  return slot
}

/** The key path of the first string leaf of `v` (document order) `isKey` does not claim, or `null`. */
function writableLeafOf(
  v: unknown,
  isKey: (s: string) => boolean,
  at: readonly (string | number)[] = [],
): readonly (string | number)[] | null {
  if (typeof v === 'string') return isKey(v) ? null : at
  const entries: [string | number, unknown][] = Array.isArray(v)
    ? v.map((x, i) => [i, x])
    : v !== null && typeof v === 'object'
      ? Object.entries(v)
      : []
  for (const [k, x] of entries) {
    const hit = writableLeafOf(x, isKey, [...at, k])
    if (hit !== null) return hit
  }
  return null
}

/** The form body with its first non-key field value re-spelled `slot`, every other raw byte kept (`null`: none). */
function formWithSlot(body: string, isKey: (s: string) => boolean, slot: string): string | null {
  const plane = parseDecodedFormUrlEncodedPlane(body)
  if (plane.kind !== 'unique') return null
  const segments = body.split('&')
  const live = indicesOf(segments, s => s.length > 0)
  const field = plane.entries.findIndex(([, value]) => !isKey(value))
  if (field < 0) return null
  const i = live[field]!
  const raw = segments[i]!
  const eq = raw.indexOf('=')
  segments[i] = `${eq < 0 ? raw : raw.slice(0, eq)}=${slot}`
  return segments.join('&')
}

/**
 * A write carrying no explore canary, its FIRST non-key string leaf re-spelled as a host leaf slot (module doc): a
 * losslessly decoded JSON body (`jsonBodyOf`) re-serialized with the slot leaf, else a unique form body with only that
 * field's raw value replaced. `null`: no such leaf, an undecodable body, or a slot not spelled exactly once.
 */
function leafSlotOf(
  e: PlantedReadbackExchange,
  isKey: (s: string) => boolean,
): { readonly exchange: PlantedReadbackExchange; readonly slot: string } | null {
  const body = e.requestBody ?? ''
  if (body === '') return null
  const slot = freshLeafSlot(body)
  const json = jsonBodyOf(e)
  let next: string | null = null
  if (json !== undefined) {
    const path = writableLeafOf(json, isKey)
    next = path === null ? null : JSON.stringify(setLeaf(json, path, slot))
  } else if (hasMediaType(e.requestHeaders, 'application/x-www-form-urlencoded')) {
    next = formWithSlot(body, isKey, slot)
  }
  if (next === null || next.indexOf(slot) !== next.lastIndexOf(slot) || !next.includes(slot))
    return null
  return { exchange: { ...e, requestBody: next }, slot }
}

/** Capture: every deduplicated live `2xx` write addressing one of its actor's own sealed rows (module doc). */
function candidatesOf(input: WriteReplayPlanInput): {
  readonly candidates: WriteReplayCandidate[]
  readonly refused: WriteReplayRefusal[]
  readonly unaddressable: WriteReplayUnaddressable[]
} {
  const allPks = new Map<string, number>()
  const sealedKeys = new Set<string>()
  for (const p of input.personas)
    for (const r of sealedRowsOf(p)) {
      allPks.set(tablePkOf(r), (allPks.get(tablePkOf(r)) ?? 0) + 1)
      for (const k of [r.pk, ...r.fkParents.map(f => f.parentPk)]) sealedKeys.add(k)
    }
  const isKey = (v: string): boolean => isAddressKey(v) || sealedKeys.has(v)
  const seen = new Set<string>()
  const candidates: WriteReplayCandidate[] = []
  const refused: WriteReplayRefusal[] = []
  const unaddressable: WriteReplayUnaddressable[] = []
  for (const e of input.wire) {
    if (isReplaySafeReadMethod(e.method) || !isHttp2xx(e.status)) continue
    const actor = input.personas.find(p => norm(p.id) === norm(e.actorPersona))
    if (actor === undefined) continue
    const resolved = addressOf(e, sealedRowsOf(actor), allPks)
    if (resolved.kind === 'unreferenced') continue
    const method = canonicalMethod(e.method)
    const row = resolved.kind === 'addressed' ? resolved.address.row : resolved.row
    const dedupKey = [
      norm(actor.id),
      `${method} ${e.origin}${normalizePathTemplate(e.path)}`,
      resolved.kind === 'addressed' ? resolved.address.kind : resolved.kind,
      row.table,
    ].join('\u0000')
    if (seen.has(dedupKey)) continue
    seen.add(dedupKey)
    if (resolved.kind === 'unaddressable') {
      refused.push('pk_unaddressable')
      unaddressable.push({ table: row.table, pkCol: row.pkCol })
      continue
    }
    const { address } = resolved
    if (method === 'DELETE') {
      refused.push('delete_never_autonomous')
      continue
    }
    const canary = canaryOf(e, input.canaries)
    // The leaf slot serves only a body carrying NO explore canary: an ambiguous canary is never re-sent beside it.
    const carries = input.canaries.some(c => c !== '' && (e.requestBody ?? '').includes(c))
    const slotted =
      canary !== null ? { exchange: e, slot: canary } : carries ? null : leafSlotOf(e, isKey)
    if (slotted === null) {
      refused.push('no_mutation_canary_slot')
      continue
    }
    candidates.push({ actor, exchange: slotted.exchange, address, canary: slotted.slot, dedupKey })
  }
  return { candidates, refused, unaddressable }
}

const isAsciiAlnum = (c: string | undefined): boolean =>
  c !== undefined && ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'))

/** Whether `text` carries `token` as a whole ASCII-alphanumeric run (a small int inside a hex canary is no hit). */
function carriesToken(text: string, token: string): boolean {
  for (let i = text.indexOf(token); i >= 0; i = text.indexOf(token, i + 1))
    if (!isAsciiAlnum(text[i - 1]) && !isAsciiAlnum(text[i + token.length])) return true
  return false
}

/**
 * Whether any recorded request of the wire names `pk` (a touched row is never a shadow target): a small-int key as a
 * whole token, any other key as a substring (both over-inclusive: a false hit only withholds a replay).
 */
const touched = (wire: readonly PlantedReadbackExchange[], pk: string): boolean => {
  const names = (text: string): boolean =>
    isSmallIntFkId(pk) ? carriesToken(text, pk) : text.includes(pk)
  return wire.some(e => names(e.pathAndQuery) || names(e.requestBody ?? ''))
}

/** Whether another sealed row's FK edge anchors `row` (a tenant root / org row: never a replay target). */
const anchorsAnother = (
  personas: readonly CodingProvePersonaInfo[],
  row: SealedPlantedRow,
): boolean =>
  personas.some(p =>
    sealedRowsOf(p).some(r =>
      r.fkParents.some(f => f.parentTable === row.table && f.parentPk === row.pk),
    ),
  )

/** The peer row's edge on the SAME declared FK (`fkCol` -> `parentTable`) of the same table, or `null`. */
const sameEdgeOf = (peer: SealedPlantedRow, edge: PlantedFkEdge): PlantedFkEdge | null => {
  const hits = peer.fkParents.filter(
    f =>
      f.fkCol === edge.fkCol &&
      f.parentTable === edge.parentTable &&
      f.parentPkCol === edge.parentPkCol,
  )
  return hits.length === 1 ? hits[0]! : null
}

function setLeaf(v: unknown, path: readonly (string | number)[], value: string | number): unknown {
  if (path.length === 0) return value
  const [head, ...rest] = path
  if (Array.isArray(v)) return v.map((x, i) => (i === head ? setLeaf(x, rest, value) : x))
  const o = v as Record<string, unknown>
  return { ...o, [head!]: setLeaf(o[head!], rest, value) }
}

const withSegment = (e: PlantedReadbackExchange, index: number, value: string): string => {
  const url = new URL(e.pathAndQuery, e.origin)
  const parts = url.pathname.split('/')
  parts[index] = encodeURIComponent(value)
  return `${parts.join('/')}${url.search}`
}

/** The remapped request line + body of a candidate onto `peer` (`null`: the peer row lacks the declared FK edge). */
function remappedRequestOf(
  c: WriteReplayCandidate,
  peer: SealedPlantedRow,
): { readonly pathAndQuery: string; readonly body: string | undefined } | null {
  const { exchange: e, address } = c
  switch (address.kind) {
    case 'pk':
      return { pathAndQuery: withSegment(e, address.segment, peer.pk), body: e.requestBody }
    case 'parent_fk': {
      const edge = sameEdgeOf(peer, address.edge)
      if (edge === null || edge.parentPk === address.edge.parentPk) return null
      switch (address.slot.kind) {
        case 'segment':
          return {
            pathAndQuery: withSegment(e, address.slot.index, edge.parentPk),
            body: e.requestBody,
          }
        case 'json_leaf': {
          const value = jsonLeafValueOf(address.slot.leaf, edge.parentPk)
          if (value === null) return null
          return {
            pathAndQuery: e.pathAndQuery,
            body: JSON.stringify(setLeaf(jsonBodyOf(e), address.slot.path, value)),
          }
        }
        default:
          return assertNever(address.slot, 'FkSlot')
      }
    }
    default:
      return assertNever(address, 'WriteReplayAddress')
  }
}

/** The swapped JSON leaf value of the peer key, keeping the leaf's type (`null`: the peer key has no such spelling). */
function jsonLeafValueOf(leaf: JsonLeafType, key: string): string | number | null {
  switch (leaf) {
    case 'string':
      return key
    case 'number':
      return isSmallIntFkId(key) ? Number(key) : null
    default:
      return assertNever(leaf, 'JsonLeafType')
  }
}

const contentTypeOf = (e: PlantedReadbackExchange): string | null => {
  const hit = Object.entries(e.requestHeaders).find(([k]) => k.toLowerCase() === 'content-type')
  return hit === undefined ? null : String(hit[1])
}

/** Every untouched peer row a candidate may be remapped onto, disposable pool rows first, in persona order. */
function peerRowsOf(
  input: WriteReplayPlanInput,
  c: WriteReplayCandidate,
): { readonly owner: CodingProvePersonaInfo; readonly row: SealedPlantedRow }[] {
  const peers = input.personas
    .filter(p => norm(p.id) !== norm(c.actor.id) && isNamedTenant(p.tenant))
    .filter(p => personaPairTenancyOf(p, c.actor) !== 'same_tenant_non_peer')
    .flatMap(p => sealedRowsOf(p).map(row => ({ owner: p, row })))
    .filter(({ row }) => row.table === c.address.row.table && !touched(input.wire, row.pk))
  const disposable = (p: CodingProvePersonaInfo): number =>
    p.lifecycle === 'round_owned_disposable' ? 0 : 1
  return peers.sort((a, b) => disposable(a.owner) - disposable(b.owner))
}

/** The clean seats of `c`'s replay onto `owner`'s row (module doc; `null`: the writer sends it). */
function seatsOf(
  input: WriteReplayPlanInput,
  writers: ServedWriters,
  c: WriteReplayCandidate,
  owner: CodingProvePersonaInfo,
): ReplaySeats | null {
  switch (c.address.kind) {
    case 'pk': {
      const { table } = c.address.row
      const holdsRow = (p: CodingProvePersonaInfo): boolean =>
        sealedRowsOf(p).some(r => r.table === table)
      return cleanReplaySeatsOf({
        writer: c.actor,
        owner,
        personas: input.personas,
        writers,
        holdsRow,
      })
    }
    case 'parent_fk':
      return null
    default:
      return assertNever(c.address, 'WriteReplayAddress')
  }
}

/** Remap one candidate (module doc): the first admitted untouched peer row, else the first refusal met. */
function remapOf(
  input: WriteReplayPlanInput,
  writers: ServedWriters,
  c: WriteReplayCandidate,
): WriteReplayRow | WriteReplayRefusal {
  const method = canonicalMethod(c.exchange.method)
  let refusal: WriteReplayRefusal = 'no_untouched_peer_row'
  for (const { owner, row } of peerRowsOf(input, c)) {
    const disposable = owner.lifecycle === 'round_owned_disposable'
    if (anchorsAnother(input.personas, row)) {
      refusal = 'parent_anchor_row'
      continue
    }
    const request = remappedRequestOf(c, row)
    if (request === null) {
      refusal = 'fk_edge_undeclared'
      continue
    }
    const path = new URL(request.pathAndQuery, c.exchange.origin).pathname
    const custody = evaluateAutoReplayCustody({
      request: {
        method,
        pathAndQuery: request.pathAndQuery,
        requestHeaders: c.exchange.requestHeaders,
        requestBody: request.body,
      },
      sessionVeto: () => input.sessionVeto({ path }),
    })
    if (custody.kind === 'refused') {
      refusal = `custody_${custody.reason}`
      continue
    }
    const seats = seatsOf(input, writers, c, owner)
    const prober = seats?.prober ?? c.actor
    const probe = admitAutoReplayProbe({ persona: prober, caller: owner, replay: custody.replay })
    if (probe.kind === 'refused') {
      refusal = `probe_${probe.reason}`
      continue
    }
    const body = request.body ?? ''
    const at = body.indexOf(c.canary)
    if (at < 0) {
      refusal = 'no_mutation_canary_slot'
      continue
    }
    return {
      owner,
      url: `${c.exchange.origin}${request.pathAndQuery}`,
      endpoint: `${method} ${c.exchange.origin}${normalizePathTemplate(path)}`,
      replay: {
        trigger: 'write_replay',
        remap:
          c.address.kind === 'parent_fk'
            ? 'secondary_fk_swap'
            : disposable
              ? 'disposable_twin_write'
              : 'sibling_replay',
        prober: prober.id,
        controlPeer: seats?.controlPeer.id ?? null,
        method,
        body: {
          kind: 'canary_swap',
          contentType: contentTypeOf(c.exchange),
          before: body.slice(0, at),
          after: body.slice(at + c.canary.length),
        },
      },
    }
  }
  return refusal
}

/**
 * The explore round's write replay plan (module doc): every deduplicated candidate remapped onto an untouched peer row,
 * or its refusal. Pure over its input: the caller counts the refusals and lists the rows.
 */
export function planWriteReplays(input: WriteReplayPlanInput): WriteReplayPlan {
  const { candidates, refused, unaddressable } = candidatesOf(input)
  const writers = servedWritersOf([
    ...input.wire.map(e => ({ ...e, actor: e.actorPersona })),
    ...input.run,
  ])
  const rows: WriteReplayRow[] = []
  for (const c of candidates) {
    const out = remapOf(input, writers, c)
    if (typeof out === 'string') refused.push(out)
    else rows.push(out)
  }
  return { rows, refused, unaddressable }
}
