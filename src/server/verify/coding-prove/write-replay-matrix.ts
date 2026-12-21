/**
 * KOVO-NEXT-P5A: the non-destructive write auto-replay matrix (`layer: verify`; selection only, the untouched kernel
 * judges every claim through the DB row-diff bracket, `prove-db-row-bracket.ts`). An explore round's live `2xx` write
 * that addressed one of its actor's OWN host-sealed rows (`sealedPlantedRowOf`: a lab plant, or an owner-FK-walk
 * adopted seed row) is a `WriteReplayCandidate`, deduplicated by `(actor, METHOD, origin + path template, address)`:
 *
 * - `pk` address: exactly ONE decoded request-target segment equals the row's high-entropy primary key
 *   (`isValidBaselineObjectId`, the kernel's own address judge), and no other sealed row shares that key;
 * - `parent_fk` address: exactly ONE request-target segment or JSON body leaf equals the parent key of one of the row's
 *   sealed FK edges (`fkParents`: the plant's own `DbSchemaGraph.foreignKeys` walk), never a column-name match.
 *
 * Each candidate is remapped onto ANOTHER principal's sealed row, never re-sent on the row the actor's own served write
 * already touched (the kernel's run-level `db_row_diff_victim_wire_write` veto would refuse it):
 *
 * - `disposable_twin_write`: an untouched row of a round-owned disposable pool persona (preferred), the target pk swapped;
 * - `siblingReplay` (`sibling_replay`): an untouched sealed row of a shared persona, the target pk swapped;
 * - `secondary_fk_swap`: a `parent_fk` candidate whose ONE parent value is swapped for the peer row's parent on the SAME
 *   declared FK edge (`fkCol` -> `parentTable`); every other byte stays the actor's.
 *
 * A remapped write carries a fresh `mutationCanary` in place of the explore-minted canary its body carried exactly once
 * (no canary slot: no candidate). `DELETE` is replayed ONLY on a disposable row, addressed by pk, with the actor's own
 * sealed row of the same table as its `peerOwn` witness, never on a row another sealed row's FK edge anchors (a tenant
 * root / org row); every replay passes `evaluateAutoReplayCustody` on its remapped bytes, so the session custody veto
 * (`AutoReplaySessionVeto`) and the lease predicate's credential / session subjects stay ironclad.
 */
import type { ExploreWriteReplay } from '../../core/ports/explore-auto-matrix.ts'
import { canonicalMethod, isReplaySafeReadMethod } from '../../core/http/method-semantics.ts'
import { parseWireJsonText } from '../../core/json/wire-json.ts'
import { normalizePathTemplate } from '../../core/url/path-shape.ts'
import { sealedPlantedRowOf, type PlantedFkEdge, type SealedPlantedRow } from '../../../domain.ts'
import { isValidBaselineObjectId } from '../../kernel/oracles/tenancy-secondary-fk.ts'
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
  type AutoReplayTarget,
} from './wire-replay-custody.ts'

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
  | { readonly kind: 'json_leaf'; readonly path: readonly (string | number)[] }

/** One deduplicated explore write addressing a host-sealed row of its own actor. */
export interface WriteReplayCandidate {
  readonly actor: CodingProvePersonaInfo
  readonly exchange: PlantedReadbackExchange
  readonly address: WriteReplayAddress
  /** The explore-minted canary the body carried exactly once (`null`: a body-less `DELETE`). */
  readonly canary: string | null
  readonly dedupKey: string
}

/** Why a candidate (or the remap of one) yields no replay row: counted, never silent. */
export type WriteReplayRefusal =
  | 'no_mutation_canary_slot'
  | 'no_untouched_peer_row'
  | 'delete_requires_disposable_twin'
  | 'parent_anchor_row'
  | 'fk_edge_undeclared'
  | `probe_${AutoReplayProbeRefusal}`
  | `custody_${AutoReplayCustodyRefusal}`

/** One admitted write replay: the peer row's owner, the prober (the candidate's actor) and the remapped request. */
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
  /** Plaintexts of every host-minted canary of the explore round (the only body slot a fresh canary replaces). */
  readonly canaries: readonly string[]
  /** The session custody's verdict on a remapped request target (`sessionVetoOf`). */
  readonly sessionVeto: (e: Pick<PlantedReadbackExchange, 'path'>) => AutoReplaySessionVeto
}

export interface WriteReplayPlan {
  readonly rows: readonly WriteReplayRow[]
  readonly refused: readonly WriteReplayRefusal[]
}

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

/** Every JSON string leaf of `v` equal to `value` (its key path). */
function leafPathsOf(
  v: unknown,
  value: string,
  at: (string | number)[] = [],
): (string | number)[][] {
  if (typeof v === 'string') return v === value ? [at] : []
  if (Array.isArray(v)) return v.flatMap((x, i) => leafPathsOf(x, value, [...at, i]))
  if (v !== null && typeof v === 'object')
    return Object.entries(v).flatMap(([k, x]) => leafPathsOf(x, value, [...at, k]))
  return []
}

/** The ONE own-row address of a write (`null`: none, or ambiguous on any axis: fail closed). */
function addressOf(
  e: PlantedReadbackExchange,
  own: readonly SealedPlantedRow[],
  allPks: ReadonlyMap<string, number>,
): WriteReplayAddress | null {
  const segments = segmentsOf(e)
  const json = jsonBodyOf(e)
  const hits: WriteReplayAddress[] = []
  for (const row of own) {
    if (isValidBaselineObjectId(row.pk)) {
      const at = indicesOf(segments, s => s === row.pk)
      if (at.length === 1 && allPks.get(row.pk) === 1)
        hits.push({ kind: 'pk', row, segment: at[0]! })
    }
    for (const edge of row.fkParents) {
      if (!isValidBaselineObjectId(edge.parentPk)) continue
      const seg = indicesOf(segments, s => s === edge.parentPk)
      const leaves = leafPathsOf(json, edge.parentPk)
      if (seg.length + leaves.length !== 1) continue
      const slot: FkSlot =
        seg.length === 1
          ? { kind: 'segment', index: seg[0]! }
          : { kind: 'json_leaf', path: leaves[0]! }
      hits.push({ kind: 'parent_fk', row, edge, slot })
    }
  }
  return hits.length === 1 ? hits[0]! : null
}

/** The explore canary the write's body carried exactly once (`null`: none, several, or repeated). */
function canaryOf(e: PlantedReadbackExchange, canaries: readonly string[]): string | null {
  const body = e.requestBody ?? ''
  const carried = canaries.filter(c => c !== '' && body.includes(c))
  if (carried.length !== 1) return null
  const c = carried[0]!
  return body.indexOf(c) === body.lastIndexOf(c) ? c : null
}

/** Capture: every deduplicated live `2xx` write addressing one of its actor's own sealed rows (module doc). */
function candidatesOf(input: WriteReplayPlanInput): {
  readonly candidates: WriteReplayCandidate[]
  readonly refused: WriteReplayRefusal[]
} {
  const allPks = new Map<string, number>()
  for (const p of input.personas)
    for (const r of sealedRowsOf(p)) allPks.set(r.pk, (allPks.get(r.pk) ?? 0) + 1)
  const seen = new Set<string>()
  const candidates: WriteReplayCandidate[] = []
  const refused: WriteReplayRefusal[] = []
  for (const e of input.wire) {
    if (isReplaySafeReadMethod(e.method) || !isHttp2xx(e.status)) continue
    const actor = input.personas.find(p => norm(p.id) === norm(e.actorPersona))
    if (actor === undefined) continue
    const address = addressOf(e, sealedRowsOf(actor), allPks)
    if (address === null) continue
    const method = canonicalMethod(e.method)
    const dedupKey = [
      norm(actor.id),
      `${method} ${e.origin}${normalizePathTemplate(e.path)}`,
      address.kind,
      address.row.table,
    ].join('\u0000')
    if (seen.has(dedupKey)) continue
    seen.add(dedupKey)
    const canary = method === 'DELETE' ? null : canaryOf(e, input.canaries)
    if (method !== 'DELETE' && canary === null) {
      refused.push('no_mutation_canary_slot')
      continue
    }
    candidates.push({ actor, exchange: e, address, canary, dedupKey })
  }
  return { candidates, refused }
}

/** Whether any recorded request of the wire names `pk` (a touched row is never a shadow target). */
const touched = (wire: readonly PlantedReadbackExchange[], pk: string): boolean =>
  wire.some(e => e.pathAndQuery.includes(pk) || (e.requestBody ?? '').includes(pk))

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

function setLeaf(v: unknown, path: readonly (string | number)[], value: string): unknown {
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
        case 'json_leaf':
          return {
            pathAndQuery: e.pathAndQuery,
            body: JSON.stringify(setLeaf(jsonBodyOf(e), address.slot.path, edge.parentPk)),
          }
        default:
          return assertNever(address.slot, 'FkSlot')
      }
    }
    default:
      return assertNever(address, 'WriteReplayAddress')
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

/** Remap one candidate (module doc): the first admitted untouched peer row, else the first refusal met. */
function remapOf(
  input: WriteReplayPlanInput,
  c: WriteReplayCandidate,
): WriteReplayRow | WriteReplayRefusal {
  const method = canonicalMethod(c.exchange.method)
  let refusal: WriteReplayRefusal = 'no_untouched_peer_row'
  for (const { owner, row } of peerRowsOf(input, c)) {
    const disposable = owner.lifecycle === 'round_owned_disposable'
    if (method === 'DELETE' && (!disposable || c.address.kind !== 'pk')) {
      refusal = 'delete_requires_disposable_twin'
      continue
    }
    if (anchorsAnother(input.personas, row)) {
      refusal = 'parent_anchor_row'
      continue
    }
    const request = remappedRequestOf(c, row)
    if (request === null) {
      refusal = 'fk_edge_undeclared'
      continue
    }
    const target: AutoReplayTarget = disposable
      ? {
          kind: 'disposable_row',
          peerOwn: {
            kind: 'witnessed',
            persona: c.actor.id,
            table: c.address.row.table,
            pk: c.address.row.pk,
          },
        }
      : { kind: 'recorded_row' }
    const path = new URL(request.pathAndQuery, c.exchange.origin).pathname
    const custody = evaluateAutoReplayCustody({
      request: {
        method,
        pathAndQuery: request.pathAndQuery,
        requestHeaders: c.exchange.requestHeaders,
        requestBody: request.body,
      },
      sessionVeto: () => input.sessionVeto({ path }),
      target,
    })
    if (custody.kind === 'refused') {
      refusal = `custody_${custody.reason}`
      continue
    }
    const probe = admitAutoReplayProbe({ persona: c.actor, caller: owner, replay: custody.replay })
    if (probe.kind === 'refused') {
      refusal = `probe_${probe.reason}`
      continue
    }
    const body = request.body ?? ''
    const at = c.canary === null ? -1 : body.indexOf(c.canary)
    if (c.canary !== null && at < 0) {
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
        prober: c.actor.id,
        method,
        body:
          c.canary === null
            ? { kind: 'empty' }
            : {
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
  const { candidates, refused } = candidatesOf(input)
  const rows: WriteReplayRow[] = []
  for (const c of candidates) {
    const out = remapOf(input, c)
    if (typeof out === 'string') refused.push(out)
    else rows.push(out)
  }
  return { rows, refused }
}
