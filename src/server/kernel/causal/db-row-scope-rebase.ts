/**
 * DBOP-READ-CORE M1 (seam edges E3 / E4): the DB read stage's actor-workspace scope rebase (`layer: kernel`; pure, sync,
 * zero-I/O, zero-LLM, zero-regex, zero table / column / route vocabulary). A tenant-prefixed route names the caller's
 * own workspace in its target (`/w/<actor-ws>/a/<article>/r/<review>`), so a third-tenant peer replaying the probe's
 * EXACT request is refused by the workspace membership wall, never by the object boundary. Two host-proven rewrites:
 *  - σ_ctrl (`scopeRebaseOf`): the control is the probe's request with exactly ONE decoded value swapped, the actor's
 *    workspace key for the peer's, and nothing else: owner ancestors (`a/<article>`) stay verbatim, so a parent-child
 *    `404` of a global route never stands in for a refusal. The swapped value rides one non-leaf path slot and no other
 *    raw spelling, is neither the judged key nor any target-row cell, and is attested by the host for both parties: a
 *    high-entropy key (never a small integer: `?page=1`, `/v1/` never rebase) of ONE present `sPre` row owned by the
 *    party's tenant, both rows in one table the judged table reaches up its signed declared FKs
 *    (`HostDbRowSnapshotFact` `fkEdges`; absent edges fail closed).
 *  - σ_own (`ownRebaseOf` / `rebasedParity`): the peer's own-row run swaps σ_ctrl's value, every owner ancestor the
 *    judged row's declared FK cells name for the peer row's, and the judged key for the peer's, all at once; every
 *    other decoded slot, incidental key and raw byte (target and body: `body_value_swap`) is the probe's.
 * Read mode only (`frame.mode === 'read'`); a write stage never rebases. With σ empty past the key swap, `rebasedParity`
 * is also the exact-request own-row parity (`db-row-diff-controls.ts`), so one slot-by-slot rule judges both.
 */
import type { DbFkEdge, DbRowObservation } from '../../host-db-snapshot-log.ts'
import type { AddressSlot, DecodedAddressPlanes } from '../support/object-address-planes.ts'
import {
  rebasedSpelling,
  type CustodyArm,
  type FactEvidenceProjection,
  type RebasedCarrier,
} from '../support/typed-outcome.ts'
import { isValidBaselineObjectId } from '../support/value-provenance.ts'
import { bodyText } from './adapters/authz-causal-bridge-helpers.ts'
import { norm, sameOperation, type Owner } from './db-row-diff-parties.ts'
import type { DbRowFrame } from './db-row-diff-run-vetoes.ts'
import { addressSurfaceOf, carriesToken, smallIntAddressSlot } from './db-row-ownership.ts'

type Surface = Extract<DecodedAddressPlanes, { readonly kind: 'decoded' }>
type ScopeFrame = Pick<DbRowFrame, 'mode' | 'p' | 'probe' | 'first' | 'targetTable' | 'targetPk'>

const swapOf = (from: string, to: string): RebasedCarrier =>
  Object.freeze({ kind: 'scope_rebase', from, to })

/** Present rows of the bracket's first read (rows and frontier alike; a capture that is not whole reads none). */
function presentRows(f: ScopeFrame): readonly DbRowObservation[] {
  const c = f.first.capture
  return c.kind !== 'complete'
    ? []
    : [...c.rows, ...(c.links ?? [])].filter(r => r.presence === 'present')
}

const fkEdgesOf = (f: ScopeFrame): readonly DbFkEdge[] | null =>
  f.first.capture.kind === 'complete' ? (f.first.capture.fkEdges ?? null) : null

/** The tables `table` reaches up its declared FKs (one walk over the signed edges). */
function ancestorTables(edges: readonly DbFkEdge[], table: string): ReadonlySet<string> {
  const out = new Set<string>()
  const todo = [table]
  for (let t = todo.pop(); t !== undefined; t = todo.pop())
    for (const e of edges)
      if (e.table === t && !out.has(e.refTable)) {
        out.add(e.refTable)
        todo.push(e.refTable)
      }
  return out
}

/** The two requests' decoded value slots, position by position (`null`: another shape, carrier or value type). */
function alignedSlots(a: Surface, b: Surface): (readonly [AddressSlot, AddressSlot])[] | null {
  const valueSlots = (s: Surface) => s.slots.filter(x => x.carrier.plane !== 'header')
  const [sa, sb] = [valueSlots(a), valueSlots(b)]
  if (sa.length !== sb.length || JSON.stringify(a.incidental) !== JSON.stringify(b.incidental))
    return null
  const pairs = sa.map((x, i) => [x, sb[i]!] as const)
  const same = pairs.every(
    ([x, y]) =>
      JSON.stringify(x.carrier) === JSON.stringify(y.carrier) && x.valueType === y.valueType,
  )
  return same ? pairs : null
}

/** How many decoded value slots spell `v`, or `null` when any other raw spelling carries it (a header, a body text). */
function slotCount(s: Surface, v: string): number | null {
  const n = s.slots.filter(x => x.carrier.plane !== 'header' && x.exact === v).length
  const raw = [...s.rawPlanes, ...s.incidental].filter(t => carriesToken(t, v)).length
  return raw === n ? n : null
}

/**
 * The host attests `v` as `who`'s workspace key: a high-entropy key of ONE present `sPre` row its tenant owns in a
 * judged-table FK ancestor. Returns that row's table (the scope class both σ_ctrl values must share).
 */
function scopeClass(f: ScopeFrame, v: string, who: Owner): string | null {
  const edges = fkEdgesOf(f)
  if (edges === null || !isValidBaselineObjectId(v)) return null
  const up = ancestorTables(edges, f.targetTable)
  const hits = presentRows(f).filter(r => r.pk === v)
  const [r] = hits
  const owns = r?.owner.kind === 'owned' && norm(r.owner.tenant) === who.tenant
  return hits.length === 1 && owns && up.has(r!.table) ? r!.table : null
}

/** The judged row in the bracket's first read (`null`: absent or not unique). */
function rowOf(f: ScopeFrame, pk: string): DbRowObservation | null {
  const hits = presentRows(f).filter(r => r.table === f.targetTable && r.pk === pk)
  return hits.length === 1 ? hits[0]! : null
}

/**
 * σ_ctrl (module doc): `ctrl` is the probe's request with the actor's workspace key swapped for `who`'s alone, or
 * `null`. Never an owner ancestor: neither value is the judged key or spelled by any judged-row cell.
 */
export function scopeRebaseOf(
  f: ScopeFrame,
  ctrl: CustodyArm,
  actor: Owner,
  who: Owner,
): RebasedCarrier | null {
  if (f.mode !== 'read') return null
  const { p, probe, targetPk } = f
  const [a, b] = [addressSurfaceOf(p, probe), addressSurfaceOf(p, ctrl)]
  const pairs = a === null || b === null ? null : alignedSlots(a, b)
  const diff = (pairs ?? []).filter(([x, y]) => x.exact !== y.exact)
  if (a === null || b === null || diff.length !== 1) return null
  const [x, y] = diff[0]!
  if (x.carrier.plane !== 'path' || x.carrier.terminal) return null
  const r = swapOf(x.exact, y.exact)
  const target = rowOf(f, targetPk)
  const named = (v: string): boolean =>
    v === targetPk ||
    target === null ||
    target.cells.some(c => c.value.kind === 'text' && carriesToken(c.value.spelling, v))
  if (named(r.from) || named(r.to) || slotCount(a, r.from) !== 1 || slotCount(b, r.to) !== 1)
    return null
  const scope = scopeClass(f, r.from, actor)
  if (scope === null || scope !== scopeClass(f, r.to, who)) return null
  const [qb, cb] = [bodyText(p, probe, 'request'), bodyText(p, ctrl, 'request')]
  const rebased = rebasedSpelling(probe.fact.pathAndQuery, [r])
  const bound =
    sameOperation(ctrl, probe) &&
    ctrl.fact.pathAndQuery === rebased &&
    qb !== null &&
    cb === rebasedSpelling(qb, [r])
  return bound ? r : null
}

/**
 * σ_own (module doc): `rebase`, then each owner ancestor the judged row's declared FK cells name for the peer row's,
 * then the judged key for `peerPk`; `null` when the edges are unsigned, a row or an FK cell is missing on one side, or
 * two swaps collide (every value distinct, so the simultaneous swap is one bijection).
 */
export function ownRebaseOf(
  f: ScopeFrame,
  rebase: RebasedCarrier,
  peerPk: string,
): readonly RebasedCarrier[] | null {
  const edges = fkEdgesOf(f)
  const [rb, rp] = [rowOf(f, f.targetPk), rowOf(f, peerPk)]
  if (edges === null || rb === null || rp === null) return null
  const cell = (r: DbRowObservation, column: string): string | null => {
    const hits = r.cells.filter(c => c.column === column)
    const v = hits.length === 1 ? hits[0]!.value : null
    return v?.kind === 'text' ? v.spelling : null
  }
  const out = [rebase]
  for (const e of edges.filter(x => x.table === f.targetTable)) {
    const [vb, vp] = [cell(rb, e.column), cell(rp, e.column)]
    if (vb === null && vp === null) continue
    if (vb === null || vp === null) return null
    if (vb !== vp) out.push(swapOf(vb, vp))
  }
  out.push(swapOf(f.targetPk, peerPk))
  const values = new Set(out.flatMap(s => [s.from, s.to]))
  return values.size === out.length * 2 ? Object.freeze(out) : null
}

/**
 * `own` is the probe's request with every `sigma` value swapped at once and nothing else (module doc): slot by slot,
 * carrier by carrier and value type by value type; the judged key (and `sigma[0]`) on exactly ONE slot and every other
 * swapped value on at most one, none spelled elsewhere; a small judged key's peer key bound to `own`'s one slot alone
 * (`smallIntAddressSlot`); the raw target and body agree under the same swap.
 */
export function rebasedParity(
  p: FactEvidenceProjection,
  probe: CustodyArm,
  own: CustodyArm,
  sigma: readonly RebasedCarrier[],
): boolean {
  const key = sigma.at(-1)
  const [a, b] = [addressSurfaceOf(p, probe), addressSurfaceOf(p, own)]
  const pairs = a === null || b === null ? null : alignedSlots(a, b)
  if (key === undefined || a === null || pairs === null) return false
  const to = new Map(sigma.map(s => [s.from, s.to]))
  if (!pairs.every(([x, y]) => y.exact === (to.get(x.exact) ?? x.exact))) return false
  const bound = sigma.every((s, i) => {
    const n = slotCount(a, s.from)
    return n !== null && (i === 0 || s === key ? n === 1 : n <= 1)
  })
  if (!bound) return false
  if (!isValidBaselineObjectId(key.from) && smallIntAddressSlot(p, own, key.to) === null)
    return false
  const [qb, ob] = [bodyText(p, probe, 'request'), bodyText(p, own, 'request')]
  return (
    qb !== null &&
    sameOperation(own, probe) &&
    own.fact.pathAndQuery === rebasedSpelling(probe.fact.pathAndQuery, sigma) &&
    ob === rebasedSpelling(qb, sigma)
  )
}
