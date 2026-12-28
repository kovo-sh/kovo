/**
 * The ONE foreign row a hop's addressed claimed rows name (`layer: verify`), for the write bracket
 * (`prove-db-row-bracket.ts`) and the read bracket (`prove-db-read-bracket.ts`). One addressed row is judged as is. A
 * nested route (`/parents/<p>/children/<c>`) addresses several: its object is the child only when the lab database
 * itself proves the chain, read live on the one database that holds them all:
 *   - every addressed row rides its own request-target slot under a high-entropy key;
 *   - every one is claimed for, and live-owned by, ONE same principal and tenant, never the actor's;
 *   - exactly ONE of them reaches every other through declared FKs (and never itself: a cycle names no child).
 * Two claimed rows under ONE key name no row here (`key_shared`): the write bracket settles that by what the round created
 * (`prove-db-target-binding.ts`), the read bracket by the canary the served response discloses.
 * Anything else (an actor's or unowned row among them, two unrelated rows, an unreadable database) names no target.
 * It only names what the bracket reads: the kernel re-judges it, and refuses a peer own-row run whose route still names the
 * owner's parent key (`crossMentions`), so such a bracket opens but does not confirm on that peer twin.
 * Never branches on a route, table or column name.
 */
import type { DbRowObservation } from '../../host-db-snapshot-log.ts'
import { probeAddressSlot } from '../../kernel/causal/db-row-diff-request-values.ts'
import type { DbRowRead, DbRowTarget } from '../../runtime/lab/db-row-snapshot.ts'
import { rowKey } from '../../runtime/lab/lab-db-seed-adoption-fk-walk.ts'
import { captureOn, liveOwnedRowsOf } from './prove-db-bracket-peer.ts'
import { bracketPlantOf } from './prove-db-bracket-plant.ts'
import {
  hopRequestValues,
  norm,
  roundLabPersonasOf,
  type LocatedTarget,
} from './prove-db-bracket-scope.ts'
import { boundSnapshotPort } from './prove-db-universe-port.ts'
import type { AddressingHop } from './prove-db-preseeded-target.ts'
import type { ProveHostCore } from './prove-host-core.ts'
import type { RoundState } from './prove-round-state.ts'

type CompleteRead = Extract<DbRowRead, { readonly kind: 'complete' }>

/** The keys of every read row `from` reaches upward through declared FKs (its own key only on a cycle). */
function fkAncestorsOf(read: CompleteRead, from: DbRowTarget): ReadonlySet<string> {
  const rows = new Map<string, DbRowObservation>(
    [...read.rows, ...read.links].map(r => [rowKey(r), r]),
  )
  const reached = new Set<string>()
  const queue = [rowKey(from)]
  for (let key = queue.pop(); key !== undefined; key = queue.pop()) {
    const row = rows.get(key)
    if (row === undefined) continue
    for (const { table, column, refTable } of read.fkEdges) {
      const value =
        table === row.table ? row.cells.find(c => c.column === column)?.value : undefined
      if (value?.kind !== 'text') continue
      const parent = rowKey({ table: refTable, pk: value.spelling })
      if (reached.has(parent) || !rows.has(parent)) continue
      reached.add(parent)
      queue.push(parent)
    }
  }
  return reached
}

/** The one child of a nested route's addressed rows (module doc). */
async function nestedChildOf(
  core: ProveHostCore,
  state: RoundState,
  hits: readonly DbRowTarget[],
  located: readonly LocatedTarget[],
  hop: AddressingHop,
  signal: AbortSignal,
): Promise<DbRowTarget | null> {
  const port = boundSnapshotPort(core, state)
  const values = hopRequestValues(hop)
  if (port === null || values === null) return null
  if (!hits.every(h => probeAddressSlot(values, h.pk)?.kind === 'target')) return null
  const owners = new Set(hits.map(h => JSON.stringify([h.owner?.principal, h.owner?.tenant])))
  if (owners.size !== 1 || new Set(hits.map(rowKey)).size !== hits.length) return null
  // A sealed planted row no locate named follows the database a located one pins.
  const homed = hits.find(h => located.some(l => rowKey(l.target) === rowKey(h))) ?? hits[0]!
  const placed = bracketPlantOf(located, homed, hits)
  if (placed === null || placed.targets.length !== hits.length) return null
  const ownership = { personas: roundLabPersonasOf(core) }
  const { capture } = await captureOn(port, placed.plant, hits, ownership, signal)
  if (capture.kind !== 'complete') {
    core.onCounter?.(`coding_prove.db_bracket.nested_target.${capture.kind}`)
    return null
  }
  const live = new Map(liveOwnedRowsOf([capture]).map(r => [rowKey(r), r.owner]))
  const liveOwned = (h: DbRowTarget): boolean => {
    const owner = live.get(rowKey(h))
    return owner?.principal === h.owner?.principal && owner?.tenant === h.owner?.tenant
  }
  if (!hits.every(liveOwned)) return null
  const children = hits.filter(h => {
    const above = fkAncestorsOf(capture, h)
    return hits.every(o => above.has(rowKey(o)) === (o !== h))
  })
  const child = children.length === 1 ? children[0]! : null
  core.onCounter?.(`coding_prove.db_bracket.nested_target.${child === null ? 'unproved' : 'found'}`)
  return child
}

/** The foreign row a hop's claimed rows name: one, none, or none because several share its key. */
export type ForeignTarget =
  | { readonly kind: 'row'; readonly target: DbRowTarget }
  | { readonly kind: 'none' }
  | { readonly kind: 'key_shared' }

/**
 * The ONE row of another principal among `hits`, the claimed rows the hop addresses (`none`: no such row, an actor's or
 * unowned row among them, or several that are no proved nested chain).
 */
export async function foreignTargetOf(
  core: ProveHostCore,
  state: RoundState,
  at: { readonly hits: readonly DbRowTarget[]; readonly located: readonly LocatedTarget[] },
  hop: AddressingHop,
  signal: AbortSignal,
): Promise<ForeignTarget> {
  const { hits, located } = at
  const actor = norm(hop.persona)
  if (hits.some(h => h.owner === null || h.owner.principal === actor)) return { kind: 'none' }
  if (new Set(hits.map(h => h.pk)).size !== hits.length) return { kind: 'key_shared' }
  const [only, ...more] = hits
  if (only === undefined) return { kind: 'none' }
  const target =
    more.length === 0 ? only : await nestedChildOf(core, state, hits, located, hop, signal)
  return target === null ? { kind: 'none' } : { kind: 'row', target }
}
