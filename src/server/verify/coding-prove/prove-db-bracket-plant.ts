/**
 * Which lab database a DB bracket reads (`layer: verify`): the one its canary was located in (`LocatedTarget`), so a row
 * of a sibling database is bracketed there and a table name two databases share never blurs it. Only a sealed planted
 * row no locate named keeps the ONE database whose catalog holds every target table (`by_tables`).
 */
import type { DbPlantChoice, DbRowTarget } from '../../runtime/lab/db-row-snapshot.ts'
import { rowKey } from '../../runtime/lab/lab-db-seed-adoption-fk-walk.ts'
import type { LocatedTarget } from './prove-db-bracket-scope.ts'

/**
 * The database a bracket on `target` reads and the `targets` it reads there: a row located only in other databases is
 * left out. `null`: `target`'s key was located in several databases, so no one of them is the judged row's.
 */
export function bracketPlantOf(
  located: readonly LocatedTarget[],
  target: DbRowTarget,
  targets: readonly DbRowTarget[],
): { readonly plant: DbPlantChoice; readonly targets: readonly DbRowTarget[] } | null {
  const homes = new Map<string, Set<number>>()
  for (const l of located) {
    const key = rowKey(l.target)
    homes.set(key, (homes.get(key) ?? new Set()).add(l.plantIndex))
  }
  const [home, ...more] = homes.get(rowKey(target)) ?? []
  if (more.length > 0) return null
  if (home === undefined) return { plant: { kind: 'by_tables' }, targets }
  return {
    plant: { kind: 'pinned', plantIndex: home },
    targets: targets.filter(t => homes.get(rowKey(t))?.has(home) ?? true),
  }
}
