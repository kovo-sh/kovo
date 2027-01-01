import type { DatabaseSync } from 'node:sqlite'
import { err, ok, type Result } from '../core/fx/result.ts'
import {
  type Name,
  type Names,
  ownedRows,
  type Row,
  type Value,
} from '../storage/repos/owned-rows.ts'
import { ignore, type Kind, type Machine, type Step } from './machine.ts'

export interface Host<S extends Kind, T extends string, C extends readonly string[]> {
  /** The store's own transactions: a change can be part of a larger one. */
  readonly store: {
    readonly client: DatabaseSync
    transaction<R>(fn: () => R, options: { behavior: 'immediate' }): R
  }
  readonly table: Name<T>
  /** How a state is stored. What `load` returns is read as a state again, so a wrong mapping cannot get in. */
  readonly columns: Names<C>
  readonly save: (state: S) => { readonly [K in keyof C]: Value }
  readonly load: (row: Row) => unknown
  /** The states a new row can have. The first one is also the state of an id without a row. */
  readonly born: readonly [S, ...S[]]
  readonly deletable: readonly S['kind'][]
  /** The rows of other tables that must change with the state. In the same transaction, so both happen or neither does. */
  readonly together: (id: string, from: S, to: S) => void
}

/** Takes a table's state columns. From here on SQLite refuses every other writer of them, a second owner included. */
export function own<
  S extends Kind,
  E extends Kind,
  No extends string,
  const T extends string,
  const C extends readonly string[],
>(m: Machine<S, E, No>, host: Host<S, T, C>) {
  const { store, table, born, deletable, together } = host
  const rows = ownedRows<T, C>(store.client, table, host.columns)
  const save = (s: S): readonly Value[] => host.save(s)
  const load = (row: Row): S => m.read(host.load(row))
  const read = (id: string): S => {
    const row = rows.read(id)
    return row === undefined ? born[0] : load(row)
  }

  /** Read, decide, store, check what was stored, change the rows that go with it: all or nothing. */
  const change = (id: string, next: (now: S) => Step<S, No>): Result<S, No> =>
    store.transaction(
      () => {
        const from = read(id),
          step = next(from)
        if (step === ignore) return ok(from)
        if ('no' in step) return err(step.no)
        const { to } = step
        rows.write(id, save(to))
        if (JSON.stringify(read(id)) !== JSON.stringify(to))
          throw new Error(`${table}: ${to.kind} did not survive storing`)
        together(id, from, to)
        return ok(to)
      },
      { behavior: 'immediate' },
    )

  // All or nothing: the guard, and what the last server left behind. There is no restart to forget.
  if (store.client.isTransaction) throw new Error(`${table}: take ownership outside a transaction`)
  store.transaction(
    () => {
      rows.guard(born.map(save), row => deletable.includes(load(row).kind))
      for (const id of rows.ids()) change(id, m.restarted)
    },
    { behavior: 'immediate' },
  )

  return Object.freeze({
    read,
    /** The state after the event, or the reason why not. */
    send: (id: string, event: E): Result<S, No> => change(id, s => m.decide(s, event)),
  })
}
