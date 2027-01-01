import type { DatabaseSync } from 'node:sqlite'
import { err, ok, type Result } from '../core/fx/result.ts'
import {
  type Ended,
  ignore,
  type Kind,
  type Machine,
  madeBy,
  nothing,
  readState,
} from './machine.ts'

type Value = string | number
type Row = Readonly<Record<string, unknown>>
export interface Host<S extends Kind, Tools, C extends readonly [string, ...string[]]> {
  /** The store's own transactions: a change can be part of a larger one, and work starts after the outermost commit. */
  readonly store: {
    readonly client: DatabaseSync
    transaction<T>(fn: () => T, options: { behavior: 'immediate' }): T
    afterCommit(fn: () => void): void
  }
  readonly table: string
  /** How a state is stored. What `load` returns is read as a state again, so a wrong mapping cannot get in. */
  readonly columns: C
  readonly save: (state: S) => { readonly [K in keyof C]: Value }
  readonly load: (row: Row) => unknown
  /** The state of a new row, and of an id without a row. */
  readonly born: S
  readonly deletable: readonly S['kind'][]
  /** The rows of other tables that must change with the state. In the same transaction, so both happen or neither does. */
  readonly together: (id: string, from: S, to: S) => void
  readonly tools: Tools
  /** Work ended with a failure we know. */
  readonly failed: (id: string, failure: Kind) => void
  /** Something threw: a bug. */
  readonly crashed: (id: string, error: unknown) => void
}
interface Entry {
  readonly kind: string
  readonly stop: AbortController
  over: boolean
  ended: Promise<void>
}

/** The tools for one piece of work. They work until it is stopped or over, and `settled` waits for the calls it left running. */
const lend = <Tools extends object>(
  tools: Tools,
  entry: Entry,
): { readonly tools: Tools; readonly settled: () => Promise<unknown> } => {
  const calls: Promise<unknown>[] = []
  const lent = new Proxy(Object.create(null) as object, {
    get: (_, name) => {
      const tool: unknown = name in Object.prototype ? undefined : Reflect.get(tools, name)
      if (typeof tool !== 'function') return undefined
      return (...args: unknown[]): unknown => {
        entry.stop.signal.throwIfAborted()
        if (entry.over) throw new Error('This work is over')
        const result: unknown = Reflect.apply(tool, tools, args)
        if (result instanceof Promise) calls.push(result)
        return result
      }
    },
  })
  return { tools: lent as Tools, settled: () => Promise.allSettled(calls) }
}

/** Takes a table's state columns. From here on SQLite refuses every other writer of them, a second owner included. */
export function own<
  S extends Kind,
  E extends Kind,
  No extends string,
  Tools extends object,
  const C extends readonly [string, ...string[]],
>(m: Machine<S, E, No, Tools>, host: Host<S, Tools, C>) {
  const { store, table, columns, born, deletable, together, tools } = host
  const { client } = store
  const save = (s: S): readonly Value[] => host.save(s)
  const load = (row: Row): S => readState(m.states, host.load(row)) as unknown as S
  const running = new Map<string, Entry>()
  const tell = (say: () => void): void => {
    try {
      say()
    } catch {
      /* a broken log must not stop the machine */
    }
  }

  let permit: string | null = null
  const may = `${table}_permit`,
    old = columns.map(c => `OLD.${c}`).join(', '),
    now = columns.map(c => `NEW.${c}`).join(', ')
  const refuse = `BEGIN SELECT RAISE(ABORT, '${table}: only the owner of this state may write it'); END;`
  const select = `SELECT ${columns.join(', ')} FROM ${table} WHERE id = ?`
  const update = `UPDATE ${table} SET ${columns.map(c => `${c} = ?`).join(', ')} WHERE id = ?`
  const insert = `INSERT INTO ${table}(${columns.join(', ')}, id) VALUES (${columns.map(() => '?').join(', ')}, ?)`
  const read = (id: string): S => {
    const row = client.prepare(select).get(id)
    return row === undefined ? born : load(row)
  }

  /** Read, decide, store, check what was stored, change the rows that go with it: all or nothing. Then the work starts. */
  const change = (
    id: string,
    next: (now: S) => { readonly to: S } | { readonly no: No } | typeof ignore,
  ): Result<S, No> =>
    store.transaction(
      () => {
        const from = read(id),
          step = next(from)
        if (step === ignore) return ok(from)
        if ('no' in step) return err(step.no)
        const { to } = step
        if (!madeBy(m.states, to))
          throw new Error(`${table}: a rule returned something that is not a state of this machine`)
        const values = save(to)
        permit = JSON.stringify([id, ...values])
        try {
          if (Number(client.prepare(update).run(...values, id).changes) === 0)
            client.prepare(insert).run(...values, id)
        } finally {
          permit = null
        }
        if (JSON.stringify(read(id)) !== JSON.stringify(to))
          throw new Error(`${table}: ${to.kind} did not survive storing`)
        together(id, from, to)
        store.afterCommit(() => {
          settle(id)
        })
        return ok(to)
      },
      { behavior: 'immediate' },
    )

  /** Makes the work fit the stored state: keeps it when the kind is the same, else stops it and starts what is owed. */
  const settle = (id: string): void => {
    const state = read(id),
      before = running.get(id)
    if (before?.kind === state.kind && !before.over) return
    const job = m.workOf(state)
    const mine: Entry = {
      kind: state.kind,
      stop: new AbortController(),
      over: false,
      ended: Promise.resolve(),
    }
    if (job === nothing && before === undefined) return
    running.set(id, mine) // first, so nothing that reacts to the stop below can still act for the old state
    before?.stop.abort()
    const current = (): boolean => running.get(id) === mine
    const perform = async (): Promise<void> => {
      await before?.ended // the old work has really ended before the new one begins
      if (job === nothing || !current()) return
      const loan = lend(tools, mine)
      let end: Ended<S>
      try {
        end = await job.go(state, loan.tools, mine.stop.signal)
      } catch (error) {
        end = { next: s => job.crashed(s), failure: null }
        if (current())
          tell(() => {
            host.crashed(id, error)
          })
      }
      await loan.settled()
      if (!current()) return // the state has moved on: this outcome belongs to nothing
      mine.over = true
      const { next, failure } = end
      if (failure !== null)
        tell(() => {
          host.failed(id, failure)
        })
      const store1 = (to: (s: S) => S): void => {
        change(id, s => (current() ? { to: to(s) } : ignore))
      }
      try {
        store1(next)
      } catch (error) {
        tell(() => {
          host.crashed(id, error)
        })
        store1(s => job.crashed(s)) // a rule that throws, or a write that failed once, must not leave the state stuck
      }
    }
    mine.ended = perform()
      .catch((error: unknown) => {
        tell(() => {
          host.crashed(id, error)
        })
      })
      .then(() => {
        mine.over = true
        if (current()) running.delete(id)
      })
  }

  // All or nothing: the guard, and what the last server left behind. There is no restart to forget.
  if (client.isTransaction) throw new Error(`${table}: take ownership outside a transaction`)
  store.transaction(
    () => {
      client.exec(`CREATE TEMP TRIGGER ${table}_owned_update BEFORE UPDATE ON main.${table}
        WHEN (OLD.id IS NOT NEW.id OR ${columns.map(c => `OLD.${c} IS NOT NEW.${c}`).join(' OR ')}) AND ${may}(NEW.id, ${now}) IS NOT 1 ${refuse}
      CREATE TEMP TRIGGER ${table}_owned_insert BEFORE INSERT ON main.${table} WHEN ${may}(NEW.id, ${now}) IS NOT 1 AND ${may}_born(${now}) IS NOT 1 ${refuse}
      CREATE TEMP TRIGGER ${table}_owned_delete BEFORE DELETE ON main.${table} WHEN ${may}_delete(${old}) IS NOT 1 ${refuse}`)
      client.function(may, { varargs: true }, (...row) => (permit === JSON.stringify(row) ? 1 : 0))
      client.function(`${may}_born`, { varargs: true }, (...row) =>
        JSON.stringify(row) === JSON.stringify(save(born)) ? 1 : 0,
      )
      client.function(`${may}_delete`, { varargs: true }, (...row) =>
        deletable.includes(load(Object.fromEntries(columns.map((c, i) => [c, row[i]]))).kind)
          ? 1
          : 0,
      )
      for (const row of client.prepare(`SELECT id FROM ${table}`).all()) {
        const id = String(row['id'])
        change(id, s => {
          const to = m.restarted(s)
          return to === ignore ? ignore : { to }
        })
        store.afterCommit(() => {
          settle(id)
        })
      }
    },
    { behavior: 'immediate' },
  )

  return Object.freeze({
    read,
    /** The state after the event, or the reason why not. */
    send: (id: string, event: E): Result<S, No> => change(id, s => m.decide(s, event)),
  })
}
