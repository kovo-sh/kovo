/** Brings a run into a state the way the product does: by what happens to it, never by writing the columns. */
import { On } from '../../src/server/storage/run-machine.ts'
import type { Store } from '../../src/server/store.ts'

type Row = ReturnType<Store['run']>
type Place = Parameters<Store['updateRun']>[1] & Partial<Pick<Row, 'status' | 'phase'>>

export function placeRun(
  store: Pick<Store, 'run' | 'send' | 'updateRun'>,
  id: string,
  { status, phase, ...rest }: Place,
): Row {
  if (Object.keys(rest).length > 0) store.updateRun(id, rest)
  const now = store.run(id),
    want = { status: status ?? now.status, phase: phase ?? now.phase }
  if (want.status === now.status && want.phase === now.phase) return now
  if (now.status === 'waiting') store.send(id, On.Approve({ phase: want.phase }))
  else {
    if (now.status === 'paused' || now.status === 'budget_paused')
      (store.send(id, On.Enter({ phase: 'investigation' })), store.send(id, On.Resume()))
    store.send(id, On.Enter({ phase: want.phase }))
  }
  switch (want.status) {
    case 'running':
      break
    case 'waiting':
      store.send(id, On.Ask({ phase: want.phase }))
      break
    case 'paused':
      store.send(id, On.Pause())
      break
    case 'budget_paused':
      store.send(id, On.HitBudget())
      break
    case 'stopped':
      store.send(id, On.Stop())
      break
    case 'failed':
      store.send(id, On.Fail())
      break
    case 'complete':
      store.send(id, On.Finish({ unfinished: { kind: 'none' } }))
      break
  }
  return store.run(id)
}
