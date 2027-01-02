/** Brings a worker into a status the way the product does: by what happens to it, never by writing the columns. */
import { randomUUID } from 'node:crypto'
import { OnWorker } from '../../src/server/storage/assignment-machine.ts'
import { assignments } from '../../src/server/storage/schema.ts'
import type { Run, Store } from '../../src/server/store.ts'

type Row = ReturnType<Store['worker']>
type Notes = Parameters<Store['updateWorker']>[1]
type Place = Notes & Partial<Pick<Row, 'lease' | 'leaseExpiresAt'>> & { status: Row['status'] }

const EVENTS = {
  paused: OnWorker.RunPaused,
  waiting_approval: OnWorker.AskApproval,
  complete: OnWorker.Finish,
  failed: OnWorker.Fail,
  canceled: OnWorker.Cancel,
} as const

export function placeWorker(
  store: Pick<Store, 'sendWorker'>,
  id: string,
  { status, lease, leaseExpiresAt, ...notes }: Place,
): Row {
  const event =
    status === 'running'
      ? OnWorker.Start({
          lease: lease ?? randomUUID(),
          until: leaseExpiresAt ?? Date.now() + 60_000,
        })
      : status === 'queued'
        ? OnWorker.PutBack()
        : EVENTS[status]()
  const answer = store.sendWorker(id, event, notes)
  if (!answer.ok) throw new Error(answer.error)
  return answer.value
}

/** Queues a row that only an older Kovo made: one for a plan step or a stored proof, or a fix check without a finding. */
export function insertOldWorker(
  store: Pick<Store, 'sendWorker' | 'db'>,
  run: Run,
  row: Pick<Row, 'phase' | 'assetId' | 'stepId' | 'title' | 'objective' | 'sourceOrigins'> &
    Partial<Pick<Row, 'parentFactIds'>>,
): Row {
  return insertWorker(store, {
    parentFactIds: [],
    ...row,
    id: randomUUID(),
    runId: run.id,
    status: 'queued',
    scopeRevision: run.scopeRevision,
    goalRevision: run.goalRevision,
    sessionId: randomUUID(),
    maxTurns: run.workerMaxTurns,
    createdAt: Date.now(),
  })
}

/** Stores a whole row, which begins `queued` as every worker does, and brings it into its status. */
export function insertWorker(
  store: Pick<Store, 'sendWorker' | 'db'>,
  { status, lease, leaseExpiresAt, ...row }: typeof assignments.$inferInsert,
): Row {
  const { id } = store.db
    .insert(assignments)
    .values({ ...row, status: 'queued' })
    .returning()
    .get()
  return placeWorker(store, id, {
    status,
    ...(lease !== undefined ? { lease } : {}),
    ...(leaseExpiresAt !== undefined ? { leaseExpiresAt } : {}),
  })
}
