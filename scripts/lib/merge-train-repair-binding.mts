/**
 * Orphan-repair ticket binding. The merge-train orphan sweep (merge-train-orphan-sweep.mts) launches each unattended
 * repair `kovo-dispatch` with the ticket generation it was dispatched for — `{ branch, dispatchedAt }`, where
 * `dispatchedAt` is the ticket's `orphanRepairAt` stamp — in ORPHAN_REPAIR_BINDING_ENV. Every merge-train enqueue of
 * that branch from the repair's process tree (createDagMergeTrain, the `enqueue` CLI) and the sweep's own repair
 * hand-off carry the binding to enqueueBranch, which refuses it under the queue lock when an operator parked the
 * ticket (merge-status isParkedTicket with an operator-parked status: drop, supersession, held decision) at or after
 * the dispatch stamp. A repair that finishes after its branch was dropped therefore never re-arms it. The refusal is
 * a `REPAIR_ENQUEUE_REFUSED` record in the `--status` dispatch-rejection ledger. An enqueue without the binding (a
 * human, a room, a later dispatch) is never affected.
 */
import { isParkedTicket, OPERATOR_PARKED_STATUSES } from './merge-status.mts'
import { resolveStateDir } from './post-merge-review-ledger.mts'

type Env = Record<string, string | undefined>

export const ORPHAN_REPAIR_BINDING_ENV = 'KOVO_ORPHAN_REPAIR_BINDING'
export const REPAIR_ENQUEUE_REFUSED = 'REPAIR_ENQUEUE_REFUSED'

/** The ticket generation one orphan repair was dispatched for. */
export interface RepairBinding {
  readonly branch: string
  readonly dispatchedAt: string
}

/** The launch env of a repair bound to `binding`. */
export function repairBindingEnv(env: Env, binding: RepairBinding): Env {
  return { ...env, [ORPHAN_REPAIR_BINDING_ENV]: JSON.stringify(parseBinding(binding)) }
}

function parseBinding(raw: unknown): RepairBinding {
  const b = raw as Partial<RepairBinding> | null
  if (
    !b ||
    typeof b !== 'object' ||
    typeof b.branch !== 'string' ||
    !b.branch ||
    typeof b.dispatchedAt !== 'string' ||
    !Number.isFinite(Date.parse(b.dispatchedAt))
  )
    throw new Error(`malformed ${ORPHAN_REPAIR_BINDING_ENV} ${JSON.stringify(raw)}`)
  return { branch: b.branch, dispatchedAt: b.dispatchedAt }
}

/**
 * The binding that applies to an enqueue of `branch` (null: unbound — no binding, or one for another branch). A
 * malformed binding throws: a repair never silently enqueues unbound.
 */
export function repairBindingFor(env: Env, branch: string): RepairBinding | null {
  const raw = env[ORPHAN_REPAIR_BINDING_ENV]
  if (raw === undefined || raw === '') return null
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch (err) {
    throw new Error(`malformed ${ORPHAN_REPAIR_BINDING_ENV}: ${(err as Error).message}`)
  }
  const binding = parseBinding(parsed)
  return binding.branch === branch ? binding : null
}

/** The ticket fields the refusal reads (merge-train-queue entries). */
export interface BoundTicket {
  readonly state?: unknown
  readonly status?: unknown
  readonly updatedAt?: unknown
  readonly reason?: unknown
}

/**
 * Why a bound enqueue over `cur` is refused (null = allowed): the ticket is operator-parked and was parked at or
 * after the repair's dispatch (an unreadable park stamp fails closed). A ticket a human re-enqueued since is no longer
 * parked, so the repair may follow it, except after an operator drop, which is recorded apart from the ticket and still
 * refuses the repair (merge-train-operator-drop.mts).
 */
export function repairEnqueueRefusal(
  cur: BoundTicket | undefined,
  binding: RepairBinding,
): string | null {
  if (!cur || !isParkedTicket(cur) || !OPERATOR_PARKED_STATUSES.includes(String(cur.status)))
    return null
  const parkedAt = Date.parse(String(cur.updatedAt))
  if (Number.isFinite(parkedAt) && parkedAt < Date.parse(binding.dispatchedAt)) return null
  return (
    `ticket ${String(cur.state)}/${String(cur.status)} at ${String(cur.updatedAt)} after the repair was ` +
    `dispatched at ${binding.dispatchedAt}: ${String(cur.reason ?? '')}`
  )
}

/**
 * Ledger one refused repair enqueue (print + `--status` dispatch-rejection record). dispatch-rejections.mts is loaded
 * on use: its import graph re-enters merge-train-queue.mjs, which imports this module.
 */
export async function recordRepairEnqueueRefusal(
  env: Env,
  rec: { branch: string; sha: string; stream: string; message: string },
  say: (line: string) => void,
): Promise<void> {
  say(`merge-train: ${REPAIR_ENQUEUE_REFUSED} branch=${rec.branch} sha=${rec.sha.slice(0, 12)}`)
  const { appendDispatchRejection } = await import('./dispatch-rejections.mts')
  const dir = resolveStateDir(env as NodeJS.ProcessEnv)
  const ledger = {
    ts: new Date().toISOString(),
    stream: rec.stream,
    streams: [rec.stream],
    reason: REPAIR_ENQUEUE_REFUSED,
    message: rec.message,
    branch: rec.branch,
    sha: rec.sha,
    pid: process.pid,
  }
  const code = appendDispatchRejection(dir, ledger)
  if (code !== null) say(`merge-train: REPAIR_ENQUEUE_LEDGER_WRITE_FAILED dir=${dir} error=${code}`)
}
