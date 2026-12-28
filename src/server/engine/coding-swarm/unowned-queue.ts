/**
 * The Root's one queue of unowned operations, as every `wait_for_workers` result carries it: each operation with a proof
 * family still open that no agent holds a claimed board lead on. Raw rows in first-seen order (Harness Law 3): nothing is
 * ranked, clipped, merged, assigned or gated, and the host starts no worker on one. Each `?query` variant is its own row:
 * read under its bare path, a new one nobody sent would leave the path's row, and so the delivery, unchanged.
 *
 * The Root's history is append-only, so a delivery states only what the live context does not hold yet: new and changed
 * rows, and the operations that left. A checkpoint reset (`restart`) states the whole queue again.
 */
import { assertNever } from './seam-contracts.ts'
import type { BoardLeadRow } from './board-lead-lifecycle.ts'
import { operationMatchesLeadRoute } from './swarm-board.ts'
import type { OpenOperationRow } from './unproved-operations.ts'

/** One delivery. `total` = `rows.length + unchanged`: every row is here or was in an earlier delivery of this context. */
export interface UnownedQueueDelivery {
  readonly total: number
  /** Rows an earlier delivery already stated as they still stand. */
  readonly unchanged: number
  /** `METHOD /template @<origin>` of each operation that left: judged in every family, or its lead was claimed. */
  readonly removed: readonly string[]
  /** Rows new or changed since the previous delivery. */
  readonly rows: readonly OpenOperationRow[]
}

const operationOf = (r: OpenOperationRow): string => `${r.method} ${r.pathTemplate}`

/** Whether an agent holds the lead right now (an open one is anybody's; a settled one has no holder). */
function isHeld({ state }: BoardLeadRow): boolean {
  switch (state.kind) {
    case 'claimed':
      return true
    case 'open':
    case 'acquitted':
    case 'routed':
    case 'settled_confirmed':
      return false
    default:
      return assertNever(state, 'BoardLeadState')
  }
}

/** The open operations no claimed lead names. */
export function unownedOperationsOf(
  open: readonly OpenOperationRow[],
  leads: readonly BoardLeadRow[],
): OpenOperationRow[] {
  const held = leads
    .filter(isHeld)
    .flatMap(({ lead: { origin, route } }) => (route === null ? [] : [{ origin, route }]))
  return open.filter(row => {
    const at = { origin: row.origin, operationKey: operationOf(row) }
    return !held.some(lead => operationMatchesLeadRoute(lead, at))
  })
}

/** What the Root's live context was told of the queue (run-scoped: one per `RootOrchestrator`). */
export class UnownedQueueFeed {
  /** Each stated row's exact text, by operation and origin. */
  private stated: ReadonlyMap<string, string> = new Map()

  deliver(queue: readonly OpenOperationRow[]): UnownedQueueDelivery {
    const next = new Map<string, string>()
    const rows = queue.filter(row => {
      const name = `${operationOf(row)} @${row.origin}`
      const text = JSON.stringify(row)
      next.set(name, text)
      return this.stated.get(name) !== text
    })
    const removed = [...this.stated.keys()].filter(name => !next.has(name))
    this.stated = next
    return { total: queue.length, unchanged: queue.length - rows.length, removed, rows }
  }

  restart(): void {
    this.stated = new Map()
  }
}

/** The `wait_for_workers` JSON text: `unownedOperations` last, one row per line. */
export function renderWaitResult<
  S extends { readonly unownedOperations: UnownedQueueDelivery },
  W extends { readonly hostSummary: S },
>(result: W): string {
  const { unownedOperations, ...hostSummary } = result.hostSummary
  const { rows, ...counts } = unownedOperations
  const facts = JSON.stringify({ ...result, hostSummary }, null, 1)
  const lines = rows.map(row => `\n  ${JSON.stringify(row)}`).join(',')
  const queue = `${JSON.stringify(counts).slice(0, -1)},"rows":[${lines}]}`
  return `${facts.slice(0, -'\n}'.length)},\n "unownedOperations": ${queue}\n}`
}
