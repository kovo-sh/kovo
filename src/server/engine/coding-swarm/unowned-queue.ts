/**
 * The Root's one queue of unowned operations, as every `wait_for_workers` result carries it: each operation with a proof
 * family still open that no agent holds a claimed board lead on. Raw rows in first-seen order (Harness Law 3): nothing is
 * ranked, clipped, assigned or gated, and the host starts no worker on one. Rows that differ only by the query of one REST
 * path are one handler to work on, so they read as one row; the ledger keeps each operation's own record.
 *
 * The Root's history is append-only, so a delivery states only what the live context does not hold yet: new and changed
 * rows, and the operations that left. A checkpoint reset (`restart`) states the whole queue again.
 */
import { isQueryVariant } from '../../core/coverage/operation-identity.ts'
import { surfaceOperationOf } from '../../core/url/lead-operation-key.ts'
import { withOperationSuffix } from '../../protocol/operation-key.ts'
import { assertNever } from './seam-contracts.ts'
import type { BoardLeadRow } from './board-lead-lifecycle.ts'
import { operationMatchesLeadRoute } from './swarm-board.ts'
import {
  OPEN_ON_EVERY_OPERATION,
  PERSONA_COVERAGES,
  type OpenOperationRow,
  type PersonaCoverage,
} from './unproved-operations.ts'

/** One delivery. `total` = `rows.length + unchanged`: every row is here or was in an earlier delivery of this context. */
export interface UnownedQueueDelivery {
  readonly total: number
  /** Rows an earlier delivery already stated as they still stand. */
  readonly unchanged: number
  /**
   * `METHOD /template @<origin>` of each row that left: judged in every family, its lead claimed, or now read under its
   * handler's row (or, the last variant left of one, under its own spelling).
   */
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

/** The path a row is worked on under: a query variant's bare REST path, else its own exact spelling. */
function handlerPathOf({ method, pathTemplate }: OpenOperationRow): string {
  const op = surfaceOperationOf(method, pathTemplate, 'source')
  return op !== null && isQueryVariant(op)
    ? withOperationSuffix(op.template, op.opId)
    : pathTemplate
}

const strongerOf = (a: PersonaCoverage, b: PersonaCoverage): PersonaCoverage =>
  PERSONA_COVERAGES.indexOf(a) <= PERSONA_COVERAGES.indexOf(b) ? a : b

/** Two rows of one handler as one: every persona's statuses, every attempt and every family still open on either. */
function mergedRow(a: OpenOperationRow, b: OpenOperationRow): OpenOperationRow {
  const statuses = new Map(Object.entries(a.answeringPersonas))
  for (const [persona, drawn] of Object.entries(b.answeringPersonas))
    statuses.set(persona, [...new Set([...(statuses.get(persona) ?? []), ...drawn])])
  return {
    method: a.method,
    pathTemplate: handlerPathOf(a),
    origin: a.origin,
    answeringPersonas: Object.fromEntries(statuses),
    personaCoverage: strongerOf(a.personaCoverage, b.personaCoverage),
    proveAttempts: a.proveAttempts + b.proveAttempts,
    outstandingProofFamilies: OPEN_ON_EVERY_OPERATION.filter(family =>
      [a, b].some(r => r.outstandingProofFamilies.includes(family)),
    ),
  }
}

/** One row per handler, at its first row's place; a handler with one row keeps that row as it is. */
function perHandler(rows: readonly OpenOperationRow[]): OpenOperationRow[] {
  const byHandler = new Map<string, OpenOperationRow>()
  for (const row of rows) {
    const handler = `${row.origin} ${row.method} ${handlerPathOf(row)}`
    const seen = byHandler.get(handler)
    byHandler.set(handler, seen === undefined ? row : mergedRow(seen, row))
  }
  return [...byHandler.values()]
}

/** The open operations no claimed lead names, one row per handler. */
export function unownedOperationsOf(
  open: readonly OpenOperationRow[],
  leads: readonly BoardLeadRow[],
): OpenOperationRow[] {
  const held = leads
    .filter(isHeld)
    .flatMap(({ lead: { origin, route } }) => (route === null ? [] : [{ origin, route }]))
  const unheld = open.filter(row => {
    const at = { origin: row.origin, operationKey: operationOf(row) }
    return !held.some(lead => operationMatchesLeadRoute(lead, at))
  })
  return perHandler(unheld)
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
