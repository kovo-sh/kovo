/**
 * Live Next.js Server Action ledger for Phase 0.
 *
 * A Server Action is invoked as `POST <pageRoute>` + `Next-Action: <id>`. The ledger records only ids observed on the
 * wire (a captured browser request frame carrying the header); it never scrapes client bundles, flight payloads or
 * build manifests for ids, export names or page routes. Export-name pairing is the LLM's job over the
 * `server-action-declarations.ts` codec output and live traffic.
 */
import type { Store } from '../store.ts'
import { NEXT_ACTIONS_PER_ORIGIN_MAX } from '../run-safety-budgets.ts'

const ACTION_ID_RE = /^[0-9a-f]{40,42}$/i

/** Physical per-origin action ceiling (registered in `run-safety-budgets.ts`); overflow is counted as `dropped`. */
export const MAX_NEXT_ACTIONS_PER_ORIGIN = NEXT_ACTIONS_PER_ORIGIN_MAX

export interface NextServerActionHint {
  origin: string
  /** Live `Next-Action` header value. */
  actionId: string
  /** Page route the action was POSTed to on the wire. */
  pageRoute?: string
  headerHint: 'Next-Action'
}

/** Per-run accumulator of live `Next-Action` ids keyed by `(origin, actionId)`; one bounded fact per origin. */
export class NextServerActionLedger {
  private readonly byOrigin = new Map<string, Map<string, NextServerActionHint>>()
  private dropped = 0
  private observed = 0

  /**
   * A browser request frame carried `Next-Action: <id>`: record the id bound to the page route it was POSTed to (an
   * already-known route is kept). `null` for a malformed id or a full origin bucket (counted as dropped).
   */
  addObserved(input: { origin: string; actionId: string; pageRoute?: string }): NextServerActionHint | null {
    const actionId = input.actionId.trim().toLowerCase()
    const page = input.pageRoute?.split(/[?#]/, 1)[0] || undefined
    if (!ACTION_ID_RE.test(actionId)) return null
    const bucket = this.byOrigin.get(input.origin) ?? new Map<string, NextServerActionHint>()
    this.byOrigin.set(input.origin, bucket)
    let hint = bucket.get(actionId)
    if (!hint) {
      if (bucket.size >= MAX_NEXT_ACTIONS_PER_ORIGIN) {
        this.dropped += 1
        return null
      }
      hint = { origin: input.origin, actionId, headerHint: 'Next-Action' }
      bucket.set(actionId, hint)
      this.observed += 1
    }
    if (page && page.startsWith('/') && !hint.pageRoute) hint.pageRoute = page
    return hint
  }

  hints(): NextServerActionHint[] {
    return [...this.byOrigin.values()].flatMap(bucket => [...bucket.values()])
  }

  /** Persist one structured fact per origin (worker briefs / planner snapshot); no-op without a run + assignment row. */
  flush(storage: Pick<Store, 'run' | 'worker' | 'addFact' | 'event'>, runId: string, assignmentId: string | undefined): number {
    const all = this.hints()
    if (all.length === 0) return 0
    storage.event(runId, 'phase0.next_server_actions', `Phase-0 observed ${all.length} live Next.js Server Action id(s).`, {
      actions: all.length,
      withPageRoute: all.filter(h => h.pageRoute).length,
      dropped: this.dropped,
      observed: this.observed,
    })
    const runRow = storage.run(runId)
    const assignmentRow = assignmentId ? storage.worker(assignmentId) : undefined
    if (!runRow || !assignmentRow) return 0
    let facts = 0
    for (const [origin, bucket] of this.byOrigin) {
      const hints = [...bucket.values()]
      if (hints.length === 0) continue
      try {
        storage.addFact(runRow, assignmentRow, {
          kind: 'note',
          origin,
          summary: `${hints.length} live Next-Action id(s) observed on ${origin}.`,
          // Every ledger hint (already bounded by MAX_NEXT_ACTIONS_PER_ORIGIN; overflow counted as `dropped`).
          data: { subkind: 'next_server_actions', origin, actions: hints },
          sourceOrigins: [origin],
        })
        facts += 1
      } catch (err) {
        storage.event(runId, 'phase0.next_server_actions_fact_failed', `Could not persist Next.js Server Action fact for ${origin}.`, {
          origin,
          error: err instanceof Error ? err.message : String(err),
        })
      }
    }
    return facts
  }
}
