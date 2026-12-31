/**
 * agy-node-lost-retry: one re-placement of a remote agy job whose node was lost (power-cut G3).
 *
 * A remote agy job runs as its own run-batch batch, tied to one node from the moment that node takes it. When it dies
 * the batch ends with the infra exit (INFRA_FAULT_EXIT 75): `node_lost` (ssh 255 plus a failed re-probe) or
 * `launch_failed` after the job started. It also ends that way before the job starts, when agy-session-start's live
 * probe finds every placed node offline (`nodes-offline`). run-batch cannot retry on a sibling (the batch gave the others up).
 * Left alone, the stream stays pinned to a dead node and every later dispatch blocks on AGY_PINNED_NODE_UNAVAILABLE.
 *
 * So kovo-dispatch re-places such a row ONCE: it refreshes the agy registry at once (offline trigger) so the lost
 * node reads offline, then re-plans the job with `--agy-move-session`. The move is explicit: AGY_NODE_LOST_RETRY names
 * the node it moves from. The re-plan ranks only nodes that qualify in the refreshed registry, and job start probes
 * them live again. A second infra exit is final: the retry runs through executePlan, never through this hook again.
 */
import { agyPlacementOf } from './agy-node-registry.mts'
import { INFRA_FAULT_EXIT } from './merge-infra-verdict.mts'

/** Log event of a performed agy node_lost re-placement. */
export const AGY_NODE_LOST_RETRY = 'AGY_NODE_LOST_RETRY'

type Row = { readonly stream: string; readonly exit: number; readonly node?: string | null }
type Outcome<R> = Readonly<{ kind: 'row'; row: R }> | Readonly<{ kind: 'refused'; reason: string }>

/**
 * Re-place every remote agy row that ended with INFRA_FAULT_EXIT once. `rerun` executes the re-planned single-job
 * opts; `refreshOffline` refreshes the agy registry (never throws). Returns the rows with each retried row replaced
 * (`retried: 'agy-node-lost'`), and whether anything changed.
 */
export async function retryAgyNodeLost<
  R extends Row,
  J extends { stream: string },
  O extends { jobs: readonly J[] },
>(
  rows: readonly R[],
  planJobs: readonly { stream: string; placement?: unknown }[],
  opts: O,
  d: {
    rerun: (o: O & { agyMoveSession: true }) => Promise<Outcome<R>>
    refreshOffline: (nodes: readonly string[]) => Promise<unknown>
    say: (line: string) => void
  },
): Promise<{ changed: boolean; rows: R[] }> {
  const out = [...rows]
  let changed = false
  for (const [i, row] of rows.entries()) {
    const pj = planJobs.find(j => j.stream === row.stream)
    const job = opts.jobs.find(j => j.stream === row.stream)
    if (row.exit !== INFRA_FAULT_EXIT || !pj || !job || agyPlacementOf(pj)?.kind !== 'remote')
      continue
    const lost = row.node && row.node !== 'local' ? row.node : null
    if (lost) await d.refreshOffline([lost])
    d.say(
      `[kovo-dispatch] ${AGY_NODE_LOST_RETRY} job=${row.stream} from_node=${lost ?? '-'} exit=${row.exit} (1/1)`,
    )
    const next = await d.rerun({ ...opts, jobs: [job], agyMoveSession: true })
    if (next.kind === 'refused') {
      d.say(
        `[kovo-dispatch] ${AGY_NODE_LOST_RETRY}_SKIPPED job=${row.stream} reason=${JSON.stringify(next.reason)}`,
      )
      continue
    }
    d.say(
      `[kovo-dispatch] ${AGY_NODE_LOST_RETRY}_DONE job=${row.stream} node=${next.row.node ?? '-'} exit=${next.row.exit}`,
    )
    out[i] = { ...next.row, retried: 'agy-node-lost' }
    changed = true
  }
  return { changed, rows: out }
}
