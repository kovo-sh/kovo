/**
 * The coord-backlog `pull` row of one bounded orphan-repair escalation (merge-train-orphan-sweep.mts `escalateOrphan`).
 *
 * Scope: the branch diff plus the ticket's concrete lease paths (`isConcreteRepoPath`, the predicate the backlog's
 * `files[]` validation applies): glob and directory-prefix (`dir/`) lease entries are valid leases but name no file,
 * and the branch diff already names the concrete files under them.
 *
 * Files that only ENQUEUE_AUTOFIX and the merge train write are left out: the dispatcher refuses every lease that names one.
 *
 * Never throws: a row that cannot be built or written is returned as `unwritable` with its error, so the escalation
 * still settles on the ticket and its single ledger record carries the row error instead of re-firing every tick.
 */
import {
  addItem,
  defaultBacklogPath,
  isConcreteRepoPath,
  mutateBacklog,
  validateInput,
} from './coord-backlog.mts'
import { isAutofixOwnedLeasePath } from './dispatch-lease-rules.mts'
import type { EscalateDecision } from './kovo-dispatch-gate-repair.mts'
import { changedFiles, recordOrphanRepairFailure } from './merge-train-orphan-lock.mts'

export type EscalationRow =
  | { readonly kind: 'filed'; readonly id: string }
  /** No file a worker may lease (unreadable diff, or regenerated files only): the escalation stays on ticket + ledger. */
  | { readonly kind: 'none' }
  | { readonly kind: 'unwritable'; readonly error: string }

export interface EscalationRowInput {
  readonly repo: string
  readonly env: Record<string, string | undefined>
  readonly branch: string
  readonly sha: string
  readonly leaseGlobs: readonly string[]
  readonly decision: EscalateDecision
  readonly at: string
}

const REF_PREFIX = 'orphan-repair-escalation:'
const refOf = (branch: string, sha: string) => `${REF_PREFIX}${branch}@${sha}`

/** The branch an escalation row is about; null for every other row. */
export function escalatedBranch(ref: string | undefined): string | null {
  if (!ref?.startsWith(REF_PREFIX)) return null
  const at = ref.lastIndexOf('@')
  return at > REF_PREFIX.length ? ref.slice(REF_PREFIX.length, at) : null
}

export function fileEscalationRow(i: EscalationRowInput): EscalationRow {
  const concrete = i.leaseGlobs.filter(isConcreteRepoPath)
  const changed = changedFiles(i.repo, 'refs/heads/main', i.sha) ?? []
  const files = [...new Set([...changed, ...concrete])].filter(f => !isAutofixOwnedLeasePath(f))
  if (files.length === 0) return { kind: 'none' }
  const d = i.decision
  const summary = `Own merge-gate failure of ${i.branch} @ ${i.sha.slice(0, 12)}: bounded repair escalated ${d.reason} (${d.detail})`
  const ref = refOf(i.branch, i.sha)
  const row = { source: 'merge-train', track: 'infra', priority: 'p1', urgency: 'pull', ref }
  try {
    const input = validateInput({ ...row, files, summary }, i.repo)
    const id = mutateBacklog(defaultBacklogPath(i.env), items => {
      const out = addItem(items, input, i.at)
      return { items: out.items, result: out.item.id }
    })
    return { kind: 'filed', id }
  } catch (err) {
    return { kind: 'unwritable', error: err instanceof Error ? err.message : String(err) }
  }
}

/** Say one escalation on the --status ledger and the sweep's log, naming its backlog row. */
export function announceEscalation(
  i: EscalationRowInput & { readonly stream: string; readonly say: (line: string) => void },
  row: EscalationRow,
): void {
  const { stream, branch, sha, decision: d } = i
  const backlog = row.kind === 'filed' ? row.id : 'none'
  const message =
    row.kind === 'unwritable' ? `${d.detail} (backlog row not written: ${row.error})` : d.detail
  const rec = { ts: i.at, stream, streams: [stream], branch, sha, pid: process.pid }
  const why = { reason: `ORPHAN_REPAIR_ESCALATED:${d.reason}`, message, backlog }
  recordOrphanRepairFailure(i.env, { ...rec, ...why }, i.say)
  i.say(
    `merge-train: ORPHAN_REPAIR_ESCALATED branch=${branch} sha=${sha.slice(0, 12)} reason=${d.reason} backlog=${backlog}`,
  )
}
