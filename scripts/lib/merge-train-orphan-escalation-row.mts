/**
 * The coord-backlog `pull` row of one bounded orphan-repair escalation (merge-train-orphan-sweep.mts `escalateOrphan`).
 *
 * Scope: the branch diff plus the ticket's concrete lease paths (`isConcreteRepoPath`, the predicate the backlog's
 * `files[]` validation applies): glob and directory-prefix (`dir/`) lease entries are valid leases but name no file,
 * and the branch diff already names the concrete files under them.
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
import type { EscalateDecision } from './kovo-dispatch-gate-repair.mts'
import { changedFiles } from './merge-train-orphan-lock.mts'

export type EscalationRow =
  | { readonly kind: 'filed'; readonly id: string }
  /** An unreadable diff and no concrete lease name no file: the escalation stays on the ticket + ledger only. */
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

export function fileEscalationRow(i: EscalationRowInput): EscalationRow {
  const concrete = i.leaseGlobs.filter(isConcreteRepoPath)
  const changed = changedFiles(i.repo, 'refs/heads/main', i.sha) ?? []
  const files = [...new Set([...changed, ...concrete])]
  if (files.length === 0) return { kind: 'none' }
  const d = i.decision
  const summary = `Own merge-gate failure of ${i.branch} @ ${i.sha.slice(0, 12)}: bounded repair escalated ${d.reason} (${d.detail})`
  const ref = `orphan-repair-escalation:${i.branch}@${i.sha}`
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
