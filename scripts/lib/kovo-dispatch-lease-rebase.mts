/**
 * Lease-rebase backlog rows. The pre-landing lease gate (kovo-dispatch-dag-lease.mjs `leaseLandingVerdict`) refuses
 * a leased implement branch it cannot land (`DAG_LEASE_VIOLATION ... (preserved; not landed)`: a landing fence or a
 * lease-bound admission that left its lease) and attaches the evidence as `row.leaseViolation`. The dispatcher hands every such row (worker exit 0, refused ONLY by
 * the lease) to `fileLeaseRebase`, which adds ONE idempotent `p1/pull` coord-backlog row `lease-rebase-<stream>` whose
 * `files` cover the original lease plus every observed out-of-lease file, so coord-backlog-drainer re-dispatches the
 * preserved branch's change under the widened lease on its next tick.
 *
 *   - `files`: concrete lease paths, plus the branch's touched files a glob lease entry covers (backlog files are
 *     concrete paths), plus the out-of-lease files; never an autofix-owned file (dispatch-lease-rules.mts
 *     `AUTOFIX_OWNED_LEASE_PATHS`: the timing seed and the train-regenerated ratchet baselines, which no worker leases).
 *   - Fail closed: an overrun the landing gate refused at a landing fence (kernel boundary, unreadable kernel manifest,
 *     train-owned generated JSON) never widens a lease automatically (`fenced_overrun`); it stays with the coordinator.
 *   - Idempotent per refused head: the id is `lease-rebase-<stream>-<head sha12>`, so only an exact duplicate (same
 *     stream AND head, any status) is left untouched (`exists`); a later refused head of a reused stream name (its
 *     earlier row already `done`) files a fresh row. A row with no known head keys on the stream alone.
 */
import { createHash } from 'node:crypto'
import {
  type BacklogInput,
  type BacklogItem,
  addItem,
  defaultBacklogPath,
  mutateBacklog,
} from './coord-backlog.mts'
import { isAutofixOwnedLeasePath } from './dispatch-lease-rules.mts'
import { LANDING_FENCE_REASON } from './kovo-dispatch-optimistic-lease.mts'

const { fileInLease } = (await import(
  new URL('./kovo-dispatch-greening.mjs', import.meta.url).href
)) as { fileInLease(file: string, lease: readonly string[]): boolean }

/** Evidence the lease gate attaches to a refused landing row. */
export interface LeaseViolationEvidence {
  readonly outOfLease: readonly string[]
  /** Every file the branch's own commits touched; null when git could not answer. */
  readonly touched: readonly string[] | null
  /** Named refusal reasons (`LANDING_FENCE_REASON` / `admission_bound_lease`); empty for a plain violation. */
  readonly reasons: readonly string[]
}

export interface LeaseRebaseSubject {
  readonly stream: string
  readonly branch: string
  readonly sha: string | null
  readonly lease: readonly string[]
  readonly violation: LeaseViolationEvidence
}

export type LeaseRebasePlan =
  | { readonly kind: 'file'; readonly input: BacklogInput & { readonly id: string } }
  | {
      readonly kind: 'refused'
      readonly reason: 'fenced_overrun' | 'no_out_of_lease_files'
      readonly detail: string
    }

/** Landing-fence refusals (kernel review lane / merge-train-owned files): never auto-widened. */
const FENCED_REASONS: ReadonlySet<string> = new Set(Object.values(LANDING_FENCE_REASON))
const ID_PREFIX = 'lease-rebase-'
/** coord-backlog id grammar: [A-Za-z0-9_-], 64 chars max (it doubles as the dispatch stream name). */
const BACKLOG_ID_CHARS = 64
const GLOB_CHAR_RE = /[*?[\]{}!\\]/

/** Head sha chars in the id (the git short-sha convention): distinct refused heads of one stream. */
const HEAD_ID_CHARS = 12

/**
 * `lease-rebase-<stream>-<head sha12>` (dots -> `-`; no head: `lease-rebase-<stream>`); an over-long id keeps a
 * stable hash suffix over stream + head. Deterministic.
 */
export function leaseRebaseId(stream: string, sha: string | null): string {
  const head = sha ? `-${sha.slice(0, HEAD_ID_CHARS)}` : ''
  const id = `${ID_PREFIX}${stream.replace(/\./g, '-')}${head}`
  if (id.length <= BACKLOG_ID_CHARS) return id
  const hash = createHash('sha256')
    .update(`${stream}@${sha ?? ''}`)
    .digest('hex')
    .slice(0, 10)
  return `${id.slice(0, BACKLOG_ID_CHARS - hash.length - 1)}-${hash}`
}

/** The backlog row for one refused landing, or why none is filed. Pure. */
export function planLeaseRebase(subject: LeaseRebaseSubject): LeaseRebasePlan {
  const { stream, branch, sha, lease, violation } = subject
  const fenced = violation.reasons.filter(r => FENCED_REASONS.has(r))
  if (fenced.length > 0)
    return { kind: 'refused', reason: 'fenced_overrun', detail: `refusal ${fenced.join(',')}` }
  const extra = violation.outOfLease.filter(f => !isAutofixOwnedLeasePath(f))
  if (extra.length === 0)
    return { kind: 'refused', reason: 'no_out_of_lease_files', detail: 'nothing outside the lease' }
  const concrete = lease.filter(g => !GLOB_CHAR_RE.test(g))
  const globs = lease.filter(g => GLOB_CHAR_RE.test(g))
  const globCovered = globs.length
    ? (violation.touched ?? []).filter(f => fileInLease(f, globs))
    : []
  const files = [...new Set([...concrete, ...globCovered, ...extra])]
    .filter(f => !isAutofixOwnedLeasePath(f))
    .sort()
  const id = leaseRebaseId(stream, sha)
  const head = sha ? ` (head ${sha.slice(0, 12)})` : ''
  const summary =
    `Land the change preserved on branch ${branch}${head}: its own commits were complete but touched ` +
    `${extra.length} file(s) outside the original lease (${extra.join(', ')}), so the merge gate kept it ` +
    `unlanded. Carry those commits onto current main as stream ${id} under the widened lease below, keep ` +
    'the behavior identical, resolve any drift against main, and re-run the targeted tests for the touched files.'
  const input: BacklogInput & { readonly id: string } = {
    id,
    source: 'kovo-dispatch',
    track: 'infra',
    priority: 'p1',
    urgency: 'pull',
    files,
    summary,
    ref: `lease-violation:${branch}${sha ? `@${sha}` : ''}`, // the addItem content dedup keys on the head too
  }
  return { kind: 'file', input }
}

export type LeaseRebaseFiling =
  | { readonly action: 'added'; readonly item: BacklogItem }
  | { readonly action: 'exists'; readonly item: BacklogItem }
  | Extract<LeaseRebasePlan, { kind: 'refused' }>

type Env = Record<string, string | undefined>

/** File the plan into `<state>/coord-backlog.jsonl` (under its lock); an existing (stream, head) id is left as is. */
export function fileLeaseRebase(
  subject: LeaseRebaseSubject,
  { env, now = () => new Date().toISOString() }: { env: Env; now?: () => string },
): LeaseRebaseFiling {
  const plan = planLeaseRebase(subject)
  if (plan.kind === 'refused') return plan
  return mutateBacklog(defaultBacklogPath(env), items => {
    const existing = items.find(i => i.id === plan.input.id)
    if (existing) return { items: null, result: { action: 'exists', item: existing } as const }
    // A same-content open row under another id absorbs it (addItem dedup): reported as `exists`.
    const added = addItem(items, plan.input, now(), { preserveTrack: true })
    const action = added.action === 'added' ? 'added' : 'exists'
    return { items: added.items, result: { action, item: added.item } as const }
  })
}

/** The one telemetry line of a filing (`LEASE_REBASE_BACKLOG`). */
export function leaseRebaseLogLine(stream: string, filing: LeaseRebaseFiling): string {
  const tag = `[kovo-dispatch] LEASE_REBASE_BACKLOG job=${stream}`
  if ('kind' in filing) return `${tag} action=refused reason=${filing.reason} (${filing.detail})`
  const { item } = filing
  return `${tag} action=${filing.action} id=${item.id} status=${item.status} files=${item.files.length}`
}

interface RefusedLandingRow {
  readonly stream: string
  readonly branch?: string | null
  readonly sha?: string | null
  readonly leaseViolation?: LeaseViolationEvidence
}

/**
 * Dispatcher hook over one executed plan's settled rows: every row the lease gate refused (it carries
 * `leaseViolation`) is filed and logged. A backlog write failure is logged with its cause (`action=error`) and never
 * changes the row's own verdict, which already failed closed.
 */
export function fileLeaseRebaseRows(
  rows: readonly RefusedLandingRow[],
  planJobs: readonly { readonly stream: string; readonly lease?: readonly string[] | null }[],
  { env, say }: { env: Env; say: (line: string) => void },
): void {
  for (const row of rows) {
    const violation = row.leaseViolation
    if (!violation || !row.branch) continue
    const lease = planJobs.find(j => j.stream === row.stream)?.lease ?? []
    const subject = {
      stream: row.stream,
      branch: row.branch,
      sha: row.sha ?? null,
      lease,
      violation,
    }
    try {
      say(leaseRebaseLogLine(row.stream, fileLeaseRebase(subject, { env })))
    } catch (err) {
      const why = err instanceof Error ? err.message : String(err)
      say(`[kovo-dispatch] LEASE_REBASE_BACKLOG job=${row.stream} action=error error=${why}`)
    }
  }
}
