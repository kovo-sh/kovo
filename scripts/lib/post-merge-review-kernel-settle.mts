/**
 * How one async R3-05 kernel post-merge review attempt settles its verdict (kernel-post-merge-review.mts child), each
 * decided under the one serialized terminal writer (post-merge-review-writer.mts `commitTerminal`):
 *   - approved: enqueue the closer branch on the merge train, then `review_done { verdict: R305_APPROVED }`;
 *   - rejected: one P0 `finding` per new content id, the `POST_MERGE_P0` alarm + coord-backlog fix-forward row, then
 *     `review_done { verdict: R305_REJECTED }` + the terminal `findings_filed` in the SAME O_APPEND write;
 *   - advisory (final-round P1-only): `review_done { verdict: R305_ADVISORY }` + an id-less `findings_filed` (the range
 *     never re-runs) and ONE non-cascading p1 / pull coord-backlog row, never a P0, alarm or fix-forward.
 * A rejection's P1 advisories (`pre_existing_monotone` / `hardening_advisory` / repro-unverified) ride the same p1 row.
 */
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { appendFileSync, mkdirSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { type BacklogInput, BACKLOG_FILENAME, addItem, mutateBacklog } from './coord-backlog.mts'
import { syncGateVerdict } from './merge-infra-spawn-sync.mts'
import { assertNever, foldInfraVerdict, verdictExits } from './merge-infra-verdict.mts'
import {
  isGeneratedJsonOnlyConflict,
  resolveGeneratedReplayDetached,
} from './merge-train-manifest-conflict.mts'
import { kernelP0Id } from './post-merge-p0-id.mts'
import {
  type FindingRecord,
  type LedgerRecord,
  foldLedger,
  p0LogPath,
  resolveStateDir,
} from './post-merge-review-ledger.mts'
import { fileP0FixForward } from './post-merge-review-health.mts'
import type { RedblueFinding } from './post-merge-review-loop-log.mts'

const SCRIPTS_DIR = dirname(dirname(fileURLToPath(import.meta.url)))
const R305_APPROVED = 'R305_APPROVED'
const R305_REJECTED = 'R305_REJECTED'
const R305_ADVISORY = 'R305_ADVISORY'
const nowIso = () => new Date().toISOString()

/** 0 for a step that succeeded, else the detail of how it ended (a non-zero exit or an infra fault). */
export const exitOf = (
  r: { status: number | null; signal?: string | null; error?: Error },
  label: string,
): number | string =>
  foldInfraVerdict<number, number | string>(syncGateVerdict(r, label, verdictExits({ 0: 0 })), {
    conclusive: code => code,
    inconclusive: (_fault, detail) => detail,
  })
/** coord-backlog ids are <= 64 chars (with a `-r<n>` re-file suffix): a bounded hash of the review id, never its text. */
const hash16 = (id: string) => createHash('sha256').update(id).digest('hex').slice(0, 16)
const backlogId = (id: string) => `r305-pm-${hash16(id)}`

/** How an attempt's verdict settled under the serialized writer (post-merge-review-writer.mts `commitTerminal`). */
export type KernelSettled =
  | { readonly kind: 'skipped'; readonly prior: 'findings_filed' | 'approved' }
  | { readonly kind: 'approved' }
  | { readonly kind: 'enqueue_failed'; readonly reason: string }
  | {
      readonly kind: 'rejected'
      readonly p0: number
      readonly refound: number
      readonly backlog: string
      /** The non-cascading p1 coord-backlog row of the review's P1 advisories. */
      readonly p1Backlog: AdvisoryBacklog
    }
  | { readonly kind: 'advisory'; readonly p1: number; readonly backlog: AdvisoryBacklog }

/**
 * The p1 advisory backlog write: `filed` wrote a new row, `existing` found the identical advisory set already filed
 * (a retry of the same review), `none` had no advisories to file.
 */
export type AdvisoryBacklog =
  | { readonly kind: 'none' }
  | { readonly kind: 'filed'; readonly id: string }
  | { readonly kind: 'existing'; readonly id: string }

/** Log token for an advisory backlog write (never claims a write for an existing row). */
export function advisoryBacklogLine(b: AdvisoryBacklog): string {
  switch (b.kind) {
    case 'none':
      return 'none'
    case 'filed':
      return `filed:${b.id}`
    case 'existing':
      return `existing:${b.id}`
    default:
      return assertNeverBacklog(b)
  }
}
const assertNeverBacklog = (x: never): never => {
  throw new Error(`unhandled advisory backlog ${JSON.stringify(x)}`)
}

/** The child's identity + environment a settlement needs. */
export interface SettleOptions {
  readonly id: string
  readonly pendingSha: string
  readonly base: string
  readonly head: string
  readonly repoDir: string
  /** Orchestrator state root (coord-backlog); the ledger lives at the `gate` location of `env`. */
  readonly stateDir: string
  readonly env: NodeJS.ProcessEnv
  readonly say: (line: string) => void
}

type Range = { reviewId: string; base: string; head: string; landed: string[] }
type Decision = { rows: readonly LedgerRecord[]; value: KernelSettled }

/** A closer recut onto fresh main: its new tip, or why it could not be cut (the attempt errors; never enqueued at M). */
export type CloserRecut =
  | {
      readonly kind: 'recut'
      readonly main: string
      readonly tip: string
      readonly commits: number
    }
  | { readonly kind: 'failed'; readonly detail: string }

/**
 * Cut the approved closer branch from FRESH main (R305-FLOOD-HOLISTIC-FIX b): the reviewer worked at the landing
 * commit M (`at`), so its diff, fuzz attestation and repro gate stay `M^1..M`; its own commits (`at..branch`: the
 * corpus pin, pin signature and trailer commits) are then replayed onto the current local `main` with git plumbing
 * (`merge-tree --write-tree --merge-base` + `commit-tree`, messages and authors verbatim, no worktree) and the branch
 * ref moves by compare-and-swap. The merge train then gates exactly the closer's own additive diff on main instead
 * of a stale M base. The loop records a new true-positive case in the shared invariance baseline, so two closers cut in
 * parallel conflict there: a generated-JSON-only conflict is regenerated on the replayed tree by the train's own
 * resolver. A merge commit, any other conflict or a git fault fails (fail closed; the next landing re-runs).
 */
export function recutCloserOnMain(
  o: { readonly repoDir: string; readonly env: NodeJS.ProcessEnv },
  branch: string,
  at: string,
): CloserRecut {
  const run = (args: readonly string[], input?: string, env?: NodeJS.ProcessEnv) => {
    const r = spawnSync('git', [...args], {
      ...{ cwd: o.repoDir, env: env ?? o.env, encoding: 'utf8', input },
    })
    const fail = (why: string) =>
      ({
        ok: false,
        out: `git ${args.join(' ')} ${why}: ${String(r.stderr).trim().slice(-300)}`,
      }) as const
    // A git fault (spawn error, signal, timeout) is inconclusive: it fails the recut closed, never a clean result.
    return foldInfraVerdict<
      'ok',
      ReturnType<typeof fail> | { readonly ok: true; readonly out: string }
    >(syncGateVerdict(r, `git ${args[0]}`, verdictExits({ 0: 'ok' })), {
      conclusive: () => ({ ok: true, out: String(r.stdout).trim() }) as const,
      inconclusive: (_fault, detail) => fail(detail),
    })
  }
  const failed = (detail: string): CloserRecut => ({ kind: 'failed', detail })
  const main = run(['rev-parse', '--verify', 'refs/heads/main^{commit}'])
  const old = run(['rev-parse', '--verify', `refs/heads/${branch}^{commit}`])
  if (!main.ok || !old.ok) return failed(main.ok ? old.out : main.out)
  const list = run(['rev-list', '--reverse', '--parents', `${at}..${old.out}`])
  if (!list.ok) return failed(list.out)
  const commits = list.out
    .split('\n')
    .filter(Boolean)
    .map(l => l.split(' '))
  if (!commits.length) return failed(`${at.slice(0, 12)}..${branch} holds no reviewer commit`)
  if (commits.some(c => c.length !== 2))
    return failed(`${at.slice(0, 12)}..${branch} holds a merge commit`)
  const replayTree = (at: { base: string; onto: string; sha: string }) => {
    const { base, onto, sha } = at
    const args = ['merge-tree', '--write-tree', '--name-only', '--no-messages']
    const r = spawnSync('git', [...args, `--merge-base=${base}`, onto, sha], {
      ...{ cwd: o.repoDir, env: o.env, encoding: 'utf8' },
    })
    type Tree = { readonly ok: boolean; readonly out: string }
    const exits = verdictExits({ 0: 'clean', 1: 'conflict' })
    return foldInfraVerdict<'clean' | 'conflict', Tree>(
      syncGateVerdict(r, 'git merge-tree', exits),
      {
        conclusive: verdict => {
          const [tree = '', ...files] = String(r.stdout).split('\n').filter(Boolean)
          if (verdict === 'clean') return { ok: true, out: tree }
          if (!isGeneratedJsonOnlyConflict(files))
            return { ok: false, out: `conflict in ${files.join(', ')}` }
          const regen = resolveGeneratedReplayDetached({
            ...{ repo: o.repoDir, base, onto, own: sha, branch, env: o.env },
          })
          return regen.kind === 'resolved'
            ? { ok: true, out: regen.tree }
            : { ok: false, out: `conflict in ${files.join(', ')}: ${regen.why}` }
        },
        inconclusive: (_fault, detail) => ({ ok: false, out: detail }),
      },
    )
  }
  let parent = main.out
  for (const [sha, base] of commits as [string, string][]) {
    const tree = replayTree({ base, onto: parent, sha })
    if (!tree.ok) return failed(`replay ${sha.slice(0, 12)} onto main: ${tree.out}`)
    const meta = run(['log', '-1', '--format=%an%x00%ae%x00%aI', sha])
    const body = run(['log', '-1', '--format=%B', sha])
    if (!meta.ok || !body.ok) return failed(meta.ok ? body.out : meta.out)
    const [name, email, date] = meta.out.split('\0')
    const author = { GIT_AUTHOR_NAME: name, GIT_AUTHOR_EMAIL: email, GIT_AUTHOR_DATE: date }
    const made = run(['commit-tree', tree.out, '-p', parent, '-F', '-'], `${body.out}\n`, {
      ...o.env,
      ...author,
    })
    if (!made.ok) return failed(made.out)
    parent = made.out
  }
  const moved = run(['update-ref', `refs/heads/${branch}`, parent, old.out])
  if (!moved.ok) return failed(moved.out)
  return { kind: 'recut', main: main.out, tip: parent, commits: commits.length }
}

const REFUSED = 'PRE_ENQUEUE_FAIL '
/** Host load chatter of a failed test run: never why the branch was refused. */
const RUN_CHATTER = ['test-slots:', 'fast-test concurrency:']

/**
 * Why the merge train refused a closer, read from the enqueue's stderr: the pre-enqueue check's own failure lines, each
 * once. They ride the row's `gateFailures` into the next attempt's reviewer prompt, else every retry writes the same
 * refused case again. Empty when the enqueue ended without that verdict (an infra fault teaches a reviewer nothing).
 */
export function closerRefusalLines(stderr: string): string[] {
  const at = stderr.indexOf(REFUSED)
  if (at < 0) return []
  const lines = stderr
    .slice(at)
    .split('\n')
    .map(l => l.replace(/^[\s|]+/, '').trim())
    .filter(l => l && !RUN_CHATTER.some(c => l.startsWith(c)))
  return [...new Set(lines)]
}

/** Approved (under the writer): enqueue the closer branch, then its `review_done`; a failed enqueue is `errored`. */
export function approveKernelReview(o: SettleOptions, range: Range, branch: string): Decision {
  const stream = branch.slice('agents/'.length)
  const queue = join(SCRIPTS_DIR, 'lib', 'merge-train-queue.mjs')
  const q = spawnSync(
    process.execPath,
    [queue, 'enqueue', '--branch', branch, '--stream', stream],
    {
      ...{ cwd: o.repoDir, env: o.env, encoding: 'utf8' },
    },
  )
  const queued = exitOf(q, 'merge-train-queue.mjs enqueue')
  if (queued !== 0) {
    const stderr = String(q.stderr)
    const gateFailures = closerRefusalLines(stderr)
    const reason = `enqueue ${branch} exit=${queued}: ${gateFailures[0] ?? stderr.trim().slice(-300)}`
    const row = {
      kind: 'review_error',
      ...range,
      ts: nowIso(),
      reason,
      errorClass: 'review_failed',
    } as const
    return { rows: [{ ...row, gateFailures }], value: { kind: 'enqueue_failed', reason } }
  }
  const done = { verdict: R305_APPROVED, findings: 0, openP0: 0, tier: 'opus' }
  return {
    rows: [{ kind: 'review_done', ...range, ts: nowIso(), ...done }],
    value: { kind: 'approved' },
  }
}

/**
 * The landed branch of the reviewed landing commit M (`o.head`): the ONE `refs/heads/agents/*` ref pointing exactly at
 * M's landed tip (M^2 for a merge, M itself for a fast-forward). An exact-tip ref match, never a merge-subject parse
 * (stream names are reused: landed-on-main.mts). Filling the P0 rows' `branch` with it lets the dispatcher see a
 * fix-forward chain (post-merge-p0-brief.mts `p0ChainOf`: a P0 blamed on `agents/fix-p0-<id>`) and break it
 * (post-merge-p0-chain-breaker.mts). Null when no single ref names that tip or git cannot read it (no chain: the P0 is
 * still filed and dispatched).
 */
function landedBranchOf(o: SettleOptions): string | null {
  const git = (args: readonly string[]) => {
    const r = spawnSync('git', [...args], { cwd: o.repoDir, env: o.env, encoding: 'utf8' })
    return r.status === 0 ? String(r.stdout).trim() : null
  }
  const parents = git(['rev-list', '--parents', '-n', '1', o.head])?.split(' ') ?? []
  const tip = parents.length === 3 ? parents[2] : parents.length === 2 ? parents[0] : undefined
  if (!tip) return null
  const refs = git([
    'for-each-ref',
    '--format=%(refname)',
    `--points-at=${tip}`,
    'refs/heads/agents/',
  ])
  const names = refs?.split('\n').filter(Boolean) ?? []
  return names.length === 1 ? names[0]!.slice('refs/heads/'.length) : null
}

/**
 * Rejected (under the writer): one P0 row per new content id, the `POST_MERGE_P0` alarm + coord-backlog row, then
 * the settlement (`review_done` + `findings_filed`) in the SAME O_APPEND write as the P0 rows.
 */
export function rejectKernelReview(
  o: SettleOptions,
  range: Range,
  findings: readonly RedblueFinding[],
  advisories: readonly RedblueFinding[],
  records: readonly LedgerRecord[],
): Decision {
  const stateDir = resolveStateDir(o.env)
  const ts = nowIso()
  const branch = landedBranchOf(o)
  const minted: FindingRecord[] = findings.map(f => {
    const anchor = {
      file: f.file ?? 'src/server/kernel',
      line: f.line,
      edge: f.probeClass,
      proof: [f.invariant ? `invariant: ${f.invariant}` : '', f.summary ?? '']
        .filter(Boolean)
        .join(' — '),
    }
    return {
      kind: 'finding',
      id: kernelP0Id(o.id, anchor),
      reviewId: range.reviewId,
      severity: 'P0',
      ruleId: 'R3-05',
      ...anchor,
      branch,
      blame: `post-review ${o.id} pending commit ${o.pendingSha.slice(0, 12)}`,
      ...{ landed: [o.pendingSha], base: o.base, head: o.head, status: 'open', ts },
    }
  })
  // Content ids: one row per distinct finding; an id the ledger already holds (open or closed) is a re-find.
  const ids = [...new Set(minted.map(r => r.id))]
  const known = new Map(foldLedger(records).findings.map(f => [f.id, f]))
  const rows = minted.filter(
    (r, i) => !known.has(r.id) && minted.findIndex(m => m.id === r.id) === i,
  )
  const done = {
    kind: 'review_done' as const,
    ...range,
    ts,
    verdict: R305_REJECTED,
    findings: ids.length,
    openP0: rows.length + ids.filter(id => known.get(id)?.status === 'open').length,
    tier: 'opus',
  }
  // Settlement last in the write: a reader that sees review_done also sees the P0 rows and the backlog row.
  const filedRow = {
    kind: 'findings_filed' as const,
    reviewId: range.reviewId,
    base: o.base,
    head: o.head,
    ids,
    ts,
  }
  const settle = { rows: [...rows, done, filedRow] }
  const refound = ids.length - rows.length
  const p1Backlog = fileAdvisoryBacklog(o, range.reviewId, advisories, ts)
  if (!rows.length)
    return { ...settle, value: { kind: 'rejected', p0: 0, refound, backlog: 'none', p1Backlog } }
  // The merge-ops monitor's P0 alarm line, same shape as the 8-Rule post-merge review's.
  const p0Lines = rows.map(
    r => `POST_MERGE_P0 id=${r.id} branch=${r.branch ?? '-'} file=${r.file}:${r.line ?? 0}`,
  )
  for (const line of p0Lines) o.say(line)
  mkdirSync(dirname(p0LogPath(stateDir)), { recursive: true })
  appendFileSync(p0LogPath(stateDir), p0Lines.map(l => `${l}\n`).join(''), { mode: 0o600 })
  const input: BacklogInput & { id: string } = {
    id: backlogId(o.id),
    source: 'kernel-post-merge-review',
    track: 'systemic',
    priority: 'p0',
    urgency: 'interrupt',
    files: [...new Set(rows.map(r => r.file))],
    summary:
      `Fix-forward: async R3-05 kernel review ${o.id} REJECTED the landed range ${o.base.slice(0, 12)}..${o.head.slice(0, 12)} ` +
      `(${rows.length} P0: ${rows.map(r => r.id).join(', ')}). Fix on main with Fixes-post-merge trailers; flips/releases ` +
      `stay blocked until the review closes.`,
    ref: `post-merge-reviews:${range.reviewId}`,
    allowKernel: true,
  }
  // One open row per reviewed commit SHA; a re-review rejecting again after that row closed files `-r<n>` beside it.
  const backlog = fileP0FixForward(o.stateDir, input, o.pendingSha, ts)
  return { ...settle, value: { kind: 'rejected', p0: rows.length, refound, backlog, p1Backlog } }
}

/**
 * Advisory (under the writer): a final-round P1-only verdict settles its range once (`review_done` +
 * an id-less `findings_filed`, so neither the next landing nor the state machine re-runs it) and records its P1s as
 * one non-cascading backlog row. Its `Post-review: pending` id stays open (no closer commit was authored): release
 * cuts stay blocked until a `Closes-post-review:` + `Reviewed-by:` closer lands.
 */
export function advisoryKernelReview(
  o: SettleOptions,
  range: Range,
  advisories: readonly RedblueFinding[],
): Decision {
  const ts = nowIso()
  const done = {
    ...{ kind: 'review_done' as const, ...range, ts, verdict: R305_ADVISORY },
    ...{ findings: advisories.length, openP0: 0, tier: 'opus' },
  }
  const filedRow = {
    ...{ kind: 'findings_filed' as const, reviewId: range.reviewId, base: o.base, head: o.head },
    ...{ ids: [], ts },
  }
  const backlog = fileAdvisoryBacklog(o, range.reviewId, advisories, ts)
  return { rows: [done, filedRow], value: { kind: 'advisory', p1: advisories.length, backlog } }
}

/**
 * One p1 / pull coord-backlog row per (review, range, advisory set) carrying its P1 advisories (sanitized kernel review
 * fields only): backlog for the coordinator, never a P0 ledger row, a `POST_MERGE_P0` alarm or a fix-forward dispatch
 * (non-cascading). Keyed on content: a retry of the same review is idempotent, a re-review with different P1s files a
 * new row.
 */
function fileAdvisoryBacklog(
  o: SettleOptions,
  reviewId: string,
  advisories: readonly RedblueFinding[],
  ts: string,
): AdvisoryBacklog {
  if (!advisories.length) return { kind: 'none' }
  const lines = advisories.map(f => {
    const loc = f.file ? `${f.file}${f.line ? `:${f.line}` : ''}` : '(no file)'
    return `${f.classification} ${loc}${f.summary ? `: ${f.summary}` : ''}`
  })
  const input: BacklogInput & { id: string } = {
    id: `r305-p1-${hash16(advisoryKey(o, advisories))}`,
    source: 'kernel-post-merge-review',
    track: 'systemic',
    priority: 'p1',
    urgency: 'pull',
    files: [...new Set(advisories.map(f => f.file ?? 'src/server/kernel'))].sort(),
    summary:
      `Advisory (P1, non-blocking): async R3-05 kernel review ${o.id} recorded ${advisories.length} P1 finding(s) on ` +
      `${o.base.slice(0, 12)}..${o.head.slice(0, 12)}: ${lines.join('; ')}`,
    ref: `post-merge-reviews:${reviewId}:p1`,
    allowKernel: true,
  }
  return mutateBacklog<AdvisoryBacklog>(join(o.stateDir, BACKLOG_FILENAME), items => {
    const prior = items.find(i => i.id === input.id)
    if (prior) return { items: null, result: { kind: 'existing', id: prior.id } }
    const added = addItem(items, input, ts)
    return { items: added.items, result: { kind: 'filed', id: added.item.id } }
  })
}

/** Review id + reviewed range + the sorted finding fingerprints (order- and index-independent). */
function advisoryKey(o: SettleOptions, advisories: readonly RedblueFinding[]): string {
  const prints = advisories
    .map(f => JSON.stringify([f.classification, f.file ?? null, f.line ?? null, f.summary ?? null]))
    .sort()
  return JSON.stringify([o.id, `${o.base}..${o.head}`, ...new Set(prints)])
}
