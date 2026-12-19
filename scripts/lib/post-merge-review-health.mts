/**
 * Post-merge reviewer health (`DECISION: ASYNC-ALL-MERGE-REVIEWS: a`).
 *
 * Every merge-time LLM review is async post-merge (the 8-Rule diff review: post-merge-review.mts; the R3-05 kernel
 * review: kernel-post-merge-review.mts). An async reviewer that loses its auth fails every review the same way, so:
 *   - First-error auth-outage detection: the FIRST review that fails on reviewer auth (the CLI login prompt
 *     `Not logged in` / `Please run /login`, or the AUTH_MISSING exit 77) writes `<gate state>/post-merge-review-health.json`
 *     `{ status: "auth_outage", error, since, ... }` and prints ONE `REVIEWER_AUTH_OUTAGE` line (also appended to the
 *     merge-ops P0 log). Later auth failures only bump `failures` (`REVIEWER_AUTH_OUTAGE_CONTINUES`), and the kernel
 *     dispatcher sends a single probe review instead of fanning out one doomed reviewer per pending ID.
 *   - Recovery: the first review that reaches a verdict again rewrites the file `{ status: "ok", recoveredAt }`,
 *     prints `REVIEWER_AUTH_RECOVERED`, and the kernel child that saw the transition drains the pending backlog.
 *   - No landing circuit (`DECISION: REVIEW-LIMIT-2`): open `Post-review: pending` IDs never hold a kernel landing;
 *     they block release cuts only.
 *   - P0 fix-forward: a rejected async R3-05 review files one p0 / interrupt coord-backlog row, idempotent by the
 *     reviewed commit SHA, which the coord-backlog drainer dispatches. Release cuts stay blocked meanwhile
 *     (`check-kernel-review.ts --fail-on-pending`, `check-post-merge-review.mts --fail-on-open`).
 * A missing health file means healthy; an unreadable one fails closed to `auth_outage` (one probe, then recovery).
 *
 * Health is tracked per reviewer kind (QA 12c462955): `rule` is the 8-Rule diff review (post-merge-review.mts),
 * `model` is the model reviewer the R3-05 kernel review needs. Each kind owns its own health file, so a rule-review
 * verdict never clears a live model-reviewer outage (async kernel admission keeps trusting only `model` health), and a
 * rule-review auth failure never marks the model reviewer out. The `model` kind keeps the legacy HEALTH_FILE name, so
 * a pre-split outage document stays an outage until a model verdict recovers it (fail closed).
 */
import { appendFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import {
  type BacklogInput,
  BACKLOG_FILENAME,
  addItem,
  mutateBacklog,
  writeFileAtomic,
} from './coord-backlog.mts'
import { AUTH_MISSING_EXIT_CODE, isClaudeLoginPrompt } from './dispatch-claude-auth.mts'
import { withFileLockSync } from './file-lock.mts'
import { p0LogPath } from './post-merge-review-ledger.mts'

export const HEALTH_FILE = 'post-merge-review-health.json'
const RULE_HEALTH_FILE = 'post-merge-review-health.rule.json'
/** Which reviewer a health record belongs to: the 8-Rule diff review or the R3-05 kernel model reviewer. */
export type ReviewerKind = 'rule' | 'model'
const HEALTH_SCHEMA = 'kovo.post-merge-review-health.v1'
const LOCK_OPTS = {
  staleMs: 10_000,
  timeoutMs: 5_000,
  retryMs: 5,
  label: 'post-merge-review-health',
  busyCode: 'POST_MERGE_REVIEW_HEALTH_BUSY',
} as const
/** One-line error excerpt kept in the health file / alert (the full reason stays in the ledger row). */
const ERROR_EXCERPT_CHARS = 300

export type ReviewerHealth =
  | {
      readonly schema: typeof HEALTH_SCHEMA
      readonly reviewer: ReviewerKind
      readonly status: 'ok'
      readonly recoveredAt: string | null
    }
  | {
      readonly schema: typeof HEALTH_SCHEMA
      readonly reviewer: ReviewerKind
      readonly status: 'auth_outage'
      readonly error: string
      readonly since: string
      readonly lastSeenAt: string
      readonly failures: number
      readonly reviewId: string
    }
type Say = (line: string) => void

export function reviewerHealthPath(stateDir: string, kind: ReviewerKind): string {
  switch (kind) {
    case 'model':
      return join(stateDir, HEALTH_FILE)
    case 'rule':
      return join(stateDir, RULE_HEALTH_FILE)
    default: {
      const never: never = kind
      throw new Error(`unknown reviewer kind ${String(never)}`)
    }
  }
}

/** True when a failed review's exit / output is the reviewer CLI's own unauthenticated outcome. */
export function isReviewerAuthFailure(r: {
  readonly exit: unknown
  readonly text: string
}): boolean {
  return r.exit === AUTH_MISSING_EXIT_CODE || isClaudeLoginPrompt(r.text)
}

/**
 * The current health of one reviewer kind (missing = ok; unreadable / off-schema / another kind's document fails
 * closed to an outage). A legacy document without `reviewer` belongs to the kind whose file holds it.
 */
export function readReviewerHealth(stateDir: string, kind: ReviewerKind): ReviewerHealth {
  const file = reviewerHealthPath(stateDir, kind)
  if (!existsSync(file))
    return { schema: HEALTH_SCHEMA, reviewer: kind, status: 'ok', recoveredAt: null }
  let doc: unknown
  try {
    doc = JSON.parse(readFileSync(file, 'utf8'))
  } catch (err) {
    doc = { error: (err as Error).message }
  }
  const d = (doc && typeof doc === 'object' ? doc : {}) as Record<string, unknown>
  const mine = d.reviewer === undefined || d.reviewer === kind
  if (d.schema === HEALTH_SCHEMA && mine && d.status === 'ok')
    return {
      schema: HEALTH_SCHEMA,
      reviewer: kind,
      status: 'ok',
      recoveredAt: typeof d.recoveredAt === 'string' ? d.recoveredAt : null,
    }
  if (
    d.schema === HEALTH_SCHEMA &&
    mine &&
    d.status === 'auth_outage' &&
    typeof d.since === 'string'
  )
    return {
      schema: HEALTH_SCHEMA,
      reviewer: kind,
      status: 'auth_outage',
      error: String(d.error ?? ''),
      since: d.since,
      lastSeenAt: typeof d.lastSeenAt === 'string' ? d.lastSeenAt : d.since,
      failures: Number.isInteger(d.failures) ? Number(d.failures) : 1,
      reviewId: String(d.reviewId ?? ''),
    }
  return {
    schema: HEALTH_SCHEMA,
    reviewer: kind,
    status: 'auth_outage',
    error: `unreadable ${HEALTH_FILE}: ${String(d.error ?? 'off-schema document')}`,
    since: '1970-01-01T00:00:00.000Z',
    lastSeenAt: '1970-01-01T00:00:00.000Z',
    failures: 1,
    reviewId: '',
  }
}

const excerpt = (error: string): string =>
  (error.split('\n').find(l => l.trim()) ?? error).trim().slice(0, ERROR_EXCERPT_CHARS)

/**
 * Ledger one reviewer auth failure: the first since the last healthy review opens the outage (`opened`: health file +
 * the single REVIEWER_AUTH_OUTAGE alert); later ones only count (`continued`).
 */
export function recordReviewerAuthOutage(
  stateDir: string,
  f: {
    readonly kind: ReviewerKind
    readonly reviewId: string
    readonly error: string
    readonly now: string
  },
  say: Say,
): 'opened' | 'continued' {
  const file = reviewerHealthPath(stateDir, f.kind)
  const error = excerpt(f.error)
  const transition = withFileLockSync(
    file,
    () => {
      const cur = readReviewerHealth(stateDir, f.kind)
      const next: ReviewerHealth =
        cur.status === 'auth_outage'
          ? { ...cur, lastSeenAt: f.now, failures: cur.failures + 1 }
          : {
              schema: HEALTH_SCHEMA,
              reviewer: f.kind,
              status: 'auth_outage',
              error,
              since: f.now,
              lastSeenAt: f.now,
              failures: 1,
              reviewId: f.reviewId,
            }
      writeFileAtomic(file, `${JSON.stringify(next, null, 2)}\n`)
      return cur.status === 'auth_outage' ? ('continued' as const) : ('opened' as const)
    },
    LOCK_OPTS,
  )
  if (transition === 'continued') {
    say(`REVIEWER_AUTH_OUTAGE_CONTINUES review=${f.reviewId} kind=${f.kind} health=${file}`)
    return transition
  }
  const line =
    `REVIEWER_AUTH_OUTAGE review=${f.reviewId} kind=${f.kind} since=${f.now} health=${file} ` +
    `action=relogin error=${JSON.stringify(error)}`
  say(line)
  mkdirSync(dirname(p0LogPath(stateDir)), { recursive: true })
  appendFileSync(p0LogPath(stateDir), `${f.now} ${line}\n`, { mode: 0o600 })
  return transition
}

/**
 * Ledger one review of `f.kind` that reached a verdict: `recovered` when it ends that kind's open outage
 * (REVIEWER_AUTH_RECOVERED). Another kind's outage is untouched: only a model verdict clears a model outage.
 */
export function recordReviewerHealthy(
  stateDir: string,
  f: { readonly kind: ReviewerKind; readonly reviewId: string; readonly now: string },
  say: Say,
): 'recovered' | 'healthy' {
  const file = reviewerHealthPath(stateDir, f.kind)
  if (!existsSync(file)) return 'healthy'
  const transition = withFileLockSync(
    file,
    () => {
      if (readReviewerHealth(stateDir, f.kind).status === 'ok') return 'healthy' as const
      const next: ReviewerHealth = {
        schema: HEALTH_SCHEMA,
        reviewer: f.kind,
        status: 'ok',
        recoveredAt: f.now,
      }
      writeFileAtomic(file, `${JSON.stringify(next, null, 2)}\n`)
      return 'recovered' as const
    },
    LOCK_OPTS,
  )
  if (transition === 'recovered') {
    const line = `REVIEWER_AUTH_RECOVERED review=${f.reviewId} kind=${f.kind} at=${f.now} health=${file}`
    say(line)
    mkdirSync(dirname(p0LogPath(stateDir)), { recursive: true })
    appendFileSync(p0LogPath(stateDir), `${f.now} ${line}\n`, { mode: 0o600 })
  }
  return transition
}

/**
 * File the p0 fix-forward coord-backlog row for a rejected review of `sha` (one open row per SHA: a re-review of the
 * same commit dedupes onto it; a rejection after that row closed files `<id>-r<n>`). Returns the row id.
 */
export function fileP0FixForward(
  stateDir: string,
  input: BacklogInput & { readonly id: string },
  sha: string,
  now: string,
): string {
  const shaRef = `@${sha}`
  const ref = `${input.ref ?? 'post-merge-reviews'}${shaRef}`
  return mutateBacklog(join(stateDir, BACKLOG_FILENAME), items => {
    const forSha = items.find(i => i.status !== 'done' && (i.ref ?? '').endsWith(shaRef))
    if (forSha) return { items: null, result: forSha.id }
    const mine = items.filter(i => i.id === input.id || i.id.startsWith(`${input.id}-r`))
    const openMine = mine.find(i => i.status !== 'done')
    if (openMine) return { items: null, result: openMine.id }
    const id = mine.length ? `${input.id}-r${mine.length + 1}` : input.id
    return { items: addItem(items, { ...input, id, ref }, now).items, result: id }
  })
}
