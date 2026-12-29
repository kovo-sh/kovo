/**
 * Post-merge reviewer health (`DECISION: ASYNC-ALL-MERGE-REVIEWS: a`). The 8-Rule diff review (post-merge-review.mts)
 * runs after landing. A reviewer that loses its auth fails every review the same way, so:
 *   - First-error auth-outage detection: the FIRST review that fails on reviewer auth (the CLI login prompt
 *     `Not logged in` / `Please run /login`, or the AUTH_MISSING exit 77) writes
 *     `<gate state>/post-merge-review-health.rule.json` `{ status: "auth_outage", error, since, ... }` and prints ONE
 *     `REVIEWER_AUTH_OUTAGE` line (also appended to the merge-ops P0 log). Later auth failures only bump `failures`
 *     (`REVIEWER_AUTH_OUTAGE_CONTINUES`).
 *   - Recovery: the first review that reaches a verdict again rewrites the file `{ status: "ok", recoveredAt }` and
 *     prints `REVIEWER_AUTH_RECOVERED`.
 * A missing health file means healthy; an unreadable one fails closed to `auth_outage`.
 */
import { appendFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { writeFileAtomic } from './atomic-write.mts'
import { AUTH_MISSING_EXIT_CODE, isClaudeLoginPrompt } from './dispatch-claude-auth.mts'
import { withFileLockSync } from './file-lock.mts'
import { p0LogPath } from './post-merge-review-ledger.mts'

const HEALTH_FILE = 'post-merge-review-health.rule.json'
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
      readonly status: 'ok'
      readonly recoveredAt: string | null
    }
  | {
      readonly schema: typeof HEALTH_SCHEMA
      readonly status: 'auth_outage'
      readonly error: string
      readonly since: string
      readonly lastSeenAt: string
      readonly failures: number
      readonly reviewId: string
    }
type Say = (line: string) => void

const healthPath = (stateDir: string): string => join(stateDir, HEALTH_FILE)

/** True when a failed review's exit / output is the reviewer CLI's own unauthenticated outcome. */
export function isReviewerAuthFailure(r: {
  readonly exit: unknown
  readonly text: string
}): boolean {
  return r.exit === AUTH_MISSING_EXIT_CODE || isClaudeLoginPrompt(r.text)
}

/** The reviewer's current health (missing = ok; unreadable / off-schema fails closed to an outage). */
function readReviewerHealth(stateDir: string): ReviewerHealth {
  const file = healthPath(stateDir)
  if (!existsSync(file)) return { schema: HEALTH_SCHEMA, status: 'ok', recoveredAt: null }
  let doc: unknown
  try {
    doc = JSON.parse(readFileSync(file, 'utf8'))
  } catch (err) {
    doc = { error: (err as Error).message }
  }
  const d = (doc && typeof doc === 'object' ? doc : {}) as Record<string, unknown>
  if (d.schema === HEALTH_SCHEMA && d.status === 'ok')
    return {
      schema: HEALTH_SCHEMA,
      status: 'ok',
      recoveredAt: typeof d.recoveredAt === 'string' ? d.recoveredAt : null,
    }
  if (d.schema === HEALTH_SCHEMA && d.status === 'auth_outage' && typeof d.since === 'string')
    return {
      schema: HEALTH_SCHEMA,
      status: 'auth_outage',
      error: String(d.error ?? ''),
      since: d.since,
      lastSeenAt: typeof d.lastSeenAt === 'string' ? d.lastSeenAt : d.since,
      failures: Number.isInteger(d.failures) ? Number(d.failures) : 1,
      reviewId: String(d.reviewId ?? ''),
    }
  return {
    schema: HEALTH_SCHEMA,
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
    readonly reviewId: string
    readonly error: string
    readonly now: string
  },
  say: Say,
): 'opened' | 'continued' {
  const file = healthPath(stateDir)
  const error = excerpt(f.error)
  const transition = withFileLockSync(
    file,
    () => {
      const cur = readReviewerHealth(stateDir)
      const next: ReviewerHealth =
        cur.status === 'auth_outage'
          ? { ...cur, lastSeenAt: f.now, failures: cur.failures + 1 }
          : {
              schema: HEALTH_SCHEMA,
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
    say(`REVIEWER_AUTH_OUTAGE_CONTINUES review=${f.reviewId} health=${file}`)
    return transition
  }
  const line =
    `REVIEWER_AUTH_OUTAGE review=${f.reviewId} since=${f.now} health=${file} ` +
    `action=relogin error=${JSON.stringify(error)}`
  say(line)
  mkdirSync(dirname(p0LogPath(stateDir)), { recursive: true })
  appendFileSync(p0LogPath(stateDir), `${f.now} ${line}\n`, { mode: 0o600 })
  return transition
}

/** Ledger one review that reached a verdict: `recovered` when it ends an open outage (REVIEWER_AUTH_RECOVERED). */
export function recordReviewerHealthy(
  stateDir: string,
  f: { readonly reviewId: string; readonly now: string },
  say: Say,
): 'recovered' | 'healthy' {
  const file = healthPath(stateDir)
  if (!existsSync(file)) return 'healthy'
  const transition = withFileLockSync(
    file,
    () => {
      if (readReviewerHealth(stateDir).status === 'ok') return 'healthy' as const
      const next: ReviewerHealth = {
        schema: HEALTH_SCHEMA,
        status: 'ok',
        recoveredAt: f.now,
      }
      writeFileAtomic(file, `${JSON.stringify(next, null, 2)}\n`)
      return 'recovered' as const
    },
    LOCK_OPTS,
  )
  if (transition === 'recovered') {
    const line = `REVIEWER_AUTH_RECOVERED review=${f.reviewId} at=${f.now} health=${file}`
    say(line)
    mkdirSync(dirname(p0LogPath(stateDir)), { recursive: true })
    appendFileSync(p0LogPath(stateDir), `${f.now} ${line}\n`, { mode: 0o600 })
  }
  return transition
}
