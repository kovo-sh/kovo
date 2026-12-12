/**
 * Host-custody ledger of passed independent R3-05 reviewer sessions (`<state>/kernel-reviewer-sessions.jsonl`).
 *
 * One record `{ branch, from, to }` per reviewer pass the HOST ran (kovo-dispatch-kernel-review.mjs `runReviewPass`):
 * `from` is the branch head the host read before spawning the reviewer (the implement head, or the auto-revise head),
 * `to` the head after the host's `Reviewed-by:` trailer commit and the kernel gates passed. The landing gate's
 * reviewer/worker split (kovo-dispatch-dag-lease.mjs `reviewerOnlyFiles`) anchors on these ranges ONLY: a commit's own
 * `Author-model:` / `Reviewed-by:` trailers never make it a reviewer commit, so a worker that writes the sanctioned
 * `Author-model: <reviewer model>` trailer (Opus reviewing Opus is allowed) stays a worker.
 *
 * Fail closed: an unreadable ledger is reported (`kind: 'unreadable'`) and the gate admits nothing; a malformed line
 * grants nothing. Retention: past MAX_RETAINED_KERNEL_REVIEWER_SESSIONS lines a record append rewrites the ledger to
 * the newest records and logs `KERNEL_REVIEWER_SESSIONS_PRUNED` (a dropped session only re-applies the strict rule).
 * Hermetic: under `node --test` without an explicit `KOVO_STATE_DIR` nothing is read or written.
 */
import {
  appendFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join } from 'node:path'
import { resolveKovoStateDir } from './kovo-state-dir.mts'

const KERNEL_REVIEWER_SESSIONS_FILE = 'kernel-reviewer-sessions.jsonl'
// kovo-cap: physical:KERNEL_REVIEWER_SESSIONS_RETAINED_RECORDS
const MAX_RETAINED_KERNEL_REVIEWER_SESSIONS = 256

interface ReviewerSession {
  readonly branch: string
  readonly from: string
  readonly to: string
}

type ReviewerSessionsRead =
  | { readonly kind: 'ok'; readonly sessions: readonly ReviewerSession[] }
  | { readonly kind: 'unreadable'; readonly reason: string }

type Env = Record<string, string | undefined>
const SHA_RE = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/

const hermetic = (env: Env): boolean => Boolean(env.NODE_TEST_CONTEXT && !env.KOVO_STATE_DIR)

function kernelReviewerSessionsPath(env: Env): string {
  return join(resolveKovoStateDir(env), KERNEL_REVIEWER_SESSIONS_FILE)
}

function parseSession(line: string): ReviewerSession | null {
  let v: unknown
  try {
    v = JSON.parse(line)
  } catch {
    return null // a malformed line grants nothing
  }
  if (!v || typeof v !== 'object') return null
  const { branch, from, to } = v as Record<string, unknown>
  if (typeof branch !== 'string' || !branch) return null
  if (typeof from !== 'string' || !SHA_RE.test(from)) return null
  if (typeof to !== 'string' || !SHA_RE.test(to)) return null
  return { branch, from, to }
}

/** Every well-formed recorded session (all branches); `unreadable` when the ledger exists but cannot be read. */
export function readReviewerSessions(env: Env): ReviewerSessionsRead {
  if (hermetic(env)) return { kind: 'ok', sessions: [] }
  const path = kernelReviewerSessionsPath(env)
  if (!existsSync(path)) return { kind: 'ok', sessions: [] }
  let raw: string
  try {
    raw = readFileSync(path, 'utf8')
  } catch (err) {
    return { kind: 'unreadable', reason: `${path}: ${(err as Error).message}` }
  }
  const sessions: ReviewerSession[] = []
  for (const line of raw.split('\n')) {
    const s = line.trim() ? parseSession(line) : null
    if (s) sessions.push(s)
  }
  return { kind: 'ok', sessions }
}

/** Append one passed reviewer session (host only); logs RECORDED / RECORD_FAILED / PRUNED through `say`. */
export function recordReviewerSession(
  env: Env,
  attempt: { readonly branch: string; readonly from: string | null; readonly to: string | null },
  say: (line: string) => void,
): void {
  if (hermetic(env)) return
  const tag = '[kovo-dispatch] KERNEL_REVIEWER_SESSION'
  const range = `${attempt.from?.slice(0, 12) ?? '?'}..${attempt.to?.slice(0, 12) ?? '?'}`
  const session = parseSession(JSON.stringify(attempt))
  if (!session)
    return say(
      `${tag}_RECORD_FAILED branch=${attempt.branch} range=${range} (head unresolved or malformed)`,
    )
  const path = kernelReviewerSessionsPath(env)
  try {
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 })
    appendFileSync(path, `${JSON.stringify(session)}\n`, { mode: 0o600 })
  } catch (err) {
    return say(`${tag}_RECORD_FAILED branch=${session.branch} error=${(err as Error).message}`)
  }
  say(`${tag}_RECORDED branch=${session.branch} range=${range}`)
  pruneSessions(path, say)
}

function pruneSessions(path: string, say: (line: string) => void): void {
  let lines: string[]
  try {
    lines = readFileSync(path, 'utf8').split('\n').filter(Boolean)
  } catch (err) {
    return say(
      `[kovo-dispatch] KERNEL_REVIEWER_SESSIONS_PRUNE_FAILED error=${(err as Error).message}`,
    )
  }
  if (lines.length <= MAX_RETAINED_KERNEL_REVIEWER_SESSIONS) return
  const kept = lines.slice(-MAX_RETAINED_KERNEL_REVIEWER_SESSIONS)
  const tmp = `${path}.${process.pid}.${Date.now()}.tmp`
  try {
    writeFileSync(tmp, kept.map(l => `${l}\n`).join(''), { mode: 0o600 })
    renameSync(tmp, path)
  } catch (err) {
    rmSync(tmp, { force: true })
    return say(
      `[kovo-dispatch] KERNEL_REVIEWER_SESSIONS_PRUNE_FAILED error=${(err as Error).message}`,
    )
  }
  say(
    `[kovo-dispatch] KERNEL_REVIEWER_SESSIONS_PRUNED dropped=${lines.length - kept.length} ` +
      `retained=${kept.length} max=${MAX_RETAINED_KERNEL_REVIEWER_SESSIONS}`,
  )
}
