/**
 * Brief admission for the coord-backlog drainer. kovo-dispatch rejects a whole `--dag` (exit 2, brief_lint) when any
 * one brief fails, so each candidate's brief is linted alone with the dispatcher's own `lintDispatchJobs`.
 *
 * A brief the drainer synthesizes from a backlog row (`briefSource(item).kind === 'generated'`) is drainer output, not
 * an authored brief: its free-text summary is rewritten by the dispatcher's shared `neutralizeSecurityBriefText` (pattern
 * → neutral replacement) before it is linted and rendered, so a row is never parked forever on generated wording. Code
 * spans and path-like tokens (file paths, URLs, dotted symbols) are never rewritten; a finding that survives the
 * rewrite still fails closed. An authored `briefPath` file is never rewritten and fails closed on any finding.
 */
import { readFileSync } from 'node:fs'
import { briefSource } from './coord-backlog.mts'
import type { BacklogItem } from './coord-backlog.mts'
import {
  formatRepeatPatchHits,
  leasedHits,
  leasesServerFiles,
  readRepeatPatchedFiles,
  type RepeatPatchHit,
} from './repeat-patch-tripwire.mts'

const { neutralizeSecurityBriefText, lintDispatchJobs } = (await import(
  new URL('../check-worker-brief.mjs', import.meta.url).href
)) as {
  neutralizeSecurityBriefText(text: string): string
  lintDispatchJobs(
    jobs: { stream: string; promptFile: string }[],
    options: {
      isClaudeJob: () => boolean
      readFile: (path: string) => string
      leaseOf: () => readonly string[]
    },
  ): {
    jobs: {
      status: 'pass' | 'allowed' | 'fail' | 'unreadable'
      findings?: { id: string; line: number }[]
    }[]
  }
}

/**
 * An open item kept out of every wave because its brief fails the dispatcher's brief lint (or, for an approved
 * wave-ledger job, because its lease touches kernel files its plan did not approve: reason `wave_plan: …`; for a
 * p1/p2/p3 row yielding to an unlanded P0 stream: reason `p0_yield: …`, left open for a later tick;
 * for a lease on a twice-bugfixed `src/server/**` file: reason `repeat_patch: …`).
 */
export interface BriefLintSkip {
  id: string
  file: string
  reason: string
}

/**
 * The row whose brief the dispatcher will read: a generated brief renders the neutral summary; a row with an authored
 * brief file on this host is returned unchanged. Only the brief is rewritten; the backlog row itself never changes.
 */
export function briefItem(item: BacklogItem): BacklogItem {
  if (briefSource(item).kind === 'file') return item
  const summary = neutralizeSecurityBriefText(item.summary)
  return summary === item.summary ? item : { ...item, summary }
}

/**
 * Lint `item`'s brief exactly as the dispatcher will (Claude-only rules for remote Opus jobs). An unreadable brief is
 * not skipped here: `checkWave` reports it loudly before any claim.
 */
export function briefLintSkip(item: BacklogItem, claudeJob: boolean): BriefLintSkip | null {
  const source = briefSource(briefItem(item))
  const file = source.kind === 'file' ? source.path : `<generated ${item.id}.md>`
  const [verdict] = lintDispatchJobs([{ stream: item.id, promptFile: file }], {
    isClaudeJob: () => claudeJob,
    readFile: path => (source.kind === 'file' ? readFileSync(path, 'utf8') : source.text),
    leaseOf: () => item.files, // compileDag's node lease
  }).jobs
  if (verdict?.status !== 'fail') return null
  const findings = (verdict.findings ?? []).map(f => `${f.id}@L${f.line}`)
  return { id: item.id, file, reason: `brief_lint: ${findings.join(', ')}` }
}

/**
 * The dispatcher's repeat-patch tripwire, per item: a drainer job names no exemption, so one hot lease would bounce
 * the whole wave (REPEAT_PATCH_TRIPWIRE_TRIGGERED). The history is read once per plan, on the first `src/server` lease.
 */
export function repeatPatchSkipOf(repoDir: string): (item: BacklogItem) => BriefLintSkip | null {
  let hot: readonly RepeatPatchHit[] | null = null
  return item => {
    if (!leasesServerFiles(item.files)) return null
    hot ??= readRepeatPatchedFiles(repoDir)
    const hits = leasedHits(hot, item.files)
    if (hits.length === 0) return null
    const file = item.briefPath ?? `<generated ${item.id}.md>`
    return { id: item.id, file, reason: `repeat_patch: ${formatRepeatPatchHits(hits)}` }
  }
}
