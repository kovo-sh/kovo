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
import type { BacklogItem, Priority } from './coord-backlog.mts'
import {
  formatRepeatPatchHits,
  isBugfixShapedJob,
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

export { neutralizeSecurityBriefText }

/**
 * An open item kept out of every wave because its brief fails the dispatcher's brief lint (or, for an approved
 * wave-ledger job, because its lease touches kernel files its plan did not approve: reason `wave_plan: …`; for a
 * p1/p2/p3 row yielding to an unlanded P0 stream: reason `p0_yield: …`, left open for a later tick; for a
 * QA-room row whose turn has not come: reason `qa_hygiene_in_flight: …`, left open too).
 * Repeat-patch skips are reported apart from these (`RepeatPatchSkipped`).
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
 * not skipped here: `checkWave` refuses it before any claim.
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

/** An open row the repeat-patch tripwire holds back; `file` lists its leased hot files. */
interface RepeatPatchSkip {
  id: string
  priority: Priority
  file: string
  reason: string
}
export interface RepeatPatchSkipped {
  count: number
  p0Count: number
  p0Ids: string[]
  items: RepeatPatchSkip[]
}

export function summarizeRepeatPatchSkips(items: RepeatPatchSkip[]): RepeatPatchSkipped {
  const p0Ids = items.filter(item => item.priority === 'p0').map(item => item.id)
  return { count: items.length, p0Count: p0Ids.length, p0Ids, items }
}

/** `3 skipped, p0=1 (some-id)`: the counts and every tripped P0 id. */
export const formatRepeatPatchSkipped = (s: RepeatPatchSkipped): string =>
  `${s.count} skipped, p0=${s.p0Count}${s.p0Count ? ` (${s.p0Ids.join(', ')})` : ''}`

/** The brief the dispatcher will classify; null when unreadable (`checkWave` refuses that). */
export function dispatchedBrief(item: BacklogItem): string | null {
  const source = briefSource(briefItem(item))
  if (source.kind === 'generated') return source.text
  try {
    return readFileSync(source.path, 'utf8')
  } catch {
    return null
  }
}

/**
 * The dispatcher's repeat-patch tripwire, per item: a drainer job names no exemption, so one hot lease would bounce
 * the whole wave (REPEAT_PATCH_TRIPWIRE_TRIGGERED). The history is read once, on the first gated `src/server` lease.
 */
export function repeatPatchSkipOf(repoDir: string): (item: BacklogItem) => RepeatPatchSkip | null {
  let hot: readonly RepeatPatchHit[] | null = null
  return item => {
    if (!leasesServerFiles(item.files)) return null
    if (!isBugfixShapedJob({ stream: item.id, briefText: dispatchedBrief(item) })) return null
    hot ??= readRepeatPatchedFiles(repoDir)
    const hits = leasedHits(hot, item.files)
    if (hits.length === 0) return null
    const { id, priority } = item
    const file = hits.map(h => h.file).join(', ')
    return { id, priority, file, reason: `repeat_patch: ${formatRepeatPatchHits(hits)}` }
  }
}

/** `id (file: reason); …` */
export const formatSkips = (skips: readonly BriefLintSkip[]): string =>
  skips.map(s => `${s.id} (${s.file}: ${s.reason})`).join('; ')

type PlanSkips =
  | { readonly status: 'blocked'; readonly repeatPatchSkipped?: RepeatPatchSkipped }
  | {
      readonly status: 'planned'
      readonly wave: {
        readonly skippedBriefLint: readonly BriefLintSkip[]
        readonly repeatPatchSkipped: RepeatPatchSkipped
      }
    }

/**
 * Report each lane plan's skips. Repeat-patch skips get their own event whether or not the plan launches (`--quiet`
 * keeps it), printed when a lane's skip set changes rather than on every daemon tick.
 */
export function planSkipReporter(
  emit: (event: object, line: string) => unknown,
): (lane: string, plan: PlanSkips) => void {
  const last = new Map<string, string>()
  return (lane, plan) => {
    const { repeatPatchSkipped } = plan.status === 'planned' ? plan.wave : plan
    const seen = JSON.stringify(repeatPatchSkipped?.items ?? [])
    if (repeatPatchSkipped?.count && last.get(lane) !== seen)
      emit(
        { status: 'repeat-patch-skipped', lane, repeatPatchSkipped },
        `repeat-patch-skipped lane=${lane} ${formatRepeatPatchSkipped(repeatPatchSkipped)}: ` +
          repeatPatchSkipped.items.map(i => `${i.id} [${i.priority}] ${i.reason}`).join(' | '),
      )
    last.set(lane, seen)
    if (plan.status !== 'planned' || !plan.wave.skippedBriefLint.length) return
    const { skippedBriefLint } = plan.wave
    emit(
      { status: 'skipped-brief-lint', skippedBriefLint },
      `skipped-brief-lint ${formatSkips(skippedBriefLint)}`,
    )
  }
}
