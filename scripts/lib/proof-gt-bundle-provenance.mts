/**
 * Proof-GT cassette bundle provenance + staleness (PROOF-GT-LIVE-ACCOUNTING c): folds every replayed row's stamps
 * (`guardianSha` / `foundrySha` / `cohort` / `recordedAt`, else the snapshot's HTTP `Date` headers) into one bundle
 * provenance, and measures its age against the wall clock plus (best effort, bounded) the current `HEAD`. An archive
 * whose age cannot be established is treated as stale (fail closed: no "fresh" banner without evidence).
 */
import { spawnSync } from 'node:child_process'
import { childVerdict, closeExit, foldInfraVerdict } from './merge-infra-verdict.mts'
import type { ChildExit } from './merge-infra-verdict.mts'
import type { ProofGtRecordedStamp, ProofGtRowProvenance } from './proof-gt-cassette.mts'

/** Bundle-wide recording window: every row stamped, >= 1 row dated only by HTTP `Date`, or >= 1 row undatable. */
export type BundleRecordedWindow =
  | { readonly kind: 'stamped'; readonly oldest: string; readonly newest: string }
  | { readonly kind: 'http_date'; readonly oldest: string; readonly newest: string }
  | { readonly kind: 'unknown' }

/** Deterministic bundle provenance (safe in the `--json` report). */
export interface BundleProvenance {
  readonly guardianShas: readonly string[]
  readonly foundryShas: readonly string[]
  readonly cohorts: readonly string[]
  readonly recorded: BundleRecordedWindow
}

const distinct = (xs: readonly (string | null)[]): string[] =>
  [...new Set(xs.filter((x): x is string => x !== null))].sort()

const stampRange = (s: ProofGtRecordedStamp): readonly [number, number] | null => {
  switch (s.kind) {
    case 'stamped':
      return [s.atMs, s.atMs]
    case 'http_date':
      return [s.oldestMs, s.newestMs]
    case 'unknown':
      return null
    default: {
      const never: never = s
      throw new Error(`unknown proof-gt recorded stamp ${JSON.stringify(never)}`)
    }
  }
}

export function bundleProvenance(rows: readonly ProofGtRowProvenance[]): BundleProvenance {
  let oldest = Infinity
  let newest = -Infinity
  let undatable = rows.length === 0
  let derived = false
  for (const r of rows) {
    const range = stampRange(r.recorded)
    if (range === null) {
      undatable = true
      continue
    }
    if (r.recorded.kind === 'http_date') derived = true
    oldest = Math.min(oldest, range[0])
    newest = Math.max(newest, range[1])
  }
  const iso = (ms: number): string => new Date(ms).toISOString()
  const recorded: BundleRecordedWindow = undatable
    ? { kind: 'unknown' }
    : { kind: derived ? 'http_date' : 'stamped', oldest: iso(oldest), newest: iso(newest) }
  return {
    guardianShas: distinct(rows.map(r => r.guardianSha)),
    foundryShas: distinct(rows.map(r => r.foundrySha)),
    cohorts: distinct(rows.map(r => r.cohort)),
    recorded,
  }
}

/** The current checkout's HEAD, or why it is unavailable (never a silent default). */
export type HeadInfo =
  | {
      readonly kind: 'head'
      readonly sha: string
      readonly committedAt: string
      readonly commitsSinceGuardianSha: number | null
    }
  | { readonly kind: 'unavailable'; readonly reason: string }

/** Upper bound on each `git` probe so a slow or locked repo never blocks the replay report. */
const GIT_PROBE_TIMEOUT_MS = 2000 // kovo-cap: wall:proof-gt-replay-git-probe

function git(
  cwd: string,
  args: readonly string[],
): { ok: true; out: string } | { ok: false; reason: string } {
  const r = spawnSync('git', ['-C', cwd, ...args], {
    encoding: 'utf8',
    timeout: GIT_PROBE_TIMEOUT_MS,
  })
  const exit: ChildExit = r.error
    ? { kind: 'spawn_error', message: r.error.message }
    : closeExit(r.status, r.signal, '')
  const read = childVerdict(exit, `git ${args[0]}`, code => (code === 0 ? r.stdout.trim() : null))
  return foldInfraVerdict<string, { ok: true; out: string } | { ok: false; reason: string }>(read, {
    conclusive: out => ({ ok: true, out }),
    inconclusive: (_fault, detail) => ({
      ok: false,
      reason: r.stderr?.trim() ? `${detail}: ${r.stderr.trim()}` : detail,
    }),
  })
}

export function headInfo(cwd: string, guardianShas: readonly string[]): HeadInfo {
  const head = git(cwd, ['log', '-1', '--format=%H %cI', 'HEAD'])
  if (!head.ok) return { kind: 'unavailable', reason: head.reason }
  const [sha = '', committedAt = ''] = head.out.split(' ')
  let commitsSinceGuardianSha: number | null = null
  if (guardianShas.length === 1) {
    const count = git(cwd, ['rev-list', '--count', `${guardianShas[0]}..HEAD`])
    if (count.ok && Number.isSafeInteger(Number(count.out)) && count.out !== '') {
      commitsSinceGuardianSha = Number(count.out)
    }
  }
  return { kind: 'head', sha, committedAt, commitsSinceGuardianSha }
}

export interface Staleness {
  readonly stale: boolean
  /** Hours since the OLDEST recording, or null when the bundle is undatable. */
  readonly ageHours: number | null
  readonly maxAgeHours: number
}

export function staleness(p: BundleProvenance, nowMs: number, maxAgeHours: number): Staleness {
  if (p.recorded.kind === 'unknown') return { stale: true, ageHours: null, maxAgeHours }
  const ageHours = Math.round(((nowMs - Date.parse(p.recorded.oldest)) / 3_600_000) * 10) / 10
  return { stale: ageHours > maxAgeHours, ageHours, maxAgeHours }
}

const listOr = (xs: readonly string[]): string => (xs.length === 0 ? 'unstamped' : xs.join(', '))

function recordedText(r: BundleRecordedWindow): string {
  switch (r.kind) {
    case 'stamped':
      return `${r.oldest} .. ${r.newest}`
    case 'http_date':
      return `${r.oldest} .. ${r.newest} (derived from snapshot HTTP Date headers)`
    case 'unknown':
      return 'unknown (no recordedAt stamp or HTTP Date header on >= 1 cassette)'
    default: {
      const never: never = r
      throw new Error(`unknown proof-gt recorded window ${JSON.stringify(never)}`)
    }
  }
}

/** One provenance bullet for the live doc. */
export function renderProvenanceLine(p: BundleProvenance, head: HeadInfo): string {
  const headText =
    head.kind === 'head'
      ? `HEAD ${head.sha.slice(0, 12)} @ ${head.committedAt}` +
        (head.commitsSinceGuardianSha === null
          ? ''
          : ` (${head.commitsSinceGuardianSha} commits after Guardian SHA)`)
      : `HEAD unavailable (${head.reason})`
  return (
    `- Bundle provenance: Cohort ${listOr(p.cohorts)}; Recorded ${recordedText(p.recorded)}; ` +
    `Guardian SHA ${listOr(p.guardianShas)}; Foundry SHA ${listOr(p.foundryShas)}; ${headText}`
  )
}

/** The prominent stale-archive banner (empty when fresh). */
export function renderStaleBanner(s: Staleness): string[] {
  if (!s.stale) return []
  const age = s.ageHours === null ? 'of unknown age' : `${s.ageHours}h old`
  return [
    `> [!WARNING] STALE CASSETTE ARCHIVE: the replayed bundle is ${age} (max ${s.maxAgeHours}h). ` +
      'These numbers describe the recorded archive, not the current Guardian tree; re-sync the cassettes.',
    '',
  ]
}
