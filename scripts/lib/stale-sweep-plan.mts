/**
 * stale-sweep-plan: the retirement policy of scripts/stale-script-sweep.mts, pure over already-read facts.
 *
 * A caller-less script is `watch`ed from the commit that put its beacon on `main`; when its window passes with no
 * ledger row it is `due`, unless something makes deletion unsafe, which reports it as `held` with every reason.
 */
import type { CallerFacts } from './stale-sweep-callers.mts'
import { UNATTRIBUTED } from './stale-sweep-beacon.mts'
import {
  rowMatches,
  type BeaconLanding,
  type HostLedger,
  type UsageRow,
} from './stale-sweep-sources.mts'

const DAY_MS = 86_400_000
/** Retirement windows from the human decision of 2026-12-24 (policy, not runtime caps). */
export const WATCH_WINDOW_DAYS = 14
/** For a script no doc and no test mentions. */
export const UNMENTIONED_WATCH_WINDOW_DAYS = 7

export type BeaconEdit = 'plant' | 'remove' | 'none'
export type Verdict =
  | {
      readonly state: 'watch'
      readonly path: string
      readonly beacon: BeaconEdit
      readonly dueAt: string | null
    }
  | {
      readonly state: 'due'
      readonly path: string
      readonly watchedSince: string
      readonly tests: readonly string[]
    }
  | {
      readonly state: 'held'
      readonly path: string
      readonly beacon: BeaconEdit
      readonly reasons: readonly string[]
    }
  | {
      readonly state: 'unwatch'
      readonly path: string
      readonly beacon: 'remove'
      readonly reason: string
    }

export interface PlanInput {
  readonly repo: string
  readonly sweptRepos: ReadonlySet<string>
  readonly callers: ReadonlyMap<string, CallerFacts>
  readonly beaconed: ReadonlySet<string>
  readonly landings: ReadonlyMap<string, BeaconLanding>
  readonly ledgers: readonly HostLedger[]
  readonly systemProblems: readonly string[]
  /** Active-lease files, or null when the lease scan was truncated. */
  readonly leases: ReadonlySet<string> | null
  readonly now: number
}

export const USED = 'needs-caller-or-keep-rare'
const day = (ms: number): string => new Date(ms).toISOString().slice(0, 10)

/** Reasons that block every deletion of the run, whatever the script. */
function globalBlocks(input: PlanInput): string[] {
  return [
    ...input.ledgers.flatMap(l =>
      l.kind === 'unreadable' ? [`ledger-unreadable: ${l.host} (${l.reason})`] : [],
    ),
    ...input.systemProblems.map(p => `system-unreadable: ${p}`),
    ...(input.leases === null ? ['lease-scan-truncated'] : []),
  ]
}

function verdictFor(
  input: PlanInput,
  rows: readonly UsageRow[],
  blocks: readonly string[],
  path: string,
  facts: CallerFacts,
): Verdict | null {
  const beaconed = input.beaconed.has(path)
  if (facts.caller !== null)
    return beaconed ? { state: 'unwatch', path, beacon: 'remove', reason: facts.caller } : null
  const uses = rows.filter(r => rowMatches(r, input.repo, path, input.sweptRepos))
  if (uses.length > 0) {
    const reason = `${USED} (last used ${day(Math.max(...uses.map(r => r.at)))})`
    return beaconed
      ? { state: 'unwatch', path, beacon: 'remove', reason }
      : { state: 'held', path, beacon: 'none', reasons: [reason] }
  }
  const beacon: BeaconEdit = beaconed ? 'none' : 'plant'
  if (facts.docs.length > 0)
    return { state: 'held', path, beacon, reasons: [`doc-reference: ${facts.docs.join(', ')}`] }
  if (!beaconed) return { state: 'watch', path, beacon, dueAt: null }

  const landing = input.landings.get(path)
  if (!landing) return { state: 'held', path, beacon, reasons: ['beacon-landing-not-found'] }
  const days = facts.mentionedByTest ? WATCH_WINDOW_DAYS : UNMENTIONED_WATCH_WINDOW_DAYS
  const dueAt = landing.landedAt + days * DAY_MS
  if (input.now < dueAt)
    return { state: 'watch', path, beacon, dueAt: new Date(dueAt).toISOString() }

  const goes = [path, ...facts.dedicatedTests.map(t => t.path)]
  const leased = goes.filter(p => input.leases?.has(p))
  const unattributed = rows.some(
    r => rowMatches(r, input.repo, UNATTRIBUTED, input.sweptRepos) && r.at >= landing.landedAt,
  )
  const reasons = [
    ...blocks,
    ...(leased.length ? [`active-lease: ${leased.join(', ')}`] : []),
    ...(landing.changedSince ? ['changed-after-beacon'] : []),
    ...(unattributed ? ['unattributed-use'] : []),
  ]
  return reasons.length
    ? { state: 'held', path, beacon, reasons }
    : {
        state: 'due',
        path,
        watchedSince: day(landing.landedAt),
        tests: facts.dedicatedTests.map(t => t.path),
      }
}

export function planRepo(input: PlanInput): Verdict[] {
  const rows = input.ledgers.flatMap(l => (l.kind === 'read' ? l.rows : []))
  const blocks = globalBlocks(input)
  const verdicts = new Map<string, Verdict>()
  for (const [path, facts] of [...input.callers].sort(([a], [b]) => (a < b ? -1 : 1))) {
    const verdict = verdictFor(input, rows, blocks, path, facts)
    if (verdict) verdicts.set(path, verdict)
  }
  // A test shared by several dead scripts goes with the last of them; until then it holds the ones already due.
  for (let changed = true; changed;) {
    changed = false
    for (const [path, verdict] of verdicts) {
      if (verdict.state !== 'due') continue
      const waiting = input.callers
        .get(path)!
        .dedicatedTests.find(t => t.covers.some(c => verdicts.get(c)?.state !== 'due'))
      if (!waiting) continue
      verdicts.set(path, {
        state: 'held',
        path,
        beacon: 'none',
        reasons: [`test-covers-undue-script: ${waiting.path}`],
      })
      changed = true
    }
  }
  return [...verdicts.values()]
}
