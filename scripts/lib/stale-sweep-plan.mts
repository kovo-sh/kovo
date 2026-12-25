/**
 * stale-sweep-plan: the retirement policy of scripts/stale-script-sweep.mts, pure over already-read facts.
 *
 * A caller-less script is `watch`ed from the commit that put its beacon on `main`, or its last edit there. It is `due`
 * when a whole window has passed since then and no host logged a run inside the last window. A recent run, or anything
 * that makes deletion unsafe, reports it as `held` with the reasons; a held script keeps its beacon.
 */
import { baselinesOf, dropBaselineEntries } from './stale-sweep-baselines.mts'
import { declarationOf, type CallerFacts } from './stale-sweep-callers.mts'
import { UNATTRIBUTED } from './stale-sweep-beacon.mts'
import { rowMatches, type HostLedger, type UsageRow } from './stale-sweep-sources.mts'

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
      /** Day of the newest logged run, always older than the window; null = never. */
      readonly lastUsed: string | null
      /** What is deleted with the script: its declaration and its exclusive tests. */
      readonly also: readonly string[]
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
  readonly files: ReadonlyMap<string, string>
  readonly callers: ReadonlyMap<string, CallerFacts>
  readonly beaconed: ReadonlySet<string>
  /** When each beaconed script's clock started (epoch ms). */
  readonly watchStarts: ReadonlyMap<string, number>
  readonly ledgers: readonly HostLedger[]
  readonly systemProblems: readonly string[]
  /** Active-lease files, or null when the lease scan was truncated. */
  readonly leases: ReadonlySet<string> | null
  readonly now: number
}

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
  const lastUse = uses.reduce<number | null>((max, r) => Math.max(max ?? r.at, r.at), null)
  const days =
    facts.mentionedByTest || facts.docs.length > 0
      ? WATCH_WINDOW_DAYS
      : UNMENTIONED_WATCH_WINDOW_DAYS
  const windowStart = input.now - days * DAY_MS
  const beacon: BeaconEdit = beaconed ? 'none' : 'plant'
  if (lastUse !== null && lastUse >= windowStart)
    return { state: 'held', path, beacon, reasons: [`used ${day(lastUse)}`] }
  if (facts.docs.length > 0)
    return { state: 'held', path, beacon, reasons: [`doc-reference: ${facts.docs.join(', ')}`] }
  if (!beaconed) return { state: 'watch', path, beacon, dueAt: null }

  const watchStart = input.watchStarts.get(path)
  if (watchStart === undefined)
    return { state: 'held', path, beacon, reasons: ['beacon-landing-not-found'] }
  if (watchStart > windowStart) {
    const dueAt = new Date(watchStart + days * DAY_MS).toISOString()
    return { state: 'watch', path, beacon, dueAt }
  }

  const declaration = declarationOf(path, input.files)
  const also = [
    ...(declaration === null ? [] : [declaration]),
    ...facts.dedicatedTests.map(t => t.path),
  ]
  const goes = [path, ...also]
  const leased = goes.filter(p => input.leases?.has(p))
  const unattributed = rows.some(
    r => rowMatches(r, input.repo, UNATTRIBUTED, input.sweptRepos) && r.at >= windowStart,
  )
  const oddBaselines = [...baselinesOf(input.files)].filter(
    ([, text]) => dropBaselineEntries(text, new Set(goes)).odd.size > 0,
  )
  const reasons = [
    ...blocks,
    ...(leased.length ? [`active-lease: ${leased.join(', ')}`] : []),
    ...(unattributed ? ['unattributed-use'] : []),
    ...oddBaselines.map(([file]) => `baseline-entry: ${file}`),
  ]
  return reasons.length
    ? { state: 'held', path, beacon, reasons }
    : {
        state: 'due',
        path,
        watchedSince: day(watchStart),
        lastUsed: lastUse === null ? null : day(lastUse),
        also,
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
