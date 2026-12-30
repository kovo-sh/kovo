/**
 * recall-canary-freshness: a canary is certified only from what its own race produced. An explicit `--run-id` names the
 * same directories again, so an earlier race's scorecard, cell results or transcripts could otherwise pass for this run's.
 *
 *   1. `findPriorRunArtifacts` (before any spend): an existing `race.json`, race claim or raced-machine run directory
 *      refuses the run. Nothing is deleted: the earlier run's evidence stays where it is.
 *   2. `claimCanaryRace` (just before the race): creates `race-claim.json` exclusively, so of two concurrent canaries with
 *      one run id only the first races. A run that stopped before its race leaves no claim and may reuse its id.
 *   3. `readFreshRace` (after the race): a scorecard last written before the claim is stale, never this run's result.
 */
import { existsSync, statSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { readJsonOrNull } from './recall-canary-collect.mjs'
import type { RunArgvResult } from './recall-canary-exec.mts'

const STALE_RUN_REASON = 'stale_run_artifacts'
const PROBE_MARKER = '__KOVO_CANARY_PRIOR_RUN__='

export interface CanaryFreshnessStep {
  readonly racePath: string
  readonly claimPath: string
  /** The race's own run directory (cell results + transcripts) on the machine that races. */
  readonly racedRunDir:
    | { readonly kind: 'local'; readonly path: string }
    | { readonly kind: 'remote'; readonly argv: readonly string[] }
}

export interface CanaryFreshnessFailure {
  readonly engine: null
  readonly reason: typeof STALE_RUN_REASON | 'prior_run_probe_failed' | 'race_failed'
  readonly detail: string
}

export type CanaryRaceRead =
  | { readonly kind: 'fresh'; readonly doc: unknown }
  | { readonly kind: 'refused'; readonly failure: CanaryFreshnessFailure }

/** Plan step. `racedRunDirExpr` is a shell-ready word for the ssh host; `sshHost: null` races on this machine. */
export function canaryFreshnessStep(a: {
  readonly runDir: string
  readonly racePath: string
  readonly sshHost: string | null
  readonly racedRunDir: string
  readonly racedRunDirExpr: string
}): CanaryFreshnessStep {
  const probe =
    `if [ -e ${a.racedRunDirExpr} ]; then echo '${PROBE_MARKER}present'; ` +
    `else echo '${PROBE_MARKER}absent'; fi`
  return {
    racePath: a.racePath,
    claimPath: join(a.runDir, 'race-claim.json'),
    racedRunDir:
      a.sshHost === null
        ? { kind: 'local', path: a.racedRunDir }
        : { kind: 'remote', argv: ['ssh', '-o', 'BatchMode=yes', '--', a.sshHost, probe] },
  }
}

const stale = (what: string): CanaryFreshnessFailure => ({
  engine: null,
  reason: STALE_RUN_REASON,
  detail: `${what}; this --run-id was already raced, pass a new one`,
})

/** Failures that forbid this run id: earlier race artifacts, or a raced machine that cannot be checked. */
export async function findPriorRunArtifacts(
  step: CanaryFreshnessStep,
  run: (argv: readonly string[]) => Promise<RunArgvResult>,
): Promise<readonly CanaryFreshnessFailure[]> {
  const failures = [step.racePath, step.claimPath]
    .filter(p => existsSync(p))
    .map(p => stale(`${p} already exists`))
  const raced = step.racedRunDir
  if (raced.kind === 'local')
    return existsSync(raced.path) ? [...failures, stale(`${raced.path} already exists`)] : failures
  const r = await run(raced.argv)
  const answers = r.stdout.split('\n').filter(l => l.startsWith(PROBE_MARKER))
  const answer = answers.length === 1 ? answers[0]!.slice(PROBE_MARKER.length).trim() : null
  if (r.code === 0 && answer === 'absent') return failures
  if (r.code === 0 && answer === 'present')
    return [...failures, stale('the raced machine already holds this run directory')]
  return [...failures, { engine: null, reason: 'prior_run_probe_failed', detail: `exit=${r.code}` }]
}

/** Claim the run id for this race; a claim that already exists is a failure, any other fs error throws. */
export function claimCanaryRace(step: CanaryFreshnessStep): readonly CanaryFreshnessFailure[] {
  try {
    writeFileSync(step.claimPath, `${JSON.stringify({ pid: process.pid })}\n`, {
      flag: 'wx',
      mode: 0o600,
    })
    return []
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'EEXIST') throw err
    return [stale(`${step.claimPath} already exists`)]
  }
}

/** The race scorecard, only when it was written after this run's claim. */
export function readFreshRace(step: CanaryFreshnessStep, raceExit: number): CanaryRaceRead {
  const refused = (reason: CanaryFreshnessFailure['reason'], why: string): CanaryRaceRead => ({
    kind: 'refused',
    failure: { engine: null, reason, detail: `exit=${raceExit}, ${why}` },
  })
  const written = statSync(step.racePath, { bigint: true, throwIfNoEntry: false })
  if (written === undefined) return refused('race_failed', 'no scorecard')
  if (written.mtimeNs < statSync(step.claimPath, { bigint: true }).mtimeNs)
    return refused(STALE_RUN_REASON, 'the scorecard was written before this race started')
  const doc: unknown = readJsonOrNull(step.racePath)
  return doc ? { kind: 'fresh', doc } : refused('race_failed', 'unreadable scorecard')
}
