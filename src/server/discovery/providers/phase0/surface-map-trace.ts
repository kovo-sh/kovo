/**
 * Timeline records of the "Map the target's surface" step. Observation only: each helper returns what the traced call
 * returned, rethrows what it threw, and reads facts the call already computed.
 */
import type { StepAttempt } from '../../../observability/run-timeline-tracer.ts'
import type { StaticWorkspaceSnapshot } from '../../../static-workspace-snapshot.ts'
import { assertNever } from '../../../run-status.ts'
import type { Phase0OriginProbeOutcome } from './root-probe.ts'

/** One surface-mapping attempt, with the scrubber that removes the run's known secrets from free text. */
export interface SurfaceMapTimeline {
  readonly attempt: StepAttempt<'surface_map'>
  readonly scrub: (text: string) => string
}

type SkipReason =
  | 'already_mapped'
  | 'declared_surface_covers_target'
  | 'not_public_target'
  | 'no_repository'
  | 'live_requests_not_allowed'

/** The steps that can be skipped as a whole; probes are named after their origin and exist only when attempted. */
type SkippableStep =
  | 'subdomains_found'
  | 'mounted_repos_read'
  | 'declared_surface_loaded'
  | 'endpoint_map_saved'
  | 'served_specs_checked'

const SKIPPABLE_STEPS: readonly SkippableStep[] = [
  'subdomains_found',
  'mounted_repos_read',
  'declared_surface_loaded',
  'endpoint_map_saved',
  'served_specs_checked',
]

export function recordSkippedStep(
  { attempt, scrub }: SurfaceMapTimeline,
  kind: SkippableStep,
  reason: SkipReason,
): void {
  attempt.trace({
    atom: { kind },
    run: () => undefined,
    succeeded: () => ({ kind, result: { kind: 'skipped', reason } }),
    failed: () => null,
    scrub,
  })
}

/** The whole step was skipped: every sub-step says why. */
export function recordSkippedSurfaceMap(timeline: SurfaceMapTimeline, reason: SkipReason): void {
  for (const kind of SKIPPABLE_STEPS) recordSkippedStep(timeline, kind, reason)
}

/** What a repository walk left out, in words. */
function walkWarnings({ walkStats }: StaticWorkspaceSnapshot): string[] {
  if (walkStats.kind === 'no_root') return ['the repository folder could not be opened']
  const { filesObserved, filesScanned, enumerationCapped, oversizeSkipped } = walkStats
  const causes = (counts: Readonly<Record<string, number>>, what: string) =>
    Object.entries(counts).flatMap(([cause, n]) => (n > 0 ? [`${n} ${what}: ${cause}`] : []))
  return [
    ...(filesObserved > filesScanned
      ? [`file limit reached: read ${filesScanned} of ${filesObserved} files`]
      : []),
    ...(enumerationCapped ? ['file listing stopped at its limit'] : []),
    ...(oversizeSkipped > 0 ? [`${oversizeSkipped} files skipped: too large`] : []),
    ...causes(walkStats.unreadable, 'paths could not be read'),
    ...causes(walkStats.retainedUncached, 'source files not kept'),
  ]
}

export function traceRepositoryRead(
  { attempt, scrub }: SurfaceMapTimeline,
  read: () => StaticWorkspaceSnapshot,
): StaticWorkspaceSnapshot {
  return attempt.trace({
    atom: { kind: 'mounted_repos_read' },
    run: read,
    succeeded: snapshot => ({
      kind: 'mounted_repos_read',
      result: {
        kind: 'ran',
        repoCount: snapshot.mountedRepos.length,
        fileCount: snapshot.walkStats.filesScanned,
        warnings: walkWarnings(snapshot),
      },
    }),
    failed: () => null,
    scrub,
  })
}

function probeResult(outcome: Phase0OriginProbeOutcome) {
  if (outcome.kind === 'stopped') return { kind: 'stopped', reason: outcome.reason } as const
  const { reachability } = outcome
  switch (reachability.kind) {
    // Any HTTP answer, 401 / 403 / 5xx included.
    case 'reachable':
      return { kind: 'answered' } as const
    case 'transport_dead':
      return { kind: 'unreachable', reason: reachability.reason } as const
    default:
      return assertNever(reachability, 'Phase0OriginReachability.kind')
  }
}

/** Carries an unanswered probe through the tracer, which records a failure only for a call that throws. */
class OriginNotProbed extends Error {
  readonly outcome: Phase0OriginProbeOutcome

  constructor(outcome: Phase0OriginProbeOutcome, message: string) {
    super(message)
    this.name = 'OriginNotProbed'
    this.outcome = outcome
  }
}

/** Resolves to the probe's own outcome, whether or not its row reads as failed. */
export async function traceOriginProbe(
  { attempt, scrub }: SurfaceMapTimeline,
  origin: string,
  probe: () => Promise<Phase0OriginProbeOutcome>,
): Promise<Phase0OriginProbeOutcome> {
  let settled: Phase0OriginProbeOutcome | null = null
  const detailOf = (outcome: Phase0OriginProbeOutcome) => ({
    kind: 'origin_probed' as const,
    origin,
    requests: [...outcome.requests],
    result: probeResult(outcome),
  })
  try {
    return await attempt.trace({
      atom: { kind: 'origin_probed', origin },
      run: async () => {
        const outcome = await probe()
        settled = outcome
        const result = probeResult(outcome)
        if (result.kind === 'answered') return outcome
        throw new OriginNotProbed(
          outcome,
          `The origin was not probed (${result.kind}): ${result.reason}.`,
        )
      },
      succeeded: detailOf,
      failed: () => (settled ? detailOf(settled) : null),
      scrub,
    })
  } catch (error) {
    if (error instanceof OriginNotProbed) return error.outcome
    throw error
  }
}

/** An origin no probe was started for, because the run was aborted first. */
export async function recordUnstartedProbe(
  timeline: SurfaceMapTimeline,
  origin: string,
): Promise<void> {
  await traceOriginProbe(timeline, origin, async () => ({
    kind: 'stopped',
    reason: 'aborted',
    requestsUsed: 0,
    requests: [],
    rootRedirectPaths: [],
    rootServiceDescPaths: [],
  }))
}
