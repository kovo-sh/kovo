/**
 * The Docker and VM suites of a landing, run on a branch's merged commit before it is queued. The landing check runs
 * them on the batch's tip after its gate, so a branch that breaks one used to be found inside a shared batch, whose
 * healthy members were then split and gated again.
 *
 * Only a diff that triggers a suite runs one (`run_docker_fidelity` asks docker-suite-pick.mts, as at landing): any other
 * branch costs a few git reads, no checkout. They run last, once every cheaper check passed. A missing node, daemon or
 * image is no verdict: the ticket is deferred to the merge gate, whose landing check still runs them.
 * A landing whose own suites run or wait goes first, even when the job is `critical`: that landing holds the merge lock
 * this branch needs next. The check then starts no suite and stops those it runs, on their nodes too. When that is all that
 * is missing (`gave_way`), the ticket says so (`containers_left`) and may share a group: every other part of it passed.
 * A suite stopped after a first run that was no pass did not only give way.
 *
 * All that a lane without a pass printed is kept as the landing check keeps it (`keepLaneLog`), and the result names it.
 */
import { type SpawnSyncReturns, spawnSync } from 'node:child_process'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  DOCKER_FAILED_SUITE,
  DOCKER_SUITE_RETRY_TAG,
  keepLaneLog,
  laneLogField,
  LOAD_DOCKER_LANE_SH,
  MAC_DOCKER_GROUP_TAG,
} from './docker-landing-lane.mts'
import { resolveKovoStatePath } from './kovo-state-dir.mts'
import { ensureKovoTmpEnv, resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import {
  closeExit,
  assertNever,
  conclusive,
  exitStatus,
  gateVerdict,
  inconclusive,
  type InfraVerdict,
  verdictExits,
} from './merge-infra-verdict.mts'
import type { PreEnqueueResult, PreEnqueueStats } from './pre-enqueue-check.mts'
import {
  containersLeftResult,
  deferredResult,
  preEnqueueDeferral,
} from './pre-enqueue-deferral.mts'
import { addPhaseMs } from './pre-enqueue-phase-ms.mts'

const MERGE_STREAM = join(dirname(fileURLToPath(import.meta.url)), '..', 'merge-stream.sh')

/** The exit of `SUITES_SH` for a lane that only gave way; the loader's own is 3. */
const GAVE_WAY_EXIT = 4

/** `$1` merge-stream.sh, `$2` the repo, `$3` main, `$4` the merged commit, `$5` the scratch root. */
const SUITES_SH = `set -u
ms="$1"; repo="$2"; main="$3"; merged="$4"; root="$5"; scratch=""
${LOAD_DOCKER_LANE_SH}
docker_lane_checkout() {
  scratch="$(mktemp -d "$root/kovo-pre-enqueue-docker-XXXXXX")" || return
  dir="$scratch/wt"
  git -C "$repo" -c core.hooksPath=/dev/null worktree add --quiet --detach "$dir" "$merged" >&2 || return
  [[ ! -d "$repo/node_modules" || -e "$dir/node_modules" ]] || ln -s "$repo/node_modules" "$dir/node_modules"
}
drop_scratch() {
  [[ -z "$scratch" ]] || { git -C "$repo" worktree remove --force "$scratch/wt" >&2; rm -rf "$scratch"; }
}
trap drop_scratch EXIT
rc=0; run_docker_fidelity "$repo" "$main" "$merged" pre-queue || rc=$?
(( rc != 75 || DOCKER_GAVE_WAY == 0 )) || exit ${GAVE_WAY_EXIT}
(( rc != 75 )) || exit 75
(( rc == 0 )) || for suite in "\${DOCKER_FAILED_SUITES[@]}"; do echo "${DOCKER_FAILED_SUITE}$suite"; done
(( rc == 0 )) || exit 1
exit 0`

export interface DockerSuitesFailure {
  readonly failedFiles: readonly string[]
  /** What the lane reported about each failed suite. */
  readonly report: readonly string[]
  /** The `log=` field: where all the suites printed is kept, or why it is not. */
  readonly log: string
}
/** How the lane ended, when a fault did not end it. */
export type DockerSuitesEnd =
  /** None failed, or none was triggered. */
  | { readonly kind: 'passed' }
  | ({ readonly kind: 'failed' } & DockerSuitesFailure)
  /** The lane started none, or stopped those that ran, for a landing's own suites. */
  | { readonly kind: 'gave_way'; readonly detail: string }
export interface DockerSuitesRequest {
  readonly repoRoot: string
  /** The main commit `merged` was made with. */
  readonly main: string
  readonly merged: string
  readonly env: Record<string, string | undefined>
}

/**
 * The suites `merged` triggers against `main`, run here or on pool nodes. Each second run on another worker, and each
 * group on a Mac, is said, whatever the verdict: a passing lane keeps no log.
 */
export function checkDockerSuites(
  req: DockerSuitesRequest,
  say: (line: string) => void,
): InfraVerdict<DockerSuitesEnd> {
  const argv = [MERGE_STREAM, req.repoRoot, req.main, req.merged, resolveKovoTmpDir()]
  const r: SpawnSyncReturns<string> = spawnSync('bash', ['-c', SUITES_SH, 'suites', ...argv], {
    encoding: 'utf8',
    env: ensureKovoTmpEnv({ ...req.env }),
    maxBuffer: Number.POSITIVE_INFINITY, // what the suites print never decides their verdict
  })
  const lines = (r.stderr ?? '').split('\n')
  for (const line of lines)
    if ([DOCKER_SUITE_RETRY_TAG, MAC_DOCKER_GROUP_TAG].some(tag => line.startsWith(tag))) say(line)
  const why = lines.filter(l => /^merge-(docker-suite|stream): .*no verdict/.test(l)).at(-1) ?? ''
  const rc = r.error ? 127 : exitStatus(closeExit(r.status, r.signal, ''))
  const exits = verdictExits({ 0: 'pass', 1: 'fail', [GAVE_WAY_EXIT]: 'gave_way' })
  const v = gateVerdict(rc, `docker suites: ${why}`, exits)
  if (v.kind === 'conclusive' && v.value === 'pass') return conclusive({ kind: 'passed' })
  const printed = [r.stderr, r.stdout, r.error?.message].filter(Boolean).join('\n')
  const stem = `pre-enqueue-docker-${req.merged.slice(0, 12)}`
  const log = laneLogField(keepLaneLog(resolveKovoStatePath('gate', req.env), stem, printed))
  if (v.kind === 'inconclusive') return inconclusive(v.fault, `${v.detail} ${log}`)
  if (v.value === 'gave_way')
    return conclusive({ kind: 'gave_way', detail: `docker suites: ${why} ${log}` })
  const failedFiles = r.stdout
    .split('\n')
    .filter(l => l.startsWith(DOCKER_FAILED_SUITE))
    .map(l => l.slice(DOCKER_FAILED_SUITE.length))
  const report = lines.filter(l =>
    /^merge-(docker-suite|stream): .*(failed: |exited |failing closed)/.test(l),
  )
  return conclusive({ kind: 'failed', failedFiles, report, log })
}

/** `checked` when it already failed, was deferred or ran nothing; else its verdict with the Docker suites'. */
export function thenDockerSuites(
  checked: PreEnqueueResult,
  req: DockerSuitesRequest,
  say: (line: string) => void,
): PreEnqueueResult {
  if (!checked.ok || checked.skipped || preEnqueueDeferral(checked) !== null) return checked
  const started = performance.now()
  const suites = checkDockerSuites(req, say)
  const ms = Math.round(performance.now() - started)
  if (suites.kind === 'conclusive' && suites.value.kind === 'passed')
    say(`PRE_ENQUEUE_DOCKER_SUITES ok=1 ms=${ms}`)
  const { elapsedMs, selected, deferredBuild, selection, phasesMs, slowTests } = checked
  const stats = {
    ...{ elapsedMs: elapsedMs + ms, selected, deferredBuild, selection },
    ...(phasesMs ? { phasesMs: addPhaseMs(phasesMs, { tests: ms }) } : {}),
    ...(slowTests ? { slowTests } : {}),
  }
  if (suites.kind === 'inconclusive')
    return deferredResult(suites.fault, suites.detail, stats.elapsedMs)
  const end = suites.value
  switch (end.kind) {
    case 'passed':
      return { ...checked, ...stats }
    case 'gave_way':
      return containersLeftResult(end.detail, stats.elapsedMs, checked.testedMain)
    case 'failed':
      return failedResult(end, stats)
    default:
      return assertNever(end)
  }
}

function failedResult(
  { failedFiles, report, log }: DockerSuitesFailure,
  stats: PreEnqueueStats,
): PreEnqueueResult {
  return {
    ...{ ok: false, reason: 'docker-suite', ...stats },
    // The repair brief quotes these lines, and auto-repair reads the failing files from them.
    detail: [...report, ...failedFiles.map(f => `${DOCKER_FAILED_SUITE}${f}`), log].join('\n'),
    log,
    failedFiles: [...failedFiles],
    firstError: report[0] ?? `failed: ${failedFiles.join(', ')}`,
  }
}
