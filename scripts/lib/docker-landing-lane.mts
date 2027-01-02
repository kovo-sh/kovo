/**
 * The Docker lane of a landing (`run_docker_fidelity`, whose one definition is in merge-stream.sh) for a script that is
 * not merge-stream.sh: the landing check (merge-batch-landing.mts), the pre-enqueue check
 * (pre-enqueue-docker-suites.mts) and the enqueue's ticket fact (`landingNeedsDocker`, merge-train-git-facts.mts).
 * Both checks keep what a lane without a pass printed in one file of the merge logs (`keepLaneLog`), and read the lines of
 * the pool runner (merge-docker-suite.mts) through the names here.
 */
import { spawnSync } from 'node:child_process'
import { mkdirSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { redact } from './log-redact.mts'
import {
  exitStatus,
  gateVerdict,
  type InfraVerdict,
  spawnSyncExit,
  verdictExits,
} from './merge-infra-verdict.mts'
import { mergeLogFileName } from './merge-log-clock.mts'

const MERGE_STREAM = join(dirname(fileURLToPath(import.meta.url)), '..', 'merge-stream.sh')

/** Starts the pool runner's one line about a suite's second worker (`_SKIPPED`: there was none). */
export const DOCKER_SUITE_RETRY_TAG = '[docker-suite] DOCKER_SUITE_CROSS_HOST_RETRY'

/** Starts the one line about a group of suites on a Mac (mac-docker-group.mts). */
export const MAC_DOCKER_GROUP_TAG = '[docker-suite] MAC_DOCKER_GROUP'

/** `DOCKER_FAILED_SUITE <file>`: a suite whose failure stands, in the pre-enqueue check's failure text. */
export const DOCKER_FAILED_SUITE = 'DOCKER_FAILED_SUITE '

const RUNNER_FAILURE_RE = /^merge-docker-suite: (\S+ failed: .*)$/gm

/** `<suite> failed: on <workers>: <cause>` of each suite whose failure on the pool stands, secrets masked. */
export const poolSuiteFailures = (printed: string): readonly string[] =>
  [...printed.matchAll(RUNNER_FAILURE_RE)].map(m => redact(m[1]!))

/** Loads the function from `$ms` (the trusted merge-stream.sh beside the caller, never the tree under test); exit 3 = broken. */
export const LOAD_DOCKER_LANE_SH = `SCRIPT_DIR="$(cd "$(dirname "$ms")" && pwd)" || { echo "BROKEN cannot resolve the dir of $ms"; exit 3; }
fidelity="$(awk '/^DOCKER_FIDELITY_TEST=/{p=1} p{print} p&&/^}$/{exit}' "$ms")"
eval "$fidelity"
declare -F run_docker_fidelity >/dev/null || { echo "BROKEN run_docker_fidelity not found in $ms"; exit 3; }`

/** `$1` merge-stream.sh, `$2` the repo, `$3` the base, `$4` the tip. Exit 0: the lane ran to its end without a suite. */
const NEEDS_DOCKER_SH = `set -u
ms="$1"
${LOAD_DOCKER_LANE_SH}
docker_lane_checkout() { exit 10; }
run_docker_fidelity "$2" "$3" "$4"`

/**
 * Does a landing of `base..tip` run a live-Docker suite? `run_docker_fidelity` itself answers: it calls its
 * `docker_lane_checkout` hook once the diff needs a suite, and this run ends there, so it starts none and asks no
 * daemon. Inconclusive when git or the lane gave no answer.
 */
export function landingNeedsDocker(
  repo: string,
  base: string,
  tip: string,
  env: Record<string, string | undefined>,
): InfraVerdict<'needs_docker' | 'no_docker'> {
  const argv = ['-c', NEEDS_DOCKER_SH, 'needs-docker', MERGE_STREAM, repo, base, tip]
  const r = spawnSync('bash', argv, { encoding: 'utf8', env })
  const label = `docker lane: ${(r.stderr ?? '').trim()}`
  const exits = verdictExits({ 0: 'no_docker', 10: 'needs_docker' })
  return gateVerdict(exitStatus(spawnSyncExit(r)), label, exits)
}

/** Where a lane's output is kept, or why it is not: never a reason to change the lane's verdict. */
export type LaneLog =
  | { readonly kind: 'kept'; readonly path: string }
  | { readonly kind: 'unwritten'; readonly why: string }

/** Keep all of `text`, secrets masked, as `<gateDir>/merge-logs/<stem>-<ms>.log` (kovo-housekeeping.mts removes old ones). */
export function keepLaneLog(gateDir: string, stem: string, text: string): LaneLog {
  const path = join(gateDir, 'merge-logs', mergeLogFileName(stem, Date.now()))
  try {
    mkdirSync(dirname(path), { recursive: true })
    writeFileSync(path, redact(text), { mode: 0o600 })
    return { kind: 'kept', path }
  } catch (err) {
    return { kind: 'unwritten', why: (err as Error).message }
  }
}

/** `log=<path>`, or `log="not written: <why>"`: the log as a field of a status line. */
export const laneLogField = (log: LaneLog): string =>
  log.kind === 'kept'
    ? `log=${log.path}`
    : `log="not written: ${log.why.replace(/\s+/g, ' ').replaceAll('"', "'")}"`
