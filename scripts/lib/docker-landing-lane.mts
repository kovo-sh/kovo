/**
 * The Docker lane of a landing (`run_docker_fidelity`, whose one definition is in merge-stream.sh) for a script that is
 * not merge-stream.sh: the landing check (merge-batch-landing.mts), the pre-enqueue check
 * (pre-enqueue-docker-suites.mts) and the enqueue's ticket fact (`landingNeedsDocker`, merge-train-git-facts.mts).
 */
import { spawnSync } from 'node:child_process'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  exitStatus,
  gateVerdict,
  type InfraVerdict,
  spawnSyncExit,
  verdictExits,
} from './merge-infra-verdict.mts'

const MERGE_STREAM = join(dirname(fileURLToPath(import.meta.url)), '..', 'merge-stream.sh')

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
