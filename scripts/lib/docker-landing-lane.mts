/**
 * The Docker lane of a landing (`run_docker_fidelity`, whose one definition is in merge-stream.sh) for a script that is
 * not merge-stream.sh: the landing check (merge-batch-landing.mts) and the pre-enqueue check
 * (pre-enqueue-docker-suites.mts).
 */

/** Loads the function from `$ms` (the trusted merge-stream.sh beside the caller, never the tree under test); exit 3 = broken. */
export const LOAD_DOCKER_LANE_SH = `SCRIPT_DIR="$(cd "$(dirname "$ms")" && pwd)" || { echo "BROKEN cannot resolve the dir of $ms"; exit 3; }
fidelity="$(awk '/^DOCKER_FIDELITY_TEST=/{p=1} p{print} p&&/^}$/{exit}' "$ms")"
eval "$fidelity"
declare -F run_docker_fidelity >/dev/null || { echo "BROKEN run_docker_fidelity not found in $ms"; exit 3; }`
