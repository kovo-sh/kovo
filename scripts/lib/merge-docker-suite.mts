/**
 * A real-Docker suite of the merged tree, run for a landing host that has no Docker daemon (merge-stream.sh
 * `run_docker_fidelity`): the merge train's host only orchestrates, every pool worker has a daemon. It rides the row
 * tools' own route (merge-train-manifest-conflict.mts `runRowTool`: the worktree's exact tree on one pool node, the
 * attested exit read back), so an unplaced run or a lost transport is never the suite's verdict.
 *
 * Exit: 0 the suite passed, 1 it failed, INFRA_FAULT_EXIT no verdict (no node, no daemon or a missing image there, a
 * usage error). The suite fails on an image its node lacks and never pulls one, so a missing image is checked first.
 *
 * `--require-kvm` (the suite's header carries `@landing-requires-kvm`, read by the caller): it boots real guests, so it runs
 * with `KOVO_REQUIRE_KVM_TESTS=1`, and a node without a usable `/dev/kvm` is no verdict (its cases would skip and pass).
 *
 * The image `kovo-worker:tree` is the worker image of the tree under test, handed to the suite as `KOVO_WORKER_IMAGE`: the
 * node's `kovo-worker:v4` when its source hash is this tree's `worker/`, else one built here under a tag of its own.
 * `kovo-worker:v4` serves the node's live jobs and is never retagged from an unlanded tree. A failed build is no verdict.
 * Every run holds the node's image lock shared until its suite ends. Other trees' images are removed only by a run that
 * gets it alone, so never while a suite that resolved one has yet to start its container.
 */
import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { parseArgs } from 'node:util'
import { INFRA_FAULT_EXIT } from './merge-infra-verdict.mts'
import { runRowTool, toolFail } from './merge-train-manifest-conflict.mts'

const TREE_IMAGE = 'kovo-worker:tree'
const SOURCE_HASH_LABEL = '{{ index .Config.Labels "kovo.worker.source_hash" }}'

/** `$1` the suite, `$2` whether it needs KVM (0 / 1), `$3..` its images. */
const RUN_SUITE = [
  'worker_image() {',
  '  local want tag',
  `  want="$(bash scripts/worker-source-hash.sh --print-hash)" || return ${INFRA_FAULT_EXIT}`,
  '  tag="kovo-worker:src-${want:0:12}"',
  '  drop_other_images "$tag"',
  '  flock --shared 9 || return',
  '  local have',
  '  for have in kovo-worker:v4 "$tag"; do',
  `    [ "$(docker image inspect -f '${SOURCE_HASH_LABEL}' "$have" 2>/dev/null)" = "$want" ] || continue`,
  '    echo "$have"; return 0',
  '  done',
  `  bash scripts/worker-source-hash.sh --tag "$tag" >&2 || return ${INFRA_FAULT_EXIT}`,
  '  echo "$tag"',
  '}',
  'drop_other_images() {',
  '  flock --exclusive --nonblock 9 || return 0',
  '  local old',
  '  for old in $(docker images kovo-worker --format "{{.Repository}}:{{.Tag}}"); do',
  // A container still using an older tree's image keeps it: the removal is refused.
  '    case "$old" in "$1") ;; kovo-worker:src-*) docker image rm "$old" >&2 || true ;; esac',
  '  done',
  '}',
  'suite="$1" kvm="$2"; shift 2',
  `docker info >/dev/null 2>&1 || { echo "no Docker daemon on $(hostname)" >&2; exit ${INFRA_FAULT_EXIT}; }`,
  'if [ "$kvm" = 1 ]; then',
  `  { [ -r /dev/kvm ] && [ -w /dev/kvm ]; } || { echo "no usable /dev/kvm on $(hostname)" >&2; exit ${INFRA_FAULT_EXIT}; }`,
  '  export KOVO_REQUIRE_KVM_TESTS=1',
  'fi',
  'for image in "$@"; do',
  `  if [ "$image" = ${TREE_IMAGE} ]; then`,
  '    mkdir -p ~/.cache/kovo && exec 9>>~/.cache/kovo/worker-src-images.lock',
  `    KOVO_WORKER_IMAGE="$(worker_image)" || { echo "no worker image of this tree on $(hostname)" >&2; exit ${INFRA_FAULT_EXIT}; }`,
  '    export KOVO_WORKER_IMAGE; continue',
  '  fi',
  '  docker image inspect "$image" >/dev/null 2>&1 ||',
  `    { echo "image $image is missing on $(hostname)" >&2; exit ${INFRA_FAULT_EXIT}; }`,
  'done',
  // An inherited node:test context makes `node --test` skip the file and exit 0 (a silent pass).
  'out="$(env -u NODE_TEST_CONTEXT KOVO_REQUIRE_DOCKER_TESTS=1 node --test "$suite" 2>&1)"; rc=$?',
  'printf "%s\\n" "$out" >&2',
  // The caller keeps the last lines only: the failing cases and their errors become one of them.
  '[ "$rc" = 0 ] || printf "%s\\n" "${out##*failing tests:}" | grep -vE "^ +at |^$" | paste -sd "|" - >&2',
  'exit "$rc"',
].join('\n')

function main(argv: readonly string[]): number {
  const { values } = parseArgs({
    args: [...argv],
    options: {
      root: { type: 'string' },
      images: { type: 'string' },
      'require-kvm': { type: 'boolean', default: false },
      test: { type: 'string' },
    },
  })
  const { root, images, test } = values
  if (!root || !images || !test)
    throw new Error(
      'usage: merge-docker-suite.mts --root <worktree> --images "<ref> ..." [--require-kvm] --test <file>',
    )
  const refs = images.split(' ').filter(Boolean)
  const kvm = values['require-kvm'] ? '1' : '0'
  const tool = {
    envKey: 'KOVO_MERGE_DOCKER_SUITE_CMD',
    argv: ['bash', '-c', RUN_SUITE, 'merge-docker-suite', test, kvm, ...refs],
    host: { label: 'merge-docker-suite', jobKind: 'merge-train-check', writes: [] },
  }
  const fail = toolFail(runRowTool(tool, resolve(root), process.env))
  if (fail === null) return 0
  const isVerdict = fail.kind === 'violation'
  const why = (isVerdict ? fail.note : fail.detail).replace(tool.argv.join(' '), 'the suite')
  process.stderr.write(
    `merge-docker-suite: ${test} ${isVerdict ? 'failed' : 'no verdict'}: ${why}\n`,
  )
  return isVerdict ? 1 : INFRA_FAULT_EXIT
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    process.exitCode = main(process.argv.slice(2))
  } catch (err) {
    process.stderr.write(`merge-docker-suite: ${(err as Error).message}\n`)
    process.exitCode = INFRA_FAULT_EXIT
  }
}
