/**
 * A real-Docker suite of the merged tree, run for a landing host that has no Docker daemon (merge-stream.sh
 * `run_docker_fidelity`): the merge train's host only orchestrates, every pool worker has a daemon. It rides the row
 * tools' own route (merge-train-manifest-conflict.mts `runRowTool`: the worktree's exact tree on one pool node, the
 * attested exit read back), so an unplaced run or a lost transport is never the suite's verdict.
 *
 * A suite that failed or ran out of time on its node runs once more on another one, and that run decides: a pass clears it.
 * So does one whose node became unreachable or gave INFRA_FAULT_EXIT. Without a result from a second node a failure stands
 * and anything else is no verdict (`runSuiteOnTwoNodes`). One run only: a suite no node took, one whose wait here ran out,
 * and one that ran on this host itself.
 *
 * Exit: 0 the suite passed, 1 its failure stands, INFRA_FAULT_EXIT no verdict (no node, no daemon or a missing image there, a
 * usage error), SUITE_TIMED_OUT_EXIT it ran out of its own time on two nodes (the caller knows whose suite it is). The suite
 * fails on an image its node lacks and never pulls one, so a missing image is checked first.
 *
 * The node ends the suite itself, with every process it started, before the wait here is over: the end of the wait stops
 * the transport only, and the suite's output would be lost. What the suite started on the engine is the daemon's, and a
 * suite that is ended runs no cleanup: once its processes are gone, the node removes what a gone process owns
 * (docker-owner-sweep.mts). It does so before each suite as well, which then finds free addresses whatever an earlier run
 * left. A sweep that fails is said and changes no verdict. No sweep runs while another suite does (`docker-suites.lock`): a
 * case that kills an owner on purpose still needs what it left. Only a suite that is told to end, as for a landing whose
 * suites come next, removes beside others what its own processes owned.
 *
 * The node passes the suite's output on while it runs, so what it printed is here whatever ends it; all of it goes to
 * stderr for a run without a pass, above the line that sums it up, and the check that asked keeps it (`keepLaneLog`).
 *
 * `--lane` says who asks. A landing holds the merge lock, so its pick is `critical`; a pre-queue check's is `low` and yields
 * to a landing's that waits (pool-scheduler-priority.mts), whatever lane that check's own job has. While it runs or waits, a
 * landing's suite also stands on a board (docker-landing-stand.mts): a pre-queue check then stops its own suites and is
 * deferred. Each routing line of the suite ends with `caller=<lane> suite=<file>`.
 *
 * The search for the landing that broke a suite (red-culprit-probe.mts) calls `runDockerSuite` itself, in the lane of a
 * pre-queue check: on the pool at a commit that no checkout here holds. So does the merge train, in a landing's lane, when it
 * asks whether a suite is red on the base itself (merge-batch-known-red-container.mts). For that comparison a failed run names
 * its cases as data (`CASES_MARK`), and the suites of a landing check leave a record each (`suiteRecordsOf`).
 *
 * `--mac-answers <dir> --mac-group <pid>`: a group of suites runs on a Mac (mac-docker-group.mts), and this one waits for its
 * answer first, for as long as the group lives: the group may itself wait for a Mac (mac-docker-wait.mts). None of that
 * counts as the suite's time, which starts on the node that runs it. A pass there is the suite's pass. After a failure or a
 * timeout a Linux worker runs the suite once more and the rule above decides, but a failure never stands on the Mac's word alone (tests-only-trust.mts): without a pass or a failure
 * on Linux it is no verdict. Without a result from the Mac all goes as if there were none.
 *
 * `--second-run <file>`: made before a second run starts, on whatever machine the first one was. A caller that stops this
 * process gets the exit of a stop from either run; the file tells it that the first one was no pass.
 *
 * `--require-kvm` (the suite's header carries `@landing-requires-kvm`, read by the caller): it boots real guests, so it runs
 * with `KOVO_REQUIRE_KVM_TESTS=1`, and a node without a usable `/dev/kvm` is no verdict (its cases would skip and pass).
 *
 * `--require-podman` (header tag `@landing-requires-podman`): it drives the node's own rootless Podman, so only a node with
 * the `podman` capability is picked, and one whose Podman is not rootless, does not answer or lacks an image in its own
 * store is no verdict.
 *
 * The image `kovo-worker:tree` is the worker image of the tree under test, handed to the suite as `KOVO_WORKER_IMAGE`: the
 * node's `kovo-worker:v4` when its source hash is this tree's `worker/`, else one built here under a tag of its own.
 * `kovo-worker:v4` serves the node's live jobs and is never retagged from an unlanded tree. A failed build is no verdict.
 * Every run holds the node's image lock shared until its suite ends. Other trees' images are removed only by a run that
 * gets it alone, so never while a suite that resolved one has yet to start its container.
 */
import { mkdirSync, writeFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { DOCKER_SUITE_RETRY_TAG } from './docker-landing-lane.mts'
import { standDockerLanding } from './docker-landing-stand.mts'
import { redact } from './log-redact.mts'
import { awaitMacAnswer, type MacAnswer } from './mac-docker-answer.mts'
import {
  type CaseEnds,
  type RunCases,
  RECORDS_ENV,
  type SuiteRecord,
  suiteRecordsOf,
} from './merge-batch-known-red-container.mts'
import { assertNever, INFRA_FAULT_EXIT, SUITE_TIMED_OUT_EXIT } from './merge-infra-verdict.mts'
import { KERNEL_REVIEW_CHILD_TIMEOUT_MS } from './merge-train-kernel-review.mts'
import { TRAIN_CHILD_KILL_AFTER_MS } from './merge-train-kernel-review-child.mts'
import {
  ROW_TOOL_DEADLINE_ENV,
  type RowToolOutcome,
  runRowTool,
  toolFail,
} from './merge-train-manifest-conflict.mts'
import type { TicketPriority } from './merge-train-priority.mts'
import type { RowTool } from './merge-train-regen-registry.mts'
import { receivedPoolJobId } from './pool-critical-waiter.mts'
import type { JobCost } from './pool-job-cost.mts'
import { withPlacementLane } from './pool-scheduler-priority.mts'
import { sessionBusSh } from './session-bus-env.mts'

/** Who asks for the suite, and the fleet lane of its pool pick. */
export const LANE_PRIORITY = {
  landing: 'critical',
  'pre-queue': 'low',
} as const satisfies Readonly<Record<string, TicketPriority>>
export type DockerLane = keyof typeof LANE_PRIORITY
/**
 * The job kind of its pick. A landing's suite never waits for a free core. A pre-queue check's does, like the check itself:
 * merge gates go first, and a node that runs none of them (`gateDisabled`) may take it. Placed as a landing's, the suites of
 * three checks filled four busy workers on 2027-01-01, and a merge gate's own Docker test ran out of time beside them.
 */
export const LANE_JOB_KIND = {
  landing: 'merge-train-check',
  'pre-queue': 'pre-enqueue-check',
} as const satisfies Readonly<Record<DockerLane, string>>
export const isLane = (v: string | undefined): v is DockerLane =>
  v !== undefined && Object.hasOwn(LANE_PRIORITY, v)

/** The id of the landing or pre-queue check that runs this suite and others (merge-stream.sh makes it); unset: none. */
const DOCKER_LANE_JOB_ENV = 'KOVO_DOCKER_LANE_JOB_ID'

/**
 * What one suite books on its node, in place of its job kind's cost. Measured 2026-12-31 on five workers, with a suite's
 * processes and labelled containers summed:
 *
 *   peak memory (109 runs)              0.19 GB median, 0.6 GB p90, 2.0 GB most (MySQL)
 *   a container without an owner label  up to 0.5 GB, not in that sum
 *   average CPU (32 runs)               0.4 cores, 1.5 most
 *
 * Memory: the largest peak plus one container without a label.
 */
const SUITE_COST: JobCost = { cores: 1, ramGb: 2.5 }

const TREE_IMAGE = 'kovo-worker:tree'
const SOURCE_HASH_LABEL = '{{ index .Config.Labels "kovo.worker.source_hash" }}'
/** The whole wait for a row tool, and the last tenth of it: half to end the suite, half to bring its output back. */
const WAIT_SEC = KERNEL_REVIEW_CHILD_TIMEOUT_MS / 1000
const KILL_AFTER_SEC = TRAIN_CHILD_KILL_AFTER_MS / 1000
/** Of the half that brings the output back: until killed processes are gone, and for the sweep after a suite that was ended. */
const STRAYS_GONE_SEC = KILL_AFTER_SEC / 6
const END_SWEEP_SEC = KILL_AFTER_SEC / 2
/** Starts the line that names each failed test and its cause; the suite's own last lines come before it. */
const WHY_MARK = 'suite failed because: '
/** Starts the line with the cases of a failed run that ended by itself: JSON (`RunCases`). */
const CASES_MARK = 'suite failed cases: '
/**
 * A second reporter of the suite's run. It prints one line at the end: every case that ended, by its name with the names of its
 * parents, and how often it passed and failed. A parent that failed only for its children is none, nor is a skipped or todo one.
 * null: something failed that is no case (the file itself, a process that did not end by its own exit 1, an error after a test
 * had ended), or the process of the suite ended before its test runner was done, say by `process.exit(1)` in an `after` hook.
 * The events of the cases look the same then, and so does the end of the file; but only a runner that was done gives a
 * `test:summary` with the file's name, and it comes before the `test:complete` of the file.
 * The names are plain ASCII without `_`, so that the marks put on a Mac's words (tests-only-trust.mts) change none of them.
 * Encoded, it holds no `$`, backtick or double quote: it stands in RUN_SUITE within double quotes.
 */
const CASES_REPORTER = `data:text/javascript,${encodeURIComponent(`
import { resolve } from "node:path"
export default async function* (events) {
  const at = [], cases = new Map(), done = new Set()
  let named = true
  for await (const { type, data: d } of events) {
    const e = d.details?.error
    const isFile = d.file && d.name && resolve(d.name) === d.file
    if (type === "test:start") at.splice(d.nesting, at.length, d.name)
    if (type === "test:summary" && d.file) done.add(d.file)
    if (type === "test:complete" && isFile && !done.has(d.file)) named = false
    if (type === "test:complete" && e && "exitCode" in e && e.exitCode !== 1) named = false
    if (type === "test:diagnostic" && d.message.includes("asynchronous activity after")) named = false
    const failed = type === "test:fail"
    if ((!failed && type !== "test:pass") || d.todo !== undefined || d.skip !== undefined) continue
    if (isFile) named &&= !failed
    else if (e?.failureType !== "subtestsFailed") {
      const name = [...at.slice(0, d.nesting), d.name].join(" > ")
      const ends = cases.get(name) ?? { name, passed: 0, failed: 0 }
      ends[failed ? "failed" : "passed"] += 1
      cases.set(name, ends)
    }
  }
  const ascii = c => "\\\\u" + c.charCodeAt(0).toString(16).padStart(4, "0")
  const all = [...cases.values()]
  yield JSON.stringify(named && all.some(c => c.failed) ? all : null).replace(/[^ -~]|_/g, ascii)
}`)}`
/**
 * The run's own reporter and that one, for NODE_OPTIONS: the destination of the second is still to follow. The runner takes
 * them out of its environment before it starts the suite, so nothing the suite runs writes there.
 */
const OPTIONS_WERE = 'KOVO_SUITE_NODE_OPTIONS'
const CASES_OPTIONS = [
  `--import=data:text/javascript,${encodeURIComponent(
    `const { env } = process; if ("${OPTIONS_WERE}" in env) env.NODE_OPTIONS = env.${OPTIONS_WERE}; ` +
      `if (!env.NODE_OPTIONS) delete env.NODE_OPTIONS; delete env.${OPTIONS_WERE}`,
  )}`,
  ...['--test-reporter=spec', '--test-reporter-destination=stdout'],
  ...[`--test-reporter=${CASES_REPORTER}`, '--test-reporter-destination'],
].join(' ')

/** `$1` the suite, `$2` / `$3` whether it needs KVM / Podman (0 / 1), `$4..` its images. */
export const RUN_SUITE = [
  // Podman needs the bus this job runs without; the suite itself, which may start a browser, does not get it.
  sessionBusSh(),
  'session_bus_on',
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
  'suite="$1" kvm="$2" podman="$3"; shift 3',
  `docker info >/dev/null 2>&1 || { echo "no Docker daemon on $(hostname)" >&2; exit ${INFRA_FAULT_EXIT}; }`,
  'if [ "$kvm" = 1 ]; then',
  `  { [ -r /dev/kvm ] && [ -w /dev/kvm ]; } || { echo "no usable /dev/kvm on $(hostname)" >&2; exit ${INFRA_FAULT_EXIT}; }`,
  '  export KOVO_REQUIRE_KVM_TESTS=1',
  'fi',
  'if [ "$podman" = 1 ]; then',
  `  [ "$(podman info --format '{{.Host.Security.Rootless}}' 2>/dev/null)" = true ] ||`,
  `    { echo "no usable rootless Podman on $(hostname)" >&2; exit ${INFRA_FAULT_EXIT}; }`,
  '  for image in "$@"; do',
  `    [ "$image" = ${TREE_IMAGE} ] || podman image exists "$image" ||`,
  `      { echo "image $image is missing from Podman on $(hostname)" >&2; exit ${INFRA_FAULT_EXIT}; }`,
  '  done',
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
  // `$@`: a command to run it under.
  `end_sweep() { sweep timeout --signal=TERM --kill-after=1 ${END_SWEEP_SEC}; }`,
  // Held shared while a suite runs, alone for a sweep; no process of a suite keeps it.
  'mkdir -p ~/.cache/kovo && exec 8>>~/.cache/kovo/docker-suites.lock',
  'engines=(docker); [ "$podman" = 0 ] || engines+=(podman)',
  // Returns 1 when it did not sweep because another suite runs.
  'sweep() {',
  '  flock --exclusive --nonblock 8 || return 1',
  '  "$@" node scripts/lib/docker-owner-sweep.mts "${engines[@]}" >&2 8>&- || echo "the owner sweep failed on $(hostname)" >&2',
  '}',
  'sweep; flock --shared 8',
  `limit=$(( \${${ROW_TOOL_DEADLINE_ENV}:-0} - EPOCHSECONDS - ${2 * KILL_AFTER_SEC} ))`,
  `[ "$limit" -gt 0 ] || { echo "no time left to run the suite on $(hostname)" >&2; exit ${INFRA_FAULT_EXIT}; }`,
  // A file, not a pipe: a process the suite leaves behind would hold the pipe open, and this shell with it.
  `log="$(mktemp)" || exit ${INFRA_FAULT_EXIT}`,
  `cases="$(mktemp)" || exit ${INFRA_FAULT_EXIT}`,
  `trap 'rm -f "$log" "$cases"' EXIT`,
  'mark="KOVO_DOCKER_SUITE_RUN=$$-$EPOCHREALTIME"',
  // The pids of the suite's processes, as far as they were seen: `marked` adds those that run now.
  'own=()',
  'marked() {',
  '  local at; seen=()',
  '  for at in $(grep -lszxF -e "$mark" /proc/[0-9]*/environ); do at="${at%/environ}"; seen+=("${at#/proc/}"); done',
  '  own+=("${seen[@]}")',
  '}',
  // What the suite's own processes owned goes even while another suite runs, which a full sweep waits for.
  'own_sweep() {',
  `  timeout --signal=TERM --kill-after=1 ${END_SWEEP_SEC} \\`,
  '    node scripts/lib/docker-owner-sweep.mts --pids "${own[*]}" "${engines[@]}" >&2 8>&- ||',
  '    echo "the owner sweep failed on $(hostname)" >&2',
  '}',
  // A process that left the group `timeout` ends (setsid, a daemon) still carries the mark in its environment.
  'end_strays() {',
  '  local at',
  '  marked',
  '  for at in "${seen[@]}"; do kill -s KILL "$at" 2>/dev/null; done',
  // A killed process owns its containers until it is gone.
  `  for (( at = SECONDS + ${STRAYS_GONE_SEC}; SECONDS < at; )); do`,
  '    grep -qszxF -e "$mark" /proc/[0-9]*/environ || return 0',
  '    sleep 0.05',
  '  done',
  '}',
  `options="\${NODE_OPTIONS-} ${CASES_OPTIONS}=$cases"`,
  'session_bus_off',
  // An inherited node:test context makes `node --test` skip the file and exit 0 (a silent pass).
  `env -u NODE_TEST_CONTEXT KOVO_REQUIRE_DOCKER_TESTS=1 "$mark" NODE_OPTIONS="$options" ${OPTIONS_WERE}="\${NODE_OPTIONS-}" ` +
    `timeout --signal=TERM --kill-after=${KILL_AFTER_SEC} "$limit" \\`,
  '  node --test "$suite" >"$log" 2>&1 8>&- &',
  'pid=$!; began=$SECONDS; session_bus_on',
  // Ends by itself once the suite has, after a last read of the file.
  'tail --pid="$pid" -s 0.1 -n +1 -f "$log" >&2 8>&- &',
  'shown=$!',
  // The dispatcher's abort reaches this shell's group; `timeout` leads one of its own and passes the signal on.
  `trap 'marked; kill -s TERM "$pid" 2>/dev/null; wait "$pid"; end_strays; wait "$shown"; end_sweep || own_sweep; exit 143' TERM`,
  'wait "$pid"; rc=$?',
  'wait "$shown"',
  'out="$(<"$log")"',
  'echo >&2', // the suite's last line may lack its end
  // 124: ended by TERM at the limit; 137 past the limit: only KILL ended it. Any other 137 is the node's (out of memory).
  'if [ "$rc" = 124 ] || { [ "$rc" = 137 ] && [ $(( SECONDS - began )) -ge "$limit" ]; }; then',
  '  end_strays',
  '  end_sweep',
  '  echo "the suite was ended after its $limit s on $(hostname)" >&2',
  // The node's own preparation (an image build) took most of the wait: the suite never had its time.
  `  [ $(( limit * 2 )) -ge ${WAIT_SEC} ] || exit ${INFRA_FAULT_EXIT}`,
  `  exit ${SUITE_TIMED_OUT_EXIT}`,
  'fi',
  // Nothing is in it when the runner itself was killed.
  `[ "$rc" = 0 ] || [ ! -s "$cases" ] || printf "%s%s\\n" '${CASES_MARK}' "$(<"$cases")" >&2`,
  // The caller keeps the last lines only: the failing cases and their errors become one of them.
  // One line, its cause first: a report keeps the first few hundred characters of it, and the last lines of the output.
  `[ "$rc" = 0 ] || printf "%s%s\\n" '${WHY_MARK}' "$(printf "%s\\n" "\${out##*failing tests:}" | grep -vE '^ +at |^$|^test at |^ +(generatedMessage|code|operator|diff): |^ +}$' | paste -sd "|" -)" >&2`,
  'exit "$rc"',
].join('\n')

/** One run of the suite; `node`: the pool node it ran on, null: this host, or none took it. */
type SuiteRun =
  | {
      readonly kind: 'passed'
      readonly node: string | null
      /** All the run printed; nothing for a pass on a Mac. */
      readonly output: string
    }
  | {
      readonly kind: 'failed'
      readonly node: string | null
      readonly why: string
      /** One entry per run that a machine took; null for one that timed out or was lost, too. */
      readonly runs: readonly RunCases[]
    }
  /** `node` started the suite, which ran out of its own time there. */
  | { readonly kind: 'suite_timed_out'; readonly node: string; readonly why: string }
  /** `lost`: `node` took the suite, then became unreachable or gave INFRA_FAULT_EXIT; another node may still answer. */
  | {
      readonly kind: 'no_verdict'
      readonly lost: true
      readonly node: string
      readonly why: string
    }
  /** Never placed, killed, the wait here ran out, or no verdict on this host, which has no second one to ask. */
  | {
      readonly kind: 'no_verdict'
      readonly lost: false
      readonly node: string | null
      readonly why: string
    }

/** `note` from its marked line on (the last mark: the command before it holds the script), without the output around it. */
const causeOf = (note: string): string => {
  const at = note.lastIndexOf(WHY_MARK)
  return at === -1 ? note : note.slice(at + WHY_MARK.length)
}

const count = (n: unknown): boolean => Number.isSafeInteger(n) && Number(n) >= 0
function isCase(c: unknown): c is CaseEnds {
  if (typeof c !== 'object' || c === null) return false
  const { name, passed, failed } = c as Record<string, unknown>
  return typeof name === 'string' && count(passed) && count(failed)
}

/** The cases a failed run named; on a Mac each line of its output starts with the Mac's name. */
function casesOf(output: string): RunCases {
  try {
    const said: unknown = JSON.parse([...output.matchAll(CASES_RE)].at(-1)?.[1] ?? 'null')
    return Array.isArray(said) && said.every(isCase) ? said : null
  } catch {
    return null // a line of the suite or of a Mac that only looks like ours: no named cases
  }
}
const CASES_RE = new RegExp(`^(?:\\S+ \\| )?${CASES_MARK}(.*)$`, 'gm')

function suiteRun(out: RowToolOutcome): SuiteRun {
  if (
    out.kind === 'failed' &&
    out.exit.kind === 'exited' &&
    out.exit.code === SUITE_TIMED_OUT_EXIT &&
    out.node !== null
  )
    return { kind: 'suite_timed_out', node: out.node, why: out.detail }
  const node = out.kind === 'unplaced' ? out.lostNode : out.node
  if (out.kind === 'passed') return out
  const fail = toolFail(out)
  if (fail === null) throw new Error(`merge-docker-suite: a ${out.kind} run without a reason`)
  if (fail.kind === 'violation') {
    const runs = [out.kind === 'failed' ? casesOf(out.output) : null]
    return { kind: 'failed', node, why: causeOf(fail.note), runs }
  }
  const gone =
    out.kind === 'unplaced' ||
    (out.kind === 'failed' && out.exit.kind === 'exited' && out.exit.code === INFRA_FAULT_EXIT)
  return gone && node !== null
    ? { kind: 'no_verdict', lost: true, node, why: fail.detail }
    : { kind: 'no_verdict', lost: false, node, why: fail.detail }
}

/** A Mac's answer as the suite's first run; null: it has none. */
function macRun(answer: MacAnswer): RowToolOutcome | null {
  switch (answer.kind) {
    case 'linux':
      return null
    case 'passed':
      return { ...answer, output: '' }
    case 'failed':
    case 'timed_out': {
      const { node, why: detail, output } = answer
      const code = answer.kind === 'failed' ? 1 : SUITE_TIMED_OUT_EXIT
      return { kind: 'failed', node, detail, output, exit: { kind: 'exited', code } }
    }
    default:
      return assertNever(answer)
  }
}

/** A first run that another node is asked about. */
type Lost = Extract<SuiteRun, { readonly lost: true }>
type Unsettled = Extract<SuiteRun, { readonly kind: 'failed' | 'suite_timed_out' }> | Lost
type Decides =
  | 'host_cleared'
  | 'failed_again'
  | 'first_failure'
  | 'second_failure'
  | 'timed_out_again'
  | 'no_verdict'

/** After a first run that was lost the second one stands alone, and a single timeout is no verdict. */
function settleLost(first: Lost, second: SuiteRun): readonly [Decides, SuiteRun] {
  switch (second.kind) {
    case 'passed':
      return ['host_cleared', second]
    case 'failed': {
      const why = `on ${second.node}, no result from ${first.node}: ${second.why}`
      return ['second_failure', { ...second, why, runs: [null, ...second.runs] }]
    }
    case 'suite_timed_out':
    case 'no_verdict': {
      const why = `${first.node}: ${first.why}; ${second.node ?? 'no second worker'}: ${second.why}`
      return ['no_verdict', { kind: 'no_verdict', lost: false, node: second.node, why }]
    }
    default:
      return assertNever(second)
  }
}

/** Where the first run was: a pool node, whose failure may stand alone, or a tests-only Mac, whose failure never does. */
type FirstOn = 'pool' | 'tests_only'

/** What the two runs say together. A pool node's failure without a second result stands; a timeout without one is no verdict. */
function settle(first: Unsettled, on: FirstOn, second: SuiteRun): readonly [Decides, SuiteRun] {
  if (first.kind === 'no_verdict') return settleLost(first, second)
  switch (second.kind) {
    case 'passed':
      return ['host_cleared', second]
    case 'failed': {
      const at = first.kind === 'failed' ? first.node : `${first.node} (out of time)`
      const why = `on ${at} and ${second.node}: ${second.why}`
      const runs = [...(first.kind === 'failed' ? first.runs : [null]), ...second.runs]
      return ['failed_again', { ...second, why, runs }]
    }
    case 'suite_timed_out':
    case 'no_verdict':
      if (first.kind === 'failed' && on === 'tests_only') {
        const why = `failed on ${first.node} only, ${second.node ?? 'no Linux worker'}: ${second.why}`
        return ['no_verdict', { kind: 'no_verdict', lost: false, node: second.node, why }]
      }
      if (first.kind === 'failed') {
        const why = `on ${first.node}, no result from a second worker: ${first.why}`
        const runs = second.node === null ? first.runs : [...first.runs, null]
        return ['first_failure', { ...first, why, runs }]
      }
      return [second.kind === 'no_verdict' ? 'no_verdict' : 'timed_out_again', second]
    default:
      return assertNever(second)
  }
}

/**
 * The suite's run; one that failed, timed out or was lost on a pool node runs once more, on another node (`avoid`), and
 * `settle` decides. `log` gets one line about it: `DOCKER_SUITE_CROSS_HOST_RETRY suite= from= to= first= outcome= decides=`,
 * or `..._SKIPPED suite= from= first= decides= reason=` when no other node took it. After a lost run it says why as well
 * (`first_reason=`).
 */
export function runSuiteOnTwoNodes(
  suite: string,
  firstOn: FirstOn,
  run: (avoid: string | null) => RowToolOutcome,
  log: (line: string) => void,
): SuiteRun {
  const first = suiteRun(run(null))
  if (first.kind === 'passed' || first.node === null) return first
  if (first.kind === 'no_verdict' && !first.lost) return first
  const second = suiteRun(run(first.node))
  const [decides, got] = settle(first, firstOn, second)
  const from = `suite=${suite} from=${first.node}`
  const why = first.kind === 'no_verdict' ? ` first_reason=${JSON.stringify(first.why)}` : ''
  if (second.kind === 'no_verdict' && second.node === null) {
    const reason = JSON.stringify(second.why)
    log(
      `${DOCKER_SUITE_RETRY_TAG}_SKIPPED ${from} first=${first.kind} decides=${decides}${why} reason=${reason}`,
    )
    return got
  }
  const lost = second.kind === 'no_verdict' ? ` lost=${JSON.stringify(second.why)}` : ''
  log(
    `${DOCKER_SUITE_RETRY_TAG} ${from} to=${second.node ?? 'local'} first=${first.kind} ` +
      `outcome=${second.kind} decides=${decides}${why}${lost}`,
  )
  return got
}

/** One suite to run, and for whom. */
export interface SuiteCall {
  readonly lane: DockerLane
  /** The checkout whose tree is under test, or with `commit` any checkout of the repository. */
  readonly root: string
  /** Run it at this commit, on a pool node only; null: what `root` holds. */
  readonly commit: string | null
  readonly suite: string
  readonly images: readonly string[]
  readonly needsKvm: boolean
  readonly needsPodman: boolean
  /** Its run on a Mac; null: none. Asked for once the suite stands for its landing. */
  readonly macRun: () => RowToolOutcome | null
  /** Called before the second run starts: the first one was no pass. */
  readonly onSecondRun: () => void
  /** Hears each routing line, and all a run without a pass printed; secrets in it are not masked. */
  readonly log: (line: string) => void
}

/** Runs the suite where the module doc says; what the two runs say together is the answer. */
export function runDockerSuite(call: SuiteCall): SuiteRun {
  const { lane, root, commit, suite, images, log } = call
  const [kvm, podman] = [call.needsKvm, call.needsPodman].map(on => (on ? '1' : '0'))
  const tool: RowTool = {
    envKey: 'KOVO_MERGE_DOCKER_SUITE_CMD',
    argv: ['bash', '-c', RUN_SUITE, 'merge-docker-suite', suite, kvm!, podman!, ...images],
    host: {
      label: 'merge-docker-suite',
      jobKind: LANE_JOB_KIND[lane],
      requiredCap: call.needsPodman ? 'podman' : null,
      cost: SUITE_COST,
      writes: [],
    },
  }
  const jobId = receivedPoolJobId(process.env[DOCKER_LANE_JOB_ENV])
  const env = withPlacementLane(process.env, LANE_PRIORITY[lane])
  const script = JSON.stringify(RUN_SUITE).slice(1, -1)
  const route = (line: string) =>
    log(`${line.replace(script, () => '<RUN_SUITE>')} caller=${lane} suite=${suite}`)
  const run = (avoid: string | null): RowToolOutcome => {
    if (avoid !== null) call.onSecondRun()
    const onMac = avoid === null ? mac : null
    const out = onMac ?? runRowTool(tool, resolve(root), env, avoid, route, jobId, commit)
    if (out.kind === 'failed')
      log(`== merge-docker-suite: ${suite} printed on ${out.node ?? 'this host'}\n${out.output}`)
    // The command is the whole script: no line about the run repeats it.
    return out.kind === 'passed'
      ? out
      : { ...out, detail: out.detail.replace(tool.argv.join(' '), 'the suite') }
  }
  const leave = lane === 'landing' ? standDockerLanding(suite, process.env) : null
  const mac = call.macRun()
  // Its reason may quote the suite's output.
  const got = runSuiteOnTwoNodes(suite, mac ? 'tests_only' : 'pool', run, line => log(redact(line)))
  leave?.()
  return got
}

function recordOf(suite: string, got: SuiteRun): SuiteRecord {
  switch (got.kind) {
    case 'passed':
      return { suite, end: 'passed' }
    case 'failed':
      return { suite, end: 'failed', runs: got.runs }
    case 'suite_timed_out':
    case 'no_verdict':
      return { suite, end: 'no_result' }
    default:
      return assertNever(got)
  }
}

function main(argv: readonly string[]): number {
  const { values } = parseArgs({
    args: [...argv],
    options: {
      lane: { type: 'string' },
      root: { type: 'string' },
      images: { type: 'string' },
      'require-kvm': { type: 'boolean', default: false },
      'require-podman': { type: 'boolean', default: false },
      'mac-answers': { type: 'string' },
      'mac-group': { type: 'string' },
      'second-run': { type: 'string' },
      test: { type: 'string' },
    },
  })
  const { lane, root, images, test } = values
  if (!isLane(lane) || !root || !images || !test)
    throw new Error(
      'usage: merge-docker-suite.mts --lane <landing|pre-queue> --root <worktree> --images "<ref> ..." ' +
        '[--require-kvm] [--require-podman] [--mac-answers <dir> --mac-group <pid>] [--second-run <file>] --test <file>',
    )
  const log = (line: string) => void process.stderr.write(`${line}\n`)
  const say = (line: string) => log(`merge-docker-suite: ${test} ${line}`)
  const { 'mac-answers': answers, 'mac-group': group, 'second-run': secondRun } = values
  const records = suiteRecordsOf(process.env)
  delete process.env[RECORDS_ENV] // not for the suite
  if (records?.settled(test)) {
    say('has its result on this tip already')
    return 0
  }
  const got = runDockerSuite({
    ...{ lane, root, commit: null, suite: test, log },
    images: images.split(' ').filter(Boolean),
    needsKvm: values['require-kvm'],
    needsPodman: values['require-podman'],
    macRun: () => (answers && group ? macRun(awaitMacAnswer(answers, test, Number(group))) : null),
    onSecondRun: () => {
      if (secondRun === undefined) return
      mkdirSync(dirname(secondRun), { recursive: true }) // the caller names it after the suite's path
      writeFileSync(secondRun, '')
    },
  })
  records?.give(recordOf(test, got))
  switch (got.kind) {
    case 'passed':
      return 0
    case 'failed':
      say(`failed: ${got.why}`)
      return 1
    case 'suite_timed_out':
      say(`ran out of time on ${got.node} too: ${got.why}`)
      return SUITE_TIMED_OUT_EXIT
    case 'no_verdict':
      say(`no verdict: ${got.why}`)
      return INFRA_FAULT_EXIT
    default:
      return assertNever(got)
  }
}

if (import.meta.main) {
  try {
    process.exitCode = main(process.argv.slice(2))
  } catch (err) {
    process.stderr.write(`merge-docker-suite: ${(err as Error).message}\n`)
    process.exitCode = INFRA_FAULT_EXIT
  }
}
