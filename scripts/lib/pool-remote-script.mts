/**
 * pool-remote-script: the POSIX sh scripts pool-scheduler runs on a remote node (preflight, gate, job) plus the ref /
 * sha / path validation they embed, split from scripts/pool-scheduler.mjs, which re-exports the public symbols.
 * Pure string builders: no ssh, no filesystem. The transport is pool-remote-gate.mts / pool-remote-job.mts.
 */
import {
  CANONICAL_LAYOUT,
  REMOTE_PATH_PREFIX,
  remoteDirExpr,
  remotePrelude,
  remoteTmpExpr,
} from './kovo-paths.mts'
import { POOL_GUARDIAN_ROOT_VAR } from './pool-remote-worktree.mts'
import {
  remoteJobSeedLines,
  remoteSeedExportLines,
  remoteSeedPullBackLines,
} from './remote-tsc-seed.mts'
import { remoteGateMemoPullLines, remoteGateMemoSeedLines } from './remote-gate-memo.mts'
import type { RemoteGateUnit } from './remote-gate-memo.mts'
import { remoteGateCheckoutLines, remoteGateSlotKeepLines } from './remote-gate-warm-slot.mts'
import { remoteInBundleFetchLine, remoteSharedBuildLinkLines } from './remote-bundle-fetch.mts'
import type { OwnerRecord } from './boot-safe-lock.mts'
import { NODE_NAME_RE, PoolConfigError } from './pool-registry.mts'
import type { PoolLayout } from './pool-registry.mts'
import { STALE_JOB_REF_PRUNE_CALL, staleJobRefPruneDefinition } from './pool-stale-job-refs.mts'
import {
  REMOTE_CMD_PID_LINE,
  REMOTE_SIGNAL_PID_WAIT_MS,
  buildRemoteCmdSignalScript,
  createRemoteRescue,
  remoteJobExitCode,
} from './kovo-dispatch-timeout-rescue.mjs'
import {
  REMOTE_GATE_SLOT_RELEASE_LINES,
  REMOTE_WORKTREE_DEPS_LINES,
  commandMemory,
  remoteGateCacheLines,
  remoteProcessGroupRunLines,
  remoteWorktreeCleanupLines,
  remoteWorktreeLifecycle,
  shellQuote,
} from './pool-remote-run.mts'
import type { RemoteRescueKit } from './pool-remote-run.mts'
import { remoteJobCmdLaunch } from './remote-job-launch.mts'
import {
  BOOT_ID_SH,
  PREFLIGHT_OWNER_RECORD_SH,
  parseBootId,
  remoteExitRecordLine,
  remoteOwnerRecordLine,
} from './node-boot-identity.mts'
import { REMOTE_OUT_KEPT_FILE, remoteTmpGcLaunchSh } from './remote-tmp-gc.mts'
import { INFRA_FAULT_EXIT } from './merge-infra-verdict.mts'
import { REMOTE_GATE_SCRIPT_PID_LINE, remoteGateRunLines } from './remote-gate-ceiling.mts'
import {
  REMOTE_GATE_RUN_PHASE_LINE,
  REMOTE_GATE_SETUP_PHASE_LINE,
  remoteGateSetupFaultTrapLine,
} from './remote-gate-setup-fault.mts'

interface RemotePreflightArgs {
  readonly remoteRepoDir?: string
  readonly sha: string
  readonly baseSha?: string
  readonly layout?: PoolLayout
}
interface RemoteGateScriptArgs {
  readonly remoteRepoDir?: string
  readonly remoteTmp: string
  readonly runId: string
  readonly sha: string
  readonly baseSha?: string
  readonly baseRef?: string
  readonly gateCmd?: string
  readonly forceFullGate?: boolean
  readonly hasBundle?: boolean
  readonly hasBaseRef?: boolean
  readonly bundleSrcRef?: string | null
  readonly nodeName: string
  readonly layout?: PoolLayout
  readonly tscSeedNames?: readonly string[]
  readonly gateMemoEntries?: readonly string[]
  readonly gateUnit?: Pick<RemoteGateUnit, 'seedLines' | 'pullLines'> | null
  /** The node takes and returns warm caches (tests-only-trust.mts: never a tests-only node). */
  readonly exchangesCaches?: boolean
}
interface RemoteJobScriptArgs {
  readonly remoteRepoDir?: string
  readonly remoteTmp: string
  readonly runId: string
  readonly baseSha: string
  readonly branch?: string
  readonly cmd: string
  readonly result: RemoteResultNote
  readonly hasBundle?: boolean
  readonly extraRefCount?: number
  readonly bundleSrcRef?: string | null
  readonly poolEnv?: Readonly<Record<string, string>>
  readonly layout?: PoolLayout
  readonly guardianRepoDir?: string | null
  readonly tscSeedNames?: readonly string[]
}
/** What a finished result says of itself in `REMOTE_RESULT_FILE`; the node adds the run id and the commit. */
interface RemoteResultNote extends OwnerRecord {
  /** `machineId()` of the dispatcher. */
  readonly machine: string
  readonly branch: string
  readonly repoDir: string
}
/** A node that answered the preflight with a usable checkout and a fresh remote temp dir. */
export interface ReadyPreflight {
  readonly ok: true
  readonly noRepo: false
  readonly hasSha: boolean
  readonly hasBase: boolean
  readonly remoteHead: string | null
  readonly remoteTmp: string
  readonly bootId: string | null
}
type RemotePreflight = ReadyPreflight | { readonly ok: false; readonly noRepo: true }

export const DEFAULT_REMOTE_REPO_DIR = CANONICAL_LAYOUT.repo
export const DEFAULT_GATE_CMD = 'bash scripts/worker-gate.sh'
export const REMOTE_OUT_SHA_MARKER = '__KOVO_REMOTE_OUT_SHA__='
export const REMOTE_OUT_KEPT_MARKER = '__KOVO_REMOTE_OUT_KEPT__='
/** Beside `out.bundle`: whose result it is and where it belongs (remote-job-result.mts). */
const REMOTE_RESULT_FILE = 'out.json'
const REMOTE_RESULT_MARKER = '__KOVO_REMOTE_RESULT__='
const REMOTE_RESULT_END = '__KOVO_REMOTE_RESULT_END__'
const REMOTE_PREFLIGHT_MARKER = '__KOVO_PREFLIGHT__='

export const GIT_SHA_RE = /^[0-9a-f]{7,40}$/i
const GIT_BRANCH_RE = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,127}$/

/** `~/...` / absolute remote dir -> shell expression (kovo-paths remoteDirExpr: the one remote path quoting). */
export function remotePathExpr(dir: string): string {
  return remoteDirExpr(dir)
}

export function validateBranchName(branch: unknown): string {
  if (
    typeof branch !== 'string' ||
    !GIT_BRANCH_RE.test(branch) ||
    branch.includes('..') ||
    branch.includes('//') ||
    branch.endsWith('/') ||
    branch.endsWith('.lock') ||
    branch.startsWith('-')
  ) {
    throw new PoolConfigError(`invalid git branch name ${JSON.stringify(branch)}`)
  }
  return branch
}

export function validateSha(sha: unknown, label = 'sha'): string {
  if (typeof sha !== 'string' || !GIT_SHA_RE.test(sha)) {
    throw new PoolConfigError(`invalid ${label} ${JSON.stringify(sha)}`)
  }
  return sha
}

/** The SIGTERM rescue (kovo-dispatch-timeout-rescue.mjs) handed to pool-remote-run's typed ssh wiring. */
export const REMOTE_RESCUE_KIT: RemoteRescueKit = Object.freeze({
  create: createRemoteRescue,
  signalScript: buildRemoteCmdSignalScript,
  signalPidWaitMs: REMOTE_SIGNAL_PID_WAIT_MS,
  cmdPidLine: REMOTE_CMD_PID_LINE,
  exitCode: remoteJobExitCode,
})

const REMOTE_WORKTREE_LOCK = remoteWorktreeLifecycle(INFRA_FAULT_EXIT)

const REMOTE_WORKTREE_CLEANUP = remoteWorktreeCleanupLines(INFRA_FAULT_EXIT).join('\n')

// Transports keep a unique REMOTE_TMP for bundle/seed/artifact I/O. The checkout lease ends after teardown;
// its lock inode lives outside the disposable tree and the kernel releases it even if the holder dies.
// No slot count: the first unlocked slot wins, so the slot set grows to the node's peak gate concurrency (bounded by
// physical admission, pool-admission-order). flock exit 1 = held; any other status (no flock) stops the scan.
// `slots` (read by pool-remote-run `remoteGateCacheLines`) is the observed slot set: the scanned index + 1.
// remoteGateSlotLines: the leased slot's checkout is disposed at lease and at exit (pool-exec adds its own).
export function remoteGateSlotLines(): string[] {
  return gateSlotLines([`remote_worktree_dispose "$WT" 0 1 || exit ${INFRA_FAULT_EXIT}`])
}

// The remote gate's warm variant: an on-disk slot keeps its checkout across gates, re-entered ONLY through the
// verifying `remoteGateCheckoutLines` (remote-gate-warm-slot.mts); a tmpfs one is disposed as above.
function remoteWarmGateSlotLines(): string[] {
  return gateSlotLines(remoteGateSlotKeepLines(INFRA_FAULT_EXIT))
}

function gateSlotLines(leased: readonly string[]): string[] {
  return [
    'slot=0; SLOT_DIR=; slot_warm=0',
    'slot_root=$(cd "$KOVO_TMPDIR" && pwd -P)',
    'slot_locks="$slot_root.kovo-gate-locks"',
    'if (umask 077; mkdir -p "$slot_locks") && [ -w "$slot_locks" ]; then',
    '  while :; do',
    '    exec 9>>"$slot_locks/slot-$slot.lock"',
    '    if flock -n 9; then',
    '      SLOT_DIR="$slot_root/kovo-gate-slot-$slot"',
    `      [ ! -L "$SLOT_DIR" ] && (umask 077; mkdir -p "$SLOT_DIR") || exit ${INFRA_FAULT_EXIT}`,
    '      WT="$SLOT_DIR/wt"',
    ...leased.map(l => `      ${l}`),
    '      break',
    '    else slot_rc=$?; fi',
    '    exec 9>&-; [ "$slot_rc" -eq 1 ] || break; slot=$((slot + 1))',
    '  done',
    'fi',
    'slots=$((slot + 1))',
    'if [ -z "$SLOT_DIR" ]; then echo "remote gate: using a temporary worktree (no slot acquired)" >&2; fi',
  ]
}

// Set the worker-gate default before the remote process runner can pick its smaller cache.
export const REMOTE_COMPILE_CACHE = [
  'case "${KOVO_FAST_TEST_COMPILE_CACHE:-}" in',
  '  0|off) ;;',
  '  *) if [ "${KOVO_NODE_COMPILE_CACHE:-}" != 0 ]; then',
  '       export NODE_COMPILE_CACHE="${KOVO_FAST_TEST_COMPILE_CACHE:-${NODE_COMPILE_CACHE:-$HOME/.cache/kovo/node-compile-cache}}"',
  '     fi ;;',
  'esac',
].join('\n')

/** Build the remote preflight POSIX sh script (checks repo + existing commits + allocates 0700 temp dir). */
export function buildRemotePreflightScript(
  {
    remoteRepoDir = DEFAULT_REMOTE_REPO_DIR,
    sha,
    baseSha,
    layout = {},
  }: RemotePreflightArgs = {} as RemotePreflightArgs,
): string {
  const repoExpr = remotePathExpr(remoteRepoDir)
  const validSha = validateSha(sha, 'sha')
  const validBase = baseSha ? validateSha(baseSha, 'baseSha') : null
  return [
    `PATH="${REMOTE_PATH_PREFIX}:$PATH"; export PATH`,
    `R=${repoExpr}`,
    `if [ ! -d "$R/.git" ] && [ ! -f "$R/.git" ]; then echo ${shellQuote(`${REMOTE_PREFLIGHT_MARKER}NO_REPO`)}; exit 0; fi`,
    `hs=0; git -C "$R" cat-file -e ${shellQuote(`${validSha}^{commit}`)} 2>/dev/null && hs=1`,
    validBase
      ? `hb=0; git -C "$R" cat-file -e ${shellQuote(`${validBase}^{commit}`)} 2>/dev/null && hb=1`
      : 'hb=0',
    'rh=$(git -C "$R" rev-parse --verify HEAD 2>/dev/null || echo none)',
    `bid=${BOOT_ID_SH}`, // node-boot-identity: the post-start re-probe compares it (a reboot under the job is node_lost)
    `kt=${remoteTmpExpr(layout)}; mkdir -p "$kt"`,
    'td=$(mktemp -d "$kt/kovo-remote-XXXXXX") && chmod 700 "$td"',
    PREFLIGHT_OWNER_RECORD_SH,
    remoteTmpGcLaunchSh(), // detached GC of provably dead kovo-remote-* dirs (remote-tmp-gc.mts)
    `echo "${REMOTE_PREFLIGHT_MARKER}OK $hs $hb $rh $td $bid"`,
  ].join('; ')
}

const REMOTE_TMP_RE = /^\/[A-Za-z0-9._/@+-]+(?:\/[A-Za-z0-9._/@+-]+)*$/
export const isRemoteTmp = (dir: string) =>
  REMOTE_TMP_RE.test(dir) && !dir.split('/').includes('..')
/** Pool env the remote prelude owns (identity line); job/exec builders export the rest of their poolEnv. */
export const PRELUDE_POOL_ENV = new Set([
  'KOVO_POOL_NODE',
  'KOVO_POOL_REMOTE',
  'KOVO_POOL_JOB_KIND',
])

/** Parse stdout from buildRemotePreflightScript(). */
export function parseRemotePreflight(stdout: unknown): RemotePreflight | null {
  const lines = String(stdout ?? '')
    .split(/\r?\n/)
    .map(l => l.trim())
    .filter(Boolean)
  const line = [...lines].reverse().find(l => l.startsWith(REMOTE_PREFLIGHT_MARKER))
  if (!line) return null
  const payload = line.slice(REMOTE_PREFLIGHT_MARKER.length).trim()
  if (payload === 'NO_REPO') return { ok: false, noRepo: true }
  const parts = payload.split(/\s+/)
  if (parts[0] !== 'OK' || parts.length < 5) return null
  const hasSha = parts[1] === '1'
  const hasBase = parts[2] === '1'
  const remoteHead = GIT_SHA_RE.test(parts[3]) ? parts[3] : null
  const remoteTmp = parts[4]
  if (!isRemoteTmp(remoteTmp)) return null
  return {
    ok: true,
    noRepo: false,
    hasSha,
    hasBase,
    remoteHead,
    remoteTmp,
    bootId: parseBootId(parts[5]),
  }
}

/** Build the POSIX sh script that unpacks a bundle (if transferred) and runs worker-gate in an isolated worktree. */
export function buildRemoteGateScript(
  {
    remoteRepoDir = DEFAULT_REMOTE_REPO_DIR,
    remoteTmp,
    runId,
    sha,
    baseSha,
    baseRef = 'main',
    gateCmd = DEFAULT_GATE_CMD,
    forceFullGate = false,
    hasBundle = true,
    hasBaseRef = false,
    bundleSrcRef = null,
    nodeName,
    layout = {},
    tscSeedNames = [],
    gateMemoEntries = [],
    gateUnit = null,
    exchangesCaches = true,
  }: RemoteGateScriptArgs = {} as RemoteGateScriptArgs,
): string {
  const repoExpr = remotePathExpr(remoteRepoDir)
  const validSha = validateSha(sha, 'sha')
  if (!NODE_NAME_RE.test(nodeName ?? ''))
    throw new PoolConfigError(`invalid nodeName ${JSON.stringify(nodeName)}`)
  const validBase = baseSha ? validateSha(baseSha, 'baseSha') : ''
  if (!REMOTE_TMP_RE.test(remoteTmp))
    throw new PoolConfigError(`invalid remoteTmp ${JSON.stringify(remoteTmp)}`)
  const transferRef = `refs/kovo-transfer/${runId}`
  const baseTransferRef = `refs/kovo-transfer/${runId}-base`
  const lines = [
    'set -eu',
    // A setup fault (bundle / git / checkout under set -eu) is no verdict: the trap names it (remote-gate-setup-fault.mts).
    REMOTE_GATE_SETUP_PHASE_LINE,
    // Pool role for worker-gate.sh (worker-memcap nodeRole): a headless node gets the headless gate slice.
    ...remotePrelude({
      nodeName,
      jobKind: 'merge-gate',
      layout: { ...layout, repo: remoteRepoDir },
    }),
    `REMOTE_REPO=${repoExpr}`,
    `REMOTE_TMP=${shellQuote(remoteTmp)}`,
    remoteOwnerRecordLine(),
    REMOTE_GATE_SCRIPT_PID_LINE,
    'WT="$REMOTE_TMP/wt"',
    'SLOT_DIR=',
    `SHA=${shellQuote(validSha)}`,
    `BASE_SHA=${shellQuote(validBase)}`,
    'KEEP_TMP=0; KEEP_OUT=0',
    REMOTE_WORKTREE_LOCK,
    'cleanup() {',
    '  rc=$?',
    remoteExitRecordLine(),
    remoteGateSetupFaultTrapLine(runId),
    REMOTE_WORKTREE_CLEANUP,
    ...REMOTE_GATE_SLOT_RELEASE_LINES,
    `  git -C "$REMOTE_REPO" update-ref -d ${shellQuote(transferRef)} >/dev/null 2>&1 || true`,
    `  git -C "$REMOTE_REPO" update-ref -d ${shellQuote(baseTransferRef)} >/dev/null 2>&1 || true`,
    // KEEP_TMP=1 (green gate, tsc buildinfo staged for the pull-back): runRemoteGate removes the dir after the scp.
    '  if [ "$KEEP_TMP" = "1" ]; then rm -f "$REMOTE_TMP/in.bundle" "$REMOTE_TMP"/seed-*.tsbuildinfo >/dev/null 2>&1 || true',
    '  else rm -rf "$REMOTE_TMP" >/dev/null 2>&1 || true; fi',
    '  exit "$rc"',
    '}',
    'trap cleanup EXIT',
    ...remoteWarmGateSlotLines(),
  ]
  if (hasBundle) {
    const refspecs = [
      `+${bundleSrcRef ?? transferRef}:${transferRef}`,
      ...(hasBaseRef ? [`+${baseTransferRef}:${baseTransferRef}`] : []),
    ]
    lines.push(remoteInBundleFetchLine(refspecs))
  }
  lines.push(
    ...remoteGateCheckoutLines(),
    ...REMOTE_WORKTREE_DEPS_LINES,
    // BH7-11: share the remote build/ (sync-remote-main stamps + installs it) only when its stamp proves which
    // commit built it; the gate pins the resolved versioned dir (scripts/lib/remote-bundle-fetch.mts). No stamp -> rebuild.
    ...remoteSharedBuildLinkLines(),
    'cd "$WT"',
    ...(validBase
      ? [
          `export KOVO_CONTRACT_BASE=${shellQuote(validBase)}`,
          `export KOVO_GATE_BASE_REF=${shellQuote(validBase)}`,
        ]
      : []),
    `export KOVO_MERGE_STREAM_BASE=${shellQuote(baseRef)}`,
    ...(forceFullGate ? ['export KOVO_GATE_FULL=1'] : []),
    // Fresh host tsc seeds win over the remote's stale shared caches (scripts/lib/remote-tsc-seed.mts).
    ...remoteSeedExportLines(tscSeedNames),
    ...remoteGateCacheLines(),
    // Gate check memo PASSes for this tree ride in; this run's PASSes ride back on stderr (scripts/lib/remote-gate-memo.mts).
    ...(exchangesCaches ? remoteGateMemoSeedLines(gateMemoEntries) : []),
    // A role-dispatched gate shadows the gate unit cache: signed PASSes ride in, this run's ride back (remote-gate-memo.mts).
    ...(gateUnit?.seedLines ?? []),
    REMOTE_GATE_RUN_PHASE_LINE,
    ...remoteGateRunLines(gateCmd),
    ...(exchangesCaches
      ? [...remoteGateMemoPullLines(), ...(gateUnit?.pullLines ?? []), ...remoteSeedPullBackLines()]
      : []),
  )
  return lines.join('\n')
}

/** POSIX sh script: print the folder and the note of every finished result on the node, then an end line. */
export function buildRemoteResultListScript(layout: PoolLayout): string {
  return [
    `kt=${remoteTmpExpr(layout)}`,
    `for j in "$kt"/kovo-remote-??????/${REMOTE_RESULT_FILE}; do`,
    '  d=${j%/*}; [ -e "$d/out.bundle" ] || continue',
    // Collected by somebody else just now, or unreadable: an unreadable one is listed without a note.
    '  n=$(cat "$j" 2>/dev/null) || [ -e "$j" ] || continue',
    `  printf '%s%s %s\\n' ${shellQuote(REMOTE_RESULT_MARKER)} "$d" "$n"`,
    'done',
    `echo ${shellQuote(REMOTE_RESULT_END)}`,
  ].join('\n')
}

/** The rows of `buildRemoteResultListScript`; null when the answer is cut off or names an odd folder. */
export function parseRemoteResultList(
  stdout: string,
): { readonly remoteTmp: string; readonly text: string }[] | null {
  const lines = stdout.split(/\r?\n/)
  if (!lines.includes(REMOTE_RESULT_END)) return null
  const rows = lines
    .filter(l => l.startsWith(REMOTE_RESULT_MARKER))
    .map(l => l.slice(REMOTE_RESULT_MARKER.length))
    .map(l => ({ remoteTmp: l.split(' ', 1)[0]!, text: l.slice(l.indexOf(' ') + 1) }))
  return rows.every(r => isRemoteTmp(r.remoteTmp)) ? rows : null
}

/** POSIX sh script: run a job in an isolated remote worktree; bundle new commits whenever HEAD moved (any exit). */
export function buildRemoteJobScript(
  {
    remoteRepoDir = DEFAULT_REMOTE_REPO_DIR,
    remoteTmp,
    runId,
    baseSha,
    branch,
    cmd,
    result,
    hasBundle = true,
    extraRefCount = 0,
    bundleSrcRef = null,
    poolEnv = {},
    layout = {},
    guardianRepoDir = null,
    tscSeedNames = [],
  }: RemoteJobScriptArgs = {} as RemoteJobScriptArgs,
): string {
  const repoExpr = remotePathExpr(remoteRepoDir)
  const validBase = validateSha(baseSha, 'baseSha')
  const validBranch = branch ? validateBranchName(branch) : ''
  if (!REMOTE_TMP_RE.test(remoteTmp))
    throw new PoolConfigError(`invalid remoteTmp ${JSON.stringify(remoteTmp)}`)
  if (typeof cmd !== 'string' || !cmd.trim())
    throw new PoolConfigError('remote job cmd must be non-empty')
  const transferRef = `refs/kovo-transfer/${runId}`
  const outRef = `refs/kovo-out/${runId}`
  const extraRefs = extraTransferRefs(runId, hasBundle ? extraRefCount : 0)
  const jobBranch = `kovo-job-${runId}`
  const note = JSON.stringify({ ...result, runId }).slice(0, -1) // the script adds `,"sha":"…"}`
  const job = remoteJobCmdLaunch(cmd, remoteTmp) // cmd (and its prompt) become a file, never an exec argument
  const envExports = Object.entries(poolEnv)
    .filter(([k]) => /^[A-Z_][A-Z0-9_]*$/.test(k) && !PRELUDE_POOL_ENV.has(k))
    .map(([k, v]) => `export ${k}=${shellQuote(v)}`)
  const lines = [
    'set -eu',
    // The prelude takes the placed identity and exports KOVO_POOL_REMOTE=1 before the job starts.
    ...remotePrelude({
      nodeName: poolEnv.KOVO_POOL_NODE ?? null,
      jobKind: poolEnv.KOVO_POOL_JOB_KIND ?? null,
      layout: { ...layout, repo: remoteRepoDir },
    }),
    `REMOTE_REPO=${repoExpr}`,
    ...(guardianRepoDir
      ? [
          `${POOL_GUARDIAN_ROOT_VAR}=${remotePathExpr(guardianRepoDir)}; export ${POOL_GUARDIAN_ROOT_VAR}`,
        ]
      : []),
    `REMOTE_TMP=${shellQuote(remoteTmp)}`,
    remoteOwnerRecordLine(), // node-boot-identity: this shell owns REMOTE_TMP (remote-tmp-gc, post-start re-probe)
    'WT="$REMOTE_TMP/wt"',
    `BASE_SHA=${shellQuote(validBase)}`,
    `TARGET_BRANCH=${shellQuote(validBranch)}`,
    'KEEP_TMP=0',
    // KEEP_OUT=1 from a moved HEAD until out.bundle is written: a failed update-ref / bundle step (set -e) keeps the
    // job branch, out ref, worktree and REMOTE_TMP (the only copies of the finished commits) and says where.
    'KEEP_OUT=0',
    REMOTE_WORKTREE_LOCK,
    staleJobRefPruneDefinition(),
    'cleanup() {',
    '  rc=$?',
    remoteExitRecordLine(),
    REMOTE_WORKTREE_CLEANUP,
    '  if [ "$KEEP_OUT" != "1" ]; then',
    `  git -C "$REMOTE_REPO" branch -D ${shellQuote(jobBranch)} >/dev/null 2>&1 || true`,
    `  git -C "$REMOTE_REPO" update-ref -d ${shellQuote(transferRef)} >/dev/null 2>&1 || true`,
    `  git -C "$REMOTE_REPO" update-ref -d ${shellQuote(outRef)} >/dev/null 2>&1 || true`,
    ...extraRefs.map(
      r => `  git -C "$REMOTE_REPO" update-ref -d ${shellQuote(r)} >/dev/null 2>&1 || true`,
    ),
    `  else printf '\\n%s%s\\n' ${shellQuote(REMOTE_OUT_KEPT_MARKER)} "$REMOTE_TMP" >&2`,
    '  fi',
    STALE_JOB_REF_PRUNE_CALL, // sweep kovo-job-* refs a killed / failed-cleanup job left behind
    '  rm -f "$REMOTE_TMP/in.bundle" "$REMOTE_TMP"/seed-* >/dev/null 2>&1 || true',
    '  if [ "$KEEP_TMP" != "1" ] && [ "$KEEP_OUT" != "1" ]; then rm -rf "$REMOTE_TMP" >/dev/null 2>&1 || true; fi',
    '  exit "$rc"',
    '}',
    'trap cleanup EXIT',
  ]
  if (hasBundle) {
    const srcRef = bundleSrcRef ?? transferRef // the cached per-commit bundle carries refs/kovo-bundle/<sha>
    lines.push(
      remoteInBundleFetchLine([`+${srcRef}:${transferRef}`, ...extraRefs.map(r => `+${r}:${r}`)]),
    )
  }
  lines.push(
    `remote_worktree add --quiet -B ${shellQuote(jobBranch)} "$WT" "$BASE_SHA"`,
    ...REMOTE_WORKTREE_DEPS_LINES,
    // Default base = the checkout commit, never the node's stale local `main`. An implement job's own command replaces it
    // with the commit its branch lands on (lib/landing-base.mts); $BASE_SHA stays the pull-back base.
    'export KOVO_GATE_BASE_REF="$BASE_SHA" KOVO_CONTRACT_BASE="$BASE_SHA"',
    // The same fresh host tsc seeds a gate gets, installed warm into "$WT/.kovo" (scripts/lib/remote-tsc-seed.mts).
    ...remoteJobSeedLines(tscSeedNames),
    ...envExports,
    ...(validBranch ? [`export KOVO_REMOTE_BRANCH=${shellQuote(validBranch)}`] : []),
    // BH7-08 process group; C29 S1: the local SIGTERM rescue signals the recorded CMD_PID, then pulls back a moved HEAD.
    ...job.lines,
    REMOTE_COMPILE_CACHE,
    ...remoteProcessGroupRunLines(
      job.launch,
      REMOTE_CMD_PID_LINE,
      commandMemory(poolEnv.KOVO_POOL_JOB_KIND),
    ),
    'set -e',
    'OUT_SHA=""',
    'HEAD_SHA=$(git -C "$WT" rev-parse HEAD 2>/dev/null || true)',
    'if [ -n "$HEAD_SHA" ] && [ "$HEAD_SHA" != "$BASE_SHA" ]; then',
    '  OUT_SHA="$HEAD_SHA"',
    'elif [ "$cmd_rc" -eq 0 ] && [ -n "$TARGET_BRANCH" ]; then',
    '  BR_SHA=$(git -C "$REMOTE_REPO" rev-parse --verify "refs/heads/${TARGET_BRANCH}^{commit}" 2>/dev/null || true)',
    '  if [ -n "$BR_SHA" ] && [ "$BR_SHA" != "$BASE_SHA" ]; then OUT_SHA="$BR_SHA"; fi',
    'fi',
    'if [ -n "$OUT_SHA" ]; then',
    '  KEEP_OUT=1',
    // The kept-result marker (remote-tmp-gc `kept` state): GC and prune_stale_job_refs keep this dir and job branch.
    `  printf '%s\\n' ${shellQuote(`refs/heads/${jobBranch}`)} > "$REMOTE_TMP/${REMOTE_OUT_KEPT_FILE}"`,
    `  git -C "$REMOTE_REPO" update-ref ${shellQuote(outRef)} "$OUT_SHA"`,
    // Before the bundle: git puts out.bundle in place whole, and with it the result is finished.
    `  printf '%s,"sha":"%s"}\\n' ${shellQuote(note)} "$OUT_SHA" > "$REMOTE_TMP/${REMOTE_RESULT_FILE}"`,
    '  if git -C "$REMOTE_REPO" merge-base --is-ancestor "$BASE_SHA" "$OUT_SHA" 2>/dev/null; then',
    `    git -C "$REMOTE_REPO" bundle create "$REMOTE_TMP/out.bundle" "^$BASE_SHA" ${shellQuote(outRef)} >/dev/null 2>&1`,
    '  else',
    `    git -C "$REMOTE_REPO" bundle create "$REMOTE_TMP/out.bundle" ${shellQuote(outRef)} >/dev/null 2>&1`,
    '  fi',
    '  KEEP_TMP=1',
    `  rm -f "$REMOTE_TMP/${REMOTE_OUT_KEPT_FILE}"`,
    '  KEEP_OUT=0', // out.bundle now carries the commits; REMOTE_TMP stays until the local pull-back confirms
    // Leading newline: a job whose last stderr write lacked a trailing \n must not glue the marker onto it.
    `  printf '\\n%s%s\\n' ${shellQuote(REMOTE_OUT_SHA_MARKER)} "$OUT_SHA" >&2`,
    'fi',
    'exit "$cmd_rc"',
  )
  return lines.join('\n')
}

/** `--extra-ref` value grammar: a branch / tag / full ref / sha (no option-like, `..`, `@{`, or trailing `/` / `.lock`). */
const EXTRA_REF_RE =
  /^(?!-)(?!.*\.\.)(?!.*@\{)(?!.*\/\/)(?!.*(?:\/|\.lock)$)[A-Za-z0-9._/@^~-]{1,200}$/

/** Validate `--extra-ref` / DAG `"extraRef"` (one ref or a list) into a de-duplicated ref list. */
export function normalizeExtraRefs(
  value: unknown,
  ErrorClass: new (message: string) => Error = PoolConfigError,
): string[] {
  const list: unknown[] = Array.isArray(value) ? value : [value]
  for (const ref of list) {
    if (typeof ref !== 'string' || !EXTRA_REF_RE.test(ref))
      throw new ErrorClass(`invalid extra ref ${JSON.stringify(ref)}`)
  }
  return [...new Set(list as string[])]
}

/** Per-run transfer refs carrying `--extra-ref` commits through in.bundle (deleted by the remote cleanup trap). */
export function extraTransferRefs(runId: string, count: number): string[] {
  return Array.from({ length: count }, (_, i) => `refs/kovo-transfer/${runId}-x${i}`)
}
