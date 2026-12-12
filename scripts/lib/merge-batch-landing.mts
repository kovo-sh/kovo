/**
 * Landing primitives for scripts/merge-batch.mjs (split out of the 800+ line merge train):
 *
 *   - fastForward(): the CAS fast-forward of refs/heads/<base> AND the `refs/notes/merge-gate` PASS stamp, both
 *     under ONE repo-wide flock (.git/kovo-ref-update.lock, shared with merge-stream.sh). The stamp is written
 *     first; a refused stamp (e.g. a concurrent writer holding refs/notes/merge-gate) is an explicit
 *     `FF_FAILED` with a `stamp_failed:` reason and the base ref is never touched.
 *   - runLandingChecks(): merge-stream.sh parity lanes run on the gated tip before it lands — the Docker
 *     boundary fidelity lane (`run_docker_fidelity`, sourced from the trusted merge-stream.sh beside this
 *     module, its single definition) and the `--integration` early Layer-1 flip gate
 *     (scripts/lib/merge-early-layer1.sh).
 */
import { spawn, spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { ensureKovoTmpEnv, resolveKovoTmpDir } from './kovo-tmpdir.mjs'

const SCRIPTS_DIR = join(dirname(fileURLToPath(import.meta.url)), '..')
export const DEFAULT_GATE_CMD = 'bash scripts/worker-gate.sh'
const FALLBACK_ID = {
  GIT_AUTHOR_NAME: 'kovo-merge-batch',
  GIT_AUTHOR_EMAIL: 'merge-batch@kovo.local',
  GIT_COMMITTER_NAME: 'kovo-merge-batch',
  GIT_COMMITTER_EMAIL: 'merge-batch@kovo.local',
}

interface GitResult {
  ok: boolean
  out: string
  err: string
}

export interface RedLockSnapshot {
  ino: string
  content: string
}

export type FastForwardResult =
  | { ok: true }
  | { ok: false; status: 'BASE_MOVED'; current: string }
  | { ok: false; status: 'BLOCKED_RED_MAIN' | 'FF_FAILED'; reason: string }

export interface LandingCheckRequest {
  repo: string
  baseSha: string
  tipSha: string
  /** Branch names landing in this tip (an `agents/c*-cutover` ref is an integration promotion). */
  refs: readonly string[]
  integration: boolean
  /** merge-batch state dir; the early Layer-1 run logs under `<stateDir>/merge-logs`. */
  stateDir: string
}

/**
 * `infra`: the lanes never produced a verdict (tip worktree, lane loader, spawn) — transient, never branch blame.
 * `lane`: a lane failed on the tip; `logPath` holds its output for the MAIN_RED classifier.
 */
export type LandingCheckResult =
  | { ok: true; reason: '' }
  | { ok: false; fault: 'infra' | 'lane'; reason: string; logPath: string }

function git(cwd: string, args: readonly string[]): GitResult {
  const r = spawnSync('git', args, {
    cwd,
    encoding: 'utf8',
    env: ensureKovoTmpEnv(),
    maxBuffer: 16 << 20,
  })
  return {
    ok: r.status === 0,
    out: (r.stdout || '').trim(),
    err: (r.stderr || '').trim().split('\n').slice(-1)[0] || '',
  }
}

/** The gate command every merge-batch gate run, gate-cache key and merge-gate stamp digest is bound to. */
export function mergeGateCmd(env: NodeJS.ProcessEnv = process.env): string {
  return env.KOVO_MERGE_BATCH_GATE_CMD || DEFAULT_GATE_CMD
}

/** Commit identity for merge commits / notes: {} when git config has one, else the merge-batch fallback. */
export function identityEnv(repo: string): Record<string, string> {
  const hasName = !!(
    process.env.GIT_COMMITTER_NAME || git(repo, ['config', '--get', 'user.name']).out
  )
  const hasEmail = !!(
    process.env.GIT_COMMITTER_EMAIL || git(repo, ['config', '--get', 'user.email']).out
  )
  return hasName && hasEmail ? {} : FALLBACK_ID
}

const REF_UPDATE_SH = `set -u
base_ref="$1"; old="$2"; new="$3"; label="$4"; red_lock="\${5:-}"; waived_ino="\${6:-}"; waived_body="\${7:-}"; note="$8"; stage="$9"
if [ -n "$red_lock" ] && [ -e "$red_lock" ]; then
  ino="$(ls -di -- "$red_lock" 2>/dev/null | awk '{print $1}')"
  if [ -z "$waived_ino" ] || [ "$ino" != "$waived_ino" ] || ! printf '%s' "$waived_body" | cmp -s - "$red_lock"; then
    echo "BLOCKED_RED_MAIN $red_lock"; exit 5
  fi
fi
cur="$(git rev-parse --verify --quiet "refs/heads/$base_ref^{commit}")" || { echo "FF_FAILED base ref missing"; exit 4; }
[ "$cur" = "$old" ] || { echo "BASE_MOVED $cur"; exit 3; }
wt=""; path=""
while IFS= read -r line; do
  case "$line" in "worktree "*) path="\${line#worktree }";; "branch refs/heads/$base_ref") wt="$path"; break;; esac
done <<EOF
$(git worktree list --porcelain)
EOF
if [ -n "$wt" ] && ! git -C "$wt" read-tree -n -m -u "$old" "$new" >/dev/null 2>&1; then
  echo "FF_FAILED base worktree $wt blocks the fast-forward"; exit 4
fi
if ! err="$(git notes --ref=refs/notes/merge-gate add -f -m "$note" "$new" 2>&1 >/dev/null)"; then
  echo "STAMP_FAILED $(printf '%s' "$err" | tail -n 1)"; exit 6
fi
[ "$stage" = prepare ] && { echo OK; exit 0; }
if [ -n "$wt" ]; then git -C "$wt" merge --ff-only --quiet "$new" >/dev/null 2>&1 || { echo "FF_FAILED merge --ff-only in $wt"; exit 4; }
else git update-ref -m "merge-batch: Fast-forward $label" "refs/heads/$base_ref" "$new" "$old" || { echo "FF_FAILED update-ref refused"; exit 4; }; fi
echo OK`

/**
 * `full`: the whole landing below. With --push the landing splits around the push so every fail-closed check
 * precedes publication: `prepare` runs the red-lock / CAS / fast-forward-feasibility checks and the PASS stamp, then
 * stops (base untouched); `follow` (origin already accepted the landing) only CAS-moves the local base after it —
 * a red lock that appears once the landing is published can no longer veto it, only split origin from local.
 */
export type LandingStage = 'full' | 'prepare' | 'follow'

/**
 * Stamp `merge-gate: PASS <sha256(old|new|tree|gate cmd)> <tree>` on `newSha`, then CAS fast-forward
 * refs/heads/<base> from `oldSha`, all under a short repo-wide flock (.git/kovo-ref-update.lock).
 * `redLockFile` (optional): refuse with BLOCKED_RED_MAIN when it exists, checked under that same flock —
 * unless it still is exactly the `waived` snapshot (same inode + content) that --clear-red-lock observed at preflight.
 * A base worktree whose local files would block `merge --ff-only` refuses before the stamp (FF_FAILED).
 */
export function fastForward(
  repo: string,
  base: string,
  oldSha: string,
  newSha: string,
  label: string,
  redLockFile = '',
  waived: RedLockSnapshot | null = null,
  stage: LandingStage = 'full',
): FastForwardResult {
  const common = git(repo, ['rev-parse', '--path-format=absolute', '--git-common-dir'])
  const tree = git(repo, ['rev-parse', '--verify', `${newSha}^{tree}`])
  if (!common.ok || !tree.ok)
    return { ok: false, status: 'FF_FAILED', reason: `stamp_failed: cannot resolve ${newSha} tree` }
  const digest = createHash('sha256')
    .update(`${oldSha}|${newSha}|${tree.out}|${mergeGateCmd()}`)
    .digest('hex')
  const lock = join(common.out, 'kovo-ref-update.lock')
  const shArgs = [
    '-c',
    REF_UPDATE_SH,
    'merge-batch-ff',
    base,
    oldSha,
    newSha,
    label,
    stage === 'follow' ? '' : redLockFile,
    waived?.ino || '',
    waived?.content ?? '',
    `merge-gate: PASS ${digest} ${tree.out}`,
    stage,
  ]
  const env = ensureKovoTmpEnv({ ...process.env, ...identityEnv(repo) })
  const hasFlock = spawnSync('flock', ['--version'], { encoding: 'utf8' }).status === 0
  const r = hasFlock
    ? spawnSync('flock', ['-w', '10', lock, 'bash', ...shArgs], {
        cwd: repo,
        encoding: 'utf8',
        env,
      })
    : spawnSync('bash', shArgs, { cwd: repo, encoding: 'utf8', env })
  const line = (r.stdout || '').trim().split('\n').pop() || (r.stderr || '').trim()
  if (r.status === 0) return { ok: true }
  if (r.status === 3) return { ok: false, status: 'BASE_MOVED', current: line.split(' ')[1] || '' }
  if (r.status === 5)
    return {
      ok: false,
      status: 'BLOCKED_RED_MAIN',
      reason: 'main-red.lock appeared before the fast-forward',
    }
  if (r.status === 6)
    return {
      ok: false,
      status: 'FF_FAILED',
      reason: `stamp_failed: ${line.replace(/^STAMP_FAILED /, '')}; ${base} untouched`,
    }
  return { ok: false, status: 'FF_FAILED', reason: line || `ref update exited ${r.status}` }
}

const LANDING_SH = `set -u
ms="$1"; l1="$2"; wt="$3"; base="$4"; tip="$5"; INTEGRATION_PROMOTION="$6"; shift 6
fidelity="$(awk '/^DOCKER_FIDELITY_TEST=/{p=1} p{print} p&&/^}$/{exit}' "$ms")"
eval "$fidelity"
declare -F run_docker_fidelity >/dev/null || { echo "BROKEN run_docker_fidelity not found in $ms"; exit 3; }
# shellcheck source=merge-early-layer1.sh
source "$l1" && declare -F early_layer1_collect >/dev/null || { echo "BROKEN cannot load $l1"; exit 3; }
say() { printf '%s\\n' "$*" >&2; }
WORKTREE_DIR="$wt"
trap early_layer1_abort EXIT
for ref in "$@"; do early_layer1_start "$base" "$tip" "$ref"; done
df_rc=0; run_docker_fidelity "$wt" "$base" "$tip" || df_rc=$?
l1_rc=0; early_layer1_collect || l1_rc=$?
(( df_rc == 0 )) || say "FAIL \${DOCKER_FIDELITY_TEST}"
(( df_rc == 0 )) || { echo "FAILED docker boundary fidelity (\${DOCKER_FIDELITY_TEST}) exited $df_rc"; exit 4; }
(( l1_rc == 0 )) || { echo "FAILED \${EARLY_L1_REASON}"; exit 4; }
echo OK`

/**
 * merge-stream.sh parity lanes on the gated tip, in a detached tip worktree, before the base moves: the Docker
 * boundary fidelity lane (fail-closed on a Docker host with a fresh image; notice-only otherwise) and, for an
 * integration promotion (`integration`, or a `refs` entry matching `agents/c*-cutover`) touching engine/budgets,
 * the early Layer-1 flip gate. Resolves `{ ok, reason }`; any lane failure or a broken lane loader is `ok: false`.
 */
export async function runLandingChecks(req: LandingCheckRequest): Promise<LandingCheckResult> {
  const { repo, baseSha, tipSha, refs, integration, stateDir } = req
  const wt = mkdtempSync(join(resolveKovoTmpDir(), 'kovo-merge-batch-landing-'))
  rmSync(wt, { recursive: true, force: true })
  const added = git(repo, ['worktree', 'add', '--quiet', '--detach', wt, tipSha])
  const logDir = join(stateDir, 'merge-logs')
  const logPath = join(logDir, `landing-${tipSha.slice(0, 12)}-${Date.now()}.log`)
  if (!added.ok) {
    const reason = `landing checks: cannot check out ${tipSha.slice(0, 8)} (${added.err})`
    return { ok: false, fault: 'infra', reason, logPath: '' }
  }
  try {
    for (const rel of ['node_modules', 'worker/node_modules']) {
      const src = join(repo, rel)
      if (existsSync(src) && existsSync(dirname(join(wt, rel))) && !existsSync(join(wt, rel)))
        symlinkSync(realpathSync(src), join(wt, rel))
    }
    const args = [
      '-c',
      LANDING_SH,
      'merge-batch-landing',
      join(SCRIPTS_DIR, 'merge-stream.sh'),
      join(SCRIPTS_DIR, 'lib', 'merge-early-layer1.sh'),
      wt,
      baseSha,
      tipSha,
      integration ? '1' : '0',
      ...refs,
    ]
    const { code, out, log } = await new Promise<{ code: number; out: string; log: string }>(
      done => {
        let buf = ''
        let log = ''
        const child = spawn('bash', args, {
          cwd: wt,
          env: ensureKovoTmpEnv({ ...process.env, STATE_DIR: stateDir }),
          stdio: ['ignore', 'pipe', 'pipe'],
        })
        child.stdout.setEncoding('utf8').on('data', (d: string) => {
          buf += d
          log += d
        })
        child.stderr.setEncoding('utf8').on('data', (d: string) => {
          process.stderr.write(d)
          log += d
        })
        child.on('error', err =>
          done({ code: 127, out: `BROKEN could not start: ${err.message}`, log }),
        )
        child.on('close', c => done({ code: c ?? 1, out: buf, log }))
      },
    )
    const last = out.trim().split('\n').pop() || ''
    if (code === 0 && last === 'OK') return { ok: true, reason: '' }
    mkdirSync(logDir, { recursive: true })
    writeFileSync(logPath, log)
    // Exit 4 = a lane FAILED on the tip; anything else (BROKEN loader, spawn error, signal) produced no verdict.
    return {
      ok: false,
      fault: code === 4 && last.startsWith('FAILED ') ? 'lane' : 'infra',
      reason: `landing checks: ${last.replace(/^(FAILED|BROKEN) /, '') || `exited ${code}`}`,
      logPath,
    }
  } finally {
    git(repo, ['worktree', 'remove', '--force', wt])
    rmSync(wt, { recursive: true, force: true })
  }
}
