/**
 * recall-canary-sync — pin the remote warm-farm guardian checkout to the local `HEAD` before a recall canary
 * races on it, so a canary never silently measures a stale `guardianSha`.
 *
 *   1. ONE read-only ssh probe of `<remoteRepo>`: `HEAD` sha + tracked-dirty flag (it also ensures the remote
 *      `~/.cache/kovo/tmp` scratch dir exists for the bundle).
 *   2. remote `HEAD` == local `HEAD` -> `already_synced` (no transfer). `--no-sync-remote` -> `probe_only`: the
 *      remote sha is reported as `guardianSha` and a stale one warns `remote_guardian_sha_stale`.
 *   3. Stale + clean -> `git bundle` (incremental `^<remoteHead>` when the remote head is a local ancestor) +
 *      `scp` + remote `git fetch <bundle> && git checkout --detach FETCH_HEAD`, re-checking on the remote that
 *      `HEAD` did not move and the tree is still clean, then verifying `HEAD` == the local sha.
 *   4. Anything else (dirty tracked changes, missing repo, unreachable host, transfer / checkout failure) fails
 *      closed with `remote_repo_dirty_or_stale` and leaves the remote checkout untouched: no race runs.
 *
 * `guardianSha` is the commit the race actually runs (local `HEAD` when synced or `--host local`), else null.
 * Real TypeScript (`.mts`), run natively by Node's type stripping: no enums, no parameter properties.
 */
import { spawn } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'

export const REMOTE_SYNC_FAILURE = 'remote_repo_dirty_or_stale'
export const REMOTE_STALE_WARNING = 'remote_guardian_sha_stale'
const PROBE_MARKER = '__KOVO_CANARY_SYNC__='
/** Remote bundle scratch dir, relative to the remote `$HOME` (scp resolves relative paths there). */
const REMOTE_SCRATCH_REL = '.cache/kovo/tmp'
const SHA_RE = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/
const SSH_UNREACHABLE_EXIT = 255

export type CanarySyncStep =
  | { readonly mode: 'local' }
  | { readonly mode: 'sync' | 'probe_only'; readonly host: string; readonly repoExpr: string }

export type CanarySyncStatus = 'local' | 'already_synced' | 'synced' | 'probe_only' | 'failed'

export interface CanarySyncFailure {
  readonly engine: null
  readonly reason: typeof REMOTE_SYNC_FAILURE
  readonly detail: string
}

export interface CanarySyncOutcome {
  readonly guardianSha: string | null
  readonly remoteSync: {
    readonly status: CanarySyncStatus
    readonly localSha: string | null
    readonly remoteShaBefore: string | null
    readonly remoteShaAfter: string | null
    readonly mode: 'incremental' | 'full' | null
  }
  readonly failures: readonly CanarySyncFailure[]
  readonly warnings: readonly string[]
}

interface RunResult {
  readonly code: number
  readonly stdout: string
}

type Env = Record<string, string | undefined>

/** Plan step: `--host local` races the local checkout; otherwise sync (default) or probe only. */
export function canarySyncStep(
  opts: { readonly host: string; readonly remoteRepo: string; readonly noSyncRemote?: boolean },
  local: boolean,
  remotePathExpr: (dir: string) => string,
): CanarySyncStep {
  if (local) return { mode: 'local' }
  const mode = opts.noSyncRemote === true ? 'probe_only' : 'sync'
  return { mode, host: opts.host, repoExpr: remotePathExpr(opts.remoteRepo) }
}

function run(cmd: string, args: readonly string[], env: Env): Promise<RunResult> {
  return new Promise(res => {
    let stdout = ''
    const child = spawn(cmd, args, { env, stdio: ['ignore', 'pipe', 'ignore'] })
    child.stdout.setEncoding('utf8').on('data', (d: string) => (stdout += d))
    child.on('error', () => res({ code: 127, stdout }))
    child.on('close', code => res({ code: code ?? 1, stdout }))
  })
}

const sshArgs = (host: string, script: string) => [
  '-o',
  'BatchMode=yes',
  '-o',
  'ConnectTimeout=5',
  '--',
  host,
  script,
]

/** Remote probe: `<marker>ok <head|none> <dirty 0|1>` or `<marker>missing`. */
export function buildSyncProbeScript(repoExpr: string): string {
  return [
    `mkdir -p "$HOME/${REMOTE_SCRATCH_REL}"`,
    `cd ${repoExpr} 2>/dev/null && git rev-parse --git-dir >/dev/null 2>&1 || { echo '${PROBE_MARKER}missing'; exit 0; }`,
    `H="$(git rev-parse -q --verify 'HEAD^{commit}' || echo none)"`,
    'D=0; git diff --quiet 2>/dev/null && git diff --cached --quiet 2>/dev/null || D=1',
    `echo "${PROBE_MARKER}ok $H $D"`,
  ].join('\n')
}

export function parseSyncProbe(
  stdout: string,
): { kind: 'missing' } | { kind: 'ok'; head: string | null; dirty: boolean } | null {
  const line = stdout
    .split('\n')
    .map(l => l.trim())
    .findLast(l => l.startsWith(PROBE_MARKER))
  if (line === undefined) return null
  const [kind, head, dirty] = line.slice(PROBE_MARKER.length).split(' ')
  if (kind === 'missing') return { kind }
  if (kind !== 'ok' || (head !== 'none' && !SHA_RE.test(head ?? ''))) return null
  if (dirty !== '0' && dirty !== '1') return null
  return { kind, head: head === 'none' ? null : head, dirty: dirty === '1' }
}

/** Remote apply: CAS on the probed head + clean tree, fetch the bundle, detach onto FETCH_HEAD, verify. */
export function buildSyncApplyScript(a: {
  repoExpr: string
  bundleRel: string
  ref: string
  oldHead: string | null
  sha: string
}): string {
  return [
    `B="$HOME/${a.bundleRel}"; trap 'rm -f "$B"' EXIT`,
    `cd ${a.repoExpr} || exit 3`,
    `[ "$(git rev-parse -q --verify 'HEAD^{commit}' || echo none)" = '${a.oldHead ?? 'none'}' ] || exit 4`,
    'git diff --quiet && git diff --cached --quiet || exit 5',
    `git bundle verify -q "$B" >/dev/null 2>&1 && git fetch -q --no-tags "$B" '${a.ref}' || exit 6`,
    `[ "$(git rev-parse FETCH_HEAD)" = '${a.sha}' ] || exit 7`,
    `git checkout -q --detach FETCH_HEAD && [ "$(git rev-parse HEAD)" = '${a.sha}' ] || exit 8`,
  ].join('\n')
}

const APPLY_EXIT_DETAIL: Readonly<Record<number, string>> = {
  3: 'remote_repo_missing',
  4: 'remote_head_moved',
  5: 'dirty_tracked_changes',
  6: 'bundle_fetch_failed',
  7: 'bundle_tip_mismatch',
  8: 'checkout_failed',
  [SSH_UNREACHABLE_EXIT]: 'ssh_unreachable',
}

/** Sync (or probe) the remote guardian checkout; never throws, every failure is a typed fail-closed outcome. */
export async function syncCanaryRemote(
  step: CanarySyncStep,
  { repoDir, env }: { readonly repoDir: string; readonly env: Env },
): Promise<CanarySyncOutcome> {
  const git = (...args: string[]) => run('git', ['-C', repoDir, ...args], env)
  const rev = await git('rev-parse', '--verify', 'HEAD^{commit}')
  const localSha = SHA_RE.test(rev.stdout.trim()) ? rev.stdout.trim() : null
  const result = (
    status: CanarySyncStatus,
    o: Partial<CanarySyncOutcome['remoteSync']> & { guardianSha?: string | null; detail?: string },
  ): CanarySyncOutcome => ({
    guardianSha: status === 'failed' ? null : (o.guardianSha ?? localSha),
    remoteSync: {
      status,
      localSha,
      remoteShaBefore: o.remoteShaBefore ?? null,
      remoteShaAfter: o.remoteShaAfter ?? null,
      mode: o.mode ?? null,
    },
    failures:
      status === 'failed'
        ? [{ engine: null, reason: REMOTE_SYNC_FAILURE, detail: o.detail ?? 'sync_failed' }]
        : [],
    warnings:
      status === 'probe_only' && o.remoteShaBefore !== localSha ? [REMOTE_STALE_WARNING] : [],
  })
  if (step.mode === 'local') return result('local', {})
  if (localSha === null) return result('failed', { detail: 'local_head_unresolved' })
  const sshBin = env.KOVO_SSH_BIN || 'ssh'
  const scpBin = env.KOVO_SCP_BIN || 'scp'
  const probeRes = await run(sshBin, sshArgs(step.host, buildSyncProbeScript(step.repoExpr)), env)
  const probe = probeRes.code === 0 ? parseSyncProbe(probeRes.stdout) : null
  if (probe === null) {
    const why = probeRes.code === SSH_UNREACHABLE_EXIT ? 'ssh_unreachable' : 'probe_failed'
    return result('failed', { detail: `${why}:exit=${probeRes.code}` })
  }
  if (probe.kind === 'missing') return result('failed', { detail: 'remote_repo_missing' })
  const before = { remoteShaBefore: probe.head }
  if (probe.head === localSha)
    return result('already_synced', { ...before, remoteShaAfter: localSha })
  if (step.mode === 'probe_only')
    return result('probe_only', { ...before, guardianSha: probe.head, remoteShaAfter: probe.head })
  if (probe.dirty) return result('failed', { ...before, detail: 'dirty_tracked_changes' })

  // Incremental only when the remote head is a known local ancestor of the target sha.
  const incremental =
    probe.head !== null &&
    (await git('cat-file', '-e', `${probe.head}^{commit}`)).code === 0 &&
    (await git('merge-base', '--is-ancestor', probe.head, localSha)).code === 0
  const mode = incremental ? 'incremental' : 'full'
  const tag = `kovo-canary-sync-${process.pid}-${Date.now()}`
  const ref = `refs/kovo-canary-sync/${tag}`
  const bundleRel = `${REMOTE_SCRATCH_REL}/${tag}.bundle`
  const dir = mkdtempSync(join(resolveKovoTmpDir(env), 'kovo-canary-sync-'))
  try {
    const bundle = join(dir, 'sync.bundle')
    if ((await git('update-ref', ref, localSha)).code !== 0)
      return result('failed', { ...before, mode, detail: 'bundle_failed' })
    const created = await git(
      'bundle',
      'create',
      '-q',
      bundle,
      ...(incremental ? [`^${probe.head}`] : []),
      ref,
    )
    await git('update-ref', '-d', ref)
    if (created.code !== 0) return result('failed', { ...before, mode, detail: 'bundle_failed' })
    const scpArgs = ['-q', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=5', '--', bundle]
    const scp = await run(scpBin, [...scpArgs, `${step.host}:${bundleRel}`], env)
    if (scp.code !== 0)
      return result('failed', { ...before, mode, detail: `scp_failed:exit=${scp.code}` })
    const apply = buildSyncApplyScript({
      repoExpr: step.repoExpr,
      bundleRel,
      ref,
      oldHead: probe.head,
      sha: localSha,
    })
    const applied = await run(sshBin, sshArgs(step.host, apply), env)
    if (applied.code !== 0) {
      const detail = APPLY_EXIT_DETAIL[applied.code] ?? `apply_failed:exit=${applied.code}`
      return result('failed', { ...before, mode, detail })
    }
    return result('synced', { ...before, mode, remoteShaAfter: localSha })
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}
