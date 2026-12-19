/**
 * pool-remote-worktree: the worktree a dispatched pool job works in, resolved ON THE EXECUTING NODE.
 *
 * kovo-dispatch ships one `bash -c` job command that may run locally or on any pool node. A coordinator-absolute
 * worktree path (`/home/<coordinator>/guardian-lab/worktrees/<stream>`) is meaningless on a remote node, whose job
 * already runs in the isolated worktree pool-scheduler created (its cwd): a fresh scratch checkout, or a reused
 * flock-leased pooled slot (`kovo_pool_slot_enter`, scripts/lib/remote-checkout-enter.sh) — `$PWD` is right for both. The job command therefore binds
 * `KOVO_JOB_WORKTREE` at run time: the coordinator's path locally, `$PWD` when `KOVO_POOL_REMOTE=1`. The flag stays
 * on the argv (remote nodes may run an older `worker-exec` that requires `--local-worktree` for implement jobs and
 * ignores its value remotely), but it never carries a coordinator path off the coordinator.
 */

import { spawnSync } from 'node:child_process'
import { findRemoteNode, remoteDirExpr } from './kovo-paths.mts'
import {
  EXTERNAL_REPO_NAME_RE,
  partitionByLifecycle,
  type PoolNodeConfig,
} from './pool-registry.mts'

/** Shell variable the job command binds to the executing node's worktree. */
export const JOB_WORKTREE_VAR = 'KOVO_JOB_WORKTREE'
/** argv word (already shell-ready, never re-quoted) that expands to the executing node's worktree. */
export const JOB_WORKTREE_ARG = `"$${JOB_WORKTREE_VAR}"`

const shellQuote = (v: string): string => `'${v.replace(/'/g, `'\\''`)}'`

/** POSIX sh line binding JOB_WORKTREE_VAR: `localWorktree` on the coordinator, the job's cwd on a pool node. */
export function jobWorktreeShellLine(localWorktree: string): string {
  if (!localWorktree.startsWith('/')) {
    throw new TypeError(`local worktree must be absolute: ${JSON.stringify(localWorktree)}`)
  }
  return (
    `${JOB_WORKTREE_VAR}=${shellQuote(localWorktree)}; ` +
    `if [ "\${KOVO_POOL_REMOTE:-0}" = 1 ]; then ${JOB_WORKTREE_VAR}="$PWD"; fi`
  )
}

/*
 * External `--repo` mirrors (kovo-dispatch `--repo ~/dev-aux`). A pool node runs an external-repo job inside its own
 * mirror of that repo: the node's declared `externalRepos[<name>]` (compute-pool.json) or, undeclared, the
 * convention `~/<name>` verified over ssh before placement (a missing mirror is never a candidate). The dispatcher
 * ships `remoteRepoDir: ~/<name>`; pool-scheduler `remote-exec` maps it onto the placed node's declared path
 * (`resolveExternalMirrorDir`), and the remote preflight still fails closed (`remote_repo_missing`) when it is absent.
 * The external worktree has no guardian scripts, so the job runs the node's own guardian checkout
 * (`KOVO_POOL_GUARDIAN_ROOT`, exported by remote-exec only for a mirror run); pull-back lands in the local `--repo`.
 */

/** Remote job env naming the executing node's guardian checkout (set only when the job runs in an external mirror). */
export const POOL_GUARDIAN_ROOT_VAR = 'KOVO_POOL_GUARDIAN_ROOT'
/** Shell variable the external job command binds to the kovo-dispatch script on the executing node. */
export const DISPATCH_SELF_VAR = 'KOVO_DISPATCH_SELF'
/** Hard kill of one convention mirror probe (ssh connect + `test -e`). */
export const MIRROR_PROBE_TIMEOUT_MS = 15_000

const MIRROR_DIR_RE = /^~\/([A-Za-z0-9][A-Za-z0-9._-]{0,127})$/

/** The node-agnostic remote repo dir an external-repo job ships (`~/<name>`; remote-exec maps declared paths). */
export function externalMirrorRepoDir(name: string): string {
  if (!EXTERNAL_REPO_NAME_RE.test(name))
    throw new TypeError(`invalid external repo name ${JSON.stringify(name)}`)
  return `~/${name}`
}

/**
 * POSIX sh line binding DISPATCH_SELF_VAR: `localSelf` (absolute) on the coordinator; remotely the same
 * guardian-relative script (`selfRel`) under the node's own guardian checkout.
 */
export function dispatchSelfShellLine(localSelf: string, selfRel: string): string {
  if (!localSelf.startsWith('/') || !localSelf.endsWith(`/${selfRel}`) || selfRel.startsWith('/'))
    throw new TypeError(
      `dispatch script must be absolute and end in ${selfRel}: ${JSON.stringify(localSelf)}`,
    )
  const remote = `\${${POOL_GUARDIAN_ROOT_VAR}:?external mirror job: ${POOL_GUARDIAN_ROOT_VAR} unset}`
  return (
    `${DISPATCH_SELF_VAR}=${shellQuote(localSelf)}; ` +
    `if [ "\${KOVO_POOL_REMOTE:-0}" = 1 ]; then ${DISPATCH_SELF_VAR}="${remote}/"${shellQuote(selfRel)}; fi`
  )
}

/**
 * remote-exec: map a shipped `~/<name>` onto the target node's declared `externalRepos[<name>]`; any other dir (or an
 * undeclared name: the `~/<name>` convention) is returned unchanged.
 */
export function resolveExternalMirrorDir(
  nodes: readonly PoolNodeConfig[],
  { host, nodeName }: { host: string; nodeName: string | null },
  remoteRepoDir: string | null | undefined,
): string | null | undefined {
  const m = typeof remoteRepoDir === 'string' ? MIRROR_DIR_RE.exec(remoteRepoDir) : null
  if (!m) return remoteRepoDir
  const node =
    (nodeName === null ? null : findRemoteNode(nodes, nodeName)) ?? findRemoteNode(nodes, host)
  return node?.externalRepos?.[m[1]] ?? remoteRepoDir
}

/** Sync probe: does `node` hold a git checkout at `dir`? */
export type MirrorProbe = (node: PoolNodeConfig, dir: string) => boolean

/** BatchMode ssh `test -e <dir>/.git` (KOVO_SSH_BIN honored); a timeout / ssh failure is "no mirror" (fail closed). */
export function sshMirrorProbe(env: Readonly<Record<string, string | undefined>>): MirrorProbe {
  const sshBin = env.KOVO_SSH_BIN || 'ssh'
  return (node, dir) => {
    const host = node.host ?? node.name
    const argv = [
      '-o',
      'BatchMode=yes',
      '-o',
      'ConnectTimeout=5',
      '--',
      host,
      `test -e ${remoteDirExpr(dir)}/.git`,
    ]
    const r = spawnSync(sshBin, argv, {
      stdio: 'ignore',
      timeout: MIRROR_PROBE_TIMEOUT_MS,
      env: { ...process.env, ...env },
    })
    return r.status === 0
  }
}

/**
 * Online remote nodes holding a mirror of external repo `name`: a declared `externalRepos[name]`, else the `~/<name>`
 * convention when `probe` finds a checkout there. Local, parked and undeclared-unverified nodes are never candidates.
 */
export function discoverExternalMirrors(
  registry: readonly PoolNodeConfig[],
  name: string,
  probe: MirrorProbe,
): string[] {
  const conventional = externalMirrorRepoDir(name)
  const { placeable } = partitionByLifecycle(registry.filter(n => !n.local))
  return placeable
    .filter(n => n.externalRepos?.[name] !== undefined || probe(n, conventional))
    .map(n => n.name)
}
