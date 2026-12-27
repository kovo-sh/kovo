/**
 * run-batch's git-bundle SSH dispatch: which jobs ship as a bundle (`resolveRemoteBundleConfig`) and the
 * `pool-scheduler.mjs remote-exec` argv that ships one (`buildRemoteExecArgs`).
 */
import { fileURLToPath } from 'node:url'
import { DEFAULT_JOB_KIND } from './pool-profiles.mjs'

const POOL_SCHEDULER_SCRIPT = fileURLToPath(new URL('../pool-scheduler.mjs', import.meta.url))

/** The run-batch job fields remote-bundle dispatch reads. */
export type BundleJob = {
  readonly name: string
  readonly cmd: string
  readonly cwd?: string
  readonly kind?: string
  readonly remoteCmd?: string
  readonly remoteBundle?: boolean
  readonly remoteBranch?: string
  readonly remoteBaseRef?: string
  readonly remoteExtraRefs?: readonly string[]
  readonly remoteAttach?: readonly string[]
  readonly remoteRepoDir?: string
  readonly repoDir?: string
}
type RemoteBundleConfig = {
  readonly remoteRepoDir?: string
  readonly branch?: string
  readonly baseRef?: string
  readonly extraRefs?: readonly string[]
  readonly attach?: readonly string[]
  readonly repoDir?: string
}

/**
 * Resolve git-bundle SSH dispatch configuration for a job. Returns null when `remoteCmd` owns
 * transport or no remote bundle target is configured (job stays local).
 */
export function resolveRemoteBundleConfig(
  job: BundleJob,
  opts: { readonly remoteRepoDir?: string } = {},
): RemoteBundleConfig | null {
  if (job.remoteCmd) return null
  if (job.remoteBundle === false) return null
  const configured = Boolean(
    job.remoteBundle || job.remoteBranch || job.remoteRepoDir || opts.remoteRepoDir,
  )
  if (!configured) return null
  return {
    // Explicit dir only: otherwise remote-exec resolves node repoDir > KOVO_REMOTE_REPO_DIR > default.
    ...(job.remoteRepoDir || opts.remoteRepoDir
      ? { remoteRepoDir: job.remoteRepoDir || opts.remoteRepoDir }
      : {}),
    ...(job.remoteBranch ? { branch: job.remoteBranch } : {}),
    baseRef: job.remoteBaseRef ?? 'HEAD',
    ...(job.remoteExtraRefs?.length ? { extraRefs: job.remoteExtraRefs } : {}),
    ...(job.remoteAttach?.length ? { attach: job.remoteAttach } : {}),
    ...(job.repoDir || job.cwd ? { repoDir: job.repoDir ?? job.cwd } : {}),
  }
}

/** Build argv for `node scripts/pool-scheduler.mjs remote-exec ...` for one remote-bundle job. */
export function buildRemoteExecArgs(
  job: BundleJob,
  node: { readonly name: string; readonly host?: string },
  bundleCfg: RemoteBundleConfig,
): string[] {
  return [
    POOL_SCHEDULER_SCRIPT,
    'remote-exec',
    '--host',
    node.host ?? node.name,
    '--repo',
    bundleCfg.repoDir ?? process.cwd(),
    ...(bundleCfg.remoteRepoDir ? ['--remote-repo', bundleCfg.remoteRepoDir] : []),
    '--base-ref',
    bundleCfg.baseRef ?? 'HEAD',
    ...(bundleCfg.extraRefs ?? []).flatMap(ref => ['--extra-ref', ref]),
    ...(bundleCfg.attach ?? []).flatMap(path => ['--attach', path]),
    '--job-name',
    job.name,
    '--job-kind',
    job.kind ?? DEFAULT_JOB_KIND,
    '--node-name',
    node.name,
    ...(bundleCfg.branch ? ['--branch', bundleCfg.branch] : []),
    '--cmd',
    job.cmd,
  ]
}
