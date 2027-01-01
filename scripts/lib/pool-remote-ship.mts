/**
 * pool-remote-ship: what a remote gate and a remote job share before their script runs (split from
 * scripts/pool-scheduler.mjs): the git bundle shipped to the node, the run's injectable ports, and the per-host
 * ssh mux wiring around them.
 */
import type { ChildProcess } from 'node:child_process'
import { join } from 'node:path'
import { ensureCachedGitBundle } from './git-bundle-cache.mts'
import { sharedSshMux, sshMuxLine, sshMuxOpts, wrapSshMux } from './gate-ssh-mux.mts'
import { INFRA_FAULT_EXIT } from './merge-infra-verdict.mts'
import { sshExec } from './pool-node-probe.mts'
import type { SshExec } from './pool-node-probe.mts'
import type { loadPoolConfig } from './pool-registry.mts'
import { execFileExitSettled, execFilePromise } from './pool-remote-run.mts'
import type {
  ExecCmd,
  ExecOpts,
  ExecResult,
  StreamOpts,
  spawnStreamingPromise,
} from './pool-remote-run.mts'
import { extraTransferRefs } from './pool-remote-script.mts'
import type { ReadyPreflight } from './pool-remote-script.mts'

export const REMOTE_UNREACHABLE_EXIT_CODE = INFRA_FAULT_EXIT
/** SSH keepalives for long remote jobs: a dead link fails within ~90s instead of hanging until the job timeout. */
export const SSH_KEEPALIVE_OPTS = Object.freeze([
  '-o',
  'ServerAliveInterval=30',
  '-o',
  'ServerAliveCountMax=3',
])

/** Where a run's log lines go (`process.stdout` / `process.stderr`, or a test sink). */
export type OutputSink = StreamOpts['stderr']
/** The ports of one remote run; production passes `signalTarget` only, tests inject the rest. */
export interface RemoteRunDeps {
  readonly loadPool?: typeof loadPoolConfig
  readonly execFile?: ExecCmd
  readonly spawnStreaming?: typeof spawnStreamingPromise
  readonly sshExec?: SshExec
  readonly sshBin?: string
  readonly scpBin?: string
  readonly runId?: string
  readonly rescueGraceMs?: number
  readonly signalTarget?: Pick<NodeJS.Process, 'on' | 'removeListener'>
}
type MuxedRunDeps = RemoteRunDeps &
  Required<Pick<RemoteRunDeps, 'execFile' | 'sshExec' | 'sshBin' | 'scpBin'>>
type MuxRun = (cmd: string, args: string[], o: ExecOpts | undefined) => Promise<ExecResult>
type BundleCacheUse = {
  readonly status: 'per_run' | 'created' | 'hit'
  readonly pruned: readonly string[]
}
interface ShippedBundle {
  readonly error?: undefined
  readonly hasBundle: boolean
  readonly hasBaseRef: boolean
  readonly bundleMode: 'none' | 'incremental' | 'full'
  readonly bundleCache?: BundleCacheUse
  readonly extraRefCount: number
  readonly bundleSrcRef?: string
}
interface ShipFault {
  readonly error: 'bundle_failed' | 'scp_failed'
  readonly detail: string | undefined
  readonly bundleMode?: undefined
  readonly bundleCache?: undefined
}
interface ShipBundleArgs {
  readonly host: string
  readonly repoDir: string
  readonly sha: string
  readonly baseSha?: string
  readonly preflight: ReadyPreflight
  readonly runId: string
  readonly localTmp: string
  readonly sshTimeoutMs: number
  readonly scpBin: string
  readonly execCmd: ExecCmd
  readonly env: NodeJS.ProcessEnv
  readonly extraShas?: readonly string[]
}

/** Shipped-bundle cache telemetry line (hit / created / per_run + evicted cached bundles); empty when nothing shipped. */
export function bundleCacheLine(
  host: string,
  shipped: Pick<ShippedBundle, 'bundleMode' | 'bundleCache'>,
): string {
  const c = shipped.bundleCache
  if (!c) return ''
  return `[pool-scheduler] bundle cache @${host}: status=${c.status} mode=${shipped.bundleMode} pruned=[${c.pruned.join(',')}]\n`
}

/**
 * What the worker has, as the prerequisite of a bundle that carries `tips`, or null for a full bundle. The worker has all
 * that its HEAD reaches, so HEAD need not be an ancestor of a tip: git names the shared commits as what the bundle
 * needs. When HEAD reaches a tip (a job's base beside an extra commit), git would leave the tip's ref out of the bundle
 * and the worker's fetch of it would fail: then the tip's first parent is the prerequisite, which HEAD reaches too.
 * Null when this repository lacks that HEAD, when that tip has no parent, or when HEAD reaches more than one tip.
 */
export async function remoteHeadPrerequisite({
  repoDir,
  remoteHead,
  tips,
  execCmd,
  env,
}: {
  readonly repoDir: string
  readonly remoteHead: string | null
  readonly tips: readonly string[]
  readonly execCmd: ExecCmd
  readonly env: NodeJS.ProcessEnv
}): Promise<string | null> {
  if (!remoteHead) return null
  const git = (...args: string[]) => execCmd('git', ['-C', repoDir, ...args], { env })
  if ((await git('cat-file', '-e', `${remoteHead}^{commit}`)).code !== 0) return null
  const reached: string[] = []
  for (const tip of tips) {
    // Exit 1 = not reached. 0 = reached; anything else is a git fault, where a full bundle is the safe answer.
    const { code } = await git('merge-base', '--is-ancestor', tip, remoteHead)
    if (code === 0) reached.push(tip)
    else if (code !== 1) return null
  }
  if (reached.length === 0) return remoteHead
  if (reached.length > 1) return null
  const parent = await git('rev-parse', '--verify', '--quiet', `${reached[0]}^`)
  return parent.code === 0 ? parent.stdout.trim() : null
}

export async function prepareAndShipBundle({
  host,
  repoDir,
  sha,
  baseSha,
  preflight,
  runId,
  localTmp,
  sshTimeoutMs,
  scpBin,
  execCmd,
  env,
  extraShas = [],
}: ShipBundleArgs): Promise<ShippedBundle | ShipFault> {
  const needSha = !preflight.hasSha
  const needBase = Boolean(baseSha && baseSha !== sha && !preflight.hasBase)
  // --extra-ref commits always ride the bundle: the remote preflight only probes the base sha.
  if (!needSha && !needBase && !extraShas.length)
    return { hasBundle: false, hasBaseRef: false, bundleMode: 'none', extraRefCount: 0 }

  const transferRef = `refs/kovo-transfer/${runId}`
  const baseTransferRef = `refs/kovo-transfer/${runId}-base`
  const bundlePath = join(localTmp, 'in.bundle')
  const createdRefs: string[] = []
  try {
    let includeBaseRef = false
    if (needBase && baseSha) {
      const anc = await execCmd(
        'git',
        ['-C', repoDir, 'merge-base', '--is-ancestor', baseSha, sha],
        { env },
      )
      if (anc.code !== 0) {
        const ub = await execCmd('git', ['-C', repoDir, 'update-ref', baseTransferRef, baseSha], {
          env,
        })
        if (ub.code !== 0) return { error: 'bundle_failed', detail: ub.stderr || ub.error }
        createdRefs.push(baseTransferRef)
        includeBaseRef = true
      }
    }

    let prereq: string | null = null
    if (baseSha && baseSha !== sha && preflight.hasBase) {
      const anc = await execCmd(
        'git',
        ['-C', repoDir, 'merge-base', '--is-ancestor', baseSha, sha],
        { env },
      )
      if (anc.code === 0) prereq = baseSha
    }
    prereq ??= await remoteHeadPrerequisite({
      repoDir,
      remoteHead: preflight.remoteHead,
      tips: needBase && baseSha ? [sha, baseSha] : [sha],
      execCmd,
      env,
    })

    // Extra commits in the checkout's history arrive with it. Those in the prerequisite are already on the node.
    const shipShas: string[] = []
    for (const x of new Set(extraShas)) {
      if (
        (await execCmd('git', ['-C', repoDir, 'merge-base', '--is-ancestor', x, sha], { env }))
          .code === 0
      )
        continue
      const onRemote =
        prereq &&
        (await execCmd('git', ['-C', repoDir, 'merge-base', '--is-ancestor', x, prereq], { env }))
          .code === 0
      if (!onRemote) shipShas.push(x)
    }
    if (!needSha && !needBase && !shipShas.length)
      return { hasBundle: false, hasBaseRef: false, bundleMode: 'none', extraRefCount: 0 }
    const extraRefs = extraTransferRefs(runId, shipShas.length)
    for (const [i, ref] of extraRefs.entries()) {
      const ux = await execCmd('git', ['-C', repoDir, 'update-ref', ref, shipShas[i]], { env })
      if (ux.code !== 0) return { error: 'bundle_failed', detail: ux.stderr || ux.error }
      createdRefs.push(ref)
    }
    // Cache bundles keyed by checkout commit and prerequisite. Independent base or extra refs need a per-run bundle.
    let shipPath = bundlePath
    let bundleSrcRef = transferRef
    // Cache telemetry for the run result + stderr: hit/miss and the cached bundles evicted by the retention bound.
    let bundleCache: BundleCacheUse = { status: 'per_run', pruned: [] }
    if (!includeBaseRef && !extraRefs.length) {
      const cached = await ensureCachedGitBundle(repoDir, sha, { prereq, exec: execCmd, env })
      if (cached.kind === 'failed') return { error: 'bundle_failed', detail: cached.detail }
      ;[shipPath, bundleSrcRef] = [cached.path, cached.ref]
      bundleCache = { status: cached.created ? 'created' : 'hit', pruned: [...cached.pruned] }
    } else {
      const upd = await execCmd('git', ['-C', repoDir, 'update-ref', transferRef, sha], { env })
      if (upd.code !== 0) return { error: 'bundle_failed', detail: upd.stderr || upd.error }
      createdRefs.push(transferRef)
      const bundleArgs = ['-C', repoDir, 'bundle', 'create', bundlePath]
      if (prereq) bundleArgs.push(`^${prereq}`)
      bundleArgs.push(transferRef, ...extraRefs)
      if (includeBaseRef) bundleArgs.push(baseTransferRef)
      const bRes = await execCmd('git', bundleArgs, { env })
      if (bRes.code !== 0) return { error: 'bundle_failed', detail: bRes.stderr || bRes.error }
    }

    const connectSec = String(Math.max(1, Math.ceil(sshTimeoutMs / 1000)))
    const scpRes = await execCmd(
      scpBin,
      [
        '-q',
        '-o',
        `ConnectTimeout=${connectSec}`,
        '-o',
        'BatchMode=yes',
        '--',
        shipPath,
        `${host}:${preflight.remoteTmp}/in.bundle`,
      ],
      { env },
    )
    if (scpRes.code !== 0) return { error: 'scp_failed', detail: scpRes.stderr || scpRes.error }
    const bundleMode = prereq ? 'incremental' : 'full'
    return {
      hasBundle: true,
      hasBaseRef: includeBaseRef,
      bundleMode,
      bundleCache,
      extraRefCount: extraRefs.length,
      bundleSrcRef,
    }
  } finally {
    for (const ref of createdRefs) {
      await execCmd('git', ['-C', repoDir, 'update-ref', '-d', ref], { env })
    }
  }
}

/** `deps` whose execFile (scp / short ssh) and sshExec ride the shared per-host mux; streaming sessions stay off it. */
export function withSharedSshMux(
  deps: RemoteRunDeps,
  env: NodeJS.ProcessEnv,
  stderr: OutputSink,
  what: string,
): MuxedRunDeps {
  const sshBin = deps.sshBin ?? env.KOVO_SSH_BIN ?? 'ssh'
  const scpBin = deps.scpBin ?? env.KOVO_SCP_BIN ?? 'scp'
  const mux = sharedSshMux(env)
  stderr?.write?.(`[pool-scheduler] ${what} ${sshMuxLine(mux)}\n`)
  const sshOpts = sshMuxOpts(mux)
  const sshProbe =
    deps.sshExec ??
    ((h: string, script: string, o?: Parameters<SshExec>[2]) =>
      sshExec(h, script, { ...o, sshBin, sshOpts }))
  // A muxed ssh / scp may start a fresh ControlPersist master that inherits its pipes: settle on exit, not on close.
  const muxed: ExecCmd = (cmd, args, o) =>
    (cmd === sshBin || cmd === scpBin ? execFileExitSettled : execFilePromise)(cmd, args, o)
  const run: MuxRun = deps.execFile ?? muxed
  const execFile = wrapSshMux(mux, { sshBin, scpBin }, run) as ExecCmd
  return { ...deps, sshBin, scpBin, execFile, sshExec: sshProbe }
}
