/**
 * pool-remote-job: run one command on a remote pool node in an isolated worktree and pull its commits back
 * (`runRemoteJob`, the `remote-exec` subcommand), split from scripts/pool-scheduler.mjs, which re-exports it.
 */
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { join } from 'node:path'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { resolveRemoteTarget } from './kovo-paths.mts'
import { resolveExternalMirrorDir } from './pool-remote-worktree.mts'
import { shipTscSeeds } from './remote-tsc-seed.mts'
import { transientBundleFetchArgv } from './remote-bundle-fetch.mts'
import { NODE_NAME_RE, PoolConfigError, loadPoolConfig } from './pool-registry.mts'
import { runTagEnv } from './pool-run-tag.mts'
import { DEFAULT_JOB_KIND } from './pool-profiles.mjs'
import { remoteJobExitCode } from './kovo-dispatch-timeout-rescue.mjs'
import {
  REMOTE_WORKTREE_CLEANUP_FAILED,
  removeRemoteTmp,
  spawnStreamingPromise,
  sshRemoteRescue,
} from './pool-remote-run.mts'
import type { ExecResult } from './pool-remote-run.mts'
import {
  attributePostStartExit,
  createStderrTail,
  formatRemoteLaunchFault,
  REMOTE_JOB_STARTED_MARKER,
  remoteJobBootstrap,
  remoteLaunchVerdict,
} from './remote-job-launch.mts'
import { buildNodeIdentityProbeScript } from './node-boot-identity.mts'
import { recordStrandedBundle, recoverStrandedBundles } from './remote-stranded-bundles.mts'
import { INFRA_FAULT_EXIT, remoteJobEndExit } from './merge-infra-verdict.mts'
import { ATTACHMENTS_DIR_ENV, shipAttachments } from './dispatch-attachments.mts'
import { DEFAULT_SSH_TIMEOUT_MS } from './pool-node-probe.mts'
import {
  GIT_SHA_RE,
  REMOTE_OUT_KEPT_MARKER,
  REMOTE_OUT_SHA_MARKER,
  REMOTE_RESCUE_KIT,
  buildRemoteJobScript,
  buildRemotePreflightScript,
  normalizeExtraRefs,
  parseRemotePreflight,
  validateBranchName,
  validateSha,
} from './pool-remote-script.mts'
import {
  REMOTE_UNREACHABLE_EXIT_CODE,
  SSH_KEEPALIVE_OPTS,
  bundleCacheLine,
  prepareAndShipBundle,
  withSharedSshMux,
} from './pool-remote-ship.mts'
import type { OutputSink, RemoteRunDeps } from './pool-remote-ship.mts'

interface RemoteJobArgs {
  readonly host: string
  readonly cmd: string
  readonly repoDir?: string
  readonly remoteRepoDir?: string
  readonly branch?: string
  readonly baseRef?: string
  readonly extraRefs?: readonly string[]
  readonly attach?: readonly string[]
  readonly jobName?: string
  readonly jobKind?: string
  readonly nodeName?: string
  readonly sshTimeoutMs?: number
  readonly env?: NodeJS.ProcessEnv
  readonly stdout?: OutputSink
  readonly stderr?: OutputSink
  readonly deps?: RemoteRunDeps
}
type Shipped = Awaited<ReturnType<typeof prepareAndShipBundle>>
interface RemoteJobBase {
  readonly host: string
  readonly baseSha: string
  readonly remoteRepoDir: string
  readonly fallbackLocal: boolean
  readonly bundleMode: Shipped['bundleMode']
  bundleCache?: Shipped['bundleCache']
}

/**
 * Exit of a run whose commits stayed on the node (REMOTE_JOB_KEPT / REMOTE_BUNDLE_KEPT): the job's own read-back
 * status when it named one, else `stranded` (gateVerdict: no verdict, never retried; 75 would re-run the job).
 */
const keptResultExit = (fail: { readonly exitCode: number } | null) =>
  remoteJobEndExit(
    fail && fail.exitCode !== INFRA_FAULT_EXIT
      ? { kind: 'status', code: fail.exitCode }
      : { kind: 'stranded' },
  )

/**
 * Ship a local commit to a remote host via git bundle + scp, run `cmd` in an isolated worktree
 * under remoteRepoDir, and on exit 0 pull back any new branch commit(s) via git bundle into local
 * refs/heads/<branch>.
 */
export async function runRemoteJob(
  {
    host,
    cmd,
    repoDir = process.cwd(),
    remoteRepoDir,
    branch,
    baseRef = 'HEAD',
    extraRefs = [],
    attach = [],
    jobName = 'remote-job',
    jobKind = DEFAULT_JOB_KIND,
    nodeName,
    sshTimeoutMs = DEFAULT_SSH_TIMEOUT_MS,
    env = process.env,
    stdout = process.stdout,
    stderr = process.stderr,
    deps = {},
  }: RemoteJobArgs = {} as RemoteJobArgs,
) {
  if (typeof host !== 'string' || !NODE_NAME_RE.test(host)) {
    throw new PoolConfigError(`invalid remote host ${JSON.stringify(host)}`)
  }
  if (typeof cmd !== 'string' || !cmd.trim()) {
    throw new PoolConfigError('remote-exec requires a non-empty --cmd')
  }
  const loadPool = deps.loadPool ?? loadPoolConfig
  // `~/<name>` of an external `--repo` job -> the node's declared `externalRepos[<name>]` (pool-remote-worktree).
  const node = { host, nodeName: nodeName ?? null }
  const mirrorDir = resolveExternalMirrorDir(
    loadPool({ env, includeBrokerNodes: true }),
    node,
    remoteRepoDir,
  )
  const target = resolveRemoteTarget({ ...node, remoteRepoDir: mirrorDir, env, loadPool })
  const targetRepoDir = target.repoDir
  // A job in another checkout (an external mirror) reaches guardian scripts through the node's own checkout.
  const guardianDir = resolveRemoteTarget({ ...node, remoteRepoDir: null, env, loadPool }).repoDir
  const guardianRepoDir = remoteRepoDir && targetRepoDir !== guardianDir ? guardianDir : null
  const destBranch = branch
    ? validateBranchName(branch)
    : validateBranchName(`kovo-remote/${String(jobName).replace(/[^A-Za-z0-9._-]/g, '_') || 'job'}`)

  const muxDeps = withSharedSshMux(deps, env, stderr, 'remote job')
  const execCmd = muxDeps.execFile
  const streamCmd = deps.spawnStreaming ?? spawnStreamingPromise
  const { sshBin, scpBin, sshExec: sshProbe } = muxDeps

  const rev = await execCmd(
    'git',
    ['-C', repoDir, 'rev-parse', '--verify', `${baseRef}^{commit}`],
    { env },
  )
  if (rev.code !== 0 || !rev.stdout.trim()) {
    throw new PoolConfigError(`cannot resolve base commit for ${baseRef} in ${repoDir}`)
  }
  const branchRef = `refs/heads/${destBranch}`
  const say = (l: string) => stderr?.write?.(`${l}\n`)
  const isAncestor = async (a: string, b: string) =>
    (await execCmd('git', ['-C', repoDir, 'merge-base', '--is-ancestor', a, b], { env })).code === 0
  const branchTip = async () => {
    const r = await execCmd('git', ['-C', repoDir, 'rev-parse', '-q', '--verify', branchRef], {
      env,
    })
    return r.code === 0 ? validateSha(r.stdout.trim(), 'branchTip') : null
  }
  // Collect any result an earlier run stranded on this node BEFORE the base is fixed: the commits it adds to this job's
  // own branch are the ones to continue from (remote-stranded-bundles.mts; ssh only when the ledger names the host).
  const plannedTip = await branchTip()
  const recoveryTmp = mkdtempSync(join(resolveKovoTmpDir(env), 'kovo-remote-recover-'))
  try {
    const io = { host, repoDir, localTmp: recoveryTmp, sshTimeoutMs, sshBin, scpBin, execCmd, env }
    await recoverStrandedBundles({ ...io, say })
  } finally {
    rmSync(recoveryTmp, { recursive: true, force: true })
  }
  const planned = validateSha(rev.stdout.trim(), 'baseSha')
  const recovered = await branchTip()
  const continues =
    recovered !== null && recovered !== plannedTip && (await isAncestor(planned, recovered))
  const baseSha = continues ? recovered : planned
  if (baseSha !== planned)
    say(
      `[pool-scheduler] REMOTE_JOB_CONTINUES_RECOVERED branch=${destBranch} base=${baseSha.slice(0, 8)} planned=${planned.slice(0, 8)}`,
    )
  const extra: { ref: string; sha: string }[] = []
  for (const ref of normalizeExtraRefs(extraRefs)) {
    const r = await execCmd('git', ['-C', repoDir, 'rev-parse', '--verify', `${ref}^{commit}`], {
      env,
    })
    if (r.code !== 0 || !r.stdout.trim())
      throw new PoolConfigError(`cannot resolve --extra-ref ${ref} in ${repoDir}`)
    extra.push({ ref, sha: validateSha(r.stdout.trim(), 'extraRef') })
  }

  const preflightScript = buildRemotePreflightScript({
    remoteRepoDir: targetRepoDir,
    sha: baseSha,
    layout: target.layout,
  })
  const preflightRes = await sshProbe(host, preflightScript, { sshTimeoutMs })
  const preflight = preflightRes.code === 0 ? parseRemotePreflight(preflightRes.stdout) : null
  if (!preflight) {
    return {
      ok: false,
      exitCode: REMOTE_UNREACHABLE_EXIT_CODE,
      host,
      baseSha,
      remoteRepoDir: targetRepoDir,
      fallbackLocal: true,
      reason: 'ssh_unreachable',
      error: preflightRes.error ?? 'ssh_preflight_failed',
    }
  }
  if (preflight.noRepo) {
    return {
      ok: false,
      exitCode: REMOTE_UNREACHABLE_EXIT_CODE,
      host,
      baseSha,
      remoteRepoDir: targetRepoDir,
      fallbackLocal: true,
      reason: 'remote_repo_missing',
      error: `remote repo not found at ${targetRepoDir}`,
    }
  }

  const runId = deps.runId ?? `${Date.now()}-${process.pid}-${randomBytes(4).toString('hex')}`
  const localTmp = mkdtempSync(join(resolveKovoTmpDir(env), 'kovo-remote-job-'))
  let cleanRemoteTmp = true // owned locally until the job script launches; again after a successful pull-back
  const connectSec = String(Math.max(1, Math.ceil(sshTimeoutMs / 1000)))
  const rescue = sshRemoteRescue(REMOTE_RESCUE_KIT, {
    host,
    sshTimeoutMs,
    sshBin,
    execCmd,
    env,
    say,
    graceMs: deps.rescueGraceMs,
  })
  const unlisten = rescue.listen(deps.signalTarget)
  try {
    const seedIo = {
      host,
      remoteTmp: preflight.remoteTmp,
      localTmp,
      connectSec,
      scpBin,
      execCmd,
      env,
    }
    // Bundle + tsc seeds ride in parallel over the shared mux; a missing seed is a cold typecheck, never a failed job.
    const [shipped, seeds] = await Promise.all([
      prepareAndShipBundle({
        host,
        repoDir,
        sha: baseSha,
        preflight,
        runId,
        localTmp,
        sshTimeoutMs,
        scpBin,
        execCmd,
        env,
        extraShas: extra.map(x => x.sha),
      }),
      shipTscSeeds(seedIo),
    ])
    if (shipped.error) {
      return {
        ok: false,
        exitCode: REMOTE_UNREACHABLE_EXIT_CODE, // every ship error is transport: no job ran
        host,
        baseSha,
        remoteRepoDir: targetRepoDir,
        fallbackLocal: shipped.error === 'scp_failed',
        reason: shipped.error,
        error: shipped.detail,
      }
    }
    stderr?.write?.(bundleCacheLine(host, shipped))
    say(
      `[pool-scheduler] remote job tsc seeds: shipped=[${seeds.shipped}] skipped=[${seeds.notes}]`,
    )
    // --attach: read-only input files land in $REMOTE_TMP/attachments (removed with REMOTE_TMP by the cleanup trap).
    const attached = attach.length
      ? await shipAttachments({
          host,
          remoteTmp: preflight.remoteTmp,
          files: attach,
          connectSec,
          sshBin,
          scpBin,
          env,
          execCmd,
        })
      : null
    if (attached && !attached.ok) {
      const res = {
        ok: false,
        exitCode: REMOTE_UNREACHABLE_EXIT_CODE,
        host,
        baseSha,
        remoteRepoDir: targetRepoDir,
      }
      return { ...res, fallbackLocal: true, reason: 'scp_failed', error: attached.detail }
    }

    const poolEnv = {
      KOVO_POOL_NODE: target.nodeName,
      KOVO_POOL_HOST: host,
      KOVO_POOL_JOB_KIND: jobKind,
      ...runTagEnv(env), // a babysitter's tag-scoped remote abort sweep must match this run's remote cells
      // `<ref>=<sha>` per --extra-ref: the commits are in the remote repo; the local ref names are not.
      ...(extra.length ? { KOVO_EXTRA_REFS: extra.map(x => `${x.ref}=${x.sha}`).join(' ') } : {}),
      ...(attached ? { [ATTACHMENTS_DIR_ENV]: attached.dir } : {}), // worker-exec lists the shipped paths
    }
    const jobScript = buildRemoteJobScript({
      remoteRepoDir: targetRepoDir,
      remoteTmp: preflight.remoteTmp,
      runId,
      baseSha,
      branch: branch ?? undefined,
      cmd,
      hasBundle: shipped.hasBundle,
      extraRefCount: shipped.extraRefCount,
      bundleSrcRef: shipped.bundleSrcRef ?? null,
      poolEnv,
      layout: target.layout,
      guardianRepoDir,
      tscSeedNames: seeds.shipped,
    })
    let outSha = null as string | null
    let keptDir = null as string | null
    let started = false as boolean
    let cleanupFailed = false
    const tail = createStderrTail()
    const signalled = () => remoteJobExitCode(0, rescue.signal, REMOTE_UNREACHABLE_EXIT_CODE)
    if (rescue.signal)
      return { ok: false, exitCode: signalled(), host, baseSha, reason: 'job_failed' }
    cleanRemoteTmp = false
    const bootstrap = remoteJobBootstrap(preflight.remoteTmp, jobScript) // the script itself rides ssh stdin
    const runRes = await streamCmd(
      sshBin,
      [
        '-o',
        `ConnectTimeout=${connectSec}`,
        '-o',
        'BatchMode=yes',
        ...SSH_KEEPALIVE_OPTS,
        '--',
        host,
        bootstrap,
      ],
      {
        env,
        stdout,
        stderr,
        input: jobScript,
        // Own process group under a signal target: a run-batch group SIGTERM reaches only us, never the stream.
        detached: Boolean(deps.signalTarget),
        onSpawn: child => rescue.attach(child, preflight.remoteTmp),
        onStderrLine: line => {
          if (line.startsWith(REMOTE_OUT_SHA_MARKER)) {
            const cand = line.slice(REMOTE_OUT_SHA_MARKER.length).trim()
            if (GIT_SHA_RE.test(cand)) outSha = cand
            return true
          }
          if (line.startsWith(REMOTE_OUT_KEPT_MARKER))
            return Boolean((keptDir = line.slice(REMOTE_OUT_KEPT_MARKER.length).trim()))
          if (line.startsWith(REMOTE_JOB_STARTED_MARKER)) return (started = true)
          if (line.startsWith(REMOTE_WORKTREE_CLEANUP_FAILED)) cleanupFailed = true
          tail.push(line)
          return false
        },
      },
    ).finally(() => rescue.settle())
    const base: RemoteJobBase = {
      host,
      baseSha,
      remoteRepoDir: targetRepoDir,
      fallbackLocal: false,
      bundleMode: shipped.bundleMode,
    }
    if (shipped.bundleCache) base.bundleCache = shipped.bundleCache
    // The job never launched (ssh spawn / connect / script delivery / setup fault): infra, retry elsewhere, never blame.
    const launch = remoteLaunchVerdict(runRes, started, `remote job @${host}`)
    if (launch.kind === 'inconclusive' && !rescue.signal) {
      say(formatRemoteLaunchFault(host, runRes, launch.detail, tail.text()))
      cleanRemoteTmp = !cleanupFailed
      const fault = {
        exitCode: remoteJobEndExit({ kind: 'not_run' }),
        fallbackLocal: true,
        reason: 'launch_failed',
        error: launch.detail,
      }
      return { ...base, ok: false, ...fault }
    }
    // Post-start ssh 255 + the node fails a re-probe (preempted / unreachable): node_lost infra, never a job failure.
    const unresolved = started && !rescue.signal && !outSha && !keptDir // an announced result keeps its own recovery path
    const identityProbe = () =>
      sshProbe(host, buildNodeIdentityProbeScript(preflight.remoteTmp), { sshTimeoutMs })
    const owner = await attributePostStartExit(
      runRes,
      unresolved,
      host,
      identityProbe,
      preflight.bootId,
    )
    if (owner.kind === 'node_lost') {
      say(
        `[pool-scheduler] REMOTE_NODE_LOST host=${host} exit=${owner.exitCode} detail="${owner.detail}"`,
      )
      return {
        ...base,
        ok: false,
        exitCode: owner.exitCode,
        fallbackLocal: true,
        reason: 'node_lost',
        error: owner.detail,
      }
    }
    // C29 S1: a failed / timed-out run whose HEAD moved is still pulled back (never lose completed commits).
    const failed = runRes.code !== 0 || rescue.signal
    const fail = failed
      ? {
          ok: false,
          exitCode: remoteJobExitCode(runRes.code, rescue.signal, REMOTE_UNREACHABLE_EXIT_CODE),
          reason: 'job_failed',
        }
      : null
    if (!outSha && keptDir) {
      // finished commits never bundled: the remote kept them, never report a plain job failure
      say(
        `[pool-scheduler] REMOTE_JOB_KEPT ${host}:${keptDir} (out.bundle step failed; job branch kovo-job-${runId} kept)`,
      )
      // `set -e`: the failed bundle step's rc replaced the job's own cmd_rc, so only a local rescue signal is a status.
      const exitCode = keptResultExit(rescue.signal ? fail : null)
      return {
        ...base,
        ok: false,
        exitCode,
        reason: 'out_bundle_failed',
        remoteKept: `${host}:${keptDir}`,
      }
    }
    if (!outSha)
      return fail
        ? { ...base, ...fail, error: runRes.error ?? rescue.signal }
        : { ...base, ok: true, exitCode: 0, reason: 'pass' }

    // The remote trap already deleted the job's refs: out.bundle is the ONLY copy of its commits. Retry the
    // pull-back once; if it still fails, KEEP the remote dir and hand back its bundle path for manual recovery.
    const outBundle = join(localTmp, 'out.bundle')
    // The pull-back replaces the branch (a worker may rewrite its own commits). A tip somebody else moved it to while
    // the job ran is not the job's to drop: it keeps a ref.
    const parkMovedTip = async (): Promise<ExecResult> => {
      const tip = await branchTip()
      if (tip === null || tip === plannedTip || tip === baseSha)
        return { code: 0, stdout: '', stderr: '' }
      const park = `refs/kovo-stranded/${runId}-replaced`
      const r = await execCmd('git', ['-C', repoDir, 'update-ref', park, tip], { env })
      if (r.code === 0)
        say(
          `[pool-scheduler] REMOTE_PULL_REPLACES ${branchRef} tip=${tip.slice(0, 8)} kept=${park} (moved while the job ran)`,
        )
      return r
    }
    const remoteBundle = `${host}:${preflight.remoteTmp}/out.bundle`
    const outRef = `+refs/kovo-out/${runId}:${branchRef}`
    const scpArgs = [
      '-q',
      '-o',
      `ConnectTimeout=${connectSec}`,
      '-o',
      'BatchMode=yes',
      '--',
      remoteBundle,
      outBundle,
    ]
    const fetchArgs = transientBundleFetchArgv(repoDir, outBundle, [outRef])
    let pull!: { readonly step: 'fetch' | 'scp'; readonly res: ExecResult }
    for (let attempt = 1; attempt <= 2; attempt++) {
      const scp = await execCmd(scpBin, scpArgs, { env })
      if (scp.code !== 0) pull = { step: 'scp', res: scp }
      else {
        const parked = await parkMovedTip()
        pull = {
          step: 'fetch',
          res: parked.code === 0 ? await execCmd('git', fetchArgs, { env }) : parked,
        }
      }
      if (pull.res.code === 0) break
      const why = pull.res.stderr || pull.res.error
      say(
        `[pool-scheduler] pull-back ${pull.step} attempt ${attempt}/2 failed for ${destBranch} from ${host}: ${why}`,
      )
    }
    if (pull.res.code !== 0) {
      say(
        `[pool-scheduler] REMOTE_BUNDLE_KEPT ${remoteBundle} (recover: scp it here, then git fetch <bundle> ${outRef})`,
      )
      // Collected automatically on this host's next successful preflight (remote-stranded-bundles.mts).
      recordStrandedBundle(env, {
        runId,
        host,
        remoteTmp: preflight.remoteTmp,
        branch: destBranch,
        repoDir,
        sha: outSha,
      })
      const error = pull.res.stderr || pull.res.error
      return {
        ...base,
        ok: false,
        exitCode: keptResultExit(fail),
        reason: 'pull_bundle_failed',
        error,
        remoteBundle,
      }
    }
    cleanRemoteTmp = !cleanupFailed
    const rescued = fail ? ` rescued_exit=${fail.exitCode}` : ''
    stderr?.write?.(
      `[pool-scheduler] REMOTE_PULL host=${host} branch=${destBranch} sha=${outSha.slice(0, 8)}${rescued}\n`,
    )
    return {
      ok: true,
      exitCode: 0,
      ...base,
      resultSha: outSha,
      resultBranch: destBranch,
      reason: 'pass',
      ...fail,
    }
  } finally {
    unlisten()
    if (cleanRemoteTmp)
      await removeRemoteTmp({
        host,
        remoteTmp: preflight.remoteTmp,
        sshTimeoutMs,
        sshBin,
        execCmd,
        env,
      })
    rmSync(localTmp, { recursive: true, force: true })
  }
}
