#!/usr/bin/env node
/**
 * pool-exec: transparent local/remote command executor backed by pool-daemon + pool-scheduler.
 *
 * Usage:
 *   node scripts/pool-exec.mjs --job <kind> [--repo <dir>] [--node auto|local|<host>]
 *     [--remote-repo <dir>] [--caller <name>] [--ttl-sec <n>] [--wait-sec <n>]
 *     [--no-dirty] [--no-daemon] [--ssh-timeout-ms <ms>] [--pull-artifact <remoteRel>:<localPath>]...
 *     [--oss-mirror <https-url>@<sha>] -- <command...>
 *
 * Acquires a pool-leases.json v2 placement lease through pool-daemon (or directly through the same
 * ledger when the daemon is unavailable / --no-daemon); the lease is heartbeated and released. On `local`,
 * executes directly. On a remote headless node (any of kovo-worker-1..3), ships HEAD via secret-free git bundle
 * + optional dirty working-tree patch via scp, executes inside an isolated temp worktree under
 * ~/guardian-lab/repo with symlinked node_modules,
 * streams stdout/stderr live, cleans up, releases the lease, and exits with the exact exit code.
 * `--pull-artifact` copies worktree files back (SQLite WAL checkpointed, SHA-256 verified before the remote temp
 * dir is removed; scripts/lib/pool-artifact-pull.mjs). `--oss-mirror` pre-hydrates a shared read-only source
 * mirror on the placed node and exports it as KOVO_OSS_MIRROR_DIR (scripts/lib/oss-mirror-cache.mjs).
 *
 * Modules (this file stays the CLI and the one import surface; it re-exports every public symbol of these):
 *   lib/pool-exec-args.mts (usage, argv), lib/pool-exec-remote.mts (bundle, patch, remote script and run),
 *   lib/pool-exec-shards.mts (2-box shard planning & fail-closed aggregation for `scripts/run-fast-tests.sh --pool`).
 *
 * Zero dependencies.
 */

import { resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import {
  DEFAULT_JOB_KIND,
  DEFAULT_SSH_TIMEOUT_MS,
  PoolConfigError,
  USAGE_EXIT_CODE,
  WAIT_EXIT_CODE,
  probePool,
  resolveProfile,
} from './pool-scheduler.mjs'
import { INFRA_FAULT_EXIT } from './lib/merge-infra-verdict.mts'
import { spawnStreamingPromise as spawnStreaming } from './lib/pool-remote-run.mts'
import {
  DEFAULT_LEASE_TTL_SEC,
  DEFAULT_PROBE_CACHE_MS,
  acquireLease,
  heartbeatLease,
  releaseLease,
} from './pool-daemon.mjs'
import { endJobWait, newJobWait, noteWaitAnswer, standJobWait } from './lib/pool-critical-waiter.mts'
import { forceLocalLease, isLocalDisabledRefusal, rehomeLeaseToLocal } from './lib/pool-lease-rehome.mts'
import { artifactExit, pullLocalArtifacts } from './lib/pool-artifact-pull.mjs'
import { MIRROR_ENV, ensureMirror } from './lib/oss-mirror-cache.mjs'
import { USAGE, isShellCommandLine, parseCliArgs } from './lib/pool-exec-args.mts'
import { runRemoteCommand } from './lib/pool-exec-remote.mts'

export { USAGE, formatCommandForShell, parseCliArgs } from './lib/pool-exec-args.mts'
export { buildRemoteExecScript, computeDirtyPatch } from './lib/pool-exec-remote.mts'
export {
  aggregateFastTestShards, parseShardJsonOutput, planPoolShards, probeRemoteNodeModules, remoteShardOutcome,
  selectFastTestsPoolTarget,
} from './lib/pool-exec-shards.mts'

async function runLocalCommand(commandArgs, { repoDir, env, poolEnv, stdout, stderr, streamCmd }) {
  const childEnv = { ...env, ...poolEnv }
  if (isShellCommandLine(commandArgs)) {
    return streamCmd('bash', ['-c', commandArgs[0]], { cwd: repoDir, env: childEnv, stdout, stderr })
  }
  return streamCmd(commandArgs[0], commandArgs.slice(1), { cwd: repoDir, env: childEnv, stdout, stderr })
}

/** Local placement: optional mirror hydrate, the command, then verified artifact copies -> { exitCode, ... }. */
async function runLocalJob(commandArgs, { job, extraEnv, pullArtifacts, ossMirror, deps, ...io }) {
  const poolEnv = { ...extraEnv, KOVO_POOL_NODE: 'local', KOVO_POOL_REMOTE: '0', KOVO_POOL_JOB_KIND: job }
  if (ossMirror) {
    const m = await (deps.ensureMirror ?? ensureMirror)(ossMirror, { env: io.env })
    if (!m.ok) {
      io.stderr?.write?.(`[pool-exec] oss mirror hydrate failed: ${m.error}\n`)
      return { exitCode: INFRA_FAULT_EXIT, reason: 'oss_mirror_failed' } // the command never ran: no verdict
    }
    poolEnv[MIRROR_ENV] = m.dir
  }
  const res = await runLocalCommand(commandArgs, { ...io, poolEnv })
  const pulled = pullArtifacts.length ? await pullLocalArtifacts(io.repoDir, pullArtifacts) : null
  const folded = artifactExit(typeof res.code === 'number' ? res.code : 1, pulled)
  return { exitCode: folded.exitCode, ...(pulled ? { artifacts: pulled } : {}), ...(folded.reason ? { reason: folded.reason } : {}) }
}

// The lease's owner PID (this process) exits next, so the ledger prunes an unreleased lease anyway.
const warnRelease = (stderr, err) =>
  stderr?.write?.(`[pool-exec] warn: lease release failed (${err?.code ?? err?.message ?? err})\n`)

/**
 * Execute a command transparently on the compute pool with cross-room leasing, heartbeats,
 * optional dirty-patch shipping, clean remote teardown, and exact exit-code propagation.
 */
export async function runPoolExec({
  job = DEFAULT_JOB_KIND,
  repoDir = process.cwd(),
  remoteRepoDir,
  node = 'auto',
  caller = 'pool-exec',
  ttlSec = DEFAULT_LEASE_TTL_SEC,
  waitSec = 0,
  shipDirty = true,
  useDaemon = true,
  sshTimeoutMs = DEFAULT_SSH_TIMEOUT_MS,
  extraFiles = [],
  extraEnv = {},
  pullArtifacts = [],
  ossMirror = null,
  daemonHost,
  daemonPort,
  env = process.env,
  stdout = process.stdout,
  stderr = process.stderr,
  deps = {},
} = {}, commandArgs = []) {
  const profile = resolveProfile(job)
  if (!Array.isArray(commandArgs) || commandArgs.length === 0) {
    throw new PoolConfigError('runPoolExec requires a non-empty command array')
  }
  const streamCmd = deps.spawnStreaming ?? spawnStreaming
  const acquireFn = deps.acquireLease ?? acquireLease
  const releaseFn = deps.releaseLease ?? releaseLease
  const heartbeatFn = deps.heartbeatLease ?? heartbeatLease

  const poolOff = env?.KOVO_POOL_OFF === '1'
  const effectiveNodeReq = node === 'auto' && poolOff ? 'local' : node
  // Daemon down: the 1s wait loop places on the ledger directly; reuse one probe per DEFAULT_PROBE_CACHE_MS
  // (the daemon's own cache window) instead of re-probing (ssh fan-out) on every retry.
  // Pool off: only `local` is probed, so placing the local lease opens no ssh to a worker.
  const probeNodes = (nodes) => (poolOff && effectiveNodeReq === 'local' ? nodes.filter((n) => n.local) : nodes)
  const directProbe = deps.probePool ?? ((nodes) => probePool({ nodes: probeNodes(nodes), sshTimeoutMs }))
  let probed = null
  const fallbackProbe = async (nodes) => {
    if (!probed || Date.now() - probed.at >= DEFAULT_PROBE_CACHE_MS) probed = { at: Date.now(), state: await directProbe(nodes) }
    return probed.state
  }
  const leaseOpts = {
    caller,
    jobKind: job,
    ttlSec,
    node: effectiveNodeReq === 'auto' ? undefined : effectiveNodeReq,
    host: daemonHost,
    port: daemonPort,
    env,
    autoStart: useDaemon && !poolOff,
    sshTimeoutMs,
    fallbackProbe,
  }

  let lease = null
  const deadline = Date.now() + Math.max(0, waitSec) * 1000
  const wait = newJobWait(job, true)
  try {
    for (;;) {
      // --no-daemon still records a pool-leases lease (direct ledger placement); there is no lease-less path.
      lease = await acquireFn({ ...leaseOpts, useDaemon, wait })
      noteWaitAnswer(wait, lease)
      if (lease?.ok) break
      if (Date.now() >= deadline) {
        return {
          ok: false,
          exitCode: WAIT_EXIT_CODE,
          action: 'wait',
          reason: lease?.reason ?? 'pool_saturated',
          bestNode: lease?.bestNode ?? null,
          bestHeadroom: lease?.bestHeadroom ?? null,
        }
      }
      standJobWait(wait, { env })
      await new Promise((r) => setTimeout(r, Math.min(1000, Math.max(50, deadline - Date.now()))))
    }
  } finally {
    endJobWait(wait, { env })
  }

  const leaseRef = { via: lease.via, host: daemonHost, port: daemonPort, env }
  let hbTimer = null
  if (lease.leaseId && ttlSec >= 6) {
    const intervalMs = Math.max(2000, Math.floor((ttlSec * 1000) / 3))
    let lostWarned = false
    hbTimer = setInterval(() => {
      Promise.resolve(heartbeatFn(lease.leaseId, { ...leaseRef, ttlSec }))
        .then((hb) => {
          if (hb?.ok === false && hb.error === 'lease_not_found' && !lostWarned) {
            lostWarned = true
            stderr?.write?.(`[pool-exec] warn: lease ${lease.leaseId} on ${lease.node} was pruned while the job runs\n`)
          }
        })
        .catch((err) => {
          // Transient daemon/ledger error: the next tick retries before the TTL (3x the interval) lapses.
          stderr?.write?.(`[pool-exec] warn: lease heartbeat failed (${err?.code ?? err?.message ?? err})\n`)
        })
    }, intervalMs)
    hbTimer.unref?.()
  }

  const localJob = { job, extraEnv, pullArtifacts, ossMirror, deps, repoDir, env, stdout, stderr, streamCmd }
  try {
    if (lease.local || lease.node === 'local') {
      const res = await runLocalJob(commandArgs, localJob)
      return {
        ...res,
        ok: res.exitCode === 0,
        node: 'local',
        remote: false,
        leaseId: lease.leaseId ?? null,
        fallback: Boolean(lease.fallback),
      }
    }

    const remoteRes = await runRemoteCommand({
      host: lease.host ?? lease.node,
      nodeName: lease.node,
      jobKind: job,
      repoDir,
      remoteRepoDir,
      commandArgs,
      shipDirty,
      extraFiles,
      extraEnv,
      artifacts: pullArtifacts,
      mirror: ossMirror,
      sshTimeoutMs,
      env,
      stdout,
      stderr,
      deps,
    })

    if (!remoteRes.ok && remoteRes.fallbackLocal && node === 'auto') {
      // Lazy: post-job-remote-offload loads run-batch.mjs (top-level await), needed only on this fallback path.
      const { isLocalNodeDisabled } = await import('./lib/post-job-remote-offload.mts')
      const localDisabled = isLocalNodeDisabled(undefined, env)
      const verdict = localDisabled ? 'refused (LOCAL_DISABLED)' : 'falling back to local'
      stderr?.write?.(`[pool-exec] remote ${lease.node} unreachable (${remoteRes.reason}); ${verdict}\n`)
      const { leaseId: remoteLeaseId, node: remoteNode } = lease
      lease = await rehomeLeaseToLocal({ // run-batch REMOTE_FALLBACK_LOCAL parity: never run local on the dead node's lease
        release: () => Promise.resolve(releaseFn(remoteLeaseId, leaseRef)).catch(err => warnRelease(stderr, err)),
        placeLocal: () => forceLocalLease({ env, jobKind: job, caller, ttlSec, profile }),
        localDisabled,
      })
      if (isLocalDisabledRefusal(lease)) { // the remote lease is released: nothing left for `finally` to release
        return { ...remoteRes, ok: false, node: remoteNode, remote: true, reason: lease.reason, detail: lease.detail, leaseId: null }
      }
      Object.assign(leaseRef, { via: lease.via, ledger: lease.ledger })
      if (!lease.ok) {
        return { ok: false, exitCode: INFRA_FAULT_EXIT, node: 'local', remote: false, fallbackLocal: true, reason: lease.reason }
      }
      const res = await runLocalJob(commandArgs, localJob)
      return {
        ...res,
        ok: res.exitCode === 0,
        node: 'local',
        remote: false,
        fallbackLocal: true,
        leaseId: lease.leaseId ?? null,
      }
    }

    return { ...remoteRes, leaseId: lease.leaseId ?? null }
  } finally {
    if (hbTimer) clearInterval(hbTimer)
    if (lease?.leaseId) {
      await Promise.resolve(releaseFn(lease.leaseId, leaseRef)).catch(err => warnRelease(stderr, err))
    }
  }
}

// ---------------------------------------------------------------------------------------------
// CLI
// ---------------------------------------------------------------------------------------------

async function main() {
  let opts
  try {
    opts = parseCliArgs(process.argv.slice(2))
  } catch (err) {
    if (err instanceof PoolConfigError) {
      process.stderr.write(`[pool-exec] error: ${err.message}\n\n${USAGE}`)
      process.exitCode = USAGE_EXIT_CODE
      return
    }
    throw err
  }
  if (opts.help) {
    process.stdout.write(USAGE)
    return
  }
  const res = await runPoolExec(
    {
      deps: { signalTarget: process }, // SIGTERM / SIGINT -> remote process-group rescue, then lease release
      job: opts.job,
      repoDir: opts.repoDir,
      remoteRepoDir: opts.remoteRepoDir,
      node: opts.node,
      caller: opts.caller,
      ttlSec: opts.ttlSec,
      waitSec: opts.waitSec,
      shipDirty: opts.shipDirty,
      useDaemon: opts.useDaemon,
      sshTimeoutMs: opts.sshTimeoutMs,
      pullArtifacts: opts.pullArtifacts,
      ossMirror: opts.ossMirror,
    },
    opts.command,
  )
  if (res.action === 'wait') {
    process.stderr.write(
      `[pool-exec] pool saturated (${res.reason}${res.bestNode ? `, best=${res.bestNode}` : ''}); retry later or pass --wait-sec\n`,
    )
  }
  for (const a of res.artifacts ?? []) process.stderr.write(`[pool-exec] artifact ${a.remoteRel} -> ${a.localPath}: ${a.status}\n`)
  process.exitCode = res.exitCode
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  main().catch((err) => {
    process.stderr.write(`[pool-exec] fatal: ${err?.stack ?? err} (no verdict; exit ${INFRA_FAULT_EXIT})\n`)
    process.exitCode = INFRA_FAULT_EXIT
  })
}
