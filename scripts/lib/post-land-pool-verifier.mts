/**
 * post-land-orchestrator effects that spawn children (scripts/post-land-orchestrator.mts): the tracked child runner and
 * the `remoteVerifyCmd` pool verifier.
 *
 * Every child exit is observed as a typed ChildExit (scripts/lib/merge-infra-verdict.mts `closeExit`). The verifier's
 * only verdict is the remote command's own nonce-framed `$?`, read through `gateVerdict` with the command's declared
 * vocabulary (REMOTE_VERIFY_CMD_EXITS): rc 0 passes, any other plain rc fails; 75 (infra fault), 76 (stranded),
 * 124 (timeout), 126 / 127 (did not run) and > 128 (killed) name no verdict and become a transport `error` (nothing
 * recorded, the next tick retries), never a recorded `failed`. A scheduler child's own exit only ever feeds
 * diagnostic text.
 */
import { spawn, spawnSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  type ChildExit,
  childVerdict,
  closeExit,
  exitFault,
  foldInfraVerdict,
  gateVerdict,
  verdictExitsReading,
} from './merge-infra-verdict.mts'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import {
  endJobWait,
  type JobWait,
  newJobWait,
  noteWaitAnswer,
  waitArgs,
} from './pool-critical-waiter.mts'
import { holdLeaseForWork, type PoolLeaseHold } from './pool-lease-hold.mts'

const POOL_SCHEDULER = fileURLToPath(new URL('../pool-scheduler.mjs', import.meta.url))
const VERIFY_JOB_KIND = 'worker-gate'
const RESULT_MARKER = 'KOVO_POST_LAND_VERIFY_RESULT'
/** First pause between `wait` re-picks; doubles per wait up to the log cadence (never past the caller's deadline). */
const PICK_WAIT_FIRST_BACKOFF_MS = 1_000
const PICK_WAIT_LOG_EVERY_MS = 60_000

export type VerifyResult =
  | { readonly kind: 'pass'; readonly node: string }
  | { readonly kind: 'fail'; readonly node: string; readonly rc: number }
  | { readonly kind: 'defer'; readonly reason: string }
  | { readonly kind: 'error'; readonly detail: string }

export interface ChildResult {
  readonly exit: ChildExit
  readonly stdout: string
  readonly stderr: string
}

const activeChildren = new Set<ReturnType<typeof spawn>>()

/** SIGTERM path: stop every child still running (its close then reports `signaled`, never a verdict). */
export function terminateActiveChildren(): void {
  for (const child of activeChildren) child.kill('SIGTERM')
}

export function runChild(bin: string, args: readonly string[], cwd: string): Promise<ChildResult> {
  return new Promise(done => {
    const child = spawn(bin, args, { cwd, stdio: ['ignore', 'pipe', 'pipe'] })
    activeChildren.add(child)
    let stdout = ''
    let stderr = ''
    let spawnError: string | null = null
    child.stdout.setEncoding('utf8').on('data', (d: string) => (stdout += d))
    child.stderr.setEncoding('utf8').on('data', (d: string) => (stderr += d))
    child.on('error', err => (spawnError = err.message))
    child.on('close', (code, signal) => {
      activeChildren.delete(child)
      const exit: ChildExit =
        spawnError === null
          ? closeExit(code, signal, '')
          : { kind: 'spawn_error', message: spawnError }
      done({ exit, stdout, stderr })
    })
  })
}

function lastJsonObject(stdout: string): Record<string, unknown> | null {
  const last = stdout.trim().split('\n').at(-1) ?? ''
  if (!last.startsWith('{')) return null
  try {
    const v: unknown = JSON.parse(last)
    return typeof v === 'object' && v !== null && !Array.isArray(v)
      ? (v as Record<string, unknown>)
      : null
  } catch (err) {
    process.stderr.write(
      `[post-land-orchestrator] unparsable scheduler line: ${(err as Error).message}\n`,
    )
    return null
  }
}

/** Diagnostic text only: a scheduler child's own exit never decides a verdict (the nonce-framed remote rc does). */
function exitText(r: ChildResult): string {
  const v = childVerdict(r.exit, 'pool-scheduler', () => null)
  return foldInfraVerdict(v, {
    conclusive: () => 'exit 0',
    inconclusive: (_fault, detail) => detail,
  })
}

/** The node-side command: the trigger's shell, stdin closed, then ONE nonce-framed line carrying its exit status. */
function framedVerifyCommand(cmd: string, nonce: string): string {
  return `( ${cmd}\n) </dev/null; rc=$?; printf '%s %s rc=%s\\n' ${RESULT_MARKER} ${nonce} "$rc"; exit 0`
}

function frameRc(output: string, nonce: string): number | null {
  const prefix = `${RESULT_MARKER} ${nonce} rc=`
  const line = output
    .split('\n')
    .filter(l => l.startsWith(prefix))
    .at(-1)
  if (line === undefined) return null
  const rc = line.slice(prefix.length).trim()
  return rc !== '' && [...rc].every(c => c >= '0' && c <= '9') ? Number(rc) : null
}

/**
 * The `remoteVerifyCmd` exit contract (scripts/post-land-orchestrator.mts header, step 1): the trigger's free-form
 * shell command's `$?` is its verdict: 0 pass, every other ordinary exit fail (a typecheck's 2 included); only the
 * shell's own fault statuses (exitFault: 75 / 76 / 124 / 126 / 127 / > 128) name none.
 */
export const REMOTE_VERIFY_CMD_EXITS = verdictExitsReading(
  Array.from({ length: 256 }, (_, code) => code).filter(
    code => exitFault(code, 'remoteVerifyCmd') === null,
  ),
  code => (code === 0 ? 'pass' : 'fail'),
)

/** The remote command's framed `$?` -> verify result; a shell fault status (no verdict) is a transport error. */
function remoteVerdict(rc: number, node: string): VerifyResult {
  const verdict = gateVerdict(rc, `remoteVerifyCmd on ${node}`, REMOTE_VERIFY_CMD_EXITS)
  return foldInfraVerdict<'pass' | 'fail', VerifyResult>(verdict, {
    conclusive: v => (v === 'pass' ? { kind: 'pass', node } : { kind: 'fail', node, rc }),
    inconclusive: (fault, detail) => ({ kind: 'error', detail: `${fault}: ${detail}` }),
  })
}

/** The verifier's pool wire: async scheduler children (pick, remote-exec), a blocking one (release), the ledger. */
export interface VerifierPool {
  readonly scheduler: (args: readonly string[]) => Promise<ChildResult>
  /** `pool-scheduler.mjs <args>` run to completion (the lease release inside pool-lease-hold's `finally`). */
  readonly schedulerSync: (args: readonly string[]) => { readonly stdout: string }
  readonly env: Record<string, string | undefined>
  /** Ledger clock (ms) the held lease renews at; also the clock `wait` re-picks run against the job's deadline. */
  readonly now: () => number
  /** The pause between `wait` re-picks. */
  readonly sleep: (ms: number) => Promise<void>
}

/** A pool wire over `pool-scheduler.mjs` (or a stand-in with the same CLI) children run in `repoDir`. */
export function schedulerPool(
  repoDir: string,
  schedulerBin: string = POOL_SCHEDULER,
): VerifierPool {
  return {
    scheduler: args => runChild(process.execPath, [schedulerBin, ...args], repoDir),
    schedulerSync: args => {
      const r = spawnSync(process.execPath, [schedulerBin, ...args], {
        cwd: repoDir,
        encoding: 'utf8',
      })
      return { stdout: r.stdout ?? '' }
    },
    env: process.env,
    now: Date.now,
    sleep: ms => new Promise(done => setTimeout(done, ms)),
  }
}

/**
 * `pool-scheduler.mjs pick --job worker-gate --exclude-node local` (never this host), then `remote-exec` at `sha`. A
 * `wait` pick (the post-land tick is the retry: zero wait budget) or an unreachable node defers; a missing result line or an unclean remote-exec exit is a transport
 * error. The pick's lease is held (pool-lease-hold async heartbeat) for the whole remote-exec, then released.
 */
export function poolVerifier(
  repoDir: string,
): (cmd: string, triggerId: string, sha: string) => Promise<VerifyResult> {
  return poolVerifierOn(repoDir, schedulerPool(repoDir))
}

/** `poolVerifier` over an explicit pool wire. */
export function poolVerifierOn(
  repoDir: string,
  pool: VerifierPool,
): (cmd: string, triggerId: string, sha: string) => Promise<VerifyResult> {
  return async (cmd, triggerId, sha) => {
    // No step wall clock here: a saturated pool defers at once and the next post-land tick re-picks.
    const deadlineMs = pool.now()
    const job = {
      cmd: () => cmd,
      jobName: `post-land-${triggerId}`,
      sha,
      tag: 'POST_LAND_VERIFY',
      deadlineMs,
    }
    const run = await poolRemoteRun(repoDir, pool, job)
    return run.kind === 'ran' ? remoteVerdict(run.rc, run.node) : run
  }
}

/** One remote command's framed `$?` and its whole output, or why it never ran to a frame. */
export type PoolRemoteRun =
  | {
      readonly kind: 'ran'
      readonly node: string
      readonly rc: number
      readonly output: string
      readonly nonce: string
    }
  | { readonly kind: 'defer'; readonly reason: string }
  | { readonly kind: 'error'; readonly detail: string }

export interface PoolRemoteJob {
  /** The node-side shell command; `nonce` frames any extra lines the command prints (never forgeable by noise). */
  readonly cmd: (nonce: string) => string
  readonly jobName: string
  readonly sha: string
  /** Lease-hold log tag (`<tag>_LEASE_RENEW_FAILED`). */
  readonly tag: string
  /** `pool.now()` instant the caller's registered step wall clock expires: `wait` picks re-pick until then. */
  readonly deadlineMs: number
}

type Pick =
  | { readonly kind: 'placed'; readonly d: Record<string, unknown>; readonly node: string }
  | { readonly kind: 'defer'; readonly reason: string }
  | { readonly kind: 'error'; readonly detail: string }

/**
 * Pick until a remote node is placed: each `wait` re-picks (the scheduler's normal admission path) after a doubling
 * pause, logging `POOL_PICK_WAITING` once per minute waited, until `deadlineMs`; only then `defer`.
 */
async function pickRemote(pool: VerifierPool, deadlineMs: number, wait: JobWait): Promise<Pick> {
  const pickArgs = ['pick', '--job', VERIFY_JOB_KIND, '--exclude-node', 'local']
  const start = pool.now()
  let backoffMs = PICK_WAIT_FIRST_BACKOFF_MS
  let logged = 0
  pickArgs.push('--lease-pid', String(process.pid), '--json')
  for (;;) {
    const pick = await pool.scheduler([...pickArgs, ...waitArgs(wait)])
    const d = lastJsonObject(pick.stdout)
    noteWaitAnswer(wait, d)
    if (d?.action === 'place' && typeof d.node === 'string' && d.node !== 'local')
      return { kind: 'placed', d, node: d.node }
    if (d?.action !== 'wait')
      return { kind: 'error', detail: `pick returned no remote placement (${exitText(pick)})` }
    const reason = typeof d.reason === 'string' ? d.reason : 'unknown'
    const t = pool.now()
    if (t >= deadlineMs) return { kind: 'defer', reason: `pick_wait:${reason}` }
    const minutes = Math.floor((t - start) / PICK_WAIT_LOG_EVERY_MS)
    if (minutes > logged) {
      logged = minutes
      const waited = Math.round((t - start) / 1000)
      process.stderr.write(
        `[pool-remote-run] POOL_PICK_WAITING node=- reason=${reason} waited=${waited}\n`,
      )
    }
    await pool.sleep(Math.min(backoffMs, deadlineMs - t))
    backoffMs = Math.min(2 * backoffMs, PICK_WAIT_LOG_EVERY_MS)
  }
}

/**
 * THE gate-style remote placement: `pick --job worker-gate --exclude-node local` (never this host), the pick's lease
 * held (async heartbeat) across `remote-exec --base-ref <sha>`, then released. A `wait` pick re-picks until the job's
 * `deadlineMs` (`pickRemote`) and is `defer` only then; an unreachable node is `defer`; a pick naming no remote node, a missing frame, or an unclean remote-exec exit is a transport `error`.
 */
export async function poolRemoteRun(
  repoDir: string,
  pool: VerifierPool,
  job: PoolRemoteJob,
): Promise<PoolRemoteRun> {
  const { scheduler } = pool
  const wait = newJobWait(VERIFY_JOB_KIND, true)
  const picked = await pickRemote(pool, job.deadlineMs, wait).finally(() =>
    endJobWait(wait, { env: pool.env }),
  )
  if (picked.kind !== 'placed') return picked
  const { d, node } = picked
  const host = typeof d.host === 'string' ? d.host : node
  const hold: PoolLeaseHold = {
    leaseId: typeof d.leaseId === 'string' ? d.leaseId : null,
    jobKind: VERIFY_JOB_KIND,
    env: pool.env,
    now: pool.now,
    tag: job.tag,
    say: line => void process.stderr.write(`[pool-remote-run] ${line}\n`),
    release: id =>
      lastJsonObject(pool.schedulerSync(['release', '--lease-id', id, '--json']).stdout)
        ?.released === true,
  }
  const nonce = randomBytes(8).toString('hex')
  const meta = ['--job-name', job.jobName, '--job-kind', VERIFY_JOB_KIND]
  // The command is a 0600 file (`--cmd-file`; remote-exec ships it on ssh stdin), never an argv string: a command
  // inlining a large payload (a landed diff, a tarball) would fail execve with E2BIG (Linux MAX_ARG_STRLEN).
  const cmdDir = mkdtempSync(join(resolveKovoTmpDir(pool.env), 'kovo-pool-remote-cmd-'))
  const cmdFile = join(cmdDir, 'cmd.sh')
  let exec: ChildResult
  try {
    writeFileSync(cmdFile, framedVerifyCommand(job.cmd(nonce), nonce), { mode: 0o600 })
    exec = await holdLeaseForWork(hold, {
      kind: 'async',
      run: () =>
        scheduler([
          'remote-exec',
          ...['--host', host, '--node-name', node, '--repo', repoDir, '--base-ref', job.sha],
          ...meta,
          ...['--cmd-file', cmdFile, '--json'],
        ]),
    })
  } finally {
    rmSync(cmdDir, { recursive: true, force: true })
  }
  // The framed rc counts only over a clean transport: remote-exec exiting nonzero (even after the frame) or
  // exiting 0 without a frame is no verdict (childVerdict -> no_verdict / timeout / crash), never a recorded pass.
  const output = `${exec.stderr}\n${exec.stdout}`
  const transport = childVerdict(exec.exit, `remote-exec @${host}`, code =>
    code === 0 ? frameRc(output, nonce) : null,
  )
  if (transport.kind === 'conclusive')
    return { kind: 'ran', node, rc: transport.value, output, nonce }
  const res = lastJsonObject(exec.stdout)
  if (res?.fallbackLocal === true)
    return { kind: 'defer', reason: `remote_unreachable:${String(res.reason ?? 'unknown')}` }
  const why = res?.reason ?? res?.error
  return {
    kind: 'error',
    detail: why == null ? transport.detail : `${transport.detail} (${String(why)})`,
  }
}
