/**
 * One operation that needs an npm package (parsing with TypeScript, formatting with oxfmt, replaying a kernel module),
 * asked for by a script that may run on the merge host, whose checkout has no `node_modules`.
 *
 *  - Not parked (host-parked.mts `hostParked`: a pool node, a developer checkout): `here()` runs in this process. It
 *    `require`s the operation's module, so no static import of the caller reaches a package.
 *  - Parked: the operation's module (`script`, a pool-op-main.mts CLI) runs on ONE pool node in ONE round trip through
 *    post-job-remote-offload.mts `runOnPoolNodeAtRef` at `refs/heads/main`: landed code answers, never the copy of the
 *    branch it formats or judges (also when a room asks from its own worktree). `tree` names the commit it reads as its
 *    working tree, `refs` the other commits it reads; all of them ship as `--extra-ref`.
 *
 * An answer names its question (pool-op-wire.mts `PoolOpReply`): one from another operation, other code, another working
 * tree or another request is refused here, so no caller checks that itself.
 *
 * There is no fallback: no node, an unreachable node, a crash, or an answer that does not decode is `no_verdict`, an
 * infrastructure fault. Callers never read it as clean and never blame a branch for it.
 */
import { spawnSync } from 'node:child_process'
import { hostParked } from './host-parked.mts'
import { newPoolJobId } from './pool-critical-waiter.mts'
import { offloadWithCapacityWait } from './post-job-capacity-wait.mts'
import {
  packJson,
  POOL_OP_ANSWER,
  type PoolOpReply,
  type PoolOpRequest,
  questionId,
  unpackJson,
} from './pool-op-wire.mts'
import { poolServesRepo, type WaitClock, wallClock } from './post-job-placement.mts'
import {
  runOnPoolNodeAtRef,
  type SchedulerSpawn,
  spawnPoolScheduler,
} from './post-job-remote-offload.mts'
import { snapshotWorktree } from './worktree-snapshot.mts'

type Env = Record<string, string | undefined>

/** Wall clock of one operation on a node, and the budget of its capacity wait, unless the operation names its own. */
const POOL_OP_TIMEOUT_MS = 120_000
/** Typecheck-sized, placed in the `merge-gate` workload class (as the kernel checks, kernel-check-offload.mts). */
const POOL_OP_JOB_KIND = 'merge-train-check'
/** The code a pool node answers with. */
const LANDED = 'refs/heads/main'

export type PoolOpAnswer<O> =
  | { readonly kind: 'answered'; readonly value: O }
  /** `capacity`: every node was busy for the whole wait. `fault`: anything else that left no answer. */
  | {
      readonly kind: 'no_verdict'
      readonly cause: 'capacity' | 'fault'
      readonly reason: string
    }

export interface PoolOpPorts {
  readonly env: Env
  readonly scheduler: SchedulerSpawn
  readonly clock: WaitClock
  readonly say: (line: string) => void
}
/** The production transport under `env`. */
export const poolOpPorts = (env: Env = process.env): PoolOpPorts => ({
  env,
  scheduler: spawnPoolScheduler,
  clock: wallClock,
  say: line => void process.stderr.write(`${line}\n`),
})

export interface PoolOp<O> {
  /** Lock-free telemetry label (`[A-Za-z0-9._-]`). */
  readonly label: string
  /** The operation's module, repo-relative. */
  readonly script: string
  readonly input: unknown
  /** The repository (or a worktree of it) that holds `tree` and `refs`. */
  readonly repo: string
  /**
   * The operation's working tree: `worktree` = `repo` as it is on disk (uncommitted edits included), a commit, or
   * `none` when it reads git objects only.
   */
  readonly tree: 'worktree' | 'none' | { readonly commit: string }
  /** Commits the operation reads besides `tree`. */
  readonly refs: readonly string[]
  /** `false`: a busy pool is answered at once (the answer is only advisory, or the caller waits itself). */
  readonly waitForCapacity: boolean
  /** Its own wall clock, for an operation that is a whole check (default `POOL_OP_TIMEOUT_MS`). */
  readonly timeoutMs?: number
  /** The same operation in this process. */
  readonly here: () => O
  /** A pool answer checked against the operation's contract; null = off contract. */
  readonly decode: (value: unknown) => O | null
}

const noVerdict = (cause: 'capacity' | 'fault', reason: string) =>
  ({ kind: 'no_verdict', cause, reason }) as const

/** A bare package specifier this checkout cannot resolve: the host has no `node_modules`. */
const missingPackage = (err: unknown): boolean =>
  ['ERR_MODULE_NOT_FOUND', 'MODULE_NOT_FOUND'].includes(
    String((err as NodeJS.ErrnoException | null)?.code),
  ) && /Cannot find (?:package|module) '[^./]/.test(String((err as Error).message))

export function runPoolOp<O>(op: PoolOp<O>, ports: PoolOpPorts = poolOpPorts()): PoolOpAnswer<O> {
  const where = hostParked(ports.env)
  if (where.kind === 'unreadable')
    return noVerdict('fault', `compute-pool registry unreadable (${where.why})`)
  if (where.kind === 'parked') return onPoolNode(op, ports)
  try {
    return { kind: 'answered', value: op.here() }
  } catch (err) {
    if (!missingPackage(err)) throw err
    return noVerdict('fault', `this host has no installed packages: ${(err as Error).message}`)
  }
}

function git(cwd: string, args: readonly string[], env: Env): string {
  const r = spawnSync('git', ['-C', cwd, ...args], { env, encoding: 'utf8' })
  if (r.status !== 0)
    throw new Error(`git ${args[0]}: ${(r.stderr || r.error?.message || 'no output').trim()}`)
  return r.stdout.trim()
}
const commitOf = (repo: string, ref: string, env: Env): string =>
  git(repo, ['rev-parse', '--verify', '--end-of-options', `${ref}^{commit}`], env)

/** The commit whose checkout equals `op.tree` (a dirty worktree is snapshotted), or null. */
function treeCommit(op: PoolOp<unknown>, env: Env): string | null {
  if (op.tree === 'none') return null
  if (op.tree !== 'worktree') return commitOf(op.repo, op.tree.commit, env)
  const dirty = git(op.repo, ['status', '--porcelain', '--untracked-files=normal'], env)
  return dirty ? snapshotWorktree(op.repo, env) : commitOf(op.repo, 'HEAD', env)
}

function onPoolNode<O>(op: PoolOp<O>, ports: PoolOpPorts): PoolOpAnswer<O> {
  const { env, say, clock } = ports
  const timeoutMs = op.timeoutMs ?? POOL_OP_TIMEOUT_MS
  try {
    if (ports.scheduler === spawnPoolScheduler && !poolServesRepo(op.repo, env))
      return noVerdict('fault', `the pool does not serve ${op.repo}`)
    const baseRef = commitOf(op.repo, LANDED, env)
    const tree = treeCommit(op, env)
    const refs = [...new Set([...(tree ? [tree] : []), ...op.refs])]
      .map(r => commitOf(op.repo, r, env))
      .filter(sha => sha !== baseRef)
    const packed = packJson({ tree, input: op.input } satisfies PoolOpRequest)
    const asked: Asked = { script: op.script, code: baseRef, tree, question: questionId(packed) }
    const run = {
      label: op.label,
      cwd: op.repo,
      baseRef,
      argv: [process.execPath, op.script, packed],
      writes: [],
      jobKind: POOL_OP_JOB_KIND,
      requiredCap: null,
      timeoutMs,
      env,
      extraRefs: refs,
      jobId: newPoolJobId(),
      scheduler: ports.scheduler,
      // The routing line names the operation, not its packed input.
      say: (line: string) => say(line.replace(/ cmd=".*" reason=/, ` cmd="${op.script}" reason=`)),
    }
    const jobKind = POOL_OP_JOB_KIND
    const wait = { label: op.label, jobKind, cwd: op.repo, env, timeoutMs, clock, say }
    const out = op.waitForCapacity
      ? offloadWithCapacityWait(wait, held => runOnPoolNodeAtRef({ ...run, wait: held }))
      : runOnPoolNodeAtRef({ ...run, wait: null })
    if (out.where === 'unplaced')
      return noVerdict(out.cause === 'capacity' ? 'capacity' : 'fault', out.reason)
    if (out.where === 'local') return noVerdict('fault', 'the pool command ran on this host')
    return answerOf(op, asked, out.node, out.result)
  } catch (err) {
    return noVerdict('fault', `${op.label}: ${(err as Error).message}`)
  }
}

type Asked = Omit<PoolOpReply, 'value'>

/** The decoded answer line of a finished run. `remote-exec --json` routes the command's stdout to its stderr. */
function answerOf<O>(
  op: PoolOp<O>,
  asked: Asked,
  node: string,
  r: { readonly status: number | null; readonly stdout: string; readonly stderr: string },
): PoolOpAnswer<O> {
  const lines = `${r.stderr}\n${r.stdout}`.split('\n')
  if (r.status !== 0) {
    const tail = lines.filter(l => l.trim() && !l.startsWith('{')).slice(-3)
    return noVerdict(
      'fault',
      `${op.label} on ${node} exit=${r.status ?? 'none'}: ${tail.join(' | ')}`,
    )
  }
  const line = lines.findLast(l => l.startsWith(POOL_OP_ANSWER))
  if (line === undefined) return noVerdict('fault', `${op.label} on ${node} printed no answer`)
  const reply = (unpackJson(line.slice(POOL_OP_ANSWER.length).trim()) ?? {}) as Partial<PoolOpReply>
  const foreign = (Object.keys(asked) as (keyof Asked)[]).filter(k => reply[k] !== asked[k])
  if (foreign.length > 0)
    return noVerdict('fault', `${op.label} on ${node} answered another ${foreign.join(', ')}`)
  const value = op.decode(reply.value)
  return value === null
    ? noVerdict('fault', `${op.label} on ${node} answered off contract`)
    : { kind: 'answered', value }
}
