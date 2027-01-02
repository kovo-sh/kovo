#!/usr/bin/env node
/**
 * Queued-ticket recheck after a landing (operator decision TRAIN-RELIABILITY: d).
 *
 * Branches queued in parallel collide once a sibling lands (a re-sliced branch conflicts or stops typechecking), and the full gate only finds that much later. After every landing the standing consumer
 * (merge-train-standing-consumer.mts `createPostLandingRecheck`) runs this CLI in the background, off the gate's
 * critical path. For each `queued` ticket (in-flight / landed / failed tickets are never touched), against the
 * current <base> tip:
 *   1. Light git plumbing, always on this host: `git merge-tree --write-tree`. A conflict outside the generated-JSON
 *      registry (merge-train-manifest-conflict.mts, which the train auto-resolves) settles the ticket
 *      `failed` / CONFLICT_DEFERRED with the conflicted paths as reason. A mergeable ticket's tree becomes an
 *      unreferenced commit (`git commit-tree`, parent = the <base> tip).
 *   2. Static checks, ONE batch for every mergeable ticket (`batchScript`): each merged tree is materialized with
 *      `read-tree` in one worktree at the <base> tip, then `scripts/check-oxfmt-changed.mjs --files` (the files the
 *      branch touches) runs. A failing check settles `failed` / STATIC_COLLISION with its output as reason. Every
 *      check reports one base64 frame line, read back by `checkRun`.
 *   3. ONE typecheck of <base> + every mergeable queued ticket merged together, in the same batch
 *      (merge-train-claim-typecheck.mts): a red group settles the owners of its error files `failed` /
 *      STATIC_COLLISION (error files + the <base> / sibling shas they conflict with); an unmapped or shared error
 *      file, unparsable tsc output or a red <base> typecheck settles nobody (the gate decides). A missing-module
 *      error is owned by the ONE member deleting / renaming away the module it names.
 *   4. One `GROUP_PRECHECK` line + ledger row per run (merge-train-group-precheck.mts). The static registry is left
 *      to the batch gate, which runs it on the merged tree anyway.
 * Batch placement (`batchPlacement`): the pool registry decides (post-job-remote-offload `isLocalNodeDisabled`).
 * With `local` enabled (or the pool off) the batch runs in a detached worktree under the kovo tmp dir
 * (`~/.cache/kovo/tmp`, never `/tmp`). With `local` disabled it runs on ONE pool node: `pool-scheduler.mjs pick
 * --exclude-node local`, then `remote-exec` at the <base> tip with every merged commit as an `--extra-ref` (an async
 * child: the pick's lease is held by pool-lease-hold `holdLeaseForWork`'s heartbeat for the whole unbounded batch),
 * then the lease is released. No node placed / the node unreachable / an unreadable registry: every pending ticket is
 * UNPLACED (it stays queued for the real gate; the CLI exits 0, the train never waits on it). Never a local run.
 * Settlement is a queued-only CAS (`markFailed(..., { queuedOnly: true })`): a ticket the consumer claimed meanwhile,
 * or a branch re-enqueued at a newer head, is left alone. The branch itself is never dropped or rewritten; the
 * failed ticket goes to the orphan repair sweep or its owner. A tooling / git / transport error or a missing result
 * frame only logs (the ticket stays queued for the real gate) and makes the CLI exit 1.
 * Last, every queued `unverified` ticket re-runs its pre-enqueue check (merge-train-unverified-recheck.mts): pending
 * meanwhile (never leads a claim), then `verified`, `unverified` again (no verdict), or refused on a FAIL.
 * `--only unverified` runs that last step alone (the standing consumer, as soon as the queue gains an unverified head).
 *
 * CLI: node scripts/lib/merge-train-queued-recheck.mts --repo <checkout> --base <ref> [--queue <file>] [--only unverified]
 *   stdout: one `QUEUED_RECHECK <verdict> branch=<b> sha=<sha12> ...` line per ticket + a summary line.
 */
import { spawn, spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { ensureKovoTmpEnv, resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import { linkWorktreeDeps } from './link-worktree-deps.mts'
import { trainGitEnv } from './merge-batch-landing.mts'
import {
  assertNever,
  childVerdict,
  closeExit,
  shellExit,
  type ChildExit,
} from './merge-infra-verdict.mts'
import { gitVerdict, trainGit } from './merge-infra-git.mts'
import { MergeInfraFault } from './merge-train-thrown-fail.mts'
import { sharedMainHealth } from './main-health-verdict.mts'
import { MERGE_STATUS } from './merge-status.mts'
import {
  foldTypecheckGroup,
  formatGroupTypecheck,
  groupTypecheckScript,
  groupTypecheckVerdict,
  type RecheckTicket,
  type RestOutcome,
  type RestRegate,
  type RestTypecheckRun,
  type SettledTypecheck,
  type TypecheckGroup,
  restTypecheckVerdict,
} from './merge-train-claim-typecheck.mts'
import {
  formatGroupPrecheck,
  groupPrecheckRow,
  recordGroupPrecheck,
} from './merge-train-group-precheck.mts'
import { QUEUED_RECHECK_TAG, recheckConflictMessage } from './merge-conflict-message.mts'
import { retryPreEnqueueFlake } from './kovo-dispatch-auto-merge.mts'
import { isGeneratedJsonOnlyConflict } from './merge-train-manifest-conflict.mts'
import { markFailed } from './merge-train-settlement.mts'
import { queuePath, readQueue } from './merge-train-queue-store.mts'
import { recheckUnverifiedTickets } from './merge-train-unverified-recheck.mts'
import { newPoolJobId } from './pool-critical-waiter.mts'
import { holdLeaseForWork, type PoolLeaseHold } from './pool-lease-hold.mts'
import { underTestRunner } from './pool-leases.mjs'
import { shellQuote } from './pool-remote-run.mts'
import {
  isLocalNodeDisabled,
  type RunResult,
  type SchedulerSpawn,
  spawnPoolScheduler,
} from './post-job-remote-offload.mts'
import { withPlacementLane } from './pool-scheduler-priority.mts'
import { runPlacedPreEnqueueCheck } from './pre-enqueue-check.mts'

type Env = Record<string, string | undefined>
type Ticket = { readonly branch: string; readonly sha: string }
type Verdict =
  | { readonly kind: 'clean'; readonly detail: string }
  | { readonly kind: 'skipped'; readonly detail: string }
  | { readonly kind: 'unplaced'; readonly detail: string }
  | { readonly kind: 'error'; readonly detail: string }
  | {
      readonly kind: 'failed'
      readonly status: typeof MERGE_STATUS.CONFLICT_DEFERRED | typeof MERGE_STATUS.STATIC_COLLISION
      readonly detail: string
    }
/**
 * A mergeable ticket awaiting the static-check batch: its merged commit, the touched files present in it, and the
 * generated-JSON paths left conflicted in it (never typechecked).
 */
type Pending = {
  readonly ticket: Ticket
  readonly id: string
  readonly rev: string
  readonly files: readonly string[]
  readonly deleted: readonly string[]
  readonly conflicted: readonly string[]
}
type CheckRun =
  | { readonly kind: 'pass' }
  | { readonly kind: 'fail'; readonly output: string }
  | { readonly kind: 'error'; readonly output: string }
/** One check's recorded result: its shell exit status and combined output. */
type Frame = { readonly rc: number; readonly output: string }
type Frames = ReadonlyMap<string, Frame | 'duplicate'>
type BatchRun =
  | {
      readonly kind: 'ran'
      readonly where: string
      readonly frames: Frames
      readonly detail: string
    }
  | { readonly kind: 'unplaced'; readonly reason: string }
/** A typecheck step of a batch: the tree it reads (shipped as an `--extra-ref`) and its script lines. */
type TypecheckStep = { readonly rev: string; readonly script: readonly string[] }
type Placement =
  | { readonly kind: 'local'; readonly route: 'local_enabled' | 'test_context' }
  | { readonly kind: 'remote' }
  | { readonly kind: 'unplaced'; readonly reason: string }

const FRAME = 'KOVO_QUEUED_RECHECK_FRAME'
const FRAME_RE = /^KOVO_QUEUED_RECHECK_FRAME (\S+) (\d+) ?([A-Za-z0-9+/=]*)$/
const OXFMT_SCRIPT = 'scripts/check-oxfmt-changed.mjs'
/**
 * pool-profiles job kind of the batch: `merge-train-check` (typecheck-sized, the train's own landing checks) is placed
 * in the `merge-gate` workload class (pool-admission-order `workloadClassOf`), like the batch gate it pre-checks.
 */
const RECHECK_JOB_KIND = 'merge-train-check'
/** spawnSync `timeout: 0` = no wall clock: the scheduler bounds its own ssh connects; a batch runs as long as a local one. */
const NO_WALL_CLOCK = 0
const MERGED_COMMIT_ENV = Object.freeze({
  GIT_AUTHOR_NAME: 'kovo-queued-recheck',
  GIT_AUTHOR_EMAIL: 'queued-recheck@kovo.invalid',
  GIT_COMMITTER_NAME: 'kovo-queued-recheck',
  GIT_COMMITTER_EMAIL: 'queued-recheck@kovo.invalid',
})

/** spawnSync result -> ChildExit (a spawn error or signal kill is never read as an exit code). */
function syncExit(r: { status: number | null; signal: string | null; error?: Error }): ChildExit {
  return r.error
    ? { kind: 'spawn_error', message: r.error.message }
    : closeExit(r.status, r.signal, '')
}

/** One git run through the train runner (merge-infra-git.mts); `status` is null when it has no exit of its own. */
function git(cwd: string, args: readonly string[], env: Env) {
  const run = trainGit(cwd, args, env)
  if (run.kind === 'fault') return { run, status: null, out: '', err: run.detail }
  return { run, status: run.code, out: run.stdout.trim(), err: run.stderr.trim() }
}

function mustGit(cwd: string, args: readonly string[], env: Env): string {
  const r = git(cwd, args, env)
  if (r.status !== 0) throw new Error(`git ${args.join(' ')} failed (rc=${r.status}): ${r.err}`)
  return r.out
}

const lines = (s: string) => s.split('\n').filter(Boolean)

/**
 * Step 1 (light git plumbing only): a terminal verdict, or the merged commit + touched files for the static batch
 * (`skip`: conflicted generated-JSON registry paths, never checked).
 */
function planTicket(
  repo: string,
  mainSha: string,
  env: Env,
  t: Ticket,
  id: string,
): Verdict | Pending {
  // rev-parse --verify --quiet: 0 a commit, 1 none; any other end (or a kill) is a tooling error, never "absent".
  const known = gitVerdict(
    git(repo, ['rev-parse', '--verify', '--quiet', `${t.sha}^{commit}`], env).run,
    'git rev-parse',
    [0, 1],
  )
  if (known.kind !== 'verdict') return { kind: 'error', detail: known.detail }
  if (known.code === 1) return { kind: 'skipped', detail: 'ticket sha not in this repo' }
  const ancestor = gitVerdict(
    git(repo, ['merge-base', '--is-ancestor', t.sha, mainSha], env).run,
    'git merge-base --is-ancestor',
    [0, 1],
  )
  if (ancestor.kind !== 'verdict') return { kind: 'error', detail: ancestor.detail }
  if (ancestor.code === 0) return { kind: 'skipped', detail: 'already contained in base' }
  const args = ['merge-tree', '--write-tree', '--name-only', '--no-messages', mainSha, t.sha]
  const m = git(repo, args, env)
  // merge-tree: 0 clean, 1 conflicts; a kill / spawn failure / other exit is inconclusive -> tooling error.
  const merged = gitVerdict(m.run, 'git merge-tree', [0, 1])
  if (merged.kind !== 'verdict') return { kind: 'error', detail: merged.detail }
  const hasConflicts = merged.code === 1
  const [tree, ...conflicted] = lines(m.out)
  if (!tree) return { kind: 'error', detail: 'git merge-tree printed no tree' }
  if (hasConflicts && !isGeneratedJsonOnlyConflict(conflicted)) {
    const detail = recheckConflictMessage(mainSha.slice(0, 12), conflicted)
    return { kind: 'failed', status: MERGE_STATUS.CONFLICT_DEFERRED, detail }
  }
  const skip = hasConflicts ? conflicted : []
  const diff = ['diff', '--name-only', '--no-renames', `${mainSha}...${t.sha}`]
  const touched = lines(mustGit(repo, diff, env)).filter(f => !skip.includes(f))
  // ls-tree prefix-matches its paths: keep only the touched files themselves (present in the merged tree).
  const want = new Set(touched)
  const files =
    touched.length === 0
      ? []
      : lines(mustGit(repo, ['ls-tree', '-r', '--name-only', tree, '--', ...touched], env)).filter(
          f => want.has(f),
        )
  const removed = [
    'diff',
    '--name-only',
    '--no-renames',
    '--diff-filter=D',
    `${mainSha}...${t.sha}`,
  ]
  const deleted = lines(mustGit(repo, removed, env)).filter(f => !skip.includes(f))
  const msg = `queued recheck: ${t.branch} merged onto ${mainSha.slice(0, 12)}`
  const rev = mustGit(repo, ['commit-tree', tree, '-p', mainSha, '-m', msg], {
    ...env,
    ...MERGED_COMMIT_ENV,
  })
  return { ticket: t, id, rev, files, deleted, conflicted: skip }
}

/**
 * Step 2 as ONE shell script, the same bytes on this host and on a pool node (cwd = a worktree at <base>): per pending
 * ticket `read-tree` its merged commit, then check-oxfmt-changed over its touched files. Each check prints
 * `KOVO_QUEUED_RECHECK_FRAME <id>:<check> <rc> <base64 output>`; the script always exits 0. Pure. The script and
 * its per-ticket file lists never ride an exec argv string (MAX_ARG_STRLEN / E2BIG): it runs from a file
 * (`runBatchHere`, remote-exec `--cmd-file` -> ssh stdin), each list is piped into `check-oxfmt-changed --files-from -`.
 */
function batchScript(
  node: string,
  mainSha: string,
  jobs: readonly Pending[],
  typecheck: TypecheckStep | null,
): string {
  const out = [
    'set +e',
    `M=${shellQuote(mainSha)}; N=${shellQuote(node)}`,
    `f() { printf '%s %s %s %s\\n' ${shellQuote(FRAME)} "$1" "$2" "$(printf '%s' "$3" | base64 | tr -d '\\n')"; }`,
    'r() { k=$1; shift; o=$("$@" 2>&1); rc=$?; f "$k" "$rc" "$o"; return "$rc"; }',
  ]
  for (const j of jobs) {
    // The file list rides a pipe from the `printf` builtin (`--files-from -`): never one exec argv string (E2BIG).
    const list = `printf '%s\\n' ${j.files.map(shellQuote).join(' ')}`
    const fmt = j.files.length
      ? `${list} | r ${j.id}:fmt "$N" ${OXFMT_SCRIPT} --base "$M" --files-from -`
      : ':'
    out.push(`if r ${j.id}:load git read-tree -u --reset ${shellQuote(j.rev)}; then ${fmt}; fi`)
  }
  if (typecheck) out.push(...typecheck.script)
  out.push('exit 0')
  return out.join('\n')
}

/** Every result frame in `text`; a key reported twice is `duplicate` (ambiguous: never a verdict). Pure. */
function parseFrames(text: string): Frames {
  const frames = new Map<string, Frame | 'duplicate'>()
  for (const line of text.split('\n')) {
    const m = FRAME_RE.exec(line.trim())
    if (!m) continue
    const output = Buffer.from(m[3]!, 'base64').toString('utf8').trim()
    frames.set(m[1]!, frames.has(m[1]!) ? 'duplicate' : { rc: Number(m[2]), output })
  }
  return frames
}

/**
 * One recorded check: exit 0 pass, `failCodes` = the check's verdict; a missing / duplicate frame, a kill, a timeout
 * or any other exit is inconclusive (merge-infra-verdict.mts) and becomes a tooling error, never a STATIC_COLLISION.
 */
function checkRun(
  run: BatchRun & { kind: 'ran' },
  key: string,
  failCodes: readonly number[],
): CheckRun {
  const f = run.frames.get(key)
  if (f === undefined || f === 'duplicate')
    return { kind: 'error', output: `${key}: ${f ?? 'no'} result frame (${run.detail})` }
  const v = childVerdict(shellExit(f.rc), key, (code): CheckRun | null =>
    code === 0
      ? { kind: 'pass' }
      : failCodes.includes(code)
        ? { kind: 'fail', output: f.output }
        : null,
  )
  return v.kind === 'conclusive' ? v.value : { kind: 'error', output: `${v.detail}: ${f.output}` }
}

/** Step 3: one pending ticket's verdict from the batch's frames. */
function staticVerdict(run: BatchRun, j: Pending): Verdict {
  if (run.kind === 'unplaced') return { kind: 'unplaced', detail: run.reason }
  const load = checkRun(run, `${j.id}:load`, [])
  if (load.kind !== 'pass') return { kind: 'error', detail: load.output }
  if (j.files.length === 0) return { kind: 'clean', detail: 'no touched files to format-check' }
  const fmt = checkRun(run, `${j.id}:fmt`, [1])
  if (fmt.kind === 'error') return { kind: 'error', detail: fmt.output }
  if (fmt.kind === 'fail')
    return { kind: 'failed', status: MERGE_STATUS.STATIC_COLLISION, detail: fmt.output }
  return {
    kind: 'clean',
    detail: `check-oxfmt-changed ok (${j.files.length} file(s))`,
  }
}

/**
 * Where the batch runs: the pool registry decides (`local` disabled -> a pool node). Under `node --test` without an
 * explicit `KOVO_COMPUTE_POOL` the operator's registry is never read (local). An unreadable registry is unplaced.
 */
function batchPlacement(env: Env): Placement {
  if (underTestRunner(env, []) && !env.KOVO_COMPUTE_POOL?.trim())
    return { kind: 'local', route: 'test_context' }
  try {
    return isLocalNodeDisabled(undefined, env)
      ? { kind: 'remote' }
      : { kind: 'local', route: 'local_enabled' }
  } catch (err) {
    return { kind: 'unplaced', reason: `pool registry unreadable: ${(err as Error).message}` }
  }
}

/** The batch in ONE detached worktree at the <base> tip under the kovo tmp dir; removed afterwards. */
function runBatchHere(
  repo: string,
  mainSha: string,
  env: Env,
  jobs: readonly Pending[],
  typecheck: TypecheckStep | null,
): BatchRun {
  const dir = mkdtempSync(join(resolveKovoTmpDir(env), 'kovo-queued-recheck-'))
  const wt = join(dir, 'wt')
  const script = join(dir, 'batch.sh')
  try {
    mustGit(repo, ['worktree', 'add', '--quiet', '--detach', wt, mainSha], env)
    linkWorktreeDeps(repo, wt)
    writeFileSync(script, batchScript(process.execPath, mainSha, jobs, typecheck), { mode: 0o600 })
    const r = spawnSync('bash', [script], {
      cwd: wt,
      encoding: 'utf8',
      env: ensureKovoTmpEnv({ ...env, ...trainGitEnv(env) }),
      maxBuffer: 256 << 20,
    })
    const exit = syncExit(r)
    const detail = `local batch ${exit.kind === 'exited' ? `exit=${exit.code}` : exit.kind}`
    return { kind: 'ran', where: 'local', frames: parseFrames(r.stdout || ''), detail }
  } finally {
    const rm = git(repo, ['worktree', 'remove', '--force', wt], env)
    if (rm.status !== 0) process.stderr.write(`queued-recheck: worktree remove ${wt}: ${rm.err}\n`)
    rmSync(dir, { recursive: true, force: true })
  }
}

/** The scheduler's last stdout line as a JSON object; anything else is no answer (fail closed). */
function schedulerAnswer(stdout: string): Record<string, unknown> {
  const last = stdout.trim().split('\n').pop() ?? ''
  try {
    const v: unknown = JSON.parse(last)
    return v !== null && typeof v === 'object' && !Array.isArray(v)
      ? (v as Record<string, unknown>)
      : {}
  } catch {
    return {} // an unparsed answer places nothing and settles nothing
  }
}

/** The pool wire of a remote batch: bounded scheduler answers (pick / release) and the async, unbounded `remote-exec`. */
export interface RecheckPool {
  readonly scheduler: SchedulerSpawn
  /** `pool-scheduler.mjs <args>` as an async child: the lease heartbeat keeps firing while the batch runs. */
  readonly remoteExec: (args: readonly string[], o: { cwd: string; env: Env }) => Promise<RunResult>
  /** Ledger clock (ms) the held lease renews at. */
  readonly now: () => number
}

const POOL_SCHEDULER = fileURLToPath(new URL('../pool-scheduler.mjs', import.meta.url))

/** The real async `pool-scheduler.mjs` child (no wall clock: the scheduler bounds its own ssh connects). */
function spawnSchedulerAsync(
  args: readonly string[],
  o: { cwd: string; env: Env },
): Promise<RunResult> {
  return new Promise(done => {
    const child = spawn(process.execPath, [POOL_SCHEDULER, ...args], {
      cwd: o.cwd,
      env: ensureKovoTmpEnv(o.env),
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    let stdout = ''
    let stderr = ''
    child.stdout.setEncoding('utf8').on('data', (d: string) => (stdout += d))
    child.stderr.setEncoding('utf8').on('data', (d: string) => (stderr += d))
    child.on('error', err => (stderr += `\npool-scheduler spawn error: ${err.message}`))
    child.on('close', status => done({ status, stdout, stderr }))
  })
}

const realPool: RecheckPool = {
  scheduler: spawnPoolScheduler,
  remoteExec: spawnSchedulerAsync,
  now: Date.now,
}

/**
 * The batch on ONE pool node (never `local`): pick, remote-exec at <base> with every merged commit shipped, release.
 * The pick's lease is held (pool-lease-hold async heartbeat) for exactly the life of the remote-exec.
 */
export async function runBatchRemote(o: {
  readonly repo: string
  readonly mainSha: string
  readonly env: Env
  readonly jobs: readonly Pending[]
  /** The typecheck step (a `foldTypecheckGroup` tree); its commit rides as one more `--extra-ref`. */
  readonly typecheck: TypecheckStep | null
  readonly pool: RecheckPool
}): Promise<BatchRun> {
  const call = (args: readonly string[]) =>
    o.pool.scheduler(args, { cwd: o.repo, env: o.env, timeoutMs: NO_WALL_CLOCK })
  const pickArgs = ['pick', '--job', RECHECK_JOB_KIND, '--exclude-node', 'local']
  pickArgs.push('--job-id', newPoolJobId())
  const pick = call([...pickArgs, '--lease-pid', String(process.pid), '--json'])
  const p = schedulerAnswer(pick.stdout)
  if (p.action !== 'place' || typeof p.node !== 'string' || p.node === 'local')
    return {
      kind: 'unplaced',
      reason: `pick: ${String(p.reason ?? `no placement (exit=${pick.status})`)}`,
    }
  const node = p.node
  const host = typeof p.host === 'string' ? p.host : node
  const hold: PoolLeaseHold = {
    leaseId: typeof p.leaseId === 'string' ? p.leaseId : null,
    jobKind: RECHECK_JOB_KIND,
    env: o.env,
    now: o.pool.now,
    tag: 'QUEUED_RECHECK',
    say: line => void process.stderr.write(`queued-recheck: ${line}\n`),
    release: id => call(['release', '--lease-id', id, '--json']).status === 0,
  }
  const args = ['remote-exec', '--host', host, '--node-name', node, '--repo', o.repo]
  const revs = [...o.jobs.map(j => j.rev), ...(o.typecheck ? [o.typecheck.rev] : [])]
  args.push('--base-ref', o.mainSha, ...[...new Set(revs)].flatMap(rev => ['--extra-ref', rev]))
  args.push('--job-name', 'queued-recheck', '--job-kind', RECHECK_JOB_KIND, '--json')
  // The batch script is a 0600 file (`--cmd-file`; remote-exec ships it on ssh stdin), never an argv string.
  const dir = mkdtempSync(join(resolveKovoTmpDir(o.env), 'kovo-queued-recheck-cmd-'))
  const cmdFile = join(dir, 'batch.sh')
  let r: RunResult
  try {
    writeFileSync(cmdFile, batchScript('node', o.mainSha, o.jobs, o.typecheck), { mode: 0o600 })
    args.push('--cmd-file', cmdFile)
    r = await holdLeaseForWork(hold, {
      kind: 'async',
      run: () => o.pool.remoteExec(args, { cwd: o.repo, env: o.env }),
    })
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
  const res = schedulerAnswer(r.stdout)
  if (res.fallbackLocal === true)
    return {
      kind: 'unplaced',
      reason: `remote ${host} unreachable: ${String(res.reason ?? 'unknown')}`,
    }
  // `remote-exec --json` routes the remote command's stdout to stderr: frames are read from both.
  const frames = parseFrames(`${r.stderr}\n${r.stdout}`)
  const detail =
    `remote-exec @${node} exit=${r.status ?? 'signal'} ${String(res.reason ?? '')}`.trim()
  return { kind: 'ran', where: node, frames, detail }
}

async function runBatch(
  repo: string,
  mainSha: string,
  env: Env,
  jobs: readonly Pending[],
  typecheck: TypecheckStep | null,
): Promise<BatchRun> {
  const placement = batchPlacement(env)
  switch (placement.kind) {
    case 'local':
      return runBatchHere(repo, mainSha, env, jobs, typecheck)
    case 'remote':
      return runBatchRemote({ repo, mainSha, env, jobs, typecheck, pool: realPool })
    case 'unplaced':
      return placement
    default: {
      const never: never = placement
      throw new Error(`unknown placement ${JSON.stringify(never)}`)
    }
  }
}

function settle(t: Ticket, v: Verdict, mainSha: string, file: string): string {
  if (v.kind !== 'failed') return ''
  const reason = `queued recheck after landing ${mainSha.slice(0, 12)}: ${v.detail}`
  const ok = markFailed(t.branch, t.sha, {
    file,
    status: v.status,
    reason,
    mainSha,
    queuedOnly: true,
  })
  return ok ? ` settled=${v.status}` : ' settled=skipped (claimed or re-enqueued meanwhile)'
}

const errorOf = (err: unknown): Verdict => ({
  kind: 'error',
  detail: err instanceof Error ? err.message : String(err),
})

/** Step 3 on a statically clean ticket: an owner of the group's typecheck errors settles STATIC_COLLISION. */
function typecheckVerdict(v: Verdict, id: string, tc: SettledTypecheck): Verdict {
  if (v.kind !== 'clean') return v
  switch (tc.kind) {
    case 'eject': {
      const detail = tc.ejected.get(id)
      return detail === undefined
        ? v
        : { kind: 'failed', status: MERGE_STATUS.STATIC_COLLISION, detail }
    }
    case 'error':
      return { kind: 'error', detail: `${v.detail}; group typecheck: ${tc.detail}` }
    case 'none':
    case 'pass':
    case 'kept':
      return v
    default:
      return assertNever(tc)
  }
}

/** A batch run; a thrown placement / transport error is a `ran` batch with no frames (every read is inconclusive). */
async function guardedBatch(
  repo: string,
  mainSha: string,
  env: Env,
  jobs: readonly Pending[],
  typecheck: TypecheckStep | null,
): Promise<BatchRun> {
  try {
    return await runBatch(repo, mainSha, env, jobs, typecheck)
  } catch (err) {
    return { kind: 'ran', where: 'none', frames: new Map(), detail: errorOf(err).detail }
  }
}

/**
 * The second, short batch of a `regate`: fold the rest of the group (without its candidate owners) onto <base> and
 * typecheck it alone; candidates are ejected only on a green rest. Logs one `QUEUED_RECHECK_TYPECHECK_REST` line.
 */
async function regateRest(
  repo: string,
  mainSha: string,
  env: Env,
  plumbing: Parameters<typeof foldTypecheckGroup>[0],
  regate: RestRegate,
): Promise<SettledTypecheck> {
  const restRun = async (): Promise<RestTypecheckRun> => {
    let rest: TypecheckGroup | null
    try {
      rest = foldTypecheckGroup(plumbing, mainSha, regate.rest)
    } catch (err) {
      return { kind: 'unchecked', reason: `fold: ${errorOf(err).detail}` }
    }
    if (!rest) return { kind: 'unchecked', reason: 'no typecheckable rest' }
    if (rest.left.length)
      return {
        kind: 'unchecked',
        reason: `fold left out ${rest.left.map(l => `${l.id} (${l.reason})`).join(',')}`,
      }
    const step = { rev: rest.rev, script: groupTypecheckScript(rest.rev, 'rest') }
    const b = await guardedBatch(repo, mainSha, env, [], step)
    if (b.kind === 'unplaced') return { kind: 'unchecked', reason: `unplaced: ${b.reason}` }
    return { kind: 'ran', read: k => b.frames.get(k) }
  }
  const { outcome, tc } = restTypecheckVerdict(regate, await restRun())
  process.stdout.write(`${restLine(outcome, regate, tc)}\n`)
  return tc
}

/** `QUEUED_RECHECK_TYPECHECK_REST <outcome> owners=<branches> rest=<branches> <verdict detail>`. */
function restLine(outcome: RestOutcome, regate: RestRegate, tc: SettledTypecheck): string {
  const names = (ts: readonly RecheckTicket[]) => ts.map(t => t.branch).join(',')
  const why = tc.kind === 'kept' ? ` reason=${JSON.stringify(tc.reason)}` : ` typecheck=${tc.kind}`
  return `QUEUED_RECHECK_TYPECHECK_REST ${outcome.toUpperCase()} owners=${names(regate.owners)} rest=${names(regate.rest)}${why}`
}

const recheckTicket = (j: Pending): RecheckTicket => ({
  id: j.id,
  branch: j.ticket.branch,
  sha: j.ticket.sha,
  rev: j.rev,
  files: j.files,
  deleted: j.deleted,
  conflicted: j.conflicted,
})

/** Every queued `unverified` ticket re-runs its pre-enqueue check against `mainSha` (merge-train-unverified-recheck.mts). */
function recheckUnverified(o: { repo: string; file: string; env: Env }, mainSha: string) {
  const say = (line: string) => process.stdout.write(`${line}\n`)
  const place = (stream: string) => ({ stream, postJobPool: null, say })
  return recheckUnverifiedTickets({
    file: o.file,
    mainSha,
    say,
    mainHealth: () =>
      sharedMainHealth({
        ...{ repoRoot: o.repo, env: o.env as NodeJS.ProcessEnv, warmBuildInfo: undefined, say },
        abort: { children: new Set() },
      }),
    check: h =>
      runPlacedPreEnqueueCheck(
        { repoRoot: o.repo, branch: h.branch, sha: h.sha, skip: false },
        place(h.stream),
        // Its first check already waited a whole placement budget for a host: this one takes the next free node.
        { env: withPlacementLane(o.env, 'critical') },
      ),
    flake: (h, failed) =>
      retryPreEnqueueFlake({ stream: h.stream, branch: h.branch, baseSha: mainSha }, failed, {
        repoRoot: o.repo,
        git: (cwd, args) => {
          const r = git(cwd, args, o.env)
          // A run with no exit of its own is never read as an exit code.
          if (r.run.kind === 'fault')
            throw new MergeInfraFault(r.run.fault, `git ${args[0]}: ${r.err}`)
          return { code: r.run.code, stdout: r.out }
        },
        env: o.env,
        say,
        queueDir: dirname(o.file),
      }),
  })
}

async function recheckQueue(o: {
  repo: string
  base: string
  file: string
  env: Env
}): Promise<number> {
  const mainSha = mustGit(o.repo, ['rev-parse', '--verify', `${o.base}^{commit}`], o.env)
  const entries = readQueue(o.file).entries
  const queued: Ticket[] = entries.filter(e => e.state === 'queued')
  const inFlight = entries.filter(e => e.state === 'in_flight').length
  const planned = queued.map((t, i): Verdict | Pending => {
    try {
      return planTicket(o.repo, mainSha, o.env, t, `t${i}`)
    } catch (err) {
      return errorOf(err)
    }
  })
  const jobs = planned.filter((p): p is Pending => 'rev' in p)
  let batch: BatchRun | null = null
  let group: TypecheckGroup | null = null
  let tc: SettledTypecheck = { kind: 'none', reason: 'no batch ran' }
  const plumbing = (args: readonly string[]) =>
    git(o.repo, args, { ...o.env, ...MERGED_COMMIT_ENV })
  if (jobs.length > 0) {
    try {
      group = foldTypecheckGroup(plumbing, mainSha, jobs.map(recheckTicket))
    } catch (err) {
      tc = { kind: 'error', detail: errorOf(err).detail }
    }
    const step = group && { rev: group.rev, script: groupTypecheckScript(group.rev, 'group') }
    batch = await guardedBatch(o.repo, mainSha, o.env, jobs, step)
    const ran = batch
    if (tc.kind !== 'error' && ran.kind === 'ran') {
      const read = (k: string) => ran.frames.get(k)
      const v = groupTypecheckVerdict(read, group, mainSha)
      tc = v.kind === 'regate' ? await regateRest(o.repo, mainSha, o.env, plumbing, v) : v
    }
  }
  const counts = { clean: 0, failed: 0, skipped: 0, error: 0, unplaced: 0 }
  queued.forEach((t, i) => {
    const p = planned[i]!
    const v = 'rev' in p ? typecheckVerdict(staticVerdict(batch!, p), p.id, tc) : p
    counts[v.kind]++
    const head = `${QUEUED_RECHECK_TAG} ${v.kind.toUpperCase()} branch=${t.branch} sha=${t.sha.slice(0, 12)}`
    const detail = v.detail.replace(/\s*\n\s*/g, ' | ')
    process.stdout.write(`${head}${settle(t, v, mainSha, o.file)} ${detail}\n`)
  })
  const rechecked = await recheckUnverified(o, mainSha) // unverified tickets left queued re-run their check
  if (jobs.length > 0) {
    const row = groupPrecheckRow({
      at: new Date().toISOString(),
      unplacedBatch: batch?.kind === 'unplaced',
      unplaced: counts.unplaced,
      group,
      tc,
      checks: 'tsc',
    })
    process.stdout.write(`${formatGroupPrecheck(row)}\n`)
    recordGroupPrecheck(o.file, row)
  }
  const tally = Object.entries(counts).map(([k, n]) => `${k}=${n}`)
  tally.push(`unverified_rechecked=${rechecked.started}`)
  const ranOn = batch === null ? 'none' : batch.kind === 'ran' ? batch.where : 'unplaced'
  const head = `queued-recheck: base=${mainSha.slice(0, 12)} queued=${queued.length} in_flight_skipped=${inFlight}`
  process.stdout.write(
    `${head} ${tally.join(' ')} ran_on=${ranOn} ${formatGroupTypecheck(tc, group)}\n`,
  )
  return counts.error ? 1 : 0
}

async function main(argv: readonly string[]): Promise<number> {
  const flags = new Map<string, string>()
  for (let i = 0; i < argv.length; i += 2) flags.set(argv[i]!, argv[i + 1] ?? '')
  const need = (k: string) => {
    const v = flags.get(k)
    if (!v)
      throw new Error(
        `usage: merge-train-queued-recheck.mts --repo <checkout> --base <ref> [--queue <file>] [--only unverified] (missing ${k})`,
      )
    return v
  }
  const o = {
    repo: resolve(need('--repo')),
    base: need('--base'),
    file: flags.get('--queue') || queuePath(),
    env: process.env,
  }
  const only = flags.get('--only')
  if (only === undefined) return recheckQueue(o)
  if (only !== 'unverified')
    throw new Error(`--only: expected 'unverified', got ${JSON.stringify(only)}`)
  // The unverified re-check alone (merge-train-standing-consumer.mts `onQueue`): a new unverified head, no landing.
  const mainSha = mustGit(o.repo, ['rev-parse', '--verify', `${o.base}^{commit}`], o.env)
  const n = (await recheckUnverified(o, mainSha)).started
  process.stdout.write(
    `queued-recheck: base=${mainSha.slice(0, 12)} only=unverified unverified_rechecked=${n}\n`,
  )
  return 0
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  try {
    process.exitCode = await main(process.argv.slice(2))
  } catch (err) {
    process.stderr.write(`merge-train-queued-recheck: ${(err as Error).message}\n`)
    process.exitCode = 1
  }
}
