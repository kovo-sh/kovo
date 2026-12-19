/**
 * Pre-enqueue fanout planning placement: the merged tree's test-impact selection (`selectPreEnqueueScope`, whose AST
 * import-graph walk fans out over `worker_threads`) is heavy compute. `fanoutPlanner` runs it in a local scratch
 * checkout only when this host's `local` node is enabled; when the compute-pool registry parks `local`
 * (`disabled: true`) it runs on the already-placed primary pool node instead, as this module's own CLI
 * (`node scripts/lib/pre-enqueue-remote-plan.mts --main <sha> --tip <sha>`, cwd = a checkout of the merged commit)
 * through `pool-scheduler.mjs remote-gate` under the primary's placement lease, in the `advisory` priority lane
 * (`laneExecCmd`: kovo-advisory.slice, like the remote tree check). The CLI prints one
 * `PRE_ENQUEUE_PLAN <json>` line (the selection, or `null` = do not shard). A remote plan that returns no
 * well-formed line is "no fanout": the single-node remote tree check (which selects on its node) still runs.
 */
import { spawnSync as nodeSpawnSync, type SpawnSyncReturns } from 'node:child_process'
import { existsSync, realpathSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import {
  canShardPreEnqueue,
  parseShardTestList,
  PRE_ENQUEUE_REMOTE_TIMEOUT_MS,
  preEnqueueCommand,
} from './gate-batch-dispatch.mts'
import type { BlockingStep } from './pool-lease-hold.mts'
import { laneExecCmd } from './gate-priority-lane.mts'
import { postJobGateSpec, type PostJobDeps, type PostJobPlacement } from './post-job-placement.mts'
import { isLocalNodeDisabled } from './post-job-remote-offload.mts'
import { isDocsLane } from './pre-enqueue-tree-check.mts'
import type { ForkDiff } from './pre-enqueue-matched-guards.mts'
import { selectPreEnqueueScope } from './pre-enqueue-test-scope.mts'
import { withScratchWorktree } from './with-scratch-worktree.mts'

type Env = Record<string, string | undefined>
type GitOut = { code: number; stdout: string; stderr?: string }
export type Git = (cwd: string, args: string[], timeout?: number) => GitOut
type SpawnText = (
  cmd: string,
  args: string[],
  opts: Record<string, unknown>,
) => SpawnSyncReturns<string>

const PLAN_MARKER = 'PRE_ENQUEUE_PLAN '
const PLAN_SCRIPT = 'scripts/lib/pre-enqueue-remote-plan.mts'
const SHA_RE = /^[0-9a-f]{40}$/

export interface ShardPlan {
  tests: string[]
  selection: string
}

/** `merge-base(main, tip)..tip` (the branch) and `merge-base..main` files (renames split into delete + add). */
export function forkDiff(git: Git, cwd: string, main: string, tip: string) {
  const base = git(cwd, ['merge-base', main, tip])
  if (base.code !== 0) throw new Error(`pre-enqueue: no merge-base of main ${main} and ${tip}`)
  const files = (to: string) => {
    const diff = git(cwd, ['diff', '--name-only', '--no-renames', '-z', base.stdout, to])
    if (diff.code !== 0)
      throw new Error(`pre-enqueue: cannot diff ${to} against its main fork point`)
    return diff.stdout.split('\0').filter(Boolean)
  }
  return { changed: files(tip), mainChanged: base.stdout === main ? [] : files(main) }
}

/** The fanout's selection at checkout `wt`, or null when it must not shard (too few suites, docs lane). */
function planShards(
  wt: string,
  diff: ForkDiff,
  main: string,
  env: Env,
  spawn: SpawnText,
): ShardPlan | null {
  const pick = selectPreEnqueueScope(wt, diff, env)
  if (!canShardPreEnqueue(pick.tests, env)) return null
  return isDocsLane(main, preEnqueueCommand(wt, env, spawn)) ? null : pick
}

/** A `PRE_ENQUEUE_PLAN` payload back into a ShardPlan; null for `null`; a reason string when off-contract. */
function parsePlan(text: string): ShardPlan | null | string {
  let v: unknown
  try {
    v = JSON.parse(text)
  } catch (err) {
    return `plan line is not JSON (${String(err)})`
  }
  if (v === null) return null
  if (typeof v !== 'object') return 'plan line is not an object'
  const o = v as Record<string, unknown>
  const tests = parseShardTestList(JSON.stringify(o.tests))
  if (!tests || typeof o.selection !== 'string') return 'plan line is off-contract'
  return { tests, selection: o.selection }
}

export interface FanoutPlanRequest {
  readonly repo: string
  readonly main: string
  readonly tip: string
  readonly merged: string
  readonly changedFiles: readonly string[]
  /** Files main changed since the branch's fork point (matched-guard selection). */
  readonly mainChangedFiles: readonly string[]
  /** The pre-enqueue check's own placement (its lease covers the remote plan run). */
  readonly primary: Extract<PostJobPlacement, { where: 'remote' }>
  readonly step: BlockingStep
  readonly post: PostJobDeps
  readonly env: Env
  readonly git: Git
  readonly spawn: SpawnText
  readonly say: (line: string) => void
}

/** The fanout's `plan` thunk: a local scratch checkout (`local` enabled) or the primary node (module doc). */
export function fanoutPlanner(r: FanoutPlanRequest): () => ShardPlan | null {
  if (isLocalNodeDisabled(undefined, r.env)) return () => remotePlan(r)
  return () => {
    const diff = { changed: r.changedFiles, mainChanged: r.mainChangedFiles }
    const scratch = { repoRoot: r.repo, sha: r.merged, env: r.env, git: r.git }
    const pick = withScratchWorktree({ ...scratch, prefix: 'kovo-pre-enqueue-plan-' }, (wt, env) =>
      planShards(wt, diff, r.main, env, r.spawn),
    )
    return pick && !('failed' in pick) ? pick : null
  }
}

function remotePlan(r: FanoutPlanRequest): ShardPlan | null {
  // GATE-CPU-PRIORITY: the plan's AST walk is advisory compute, in the same lane + slice as the remote tree check.
  const gateCmd = laneExecCmd('advisory', `node ${PLAN_SCRIPT} --main ${r.main} --tip ${r.tip}`)
  const range = { head: r.merged, base: r.main, baseRef: 'main', gateCmd }
  const timeoutMs = PRE_ENQUEUE_REMOTE_TIMEOUT_MS
  const spec = postJobGateSpec(r.primary, { ...range, timeoutMs }, r.post)
  const out = r.step(timeoutMs, () => r.spawn(spec.cmd, spec.args, { ...spec.opts }))
  const line = `${String(out.stderr ?? '')}\n${String(out.stdout ?? '')}`
    .split('\n')
    .filter(l => l.startsWith(PLAN_MARKER))
    .pop()
  const plan = out.status === 0 && line ? parsePlan(line.slice(PLAN_MARKER.length)) : 'no plan line'
  if (typeof plan !== 'string') return plan
  r.say(
    `[pre-enqueue] PRE_ENQUEUE_PLAN_REMOTE host=${r.primary.host} exit=${out.status ?? 'signal'} ` +
      `${plan}: no fanout (the single-node remote check selects on its node)`,
  )
  return null
}

const defaultGit: Git = (cwd, args, timeout) => {
  const r = nodeSpawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8', timeout })
  return { code: r.status ?? 1, stdout: (r.stdout ?? '').trim(), stderr: r.stderr ?? '' }
}

/** Pool-node entry (module doc): exit 0 with one plan line, 2 usage. */
export function runPlanCli(
  argv: readonly string[],
  io: { cwd: string; env: Env; out: (line: string) => void },
): number {
  const flag = (f: string) => (argv.includes(f) ? (argv[argv.indexOf(f) + 1] ?? '') : '')
  const [main, tip] = [flag('--main'), flag('--tip')]
  if (!SHA_RE.test(main) || !SHA_RE.test(tip)) {
    io.out(`usage: ${PLAN_SCRIPT} --main <sha> --tip <sha>`)
    return 2
  }
  const diff = forkDiff(defaultGit, io.cwd, main, tip)
  const plan = planShards(io.cwd, diff, main, io.env, nodeSpawnSync as SpawnText)
  io.out(`${PLAN_MARKER}${JSON.stringify(plan)}`)
  return 0
}

const invokedAs = process.argv[1]
if (
  invokedAs &&
  existsSync(invokedAs) &&
  realpathSync(invokedAs) === fileURLToPath(import.meta.url)
)
  process.exitCode = runPlanCli(process.argv.slice(2), {
    cwd: process.cwd(),
    env: process.env,
    out: line => void process.stdout.write(`${line}\n`),
  })
