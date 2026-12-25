/**
 * Pre-enqueue fanout planning on the primary pool node: the merged tree's test-impact selection
 * (`selectPreEnqueueScope`, whose AST import-graph walk fans out over `worker_threads`) runs in the primary's remote
 * checkout as this module's own CLI (cwd = a checkout of the merged commit):
 *   - `--main <sha> --tip <sha>`: prints one `PRE_ENQUEUE_PLAN {"plan":<selection | null>,"planMs":<n>}` line
 *     (`null` = do not shard).
 *   - `--checks`: the fanout's shard-1 entry (`pre-enqueue-sharded.mts` runs it through `pool-scheduler.mjs
 *     remote-gate` in the advisory lane): the plan beside the `tree --checks-only` tsc + static run in the same
 *     checkout (`pre-enqueue-plan-overlap.mts`), so the plan overlaps the checks instead of preceding them.
 *   - `--gate-failures <json>` (either mode): the recorded gate failures the coordinator resolved for this branch
 *     (`pre-enqueue-gate-failures.mts`); a pool node has no train state of its own.
 */
import { spawnSync as nodeSpawnSync, type SpawnSyncReturns } from 'node:child_process'
import { existsSync, realpathSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { canShardPreEnqueue, preEnqueueCommand } from './gate-batch-dispatch.mts'
import { isDocsLane } from './pre-enqueue-tree-check.mts'
import type { ForkDiff } from './pre-enqueue-matched-guards.mts'
import {
  formatPlanLine,
  overlapSpawn,
  PLAN_SCRIPT,
  runPlanOverlap,
  type ShardPlan,
} from './pre-enqueue-plan-overlap.mts'
import { selectPreEnqueueScope } from './pre-enqueue-test-scope.mts'
import type { GateFailureHistory } from './gate-failure-history.mts'
import { gateFailuresFrom, gateFailureSource } from './pre-enqueue-gate-failures.mts'

type Env = Record<string, string | undefined>
type GitOut = { code: number; stdout: string; stderr?: string }
export type Git = (cwd: string, args: string[], timeout?: number) => GitOut
type SpawnText = (
  cmd: string,
  args: string[],
  opts: Record<string, unknown>,
) => SpawnSyncReturns<string>

const SHA_RE = /^[0-9a-f]{40}$/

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
  gateFailures: GateFailureHistory,
): ShardPlan | null {
  const pick = selectPreEnqueueScope(wt, diff, env, gateFailures)
  if (!canShardPreEnqueue(pick.tests, env)) return null
  return isDocsLane(main, preEnqueueCommand(wt, env, spawn)) ? null : pick
}

const defaultGit: Git = (cwd, args, timeout) => {
  const r = nodeSpawnSync('git', ['-C', cwd, ...args], { encoding: 'utf8', timeout })
  return { code: r.status ?? 1, stdout: (r.stdout ?? '').trim(), stderr: r.stderr ?? '' }
}

/** Pool-node entry (module doc): exit 0 with one plan line (`--checks`: the checks' exit), 2 usage. */
export function runPlanCli(
  argv: readonly string[],
  io: { cwd: string; env: Env; out: (line: string) => void },
): number | Promise<number> {
  const flag = (f: string) => (argv.includes(f) ? (argv[argv.indexOf(f) + 1] ?? '') : '')
  const [main, tip] = [flag('--main'), flag('--tip')]
  const source = gateFailureSource(argv)
  if (!SHA_RE.test(main) || !SHA_RE.test(tip) || !source) {
    io.out(`usage: ${PLAN_SCRIPT} --main <sha> --tip <sha> [--checks] [--gate-failures <json>]`)
    return 2
  }
  if (argv.includes('--checks'))
    return runPlanOverlap({
      main,
      tip,
      gateFailures: source,
      out: io.out,
      spawn: overlapSpawn(io.cwd, io.env),
    })
  const t0 = performance.now()
  const diff = forkDiff(defaultGit, io.cwd, main, tip)
  const gateFailures = gateFailuresFrom(source, io.cwd, io.env)
  const plan = planShards(io.cwd, diff, main, io.env, nodeSpawnSync as SpawnText, gateFailures)
  io.out(formatPlanLine({ plan, planMs: Math.round(performance.now() - t0) }))
  return 0
}

const invokedAs = process.argv[1]
if (
  invokedAs &&
  existsSync(invokedAs) &&
  realpathSync(invokedAs) === fileURLToPath(import.meta.url)
)
  void Promise.resolve(
    runPlanCli(process.argv.slice(2), {
      cwd: process.cwd(),
      env: process.env,
      out: line => void process.stdout.write(`${line}\n`),
    }),
  ).then(code => void (process.exitCode = code))
