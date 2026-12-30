/**
 * One npm-backed tool of the landed tree, run for a host that has no npm packages (the merge host: the compute-pool
 * registry parks `local`): the formatter pass of a finished branch (pool-oxfmt.mts) and the kernel format equivalence
 * (kernel-format-equivalence.ts).
 *
 * One round trip per call through post-job-remote-offload.mts `runOnPoolNodeAtRef`: the node checks out `tip` (its
 * dependencies linked) and runs `main`'s copy of `script` on it (kernel-check-offload.mts `trustedBaseCommand`: a branch
 * never supplies the tool that judges it). The tool prints one JSON line; commits it adds on `tip` come back like a
 * finished job's.
 *
 * No local fallback: a full pool is waited out (post-job-capacity-wait.mts); no node, a lost transport or an answer
 * that does not parse is `no_verdict`, which no caller may read as "clean" or as a fault of the branch.
 */
import { spawnSync } from 'node:child_process'
import { framedRemoteArgv, unframe } from './heavy-script-offload.mts'
import {
  KERNEL_CHECK_JOB_KIND,
  trustedBaseCommand,
  withExtraRefs,
} from './kernel-check-offload.mts'
import { offloadWithCapacityWait } from './post-job-capacity-wait.mts'
import { wallClock } from './post-job-placement.mts'
import {
  isLocalNodeDisabled,
  runOnPoolNodeAtRef,
  spawnPoolScheduler,
} from './post-job-remote-offload.mts'

type Env = Record<string, string | undefined>

export interface TrustedTool {
  /** Telemetry label (`[A-Za-z0-9._-]`). */
  readonly label: string
  readonly repoRoot: string
  /** The commit the tool runs on (the node's checkout). */
  readonly tip: string
  /** Other commits the tool reads. */
  readonly commits: readonly string[]
  /** `scripts/...`, run from `refs/heads/main`. */
  readonly script: string
  readonly args: readonly string[]
  readonly timeoutMs: number
  readonly env: Env
  readonly say: (line: string) => void
}
export type TrustedToolRun =
  | { readonly kind: 'answered'; readonly answer: unknown }
  | { readonly kind: 'no_verdict'; readonly reason: string }

type NoVerdict = Extract<TrustedToolRun, { readonly kind: 'no_verdict' }>
const noVerdict = (reason: string): NoVerdict => ({ kind: 'no_verdict', reason })

/**
 * Where an npm-backed tool runs: `pool` when the registry parks `local` and this is no pool node itself, else `here`. An
 * unreadable registry names no place.
 */
export function toolPlace(env: Env): { readonly kind: 'here' | 'pool' } | NoVerdict {
  try {
    const away = env.KOVO_POOL_REMOTE !== '1' && isLocalNodeDisabled(undefined, env)
    return { kind: away ? 'pool' : 'here' }
  } catch (err) {
    return noVerdict(`compute-pool registry unreadable: ${(err as Error).message}`)
  }
}

const lastLine = (s: string): string => s.trim().split('\n').pop() ?? ''

function runOnPool(t: TrustedTool): TrustedToolRun {
  const git = (...args: string[]) =>
    spawnSync('git', ['-C', t.repoRoot, ...args], { env: t.env, encoding: 'utf8' })
  const main = git('rev-parse', '--verify', '--quiet', 'refs/heads/main^{commit}')
  if (main.status !== 0) return noVerdict('refs/heads/main does not resolve')
  const trusted = main.stdout.trim()
  const extra = [...new Set([trusted, ...t.commits])].filter(
    sha => git('merge-base', '--is-ancestor', sha, t.tip).status !== 0,
  )
  const out = offloadWithCapacityWait({ ...t, cwd: t.repoRoot, clock: wallClock }, () =>
    runOnPoolNodeAtRef({
      label: t.label,
      cwd: t.repoRoot,
      baseRef: t.tip,
      argv: framedRemoteArgv(trustedBaseCommand(trusted, t.script, t.args)),
      writes: [],
      jobKind: KERNEL_CHECK_JOB_KIND,
      requiredCap: null,
      timeoutMs: t.timeoutMs,
      env: t.env,
      scheduler: withExtraRefs(spawnPoolScheduler, extra, t.env),
      say: t.say,
    }),
  )
  if (out.where !== 'remote') return noVerdict(out.where === 'unplaced' ? out.reason : out.route)
  const run = unframe(out.result, t.label)
  const text = lastLine(run.stdout)
  if (!text.startsWith('{'))
    return noVerdict(`${out.node}: exit=${run.status ?? 'none'}: ${lastLine(run.stderr)}`)
  return { kind: 'answered', answer: JSON.parse(text) as unknown }
}

/** Run `t` on one pool node (module doc). Never throws. */
export function runTrustedToolOnPool(t: TrustedTool): TrustedToolRun {
  try {
    return runOnPool(t)
  } catch (err) {
    return noVerdict(String((err as Error)?.message ?? err).split('\n')[0]!)
  }
}
