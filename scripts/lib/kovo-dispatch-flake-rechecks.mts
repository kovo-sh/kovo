/**
 * The flake rechecks of one finished job (kovo-dispatch-auto-merge.mts: the failed files run once more, alone, on current
 * main merged with the branch). job-done and its review overlap share one `FlakeRechecks`:
 *   - `now` runs one in this process, for a caller with nothing else in flight;
 *   - `beside` is the same in a child process: the retry and its wait for a machine block whoever runs them, and a
 *     dispatcher with a running review must keep relaying its log and be able to cancel it;
 *   - `guard` re-runs the suites of a red kernel fast guard before any full check has a verdict on the head. It ledgers
 *     nothing. Only a case that ran and failed again confirms the guard; anything else leaves it open.
 *   - `cancel` ends the children that still run, once nothing depends on their answer. A cancelled one recovers nothing.
 * A failed result has one verdict, and the guard's retry is not repeated for the same files on the same heads.
 */
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  defaultOffload,
  type FlakeRecheckVerdict,
  type FlakeRerun,
  PRE_ENQUEUE_FLAKE_RECHECK,
  recheckPreEnqueueFlake,
  unledgeredFlakeRecheck,
} from './kovo-dispatch-auto-merge.mts'
import { defaultGit } from './kovo-dispatch-kernel-overlap.mts'
import { runJsonChild, startStep, type StepRun } from './kovo-dispatch-kernel-steps.mts'
import { resolveKovoTmpDir } from './kovo-tmpdir.mjs'
import type { PreEnqueueResult } from './pre-enqueue-check.mts'

type Failed = Extract<PreEnqueueResult, { ok: false }>
type Job = Parameters<typeof recheckPreEnqueueFlake>[0]
type Host = Parameters<typeof recheckPreEnqueueFlake>[2]
type Unledgered = ReturnType<typeof unledgeredFlakeRecheck>

/** What the immediate retry of a red guard says. */
export type GuardRecheck =
  | {
      readonly kind: 'confirmed'
      /** The branch head and the main it failed on, merged. */
      readonly sha: string
      readonly main: string
      /** The failing case with its values, as the retry printed it. */
      readonly firstError: string
    }
  | { readonly kind: 'open'; readonly why: string }

export interface FlakeRechecks {
  now(failure: Failed): FlakeRecheckVerdict
  beside(failure: Failed): Promise<FlakeRecheckVerdict>
  guard(failure: Failed): Promise<GuardRecheck>
  cancel(why: string): Promise<void>
}

const SELF = fileURLToPath(import.meta.url)
const CHILD_FLAG = '--flake-recheck-child'

type ChildInput = {
  readonly job: Job
  readonly repoRoot: string
  readonly failure: Failed
} & ({ readonly kind: 'guard' } | { readonly kind: 'settle'; readonly earlier: FlakeRerun | null })

/** `verdict` is still-failing for a retry that never ran too (fail closed); a named failing case proves that it ran. */
function guardRecheck({ verdict, rerun }: Unledgered): GuardRecheck {
  if (verdict.kind !== 'still-failing')
    return { kind: 'open', why: verdict.kind === 'ineligible' ? verdict.why : verdict.kind }
  const firstError = rerun?.result.kind === 'failed' ? rerun.result.firstError : undefined
  if (!rerun || !firstError)
    return { kind: 'open', why: `no-failing-case detail=${JSON.stringify(verdict.detail)}` }
  return { kind: 'confirmed', sha: rerun.tip, main: rerun.main, firstError }
}

export function flakeRechecks(job: Job, host: Host): FlakeRechecks {
  const { repoRoot, say } = host
  const env = host.env as NodeJS.ProcessEnv
  const running = new Set<StepRun<unknown>>()
  const verdicts = new WeakMap<Failed, FlakeRecheckVerdict>()
  let earlier: FlakeRerun | null = null
  const keep = (failure: Failed, verdict: FlakeRecheckVerdict) => {
    verdicts.set(failure, verdict)
    return verdict
  }
  const child = async <T,>(input: ChildInput): Promise<T> => {
    const dir = mkdtempSync(join(resolveKovoTmpDir(env), 'kovo-flake-recheck-input-'))
    try {
      const file = join(dir, 'input.json') // a failure's output may be longer than an argument can be
      writeFileSync(file, JSON.stringify(input))
      const step = startStep(
        PRE_ENQUEUE_FLAKE_RECHECK,
        job.stream,
        onChild => {
          const at = { cwd: repoRoot, env, say, onChild }
          return runJsonChild<T>(`flake recheck of ${job.stream}`, [SELF, CHILD_FLAG, file], at)
        },
        { repoRoot, env, say, git: defaultGit },
      )
      running.add(step)
      return await step.done.finally(() => running.delete(step))
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  }
  return {
    now: failure =>
      verdicts.get(failure) ?? keep(failure, recheckPreEnqueueFlake(job, failure, host, earlier)),
    beside: async failure => {
      const known = verdicts.get(failure)
      if (known) return known
      try {
        const input = { kind: 'settle', job, repoRoot, failure, earlier } as const
        return keep(failure, await child<FlakeRecheckVerdict>(input))
      } catch (err) {
        // No recheck, no recovery: the failure stands.
        const detail = (err as Error).message
        say(`[kovo-dispatch] PRE_ENQUEUE_FLAKE_RECHECK job=${job.stream} no-verdict ${detail}`)
        return keep(failure, { kind: 'still-failing', files: failure.failedFiles, detail })
      }
    },
    guard: async failure => {
      try {
        const ran = await child<Unledgered>({ kind: 'guard', job, repoRoot, failure })
        earlier = ran.rerun
        return guardRecheck(ran)
      } catch (err) {
        return { kind: 'open', why: (err as Error).message }
      }
    },
    cancel: async why => {
      await Promise.all([...running].map(step => step.cancel(why)))
    },
  }
}

function childMain(file: string): FlakeRecheckVerdict | Unledgered {
  const input = JSON.parse(readFileSync(file, 'utf8')) as ChildInput
  const { job, repoRoot, failure } = input
  const say = (line: string) => void process.stderr.write(`${line}\n`)
  const host = { repoRoot, git: defaultGit, env: process.env, say }
  if (input.kind === 'settle') return recheckPreEnqueueFlake(job, failure, host, input.earlier)
  // Whether this retry decides anything is the overlap's to say: its verdict line stays out of the log.
  const quiet = { ...host, say: () => undefined }
  return unledgeredFlakeRecheck(job, failure, quiet, defaultOffload(say), null)
}

if (process.argv[2] === CHILD_FLAG && import.meta.main)
  process.stdout.write(JSON.stringify(childMain(process.argv[3] ?? '')))
