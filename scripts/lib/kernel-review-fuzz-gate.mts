/**
 * The kernel-review loop's Pre-R1 fuzz gate step (`node --test <fuzz-test>`), placed through post-job-remote-offload
 * `runOffloadedPostJobCommand` like every other heavy post-job command: a pool remote when the `local` node is
 * disabled in compute-pool.json (the devbox never runs it), else here through the loop's own async runner (`runHere`,
 * which keeps the teed log and the hard step timeout). A remote run with no exit code, or a command the pool could
 * not place, is no verdict (`no-verdict`): the loop fails the step closed as inconclusive, never green.
 */
import { writeFileSync } from 'node:fs'
import { runOffloadedPostJobCommand, type SchedulerSpawn } from './post-job-remote-offload.mts'

type Env = Record<string, string | undefined>

/** One loop child run (`kernel-review-dispatch-process.mts` `runProcess` shape). */
export interface LoopStepRun {
  readonly code: number
  readonly output: string
  readonly timedOut?: boolean
}

export type FuzzGateStep =
  | { readonly kind: 'ran'; readonly where: 'here' | 'remote'; readonly run: LoopStepRun }
  | { readonly kind: 'no-verdict'; readonly detail: string }

export async function runFuzzGateStep(o: {
  readonly worktree: string
  readonly fuzzTest: string
  readonly env: Env
  readonly timeoutMs: number
  readonly logPath: string
  readonly runHere: () => Promise<LoopStepRun>
  readonly scheduler: SchedulerSpawn
  readonly say: (line: string) => void
}): Promise<FuzzGateStep> {
  let here = false
  const out = runOffloadedPostJobCommand({
    label: 'kernel-review-fuzz',
    cwd: o.worktree,
    argv: [process.execPath, '--test', o.fuzzTest],
    writes: [],
    jobKind: 'merge-train-check',
    timeoutMs: o.timeoutMs,
    env: o.env,
    // The local route only marks the decision; `runHere` (async, teed, timed) runs it once the route is known.
    runLocal: () => {
      here = true
      return { status: 0, stdout: '', stderr: '' }
    },
    scheduler: o.scheduler,
    say: o.say,
  })
  if (out.where === 'unplaced')
    return { kind: 'no-verdict', detail: `fuzz gate not placed: ${out.reason}` }
  if (out.where === 'local' && here) return { kind: 'ran', where: 'here', run: await o.runHere() }
  const { status, stdout, stderr } = out.result
  const output = `${stdout}${stderr}`
  writeFileSync(o.logPath, output)
  if (status === null)
    return {
      kind: 'no-verdict',
      detail: `remote fuzz gate ended without an exit code: ${stderr.slice(-400)}`,
    }
  return { kind: 'ran', where: 'remote', run: { code: status, output } }
}
