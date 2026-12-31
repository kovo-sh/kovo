// @ts-check
// How a command waits for a background job while a person watches it in a terminal: it looks again until the job ends, shows what the
// job does (`terminal-progress.mjs`), and Ctrl+C leaves the job running. `kovo setup` and `kovo lab boot` both wait this way; an
// agent's call reports the job instead, because a tool call may not last that long.
import { JOB_WAIT_MS } from './background-job.mjs'
import { pollLabTask } from './setup-job-poll.mjs'
import { shownSteps } from './setup-shown-steps.mjs'
import { setupSurface } from './setup-windows.mjs'
import { screenOf, stepLines } from './terminal-progress.mjs'
import { isQuestion } from './util.mjs'

/**
 * @typedef {import('./setup-jobs.mjs').JobCtx} JobCtx
 * @typedef {import('./terminal-progress.mjs').StepEnd} StepEnd
 * @typedef {(status: string, ...rest: any[]) => any} Emit
 * @typedef {{ kind: 'reported', ctx: JobCtx, answers: (run: (emit: Emit) => Promise<any>) => (emit: Emit) => Promise<any> }
 *   | { kind: 'watched', ctx: JobCtx, answers: (run: (emit: Emit) => Promise<any>) => (emit: Emit) => Promise<any>,
 *       begin: (command: string) => void, end: (how: StepEnd) => void, pausedFor: <T>(question: () => Promise<T>) => Promise<T> }} LabWatch
 *   `reported`: an agent calls, and calls again. `watched`: a person waits. `answers` wraps what runs, so that the shown step is over
 *   before an answer or an error is printed; `ctx`: for that run; `begin`: with the command that shows this very lab again
 */

/** Whether a person can read and answer here. @param {{ interactive?: boolean }} overrides */
export const inTerminal = ({ interactive }) => interactive ?? Boolean(process.stdin.isTTY && process.stderr.isTTY)

/** What Ctrl+C leaves behind. @param {string} command shows it again */
export const goesOnText = command => `Kovo goes on with this in the background. Run \`${command}\` to watch it again.`

/** Look again until nothing runs any more. @template T @param {() => Promise<T>} look @param {(seen: T) => boolean} isRunning */
export async function untilJobEnds(look, isRunning) {
  for (;;) {
    const seen = await look()
    if (!isRunning(seen)) return seen
  }
}

/**
 * Start or join the job of a lab and wait for its end, however long that takes.
 * @param {JobCtx} ctx @param {string} home @param {Parameters<typeof pollLabTask>[2]} task @param {import('./setup-jobs.mjs').JobDeps} deps
 */
export const labJobEnd = (ctx, home, task, deps) =>
  untilJobEnds(() => pollLabTask(ctx, home, task, deps, ctx.now() + JOB_WAIT_MS, 'person'), seen => seen.kind === 'running')

/** @param {string} status @returns {StepEnd} */
const endOf = status => (status === 'ok' ? 'done' : status === 'needs_human' || status === 'lab_file_needed' ? 'person' : 'failed')

/**
 * How this `kovo lab boot` follows its job.
 * @param {JobCtx} ctx @param {{ json?: boolean }} flags
 * @param {{ interactive?: boolean, screen?: import('./terminal-progress.mjs').Screen,
 *   every?: import('./terminal-progress.mjs').Every }} overrides
 * @returns {LabWatch}
 */
export function watchLab(ctx, flags, overrides) {
  if (setupSurface(ctx, flags, inTerminal(overrides)).kind !== 'terminal') return { kind: 'reported', ctx, answers: run => run }
  const lines = stepLines({
    screen: overrides.screen ?? screenOf(process.stderr, ctx),
    print: ctx.err,
    margin: '',
    now: ctx.now,
    every: overrides.every,
  })
  const steps = shownSteps({
    lines,
    headOf: () => '[kovo]',
    keyTitle: () => '',
    plainLine: (head, title) => `${head} ${title}`,
    isOpen: () => true,
    now: ctx.now,
  })
  return {
    kind: 'watched',
    ctx: { ...ctx, err: lines.note, onJobProgress: steps.job },
    answers: run => async emit => {
      try {
        return await run((status, ...rest) => {
          steps.end(endOf(status))
          return emit(status, ...rest)
        })
      } catch (error) {
        steps.end(isQuestion(error) ? 'person' : 'failed')
        throw error
      }
    },
    begin: command => {
      lines.goesOnWith(goesOnText(command))
      steps.show('lab_boot')
    },
    end: steps.end,
    pausedFor: lines.pausedFor,
  }
}
