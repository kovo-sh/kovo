/** A job that a test runs in its own process instead of one of its own. */
const filesModule = '../../packages/cli/src/lab-held-files.mjs'
const { LABS_JOB } = await import(filesModule)

interface JobClock {
  readonly sleep: (ms: number) => Promise<void>
}

/**
 * Run a job until it has ended, or, as the one that starts labs in turn, waits for a lab: whoever starts a real one never waits for its end,
 * and may have to go on before that turn comes. `pauses`: it ended, or waits.
 */
export function runUntilItWaits<C extends JobClock>(
  ctx: C,
  name: string,
  run: (ctx: C) => Promise<unknown>,
): { ends: Promise<unknown>; pauses: Promise<unknown> } {
  const { promise: waits, resolve } = Promise.withResolvers<void>()
  const sleep = (ms: number): Promise<void> => {
    if (name === LABS_JOB) resolve()
    return ctx.sleep(ms)
  }
  const ends = run({ ...ctx, sleep })
  return { ends, pauses: Promise.race([ends, waits]) }
}
