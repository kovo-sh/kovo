/** A job that a test runs in its own process instead of one of its own. */
const jobsModule = '../../packages/cli/src/background-job.mjs'
const { readJob } = await import(jobsModule)

interface JobClock {
  readonly sleep: (ms: number) => Promise<void>
}

/**
 * Run a job until it has ended, or waits for its turn behind another one: whoever starts a real one never waits for its end, and may have to
 * go on before that turn comes. `pauses`: it ended, or waits.
 */
export function runUntilItWaits<C extends JobClock>(
  ctx: C,
  home: string,
  name: string,
  run: (ctx: C) => Promise<unknown>,
): { ends: Promise<unknown>; pauses: Promise<unknown> } {
  const { promise: waits, resolve } = Promise.withResolvers<void>()
  const sleep = (ms: number): Promise<void> => {
    const job = readJob(home, name)
    if (job?.kind === 'running' && 'waitsFor' in job.progress) resolve()
    return ctx.sleep(ms)
  }
  const ends = run({ ...ctx, sleep })
  return { ends, pauses: Promise.race([ends, waits]) }
}
