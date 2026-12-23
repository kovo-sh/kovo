// A lab build step can run for many minutes with nothing to show: `docker compose build` returns its log only when it
// ends. While a build runs, the boot job republishes its progress every BUILD_HEARTBEAT_MS with the time spent so far,
// so `kovo lab boot --json` polls see the step is alive and how long it has taken, and an Emulate sidecar's build says
// what it waits on (its npm install from the registry). Progress only: the build keeps the boot's own wall clock.

/** How often a running build step republishes its progress. */
export const BUILD_HEARTBEAT_MS = 30_000

/**
 * @typedef {import('./background-job.mjs').JobProgress} JobProgress
 * @typedef {(ms: number, tick: () => void) => () => void} Every runs `tick` every `ms` until the returned stop is called
 */

/** @type {Every} */
const realEvery = (ms, tick) => {
  const timer = setInterval(tick, ms)
  timer.unref?.()
  return () => clearInterval(timer)
}

/**
 * The progress of a build step `elapsedMs` in. @param {JobProgress} base @param {number} elapsedMs
 * @param {boolean} emulate whether the service is an Emulate sidecar (`EmulateProbe.composeService`)
 * @returns {JobProgress}
 */
export function buildProgress(base, elapsedMs, emulate) {
  const minutes = Math.floor(elapsedMs / 60_000)
  const spent = minutes < 1 ? 'under a minute so far' : `${minutes} min so far`
  const waits = emulate
    ? '; it installs emulate@0.15.0 from the npm registry, so if it stays here the registry is slow or the sandbox ' +
      'cannot reach it (`kovo lab down --json` stops the boot)'
    : ''
  return { ...base, label: `${base.label} (${spent}${waits})` }
}

/**
 * Run one build step, republishing its progress every {@link BUILD_HEARTBEAT_MS} until it ends.
 * @template T
 * @param {{ report: (progress: JobProgress) => void, base: JobProgress, emulate: boolean, now: () => number,
 *   every?: Every }} opts
 * @param {() => Promise<T>} run @returns {Promise<T>}
 */
export async function withBuildHeartbeat({ report, base, emulate, now, every = realEvery }, run) {
  const started = now()
  const stop = every(BUILD_HEARTBEAT_MS, () => report(buildProgress(base, now() - started, emulate)))
  try {
    return await run()
  } finally {
    stop()
  }
}
