// The progress lines of an uninstall. Its steps wait on Docker, a VM that shuts down or many gigabytes of files, and most of them
// say nothing meanwhile. So the pace is kept here, for whatever step runs: a line when it starts, then one every 15 seconds.

/** How often a step says that it is still at work. */
export const PROGRESS_MS = 15_000

/**
 * @typedef {{ start: (label: string) => void, stop: () => void }} SteadyProgress `start`: this is what goes on now, also in the
 *   middle of a step; `stop`: nothing goes on any more
 */

/** @param {(line: string) => void} say @returns {SteadyProgress} */
export function steadyProgress(say) {
  /** @type {ReturnType<typeof setInterval> | undefined} */
  let timer
  const stop = () => clearInterval(timer)
  const start = label => {
    stop()
    let seconds = 0
    say(`${label} ...`)
    timer = setInterval(() => {
      seconds += PROGRESS_MS / 1_000
      say(`${label} (${seconds} s so far)`)
    }, PROGRESS_MS)
  }
  return { start, stop }
}
