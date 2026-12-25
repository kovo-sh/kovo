/**
 * The host's wall clock as a test may set it for a real child process: an NTP step or a resume from suspend moves epoch
 * time and no timer (the live-process twin of `virtual-host-runtime.ts` `jumpWall`). The child runs its own code
 * unchanged; only the time the operating system would report is stepped, so whatever is due by epoch time is due at
 * once and every real wait (`setTimeout`, `performance.now()`) keeps its real length.
 *
 * One file, two sides: the test calls `steppableWallClock(file)`, and the child preloads this module through
 * `nodeArgs`, where the control file in the module URL's query makes it install the clock.
 */
import { readFileSync, renameSync, writeFileSync } from 'node:fs'

const CONTROL_PARAM = 'wall-clock-file'
/** How often the child looks for a new step. */
const STEP_POLL_MS = 20

export interface SteppableWallClock {
  /** Node arguments of the child process that reads this clock. */
  readonly nodeArgs: readonly string[]
  /** Step the child's wall clock forward to `epochMs`; a time already passed changes nothing. */
  stepTo(epochMs: number): void
}

/** A clock controlled through `file` (created by the first step). */
export function steppableWallClock(file: string): SteppableWallClock {
  const preload = new URL(import.meta.url)
  preload.searchParams.set(CONTROL_PARAM, file)
  return {
    nodeArgs: ['--import', preload.href],
    stepTo: epochMs => {
      // Renamed into place, so the child never reads half a number.
      writeFileSync(`${file}.next`, String(epochMs))
      renameSync(`${file}.next`, file)
    },
  }
}

/** The step in `file`, `null` before the first one. */
function readStep(file: string): number | null {
  try {
    return Number(readFileSync(file, 'utf8'))
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === 'ENOENT') return null
    throw error
  }
}

function installSteppedClock(file: string): void {
  const RealDate = Date
  let offsetMs = 0
  const now = (): number => RealDate.now() + offsetMs
  globalThis.Date = new Proxy(RealDate, {
    get: (target, key, receiver) => (key === 'now' ? now : Reflect.get(target, key, receiver)),
    construct: (target, args, newTarget) =>
      Reflect.construct(target, args.length === 0 ? [now()] : args, newTarget),
    apply: () => new RealDate(now()).toString(),
  })
  const poll = setInterval(() => {
    const step = readStep(file)
    if (step !== null) offsetMs = Math.max(offsetMs, step - RealDate.now())
  }, STEP_POLL_MS)
  poll.unref()
}

const controlFile = new URL(import.meta.url).searchParams.get(CONTROL_PARAM)
if (controlFile !== null) installSteppedClock(controlFile)
