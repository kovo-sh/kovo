import type { Result } from '../../src/server/core/fx/result.ts'
import {
  type AnyOf,
  cause,
  count,
  events,
  failures,
  ignore,
  jobsOf,
  machine,
  nothing,
  type Of,
  oneOf,
  states,
  text,
  words,
} from '../../src/server/interlock/machine.ts'

// ── 1. What can go wrong with Docker. Anything else it throws is a bug in our code.
export const Fail = failures({
  ImageMissing: { image: text },
  PortTaken: { port: count },
  DockerDown: { cause },
})
type Fail<K extends AnyOf<typeof Fail>['kind']> = Of<typeof Fail, K>

// Each tool says which failures it can have. Starting can fail in three ways, removing in one.
export interface Docker {
  boot(
    generation: string,
    stop: AbortSignal,
  ): Promise<Result<void, Fail<'ImageMissing' | 'PortTaken' | 'DockerDown'>>>
  remove(generation: string): Promise<Result<void, Fail<'DockerDown'>>>
}

// ── 2. Why the last lab ended, with the text the user reads
export const Ended = words({
  NeverStarted: 'No lab has run yet.',
  Asked: 'The lab was stopped.',
  ImageMissing: 'The lab did not start: its image does not exist.',
  PortTaken: 'The lab did not start: its port is in use.',
  DockerDown: 'The lab did not start: Docker is not running.',
  Crashed: 'The lab did not start because of an error in Kovo.',
  Restarted: 'The lab was stopped because Kovo restarted.',
})
const ended = oneOf(Ended)

// ── 3. What a lab can be, and what we know about it then
export const Lab = states({
  Idle: { last: ended },
  Booting: { generation: text },
  Active: { generation: text },
  Stopping: { generation: text, last: ended },
  Stuck: { generation: text, last: ended },
})
export type Lab = AnyOf<typeof Lab>

// ── 4. What someone can ask for, and why the answer can be no
export const On = events({ Start: { generation: text }, Stop: {} })
export type On = AnyOf<typeof On>

export const No = {
  Starting: 'The lab is already starting.',
  Running: 'The lab is already running.',
  Stopping: 'The lab is still stopping. Try again in a moment.',
  NotCleaned: 'The last stop did not finish. Stop the lab again first.',
} as const
export type No = (typeof No)[keyof typeof No]

// ── 5. The rules
type Has = { readonly generation: string }
const stopBecause =
  (last: Parameters<typeof Ended.say>[0]) =>
  ({ generation }: Has) =>
    Lab.Stopping({ generation, last })
const job = jobsOf<Lab, Docker>()

export const lab = machine<typeof Lab, typeof On, No, Docker>(Lab, On, {
  Idle: {
    work: nothing,
    restarted: ignore,
    on: { Start: (_, e) => Lab.Booting(e), Stop: ignore },
  },
  Booting: {
    work: job({
      run: (s, docker, stop) => docker.boot(s.generation, stop),
      done: s => Lab.Active(s),
      failed: (s, failure) => stopBecause(failure.kind)(s),
      crashed: stopBecause(Ended.Crashed),
    }),
    restarted: stopBecause(Ended.Restarted),
    on: { Start: No.Starting, Stop: stopBecause(Ended.Asked) },
  },
  Active: {
    work: nothing,
    restarted: stopBecause(Ended.Restarted),
    on: { Start: No.Running, Stop: stopBecause(Ended.Asked) },
  },
  Stopping: {
    work: job({
      run: (s, docker) => docker.remove(s.generation),
      done: s => Lab.Idle(s),
      failed: s => Lab.Stuck(s),
      crashed: s => Lab.Stuck(s),
    }),
    restarted: ignore, // stays Stopping, and the owner does the cleanup again
    on: { Start: No.Stopping, Stop: ignore },
  },
  Stuck: {
    work: nothing,
    restarted: s => Lab.Stopping(s),
    on: { Start: No.NotCleaned, Stop: s => Lab.Stopping(s) },
  },
})

// ── 6. What the user sees. A new state without a line here does not compile.
export const describe = (s: Lab): string => {
  switch (s.kind) {
    case 'Idle':
      return Ended.say(s.last)
    case 'Booting':
      return 'The lab is starting.'
    case 'Active':
      return 'The lab is running.'
    case 'Stopping':
      return 'The lab is stopping.'
    case 'Stuck':
      return 'The lab could not be cleaned up. Stop it again.'
  }
}
