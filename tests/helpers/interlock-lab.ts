/** A small machine for the tests of the library: a lab that starts and stops. */
import {
  type AnyOf,
  events,
  ignore,
  machine,
  oneOf,
  states,
  words,
} from '../../src/server/interlock/machine.ts'

export const Ended = words({
  NeverStarted: 'No lab has run yet.',
  Asked: 'The lab was stopped.',
  Restarted: 'The lab was stopped because Kovo restarted.',
})
const ended = oneOf(Ended)

export const Lab = states('test.interlock-lab.Lab', {
  Idle: { last: ended },
  Booting: {},
  Stopping: { last: ended },
})
export type Lab = AnyOf<typeof Lab>

export const On = events('test.interlock-lab.On', { Start: {}, Stop: {}, Removed: {} })

export const No = {
  Starting: 'The lab is already starting.',
  Stopping: 'The lab is still stopping. Try again in a moment.',
} as const
type No = (typeof No)[keyof typeof No]

export const lab = machine<typeof Lab, typeof On, No>(Lab, On, {
  Idle: {
    restarted: ignore,
    on: { Start: () => Lab.Booting(), Stop: ignore, Removed: ignore },
  },
  Booting: {
    restarted: () => Lab.Stopping({ last: Ended.Restarted }),
    on: {
      Start: No.Starting,
      Stop: () => Lab.Stopping({ last: Ended.Asked }),
      Removed: ignore,
    },
  },
  Stopping: {
    restarted: ignore,
    on: { Start: No.Stopping, Stop: ignore, Removed: s => Lab.Idle(s) },
  },
})
