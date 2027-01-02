/**
 * Stands in for `interlock/machine.ts` while `interlock-tables.ts` loads the machines: the same module, but it also writes down
 * every machine that is made. Many modules keep their machine to themselves, and a test may not change them.
 */
import * as real from '../../src/server/interlock/machine.ts'
import { record } from './interlock-tables.ts'

export * from '../../src/server/interlock/machine.ts'

const maker = new URL(import.meta.url).searchParams.get('for')!
type Make = (states: object, events: object, rules: never) => { readonly decide: Decide }
type Decide = (now: never, event: never) => unknown
const recorded =
  (make: Make): Make =>
  (states, events, rules) => {
    const made = make(states, events, rules)
    const machine = {
      ...made,
      decide: ((now, event) => {
        table.asked = now
        return made.decide(now, event)
      }) satisfies Decide,
    }
    const table = { states, events, machine, asked: undefined as unknown }
    record(maker, table)
    return machine
  }
export const machine = recorded(real.machine as unknown as Make) as unknown as typeof real.machine
export const liveMachine = recorded(
  real.liveMachine as unknown as Make,
) as unknown as typeof real.liveMachine
