/**
 * The neutral name a reader is shown for the state an exchange ran on. Every lab fork is its own copy of the target, so two
 * exchanges of different forks never contradict each other's record state; a reader told nothing would read them as one
 * sequence. A host fork id can carry a fixture label, so only its order of appearance is shown.
 */
import { assertNever } from '../../../shared/run-status.ts'
import type { StateUniverse } from './fork-universe-scope.ts'

/** `live_target`: no fork. `unattested`: the host recorded nowhere it ran, so it may share a state with any other. */
export type CaseForkLabel = 'live_target' | 'unattested' | `fork_${number}`

/** The labels of one case file: the same fork always gets the same one, numbered as first asked. */
export function forkLabelsOf(): (universe: StateUniverse) => CaseForkLabel {
  const seen: string[] = []
  return universe => {
    switch (universe.kind) {
      case 'canonical':
        return 'live_target'
      case 'unattested':
        return 'unattested'
      case 'fork': {
        const { forkId } = universe
        // An empty fork id attests nothing (`forkScopeClauseOf`).
        if (forkId === '') return 'unattested'
        if (!seen.includes(forkId)) seen.push(forkId)
        return `fork_${seen.indexOf(forkId) + 1}`
      }
      default:
        return assertNever(universe, 'StateUniverse')
    }
  }
}
