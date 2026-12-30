/** Which turns of a loop agent hold a step that failed, and whether the agent itself died: read from its recorded steps. */
import type { FailedStep, FailedTurn } from './loop-timeline-pages.ts'
import type { ReadStep } from './loop-step-facts.ts'

/** A turn with its steps, by start time. */
export interface TurnSteps {
  readonly name: string
  readonly steps: readonly ReadStep[]
}

/**
 * `turns`: every turn of the agent, in order. `shellOf`: the shell command a relayed call ran in. When both failed they are
 * one failure, told by the call inside: it knows why.
 */
export function failedTurnsOf(
  turns: readonly TurnSteps[],
  shellOf: (step: ReadStep) => ReadStep | null,
  clean: (text: string) => string,
): FailedTurn[] {
  return turns.flatMap(({ name, steps }, index): FailedTurn[] => {
    const failed = steps.filter(({ row }) => row.state.kind === 'failed')
    if (!failed.length) return []
    const shells = new Set(failed.map(shellOf))
    const failures = failed
      .filter(step => !shells.has(step))
      .flatMap(({ row: { stepId, state } }): FailedStep[] => {
        if (state.kind !== 'failed') return []
        const { name: errorName, code, message } = state.error
        const [firstLine = ''] = clean(message).split('\n', 1)
        return [{ stepId, code: clean(code ?? errorName), message: firstLine }]
      })
    return [{ position: index + 1, name, startedAt: steps[0]!.row.startedAt, failures }]
  })
}

/**
 * Whether the Root died, given its last turn. No record says so of the Root: its last turn never finished, or ended in a
 * model call or restart that failed. A failed tool call is an answer to the model, unless the loop then ended in an error.
 */
export function rootDiedIn(lastTurn: readonly ReadStep[], loopHitError: boolean): boolean {
  const last = lastTurn.at(-1)?.row
  if (!last) return false
  if (lastTurn.some(({ row }) => row.state.kind === 'did_not_finish')) return true
  if (last.state.kind !== 'failed') return false
  const isCall = last.kind === 'tool_called' || last.kind === 'relayed_tool_called'
  return !isCall || loopHitError
}
