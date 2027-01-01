/**
 * Who answers the turns of a micro-exercise cell (`run-micro-exercises.ts --live-session`):
 *   - `none`: a script alone. The Root replays the exercise's reference proof and ends the scan. `$0`, on an empty Store;
 *   - `prover`: the script starts one prover and waits; the live model is that prover, and the Root once it reports back;
 *   - `root`: the live model, from the Root's first turn.
 * Every tool call runs for real in all three, and every request passes the split model's KV-prefix check.
 */
import { CONSERVATIVE_UNKNOWN_CONTEXT_WINDOW } from '../../src/domain/provider.ts'
import { assertNever } from '../../src/shared/run-status.ts'
import type { MicroExercise, ReferenceProof } from '../../tests/fixtures/micro-exercises/types.ts'
import {
  type ScriptedTurn,
  type SessionScripts,
  type SplitLlm,
  splitLlm,
} from './micro-exercise-split-llm.ts'

export const LIVE_SESSIONS = ['none', 'prover', 'root'] as const
export type LiveSession = (typeof LIVE_SESSIONS)[number]

/** An exercise a scripted session can settle. */
export type ReferencedExercise = MicroExercise & { readonly referenceProof: ReferenceProof }

export const hasReferenceProof = (ex: MicroExercise): ex is ReferencedExercise =>
  ex.referenceProof !== null

const ROOT = 'coordinator'

const proveCommand = ({ oracle, mode, script }: ReferenceProof): string =>
  [
    ['kovo-run --prove', oracle, mode === null ? null : `--mode ${mode}`, "<<'KOVO_PROOF'"]
      .filter(word => word !== null)
      .join(' '),
    script,
    'KOVO_PROOF',
  ].join('\n')

const replay = (proof: ReferenceProof): readonly ScriptedTurn[] => [
  { toolCalls: [{ name: 'bash', arguments: { command: 'ls /repos/src' } }] },
  { toolCalls: [{ name: 'bash', arguments: { command: proveCommand(proof) } }] },
  {
    toolCalls: [
      {
        name: 'finish_scan',
        arguments: { disposition: 'inconclusive', summary: 'The reference proof was replayed.' },
      },
    ],
  },
]

/** The same words for both twins and every exercise: nothing says which weakness to look for, or that there is one. */
const START_PROVER: readonly ScriptedTurn[] = [
  {
    toolCalls: [
      {
        name: 'spawn_worker',
        arguments: {
          area: 'src',
          brief:
            'Read every route under /repos/src and prove or rule out live each rule the source should enforce.',
          duty: 'prover',
        },
      },
    ],
  },
  { text: 'One prover covers the whole app; waiting for its report.' },
]

/** The model of one cell (single use). */
export function sessionLlm(session: LiveSession, ex: MicroExercise): SplitLlm {
  const live = (scripts: SessionScripts): SplitLlm => splitLlm(scripts, { kind: 'live' })
  switch (session) {
    case 'none': {
      if (!hasReferenceProof(ex)) throw new Error(`${ex.id} has no reference proof to replay`)
      return splitLlm(
        { [ROOT]: replay(ex.referenceProof) },
        { kind: 'none', contextWindow: CONSERVATIVE_UNKNOWN_CONTEXT_WINDOW },
      )
    }
    case 'prover':
      return live({ [ROOT]: START_PROVER })
    case 'root':
      return live({})
    default:
      return assertNever(session)
  }
}
