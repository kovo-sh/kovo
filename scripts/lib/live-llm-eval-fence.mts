/**
 * The live-LLM merge-gate fence's ONE argv rule (DJ-5 S4), shared by the static invariant
 * (scripts/static-invariants/no-live-llm-in-merge-gate.mts) and the Deliverable Check `exit_commands` lint
 * (cutover-manifest-check.mts `findDuplicateGateExitCommands`):
 *  - `flash-dx-eval.mts` always spends a live target-model call: never in a merge gate (Design Jam Gate A/B only);
 *  - `flash-gauntlet.mts` is `$0` only as `--mode smoke`: `--mode live`, a missing or unreadable mode fails closed;
 *  - everything else (`eval-tier2-judged-replay.mts`, targeted tests) is not this fence's business.
 */

const DX_EVAL = 'flash-dx-eval.mts'
const GAUNTLET = 'flash-gauntlet.mts'
const SMOKE = 'smoke'

const baseName = (arg: string): string => arg.slice(arg.lastIndexOf('/') + 1)

/** The fence's refusal of one argv (`null`: no live-LLM eval). `--mode` reads the next token, as the CLI does. */
export function liveLlmEvalWhy(argv: readonly string[]): string | null {
  const names = argv.map(baseName)
  if (names.includes(DX_EVAL))
    return `runs live-LLM scripts/${DX_EVAL} (Design Jam Gate A/B only, never a merge gate)`
  if (!names.includes(GAUNTLET)) return null
  const at = argv.indexOf('--mode')
  const mode = at >= 0 ? argv[at + 1] : undefined
  return mode === SMOKE
    ? null
    : `runs scripts/${GAUNTLET} --mode ${mode ?? '<missing>'} (only --mode ${SMOKE} is $0 in a merge gate)`
}
