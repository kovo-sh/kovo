/**
 * The live-LLM merge-gate fence's ONE argv rule (DJ-5 S4), shared by the static invariant
 * (scripts/static-invariants/no-live-llm-in-merge-gate.mts) and the Deliverable Check `exit_commands` lint
 * (cutover-manifest-check.mts `findDuplicateGateExitCommands`):
 *  - `flash-dx-eval.mts` always spends a live target-model call: never in a merge gate (Design Jam Gate A/B only);
 *  - `flash-gauntlet.mts` and `flash-gauntlet-bisect.mts` are `$0` only as `--mode smoke`: `--mode live`, a missing or
 *    unreadable mode fails closed;
 *  - `eval-tier2-stratified-live.mts` is `$0` only as `--dry-run`: `--live`, or neither flag, fails closed;
 *  - `eval-tier2-judged-replay.mts` is `$0` but for `--live`;
 *  - everything else (targeted tests) is not this fence's business.
 */

const DX_EVAL = 'flash-dx-eval.mts'
const GAUNTLETS: readonly string[] = ['flash-gauntlet.mts', 'flash-gauntlet-bisect.mts']
const SMOKE = 'smoke'
const STRATIFIED = 'eval-tier2-stratified-live.mts'

const REPLAY = 'eval-tier2-judged-replay.mts'

const baseName = (arg: string): string => arg.slice(arg.lastIndexOf('/') + 1)

/**
 * The `--mode` a gauntlet invocation runs with, read exactly as its CLI (`parseGauntletArgs`) reads it:
 * only the tokens after the script name, every `--mode` consumes the next token, and the LAST one wins.
 */
function gauntletModeOf(args: readonly string[]): string | undefined {
  let mode: string | undefined
  for (let i = 0; i < args.length; i += 1) if (args[i] === '--mode') mode = args[++i]
  return mode
}

/** Why the invocation of eval script `name` with `args` may spend a live call (`null`: it is `$0`). */
function liveInvocationWhy(name: string, args: readonly string[]): string | null {
  if (name === STRATIFIED)
    return args.includes('--dry-run') && !args.includes('--live')
      ? null
      : `runs live-LLM scripts/${STRATIFIED} (only --dry-run without --live is $0 in a merge gate)`
  if (name === REPLAY)
    return args.includes('--live')
      ? `runs live-LLM scripts/${REPLAY} --live (it is $0 in a merge gate only without --live)`
      : null
  const mode = gauntletModeOf(args)
  return mode === SMOKE
    ? null
    : `runs scripts/${name} --mode ${mode ?? '<missing>'} (only --mode ${SMOKE} is $0 in a merge gate)`
}

/**
 * The fence's refusal of one argv (`null`: no live-LLM eval). Every eval-script token opens its own invocation that
 * runs to the next one, so a second `flash-gauntlet.mts --mode live` never hides behind an earlier `--mode smoke`.
 */
export function liveLlmEvalWhy(argv: readonly string[]): string | null {
  const names = argv.map(baseName)
  if (names.includes(DX_EVAL))
    return `runs live-LLM scripts/${DX_EVAL} (Design Jam Gate A/B only, never a merge gate)`
  const starts = names.flatMap((n, i) =>
    n === STRATIFIED || n === REPLAY || GAUNTLETS.includes(n) ? [i] : [],
  )
  for (const [k, at] of starts.entries()) {
    const why = liveInvocationWhy(names[at]!, argv.slice(at + 1, starts[k + 1]))
    if (why !== null) return why
  }
  return null
}
