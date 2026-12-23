/**
 * Per-session `kovo-run --prove` render state (`layer: engine`; split from `kovo-run-render.ts`): the first-miss
 * registry recipe lines a `WorkerSession` owns. A checkpoint reset (a fresh conversation without the old recipes in
 * context) re-cards recipes, while the run-wide identical-rejection counter (`repeats`) survives it.
 */
import type { ProofScriptOutcome } from '../../core/ports/kovo-scan-runtime.ts'
import {
  oracleModeContractsOf,
  resolveOracleRoute,
} from '../../verify/coding-prove/prove-oracle-routing.ts'
import { ProveRejectRepeatCounter } from '../../verify/coding-prove/prove-rejection-facts.ts'
import { renderOracleRecipe } from '../../verify/coding-prove/kovo-run-grammar.ts'

/**
 * Session-scoped prove recipes: the FIRST rejection of an (oracle, mode) whose settlement reported missing roles
 * (`expectedRoles.missing`) carries the one-line registry recipe; later misses of the same contract do not repeat the
 * recipe (bounded by the registry's mode count). The missing-roles guidance itself is never suppressed: every miss
 * renders its `roles:` line and persists it in `p<N>.json` (`proveDiagnosticsOf`).
 */
export class KovoRunRecipeCards {
  private readonly carded = new Set<string>()
  /** The run's identical-rejection counter (`rejectionDiff.repeatCount`; annotation only, never a cap). */
  readonly repeats: ProveRejectRepeatCounter

  /** `repeats` outlives a conversation reset; the recipe set is per conversation. */
  constructor(repeats: ProveRejectRepeatCounter = new ProveRejectRepeatCounter()) {
    this.repeats = repeats
  }

  firstMiss(oracle: string, mode: string | undefined, out: ProofScriptOutcome): string | undefined {
    if ((out.expectedRoles?.missing.length ?? 0) === 0) return undefined
    const route = resolveOracleRoute(oracle)
    const modes = oracleModeContractsOf(oracle, mode)
    if (route === null || modes.length === 0) return undefined
    const required = out.expectedRoles?.required.join(' ')
    const m = modes.find(x => x.requiredRoles.join(' ') === required) ?? modes[0]!
    const key = `${route.canonical} ${m.mode}`
    if (this.carded.has(key)) return undefined
    this.carded.add(key)
    return renderOracleRecipe(route.canonical, m)
  }
}
