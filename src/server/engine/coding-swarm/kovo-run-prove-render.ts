/**
 * Per-session `kovo-run --prove` render state (`layer: engine`; split from `kovo-run-render.ts`): the first-miss
 * registry recipe lines and the first-hit worked examples a `WorkerSession` owns. A checkpoint reset (a fresh
 * conversation without the old text in context) shows both again, while the run-wide identical-rejection counter
 * (`repeats`) survives it. Also the one `[host fact]` line of a verdict ({@link withPriorRoundFacts}).
 */
import type { ProofScriptOutcome } from '../../core/ports/kovo-scan-runtime.ts'
import {
  oracleModeContractsOf,
  resolveOracleRoute,
} from '../../verify/coding-prove/prove-oracle-routing.ts'
import { ProveRejectRepeatCounter } from '../../verify/coding-prove/prove-rejection-facts.ts'
import { renderOracleRecipe } from '../../verify/coding-prove/kovo-run-grammar.ts'
import {
  REJECT_EXAMPLES,
  type RejectExampleId,
} from '../../verify/coding-prove/prove-reject-plain-text.ts'
import { QUEUED_FOR_REVIEW, sealedCells } from './policy-seal-facts.ts'
import type { PriorRoundFacts } from './policy-sealed-leads.ts'

/** A rejection's worked example: its whole script on the conversation's first hit, else the run that printed it. */
export type ProveExampleCard =
  | { readonly kind: 'full'; readonly id: RejectExampleId; readonly script: string }
  | { readonly kind: 'shown_in'; readonly id: RejectExampleId; readonly savedSeq: number }

/**
 * Session-scoped prove recipes: the FIRST rejection of an (oracle, mode) whose settlement reported missing roles
 * (`expectedRoles.missing`) carries the one-line registry recipe; later misses of the same contract do not repeat the
 * recipe (bounded by the registry's mode count). The missing-roles guidance itself is never suppressed: every miss
 * renders its `roles:` line and persists it in `p<N>.json` (`proveDiagnosticsOf`). A faulted round (a thrown
 * script) reports no role contract, so it never uses up the recipe.
 */
export class KovoRunRecipeCards {
  private readonly carded = new Set<string>()
  /** The `p<N>` whose verdict printed each example in this conversation. */
  private readonly examples = new Map<RejectExampleId, number>()
  /** The run's identical-rejection counter (`rejectionDiff.repeatCount`; annotation only, never a cap). */
  readonly repeats: ProveRejectRepeatCounter

  /** `repeats` outlives a conversation reset; the recipe and example sets are per conversation. */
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

  /** The example of the proof verdict staged as `p<savedSeq>`; only a proof verdict asks, never an explore round. */
  exampleFor(id: RejectExampleId, savedSeq: number): ProveExampleCard {
    const shownIn = this.examples.get(id)
    if (shownIn !== undefined) return { kind: 'shown_in', id, savedSeq: shownIn }
    this.examples.set(id, savedSeq)
    return { kind: 'full', id, script: REJECT_EXAMPLES[id] }
  }
}

/** `[host fact] GET /api/items/:id: sealed=mia:tenancy_canary(w1:p1) ...; 2 earlier <oracle> rounds ... ended in the same <reason>`. */
function priorRoundLine({ operation, seals, sameEnd }: PriorRoundFacts): string {
  const sealed = sealedCells(seals).map(
    cell => `already ${cell} for the policy review (access control; ${QUEUED_FOR_REVIEW})`,
  )
  const ended = (end: NonNullable<PriorRoundFacts['sameEnd']>): string => {
    const { count, oracle, reasonCode, lastRoundId, isHostBlock } = end
    const rounds = `${count} earlier ${oracle} round${count === 1 ? '' : 's'} of this run`
    const block = isHostBlock ? ', a host structural_block, not a script error' : ''
    return `${rounds} ended in the same ${reasonCode} (last ${lastRoundId})${block}`
  }
  const facts = [...sealed, ...(sameEnd === null ? [] : [ended(sameEnd)])]
  return `[host fact] ${operation}: ${facts.join('; ')}`
}

/**
 * `out` with what the run already held on its operation as its first host `hint` line, which text and `--json` both print: the
 * lines after it may say how to prove an operation that is not sealed yet.
 */
export function withPriorRoundFacts(
  out: ProofScriptOutcome,
  prior: PriorRoundFacts | null,
): ProofScriptOutcome {
  if (prior === null) return out
  const line = priorRoundLine(prior)
  return { ...out, hint: out.hint === undefined ? line : `${line}\n${out.hint}` }
}
