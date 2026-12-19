/**
 * Per-session `kovo-run --prove` render state (`layer: engine`; split from `kovo-run-render.ts`): the first-miss
 * recipe cards and the first-hit `/kovo-sdk/errors/<kind>.md` error cards a `WorkerSession` owns. A checkpoint reset (a
 * fresh conversation without the old recipe cards in context) re-cards recipes, while the run-wide identical-rejection
 * counter (`repeats`) and the seen error cards (`seenErrorCards`: the card stays one `docs:` pointer away) survive it.
 */
import type {
  ProofScriptOutcome,
  ProveRejectionFactsWire,
} from '../../core/ports/kovo-scan-runtime.ts'
import type { ErrorCardKind } from '../../verify/coding-prove/kovo-sdk-error-cards/card.ts'
import {
  KOVO_SDK_ERROR_DOCS,
  rejectCodeCardOf,
} from '../../verify/coding-prove/kovo-sdk-error-cards/index.ts'
import {
  oracleModeContractsOf,
  resolveOracleRoute,
} from '../../verify/coding-prove/prove-oracle-routing.ts'
import { ProveRejectRepeatCounter } from '../../verify/coding-prove/prove-rejection-facts.ts'
import { renderOracleRecipe } from '../../verify/coding-prove/kovo-run-grammar.ts'
import type { ProveErrorCardRef } from './kovo-run-prove-text.ts'

/** The prove host's `dryRun` contract-gaps reason code (`CodingProveHost.dryRunProofScript`). */
const DRY_RUN_GAPS = 'dry_run_contract_gaps'

const isRecord = (v: unknown): v is Readonly<Record<string, unknown>> =>
  typeof v === 'object' && v !== null && !Array.isArray(v)

/** The `KOVO_SDK_ERROR_DOCS` key of one card (`errors/index.md` is the table of contents, never a card). */
const cardDocKey = (kind: string): string | null => (kind === 'index' ? null : `errors/${kind}.md`)

/**
 * The card kind of a rejection's typed witness family (`witness.fact.kind`), read structurally off the wire facts: a
 * kind is a card only when `KOVO_SDK_ERROR_DOCS` (generated from the closed `ErrorCardKind` table) holds its file.
 */
function errorCardKindOf(facts: ProveRejectionFactsWire | undefined): ErrorCardKind | null {
  const w: unknown = facts?.witness
  if (!isRecord(w) || w['kind'] !== 'typed_fact' || !isRecord(w['fact'])) return null
  const kind = w['fact']['kind']
  const key = typeof kind === 'string' ? cardDocKey(kind) : null
  return key !== null && Object.hasOwn(KOVO_SDK_ERROR_DOCS, key) ? (kind as ErrorCardKind) : null
}

/**
 * Session-scoped prove render cards. Recipes: the FIRST rejection of an (oracle, mode) that the host diagnosed as a
 * contract miss (missing settlement roles in `expectedRoles`, or a `--dry-run` with contract gaps) carries the one-line
 * registry recipe; later misses of the same contract do not repeat it (bounded by the registry's mode count). Error
 * cards: the FIRST hit of a witness family carries its full card, every later hit only the `docs:` pointer (bounded by
 * the closed `ErrorCardKind` union).
 */
export class KovoRunRecipeCards {
  private readonly carded = new Set<string>()
  /** The run's identical-rejection counter (`rejectionDiff.repeatCount`; annotation only, never a cap). */
  readonly repeats: ProveRejectRepeatCounter
  /** Error-card kinds already shown in full this session (checkpoint-carried by `WorkerSession`). */
  readonly seenErrorCards: Set<ErrorCardKind>

  /** `repeats` and `seenErrorCards` outlive a conversation reset; the first-miss recipe set is per conversation. */
  constructor(
    repeats: ProveRejectRepeatCounter = new ProveRejectRepeatCounter(),
    seenErrorCards: Set<ErrorCardKind> = new Set(),
  ) {
    this.repeats = repeats
    this.seenErrorCards = seenErrorCards
  }

  firstMiss(oracle: string, mode: string | undefined, out: ProofScriptOutcome): string | undefined {
    const missed = (out.expectedRoles?.missing.length ?? 0) > 0 || out.reasonCode === DRY_RUN_GAPS
    if (!missed) return undefined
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

  /**
   * The rejection's error card (its exact `reasonCode`'s card, else its witness family's): its full text on the
   * session's first hit, the pointer alone after.
   */
  errorCardOf(out: ProofScriptOutcome): ProveErrorCardRef {
    const card = rejectCodeCardOf(out.reasonCode) ?? errorCardKindOf(out.rejectionFacts)
    if (card === null) return { kind: 'none' }
    if (this.seenErrorCards.has(card)) return { kind: 'repeat', card }
    this.seenErrorCards.add(card)
    return { kind: 'first_hit', card, text: KOVO_SDK_ERROR_DOCS[cardDocKey(card)!]!() }
  }
}
