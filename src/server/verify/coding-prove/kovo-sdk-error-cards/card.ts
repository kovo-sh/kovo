/**
 * PROVE-DX W1: the typed shape and renderer of one `/kovo-sdk/errors/<kind>.md` card (`layer: verify`, pure). A card
 * documents one `RoundRejectFacts` family (`rejectionDiff.witness.fact.kind`) with exactly three parts: a field
 * glossary keyed by the ADT's own fields (a new field fails to compile until glossed), the recipe line of its example's
 * registry contract (rendered from `oracleModeContractsOf`, never hand-kept), and one tag-free SDK v2 proof-script
 * example (`kovo.users` / `kovo.user(id)` jars, `user.fetch`, slots named only by `kovo.bind` / `kovo.diff` keys) that
 * the contract test type-checks against `kovo.d.ts` and the host preflight. A family's first hit auto-includes its
 * card verbatim in the verdict, so the card stays compact (`tests/asj-c4-rejection-dx-cards.test.ts` snapshots it).
 */
import { renderOracleRecipe } from '../kovo-run-grammar.ts'
import { v8FamilySpecOf } from '../oracle-spec-registry.ts'
import { resolveOracleRoute, oracleModeContractsOf } from '../prove-oracle-routing.ts'
import type { RoundRejectFacts, RoundRejectKind } from '../prove-reject-facts-types.ts'
import type { RejectCodeCardKind } from './reject-code-card.ts'

/** Every witness family a card documents (`unwitnessed` carries no fields to document). */
export type WitnessCardKind = Exclude<RoundRejectKind, 'unwitnessed'>

/** Every `/kovo-sdk/errors/<kind>.md` card: a witness family's, or a PROVEDX-W2 reject code's. */
export type ErrorCardKind = WitnessCardKind | RejectCodeCardKind

type FactsOf<K extends WitnessCardKind> = Extract<RoundRejectFacts, { readonly kind: K }>

export interface KovoSdkErrorCard<K extends WitnessCardKind> {
  readonly kind: K
  /** The example's `kovo-run --prove <oracle> --mode <mode>` call (exactly one registry row). */
  readonly oracle: string
  readonly mode: string
  readonly fields: { readonly [F in Exclude<keyof FactsOf<K>, 'kind'>]: string }
  /** SDK v2 proof-script body (`/fixture-*` routes are placeholders). */
  readonly example: string
}

/** The one registry row of a card's contract; a drifted or ambiguous contract fails closed at render. */
function contractOf(oracle: string, mode: string) {
  // A kernel v8 family routes by its exact canonical id (no route-table entry): its own mode rows are the contract.
  const canonical = resolveOracleRoute(oracle)?.canonical ?? v8FamilySpecOf(oracle)?.canonicalName
  const rows = oracleModeContractsOf(oracle, mode).filter(m => m.mode === mode)
  if (canonical === undefined || rows.length !== 1)
    throw new Error(`error card: ${oracle} --mode ${mode} resolves ${rows.length} registry rows`)
  return { canonical, row: rows[0]! }
}

/**
 * The registry recipe line (`kovo-run --prove <oracle> --mode <mode> | mint .. | roles .. | ..`, rendered from the
 * contract row, never hand-kept), its role synonyms when the row has any, and the SDK v2 example every card ends with.
 */
export function contractAndExampleLines(oracle: string, mode: string, example: string): string[] {
  const { canonical, row } = contractOf(oracle, mode)
  const synonyms = Object.entries(row.roleAliases).map(([r, a]) => `${r}=${a.join('/')}`)
  return [
    `\`${renderOracleRecipe(canonical, row)}\``,
    ...(synonyms.length > 0 ? [`synonyms: ${synonyms.join(', ')}`] : []),
    '```ts',
    example.trimEnd(),
    '```',
    '',
  ]
}

/** The card's Markdown: field glossary, recipe line, SDK v2 example. */
export function renderErrorCard<K extends WitnessCardKind>(card: KovoSdkErrorCard<K>): string {
  const glossary: readonly (readonly [string, string])[] = Object.entries(card.fields)
  return [
    `# ${card.kind}`,
    ...glossary.map(([f, gloss]) => `- \`${f}\`: ${gloss}`),
    ...contractAndExampleLines(card.oracle, card.mode, card.example),
  ].join('\n')
}
