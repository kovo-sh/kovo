/**
 * PROVE-DX W1: the typed shape and renderer of one `/kovo-sdk/errors/<kind>.md` card (`layer: verify`, pure). A card
 * documents one `RoundRejectFacts` family (`rejectionDiff.witness.fact.kind`) with exactly three parts: a field
 * glossary keyed by the ADT's own fields (a new field fails to compile until glossed), the role table of its example's
 * registry contract (rendered from `oracleModeContractsOf`, never hand-kept), and one SDK v2 proof-script example that
 * the contract test type-checks against `kovo.d.ts` and the host preflight.
 */
import { renderOracleRecipe } from '../kovo-run-grammar.ts'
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
  const route = resolveOracleRoute(oracle)
  const rows = oracleModeContractsOf(oracle, mode)
  if (route === null || rows.length !== 1)
    throw new Error(`error card: ${oracle} --mode ${mode} resolves ${rows.length} registry rows`)
  return { canonical: route.canonical, row: rows[0]! }
}

/** `| role | required | synonyms |` rows of the registry contract, required roles first (registry order). */
export function errorCardRoleRows(oracle: string, mode: string): readonly string[] {
  const { row } = contractOf(oracle, mode)
  const cells = (role: string, required: boolean) =>
    `| ${role} | ${required} | ${(row.roleAliases[role] ?? []).join(', ')} |`
  return [
    ...row.requiredRoles.map(r => cells(r, true)),
    ...row.optionalRoles.map(r => cells(r, false)),
  ]
}

/** The `## Roles:` recipe + registry role table and the SDK v2 example every card ends with. */
export function contractAndExampleLines(oracle: string, mode: string, example: string): string[] {
  const { canonical, row } = contractOf(oracle, mode)
  return [
    `## Roles: \`${renderOracleRecipe(canonical, row)}\``,
    '',
    '| role | required | synonyms |',
    '| --- | --- | --- |',
    ...errorCardRoleRows(oracle, mode),
    '',
    '```ts',
    example.trimEnd(),
    '```',
    '',
  ]
}

/** The card's Markdown: glossary, recipe + role table, SDK v2 example. */
export function renderErrorCard<K extends WitnessCardKind>(card: KovoSdkErrorCard<K>): string {
  const glossary: readonly (readonly [string, string])[] = Object.entries(card.fields)
  return [
    `# ${card.kind}`,
    '',
    `\`rejectionDiff.witness.fact.kind === '${card.kind}'\`; the verdict's \`why:\` / \`fix:\` lines render these fields.`,
    '',
    '| field | meaning |',
    '| --- | --- |',
    ...glossary.map(([f, gloss]) => `| \`${f}\` | ${gloss} |`),
    '',
    ...contractAndExampleLines(card.oracle, card.mode, card.example),
  ].join('\n')
}
