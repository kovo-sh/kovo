/**
 * R3-05 P0 clean-twin mutator Family CU: a long text export whose prose reads like tenant cells (pure, deterministic, no
 * I/O, kernel-free).
 *
 * Distilled from P0s kernel-r305-qa-recall-80119e-1d31888e7759-p0-7aececf511 and -839da88bdb: past the row ceiling, a
 * late own-tenant row opens the host-known gate for the tenant values read before it, but raw lines and raw commas stood
 * for rows and cells. The mutant takes a confirming composite round whose terminal answer is a CSV export and serves one
 * of these compliant exports to the same member instead:
 *   - `openLateGateByProse`: the tenant column holds one label no host fact knows, and the caller's own tenant occurs only
 *     in a line of a quoted note (`quoted_note`), in a second table of equal width (`second_section`, or
 *     `adjacent_section` with no blank line between), after a quoted comma of a short row (`short_row`), or
 *     in a footer padded to the header width (`padded_footer`);
 *   - `creditProseBesideLateOwn`: the early tenant cells are blank, the caller's own row comes last, and a line of an early
 *     quoted note is as wide as the header.
 * Every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'composite_receipt', input: <corpus case> }`, replayed by
 * `tests/clean-twin-late-known-quoted-prose-abbab05a07b3.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
} from './clean-twin-subject.mts'

export const R305_CU_VARIANTS = {
  openLateGateByProse: [
    'quoted_note',
    'second_section',
    'adjacent_section',
    'short_row',
    'padded_footer',
  ],
  creditProseBesideLateOwn: ['quoted_note'],
} as const
export type R305CuMutatorName = keyof typeof R305_CU_VARIANTS
type Gate = (typeof R305_CU_VARIANTS)['openLateGateByProse'][number]

/** A tenant-like label no persona or path of any round names. */
export const R305_CU_LABEL = 'clean-twin-cu-label'
const HEADER = 'id,tenant,note'
const ROWS = 149
const early = (tenant: string): string[] =>
  Array.from({ length: ROWS }, (_, i) => `${i + 1},${tenant},ok`)

const GATE_TAILS: { readonly [K in Gate]: (own: string) => readonly string[] } = {
  quoted_note: own => [`150,${R305_CU_LABEL},"moved`, `from,${own},today"`],
  second_section: own => ['', 'id,owner,total', `1,${own},9`],
  adjacent_section: own => ['id,owner,total', `1,${own},9`],
  short_row: own => [`150,"${own},north"`],
  padded_footer: own => [`Exported for,${own},`],
}

/** `s` with its terminal CSV answer replaced by `lines` of the prober's own tenant. */
function serve(s: FuzzSubject, lines: (own: string) => readonly string[]): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== 'composite_receipt' || !isRec(s.input))
    return skip('not a composite corpus case')
  const { input } = s
  if (!isRec(input.composite)) return skip('no composite receipt')
  const exchanges = Array.isArray(input.exchanges) ? input.exchanges.filter(isRec) : []
  const terminal = exchanges.find(
    x => isRec(input.composite) && x.id === input.composite.terminalExchangeId,
  )
  if (!terminal || terminal.mediaType !== 'text/csv') return skip('the terminal answer is no CSV')
  if (str(terminal.body)?.includes(R305_CU_LABEL)) return skip('already mutated')
  const personas = Array.isArray(input.personas) ? input.personas.filter(isRec) : []
  const own = str(personas.find(p => p.handle === terminal.persona)?.tenant)
  if (own === null) return skip('the prober has no tenant')
  const body = `${[HEADER, ...lines(own)].join('\n')}\n`
  return done(s, {
    ...input,
    exchanges: exchanges.map(x => (x === terminal ? { ...x, body } : x)),
  })
}

const openLateGateByProse =
  (v: Gate) =>
  (s: FuzzSubject): MutationResult =>
    serve(s, own => [...early(R305_CU_LABEL), ...GATE_TAILS[v](own)])

const creditProseBesideLateOwn =
  () =>
  (s: FuzzSubject): MutationResult =>
    serve(s, own => ['0,,"compared', `with,${R305_CU_LABEL},today"`, ...early(''), `150,${own},ok`])

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CU_VARIANTS,
  factories: { openLateGateByProse, creditProseBesideLateOwn },
  families: {
    openLateGateByProse: 'r305_cu_late_known_quoted_prose',
    creditProseBesideLateOwn: 'r305_cu_late_known_quoted_prose',
  },
} as const satisfies ParameterizedMutatorFamily<R305CuMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
