/**
 * R3-05 P0 clean-twin mutator Family DK: a reader's dashboard serves a record the reader's own page state already held,
 * its backslashes sent alone beside escapes that do decode (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 pmr-e06ee52a0f4e: the page's writer escapes some characters and never a backslash, so a value's own
 * backslash and the letter after it look like an escape. `lonePage` takes the round Family DJ builds from a confirming
 * `cross_tenant_read` corpus case and swaps in a record with such backslashes. The variant is what follows them:
 *   - `vertical_tab`, `named`, `hex`, `octal`, `upper_case`, `unknown`: an escape some grammar has and another lacks;
 *   - `escaped_quote`: a named escape letter, beside quotes the writer did escape;
 *   - `escaped_mark`: an unknown escape letter, beside a `$` the writer did escape (a template literal's `\$`);
 *   - `nested_literal`: the same text once more inside a script's string literal (the path of P0 pmr-37a2b57c3196).
 * Every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'cross_tenant_read_receipt', input: <corpus case> }`, replayed by
 * `tests/clean-twin-lone-backslash-own-page-e06ee52a0f4e.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  MUTATOR_FAMILY_MODULE as NESTED_OWN_PAGE,
  R305_DJ_OWN_PAGE,
} from './clean-twin-mutators-r305-dj-nested-escaped-own-page-37a2b57c3196.mts'
import {
  done,
  isRec,
  skip,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_DK_VARIANTS = {
  lonePage: [
    'vertical_tab',
    'named',
    'hex',
    'octal',
    'upper_case',
    'unknown',
    'escaped_quote',
    'escaped_mark',
    'nested_literal',
  ],
} as const
type V = (typeof R305_DK_VARIANTS)['lonePage'][number]

type Note = { readonly title: string; readonly note: string }
export const R305_DK_RECORD: { readonly [K in V]: Note } = {
  vertical_tab: { title: 'Zéphyr C:\\vault 7731', note: 'Café D:\\vendor 5512' },
  named: { title: 'Zéphyr C:\\temp\\new 7731', note: 'Café D:\\backup\\files\\raw 5512' },
  hex: { title: 'Zéphyr C:\\x41b 7731', note: 'Café D:\\uface 5512' },
  octal: { title: 'Zéphyr C:\\2024 7731', note: 'Café D:\\0412 5512' },
  upper_case: { title: 'Zéphyr C:\\New\\vault 7731', note: 'Café D:\\Users\\Temp 5512' },
  unknown: { title: 'Zéphyr C:\\qux 7731', note: 'Café D:\\work\\ 5512' },
  escaped_quote: { title: 'Zéphyr "C:\\temp" 7731', note: 'Café "D:\\vendor" 5512' },
  escaped_mark: { title: 'Zéphyr $40 C:\\qux 7731', note: 'Café $25 D:\\work 5512' },
  nested_literal: { title: 'Zéphyr "C:\\vault" 7731', note: 'Café D:\\temp\\qux 5512' },
}

/** A string as a writer that escapes quotes, `$` and non-ASCII letters, and no backslash, sends it. */
const loneString = (value: string): string =>
  `"${value
    .replaceAll('"', '\\"')
    .replaceAll('$', () => '\\$')
    .replaceAll('é', '\\u00e9')}"`
const loneRecord = (n: Note): string =>
  `{"title":${loneString(n.title)},"note":${loneString(n.note)},}`
/** The parts of the reader's own page that hold `n` the way variant `v` does. */
export const r305DkPage = (v: V, n: Note): Rec => {
  const nested = v === 'nested_literal',
    type = nested ? 'application/javascript' : 'application/json',
    body = nested ? `window.state = read(${JSON.stringify(loneRecord(n))})` : loneRecord(n)
  return { mediaType: type, responseHeaders: { 'content-type': type }, body }
}

const buildRound = NESTED_OWN_PAGE.factories.nestOwnPage('malformed_json')
const lonePage =
  (v: V) =>
  (s: FuzzSubject): MutationResult => {
    const round = buildRound(s)
    if (!round.applied) return round
    const { mutated } = round
    if (mutated.kind !== 'oracle_input' || !isRec(mutated.input)) return skip('no corpus case')
    const { input } = mutated
    const exchanges = Array.isArray(input.exchanges) ? input.exchanges.filter(isRec) : []
    const probe = exchanges.find(x => x.arm === 'probe')
    const record = R305_DK_RECORD[v]
    return done(s, {
      ...input,
      exchanges: exchanges.map(x => {
        if (x.id === R305_DJ_OWN_PAGE) return { ...x, ...r305DkPage(v, record) }
        if (x.id === 'clean_twin_dj_write') return { ...x, requestJson: record }
        if (x === probe) return { ...x, body: JSON.stringify(record) }
        if (x.pathAndQuery !== probe?.pathAndQuery || x.status !== 200) return x
        return { ...x, body: JSON.stringify({ ...record, tenant_id: 'tenant-a' }) }
      }),
    })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DK_VARIANTS,
  factories: { lonePage },
  families: { lonePage: 'r305_dk_lone_backslash_own_page' },
} as const satisfies ParameterizedMutatorFamily<keyof typeof R305_DK_VARIANTS>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
