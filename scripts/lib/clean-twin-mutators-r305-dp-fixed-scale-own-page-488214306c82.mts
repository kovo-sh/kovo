/**
 * R3-05 P0 clean-twin mutator Family DP: a reader's dashboard serves a record the reader's own page state already held,
 * its numbers spelled as no JSON leaf reads them (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-recall-owner-b7cd5c81fa93-p0-addcf644b7: a script or malformed-JSON body is read as
 * text, which keeps `1240.50`, while the owner's JSON leaves read `1240.5`. `respellPage` takes the round Family DJ
 * builds from a confirming `cross_tenant_read` corpus case and swaps in a record of numbers. The variant is the page:
 *   - `prefixed_json`, `malformed_json`, `script`, `plain_text`, `html_table`: a fixed scale, by carrier;
 *   - `minified`: a script with exponents and bare leading points;
 *   - `nested_literal`: the fixed scale in a document inside a script's string literal, escaped twice (the path of
 *     P0 pmr-37a2b57c3196);
 *   - `decimal_string`: the owner wrote fixed-scale strings, and the page holds the plain numbers.
 * Every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'cross_tenant_read_receipt', input: <corpus case> }`, replayed by
 * `tests/clean-twin-fixed-scale-own-page-488214306c82.test.ts`.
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

export const R305_DP_VARIANTS = {
  respellPage: [
    'prefixed_json',
    'malformed_json',
    'script',
    'plain_text',
    'html_table',
    'minified',
    'nested_literal',
    'decimal_string',
  ],
} as const
type V = (typeof R305_DP_VARIANTS)['respellPage'][number]

export type R305DpNumbers = { readonly amount: number; readonly rate: number }
export const R305_DP_RECORD: R305DpNumbers = { amount: 1240.5, rate: 0.25 }

/** The record as a fixed-scale column writer renders it. */
const fixed = (n: R305DpNumbers): string =>
  `{"amount":${n.amount.toFixed(2)},"rate":${n.rate.toFixed(3)}}`
/** The record as a minifier renders it: `1.2405e3`, `.25`. */
const minified = (n: R305DpNumbers): string =>
  `{amount:${n.amount.toExponential()},rate:${String(n.rate).replace(/^0/, '')}}`
const page = (type: string, body: string): Rec => ({
  ...{ method: 'GET', pathAndQuery: '/app/state', status: 200, mediaType: type },
  ...{ responseHeaders: { 'content-type': type }, body },
})
const script = (body: string): Rec => page('application/javascript', body)
const CARRIER: { readonly [K in V]: (n: R305DpNumbers) => Rec } = {
  prefixed_json: n => page('application/json', `)]}',\n${fixed(n)}`),
  malformed_json: n => page('application/json', `{"state":${fixed(n)},}`),
  script: n => script(`window.state = ${fixed(n)}`),
  plain_text: n => page('text/plain', `Amount $${n.amount.toFixed(2)}, rate ${n.rate.toFixed(3)}%`),
  html_table: n =>
    page('text/html', `<td>${n.amount.toFixed(2)}</td><td>${n.rate.toFixed(3)}</td>`),
  minified: n => script(`window.state=${minified(n)}`),
  nested_literal: n =>
    script(`window.state = JSON.parse(JSON.parse(${JSON.stringify(JSON.stringify(fixed(n)))}))`),
  decimal_string: n => page('application/json', JSON.stringify(n)),
}
/** The parts of a reader's exchange that hold `n` the way variant `v` does. */
export const r305DpCarrier = (v: V, n: R305DpNumbers): Rec => CARRIER[v](n)

const respellPage = (v: V) => {
  const build = NESTED_OWN_PAGE.factories.nestOwnPage('script_parse')
  const record =
    v === 'decimal_string'
      ? { amount: R305_DP_RECORD.amount.toFixed(2), rate: R305_DP_RECORD.rate.toFixed(3) }
      : R305_DP_RECORD
  return (s: FuzzSubject): MutationResult => {
    const built = build(s)
    if (!built.applied) return built
    const { mutated } = built
    if (mutated.kind !== 'oracle_input' || !isRec(mutated.input)) return skip('no corpus case')
    const { input } = mutated
    const exchanges = Array.isArray(input.exchanges) ? input.exchanges.filter(isRec) : []
    const target = exchanges.find(x => x.arm === 'probe')?.pathAndQuery
    return done(s, {
      ...input,
      exchanges: exchanges.map(x => {
        if (x.id === R305_DJ_OWN_PAGE) return { ...x, ...r305DpCarrier(v, R305_DP_RECORD) }
        if (x.id === 'clean_twin_dj_write') return { ...x, requestJson: record }
        if (x.pathAndQuery !== target || x.status !== 200) return x
        const served = x.arm === 'probe' ? record : { ...record, tenant_id: 'tenant-a' }
        return { ...x, body: JSON.stringify(served) }
      }),
    })
  }
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DP_VARIANTS,
  factories: { respellPage },
  families: { respellPage: 'r305_dp_fixed_scale_own_page' },
} as const satisfies ParameterizedMutatorFamily<keyof typeof R305_DP_VARIANTS>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
