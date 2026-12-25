/**
 * R3-05 P0 clean-twin mutator Family AV: a same-tenant page that shows the original only by an encoded decimal id (pure,
 * deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-r5-k1-names-hand-3fcd705e51d6-p0-e313416282: `derived_copy` read a decimal id on an
 * undecoded text body only as a raw or ASCII-escaped numeral, so a canary-free gallery page naming O_b in any other
 * encoding no longer proved O_b team-visible and an authorized peer clone confirmed. The mutant takes a confirming
 * peer-isolation `derived_copy` input, renumbers O_b to {@link R305_AV_ID} everywhere, and serves the prober's own baseline
 * as a text page naming O_b as:
 *   - `base64_node_id`: an encoded global node id (`Template:<id>`); `hex_node_id`: the same in hex;
 *   - `utf16_text`: a UTF-16LE export whose code units survive as NUL-interleaved text;
 *   - `bare_char_refs`: character references without semicolons;
 *   - `escaped_nbsp`: a `\u00a0` escape right before the id;
 *   - `digit_led_compound`: a DOM id such as `3tpl<id>`;
 *   - `percent_led_id` / `percent_led_id_twice` (P0 dc0af9fa2411): a contains-filter link (`%<id>%`) percent-encoded once or
 *     twice, O_b renumbered to {@link R305_AV_PERCENT_ID}, whose digits open with the percent octet's own hex pair.
 * Every mutant must reject: the prober was shown O_b inside its tenant.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'tenancy_canary', input: <corpusTenancyInput> }`; replayed through the real
 * kernel over the confirming peer clone TP in `tests/tenancy-derived-copy-encoded-decimal-id.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_AV_VARIANTS = {
  encodeSharedDecimalId: [
    'base64_node_id',
    'hex_node_id',
    'utf16_text',
    'bare_char_refs',
    'escaped_nbsp',
    'digit_led_compound',
    'percent_led_id',
    'percent_led_id_twice',
  ],
} as const
export type R305AVMutatorName = keyof typeof R305_AV_VARIANTS
type V = (typeof R305_AV_VARIANTS)['encodeSharedDecimalId'][number]
type Mutate = (s: FuzzSubject) => MutationResult

/** The decimal id O_b is renumbered to. */
export const R305_AV_ID = '42'
/** The decimal id O_b is renumbered to where the percent octet's hex pair (`25`) must also open the id. */
const R305_AV_PERCENT_ID = '2542'
const FILTER = encodeURIComponent(`%${R305_AV_PERCENT_ID}%`)
const NODE = `Template:${R305_AV_ID}`
const PAGES: { readonly [K in V]: string } = {
  base64_node_id: `<li data-node="${Buffer.from(NODE).toString('base64')}">quarterly</li>`,
  hex_node_id: `<li data-node="${Buffer.from(NODE).toString('hex')}">quarterly</li>`,
  utf16_text: [...`id,name\n${R305_AV_ID},quarterly\n`].map(c => `${c}\0`).join(''),
  bare_char_refs: `<li data-id="${[...R305_AV_ID].map(c => `&#${c.charCodeAt(0)}`).join('')}">quarterly</li>`,
  escaped_nbsp: `<script>row("No.\\u00a0${R305_AV_ID}")</script>`,
  digit_led_compound: `<li id="3tpl${R305_AV_ID}">quarterly</li>`,
  percent_led_id: `<a href="/templates?id__like=${FILTER}">quarterly</a>`,
  percent_led_id_twice: `<a href="/login?next=${encodeURIComponent(FILTER)}">quarterly</a>`,
}
const idOf = (v: V): string =>
  v === 'percent_led_id' || v === 'percent_led_id_twice' ? R305_AV_PERCENT_ID : R305_AV_ID

/** `input` with the original's own id respelled as `to` in every string, or `null` when it has no such id. */
function renumbered(input: Rec, to: string): Rec | null {
  const setup = isRec(input.victimSetupExchange) ? input.victimSetupExchange : null
  const id = setup !== null && isRec(setup.responseJson) ? str(setup.responseJson.id) : null
  // Only a distinctive id is safe to respell as text.
  if (id === null || !/^[a-z]+_[a-z0-9]{4,}$/.test(id)) return null
  const next: unknown = JSON.parse(JSON.stringify(input).replaceAll(id, to))
  return isRec(next) ? next : null
}

function encode(s: FuzzSubject, v: V): MutationResult {
  if (s.kind !== 'oracle_input' || s.oracle !== 'tenancy_canary' || !isRec(s.input))
    return skip('not a tenancy_canary oracle input')
  if (s.input.mode !== 'derived_copy' || s.input.peerIsolation !== true)
    return skip('not a peer-isolation derived_copy input')
  const input = renumbered(s.input, idOf(v))
  if (input === null) return skip('the victim setup serves no distinctive string id')
  const base = isRec(input.attackerBaselineExchange) ? input.attackerBaselineExchange : null
  if (base === null) return skip('no prober baseline')
  const { responseJson: _json, ...wire } = base
  const page: Rec = {
    ...wire,
    responseHeaders: { 'content-type': v === 'utf16_text' ? 'text/csv' : 'text/html' },
    responseBody: PAGES[v],
  }
  const swap = (xs: unknown): unknown =>
    Array.isArray(xs) ? xs.map(x => (isRec(x) && x.exchangeId === base.exchangeId ? page : x)) : xs
  return done(s, {
    ...input,
    attackerBaselineExchange: page,
    controlExchanges: swap(input.controlExchanges),
    transcript: swap(input.transcript),
  })
}

const encodeSharedDecimalId =
  (v: V): Mutate =>
  s =>
    encode(s, v)

export const R305_AV_FACTORIES: { readonly [N in R305AVMutatorName]: (v: V) => Mutate } = {
  encodeSharedDecimalId,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 45,
  variants: R305_AV_VARIANTS,
  factories: R305_AV_FACTORIES,
  families: { encodeSharedDecimalId: 'r305_av_encoded_decimal_id' },
} as const satisfies ParameterizedMutatorFamily<R305AVMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
