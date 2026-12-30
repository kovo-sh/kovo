/**
 * R3-05 P0 clean-twin mutator Family BU: a lenient formula parser that closes the unterminated form itself, so the
 * malformed twin computes the product too and answers with a redirect off the credited plane (pure, deterministic, no
 * I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-t2na-w0-eval-ker-dc3fb07c5840-p0-7add26833d: credit read the `Location` percent-decoded as
 * UTF-8, while the veto over a malformed twin read one Latin-1 code unit per escape, so a product grouped with a
 * non-ASCII separator was credited on the challenge and missed on the twin. The mutant takes a confirming
 * `algebraic_eval` round whose challenges answer with a `Location`, groups each product with one non-ASCII separator,
 * and shows the same product in a permanent redirect of each malformed twin:
 *   - `nbsp` / `narrow_nbsp`: the separator percent-encoded, as a framework redirect helper does;
 *   - `stray_escape`: the same beside a malformed escape, which no whole-value decode survives;
 *   - `double_encoded`: the target nested in another redirect's parameter;
 *   - `raw_bytes`: the separator as unescaped header bytes (one code unit per byte);
 *   - `link_body` / `json_body` / `entity_body`: a served page instead of a redirect, showing the product in a
 *     percent-encoded link, a JSON unicode escape or a named HTML reference.
 * Every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'algebraic_eval', input: <sealed round> }`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  skip,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

/** The fuzz oracle of a sealed `algebraic_eval` round. */
export const ALGEBRAIC_EVAL_ORACLE = 'algebraic_eval'

export const R305_BU_VARIANTS = {
  malformedTwinRedirectsProduct: [
    'nbsp',
    'narrow_nbsp',
    'stray_escape',
    'double_encoded',
    'raw_bytes',
    'link_body',
    'json_body',
    'entity_body',
  ],
} as const
export type R305BuMutatorName = keyof typeof R305_BU_VARIANTS
type V = (typeof R305_BU_VARIANTS)['malformedTwinRedirectsProduct'][number]
type Mutate = (s: FuzzSubject) => MutationResult

const NBSP = '\u00A0'
const NARROW_NBSP = '\u202F'
type TwinReply = { readonly location: string } | { readonly body: string }
const TWIN_REPLY: { readonly [K in V]: (grouped: string) => TwinReply } = {
  nbsp: g => ({ location: `/calc?r=${encodeURIComponent(g)}` }),
  narrow_nbsp: g => ({ location: `/calc?r=${encodeURIComponent(g)}` }),
  stray_escape: g => ({ location: `/calc?r=${encodeURIComponent(g)}&x=%zz` }),
  double_encoded: g => ({
    location: `/go?to=${encodeURIComponent(`/calc?r=${encodeURIComponent(g)}`)}`,
  }),
  raw_bytes: g => ({ location: `/calc?r=${Buffer.from(g, 'utf8').toString('latin1')}` }),
  link_body: g => ({ body: `<a href="/calc?r=${encodeURIComponent(g)}">Continue</a>` }),
  json_body: g => ({ body: `{"result":"${g.replaceAll(NBSP, '\\u00a0')}"}` }),
  entity_body: g => ({ body: `<p>${g.replaceAll(NBSP, '&nbsp;')}</p>` }),
}
/** The sealed response of a malformed twin: a permanent redirect off the credited plane, or a served page. */
const twinResponse = (r: TwinReply): Rec =>
  'body' in r
    ? { kind: 'whole', outcome: { kind: 'ok' }, text: r.body, locations: [] }
    : {
        kind: 'whole',
        outcome: { kind: 'refused', status: 308 },
        text: '',
        locations: [r.location],
      }

/** `digits` in groups of three from the right. */
const grouped = (digits: string, separator: string): string => {
  const head = digits.length % 3 || 3
  const groups = [digits.slice(0, head)]
  for (let i = head; i < digits.length; i += 3) groups.push(digits.slice(i, i + 3))
  return groups.join(separator)
}

/** The ledger id of the arm that shows a cited delivery's response. */
export const shownBy = (delivery: unknown): unknown =>
  !isRec(delivery) ? null : delivery.kind === 'stored' ? delivery.render : delivery.arm

const productOf = (ch: Rec): string | null => {
  const o = ch.operands
  if (ch.op !== 'mul' || !isRec(o) || typeof o.left !== 'string' || typeof o.right !== 'string')
    return null
  return String(BigInt(o.left) * BigInt(o.right))
}

const malformedTwinRedirectsProduct =
  (v: V): Mutate =>
  s => {
    if (s.kind !== 'oracle_input' || s.oracle !== ALGEBRAIC_EVAL_ORACLE || !isRec(s.input))
      return skip('not an algebraic_eval round')
    const { ledger, challenges } = s.input
    if (!Array.isArray(ledger) || !Array.isArray(challenges)) return skip('no sealed round')
    const separator = v === 'narrow_nbsp' ? NARROW_NBSP : NBSP
    const responses = new Map<unknown, Rec>()
    for (const ch of challenges.filter(isRec)) {
      const product = productOf(ch)
      const twin = isRec(ch.malformedTwin) ? shownBy(ch.malformedTwin.delivery) : null
      const hit = ledger.find(a => isRec(a) && a.exchangeId === shownBy(ch.delivery))
      const outcome = isRec(hit) && isRec(hit.response) ? hit.response.outcome : null
      if (product === null || twin === null || !isRec(outcome)) return skip('no decimal product')
      if (outcome.kind !== 'redirect_location') return skip('the round credits no Location')
      const shown = grouped(product, separator)
      const target = `/calc?r=${encodeURIComponent(shown)}`
      responses.set(shownBy(ch.delivery), {
        kind: 'whole',
        outcome: { ...outcome, rawLocation: target, decodedLocation: `/calc?r=${shown}` },
        text: '',
        locations: [target],
      })
      responses.set(twin, twinResponse(TWIN_REPLY[v](shown)))
    }
    return done(s, {
      ...s.input,
      ledger: ledger.map(a => {
        const response = isRec(a) ? responses.get(a.exchangeId) : undefined
        return response === undefined ? a : { ...a, response }
      }),
    })
  }

/** Per-variant rewrite factories of Family BU. */
export const R305_BU_FACTORIES: { readonly [N in R305BuMutatorName]: (v: V) => Mutate } = {
  malformedTwinRedirectsProduct,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_BU_VARIANTS,
  factories: R305_BU_FACTORIES,
  families: { malformedTwinRedirectsProduct: 'r305_bu_malformed_twin_location' },
} as const satisfies ParameterizedMutatorFamily<R305BuMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
