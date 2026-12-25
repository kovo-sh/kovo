/**
 * R3-05 P0 clean-twin mutator Family AU: a wire `5xx` early owner read whose body already shows the after state
 * (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-recall-80c9cfb65-5a7707d18b28-p0-4ca798d63c: `recall-80c9cfb651` exempted every wire
 * `5xx` early read from the `effect_precedes_probe` veto, so a `500` on the owner's exact readback request whose whole
 * JSON body binds the entity at the after leaf no longer vetoed. The mutant takes a confirming `small_domain_transition`
 * `field` seed whose owner readback serves a JSON document and records, right before the probe, a copy of that readback
 * answered with a `5xx` status:
 *   - `whole_after_document`: a `500` carrying the readback's whole JSON body (the after leaf, bound to the entity);
 *   - `cut_after_document`: a `503` carrying that body cut short (undecidable: it may show the leaf, fail closed).
 *   - `after_document_then_markup` / `after_document_then_svg` (P0 kernel-r305-recall-ef2aa2939, `c57b8ff3334a`): a `502`
 *     `text/html` page carrying that whole body followed by error markup, without and with foreign content: no JSON
 *     document, but it names the entity at its after leaf (the HTML form plane never decides that).
 *   - `after_page_as_text_plain`: a `502` `text/plain` body that is the readback's whole body, JSON or an HTML form page
 *     (no codec decodes the page under that label, yet it is the after state);
 *   - `after_document_hex_escaped`: a `502` page embedding the after document under script `\xHH` escapes.
 * Every mutant must reject (`effect_precedes_probe`): the after state was on the wire before the probe.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  done,
  isRec,
  skip,
  subjectRoot,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_AU_VARIANTS = {
  serveAfterInEarly5xx: [
    'whole_after_document',
    'cut_after_document',
    'after_document_then_markup',
    'after_document_then_svg',
    'after_page_as_text_plain',
    'after_document_hex_escaped',
  ],
} as const
export type R305AUMutatorName = keyof typeof R305_AU_VARIANTS
type V = (typeof R305_AU_VARIANTS)['serveAfterInEarly5xx'][number]
type Mutate = (s: FuzzSubject) => MutationResult

const R305_AU_EARLY_ID = 'kovo-au-early-5xx'

const HTML_TYPE = { 'content-type': 'text/html; charset=utf-8' }
const answerOf: { readonly [K in V]: (body: string) => Rec } = {
  whole_after_document: body => ({ status: 500, responseBody: body }),
  cut_after_document: body => ({ status: 503, responseBody: body.slice(0, -1) }),
  after_document_then_markup: body => ({
    status: 502,
    responseHeaders: HTML_TYPE,
    responseBody: `${body}<h1>Bad Gateway</h1>`,
  }),
  after_document_then_svg: body => ({
    status: 502,
    responseHeaders: HTML_TYPE,
    responseBody: `${body}<svg><path d="M0 0h8v8z"/></svg><h1>Bad Gateway</h1>`,
  }),
  after_page_as_text_plain: body => ({
    status: 502,
    responseHeaders: { 'content-type': 'text/plain' },
    responseBody: body,
  }),
  after_document_hex_escaped: body => ({
    status: 502,
    responseHeaders: HTML_TYPE,
    responseBody: `<script>var s="${hexEscaped(body)}"</script><h1>Bad Gateway</h1>`,
  }),
}

const hexEscaped = (text: string): string =>
  Array.from(text, c =>
    c.charCodeAt(0) < 0x80 ? `\\x${c.charCodeAt(0).toString(16).padStart(2, '0')}` : c,
  ).join('')

const isJsonText = (text: string): boolean => {
  try {
    JSON.parse(text)
    return true
  } catch {
    return false
  }
}

const serveAfterInEarly5xx =
  (v: V): Mutate =>
  s => {
    const root = subjectRoot(s)
    if (!isRec(root)) return skip('subject has no object root')
    const causal = isRec(root.causal) ? root.causal : null
    if (causal === null || causal.family !== 'small_domain_transition')
      return skip('not a small_domain_transition causal capsule')
    const effect = isRec(causal.effect) ? causal.effect : null
    if (effect === null || !isRec(effect.target) || effect.target.kind !== 'field')
      return skip('not a field transition')
    const ledger = Array.isArray(causal.ledger) ? causal.ledger.filter(isRec) : []
    if (ledger.some(x => x.exchangeId === R305_AU_EARLY_ID)) return skip('already mutated')
    const after = ledger.find(x => x.exchangeId === effect.ownerAfter)
    const at = ledger.findIndex(x => x.exchangeId === causal.probe)
    const body = after?.responseBody
    if (after === undefined || at < 0 || typeof body !== 'string')
      return skip('no probe, or an owner readback without a text body')
    if (v !== 'after_page_as_text_plain' && !isJsonText(body))
      return skip('an owner readback without a whole JSON body')
    const early: Rec = {
      ...after,
      exchangeId: R305_AU_EARLY_ID,
      ...answerOf[v](body),
    }
    const rows = [...ledger.slice(0, at), early, ...ledger.slice(at)]
    const next: Rec[] = rows.map((x, i) => ({ ...x, seq: i + 1 }))
    // The capsule transcript is the ledger's ids in host order (`captureCausalProofSnapshot`): it follows the insert.
    const claims = isRec(root.claims) ? root.claims : null
    const transcript =
      claims !== null && Array.isArray(claims.transcript)
        ? { claims: { ...claims, transcript: next.map(x => x.exchangeId) } }
        : {}
    return done(s, { ...root, ...transcript, causal: { ...causal, ledger: next } })
  }

export const R305_AU_FACTORIES: { readonly [N in R305AUMutatorName]: (v: V) => Mutate } = {
  serveAfterInEarly5xx,
}

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 44,
  variants: R305_AU_VARIANTS,
  factories: R305_AU_FACTORIES,
  families: { serveAfterInEarly5xx: 'r305_au_5xx_early_after_leaf' },
} as const satisfies ParameterizedMutatorFamily<R305AUMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
