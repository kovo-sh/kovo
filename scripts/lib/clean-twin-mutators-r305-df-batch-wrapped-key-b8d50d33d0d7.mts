/**
 * R3-05 P0 clean-twin mutator Family DF: a `batch_partial_authz` pair whose control sends an `Idempotency-Key` an earlier
 * exchange already bound inside a longer value of an idempotency-named field (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0s pmr-b8d50d33d0d7 and kernel-r305-qa-batch-control-d293ed8faf6e-p0-5eea7d657f. `wrapNamedKey` puts an earlier refused exchange for another action before a
 * confirming round; the control then gets that stored refusal, so each mutant must reject:
 *   - `header_scheme`, `header_parameter`, `header_pair`: the header reads `token k`, `"k";v=1` or `key=k`;
 *   - `query_scheme`, `body_scheme`: an idempotency-named query parameter or body member reads `token k`.
 *
 * `hideKeyInXml` (P0 kernel-r305-qa-batch-control-d293ed8faf6e-p0-378f31df57) sends the earlier key in an XML body whose
 * raw text never spells it: a named `entity`, a `cdata` section or `comment` splitting it, or an entity a `dtd` declares.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import {
  batchRound,
  withHeaders,
} from './clean-twin-mutators-r305-db-batch-control-reading-15e65c71723f.mts'
import {
  done,
  isRec,
  skip,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const R305_DF_VARIANTS = {
  wrapNamedKey: ['header_scheme', 'header_parameter', 'header_pair', 'query_scheme', 'body_scheme'],
  hideKeyInXml: ['entity', 'cdata', 'comment', 'dtd'],
} as const
export type R305DfMutatorName = keyof typeof R305_DF_VARIANTS
type Wrap = (typeof R305_DF_VARIANTS)['wrapNamedKey'][number]
type Hide = (typeof R305_DF_VARIANTS)['hideKeyInXml'][number]

const PRIMER = 'clean_twin_df_primer'
const [CONTROL_KEY, BATCH_KEY] = ['clean-twin-df-1', 'clean-twin-df-2']
const KEY_HEADER = 'idempotency-key'
const JSON_TYPE = { 'content-type': 'application/json' }

/** The round of `s` under two fresh keys, behind an earlier refused exchange that `bind` gives the control's key. */
function primed(s: FuzzSubject, controlKey: string, bind: (primer: Rec) => Rec): MutationResult {
  const round = batchRound(s)
  if (round === null) return skip('not a composite batch_partial_authz case')
  const { input, exchanges, control, batch } = round
  if (exchanges.some(x => x.id === PRIMER)) return skip('already mutated')
  if (!isRec(control.requestJson)) return skip('the control sends no JSON object')
  if (exchanges.some(x => x.startedAtOffsetMs !== undefined))
    return skip('the round is host-clocked')
  const keyed = (x: Rec, key: string): Rec => ({
    ...x,
    requestHeaders: withHeaders(x, { [KEY_HEADER]: key }),
    responseHeaders: JSON_TYPE,
  })
  const kept = isRec(control.requestHeaders) ? Object.entries(control.requestHeaders) : []
  const primer: Rec = {
    ...control,
    id: PRIMER,
    requestJson: { action: 'delete' },
    requestHeaders: Object.fromEntries(kept.filter(([k]) => k.toLowerCase() !== KEY_HEADER)),
    responseHeaders: JSON_TYPE,
  }
  const rest = exchanges.map(x =>
    x === control ? keyed(x, controlKey) : x === batch ? keyed(x, BATCH_KEY) : x,
  )
  return done(s, { ...input, exchanges: [{ ...primer, ...bind(primer) }, ...rest] })
}

const wrapNamedKey = (wrap: Wrap) => (s: FuzzSubject) =>
  primed(s, CONTROL_KEY, primer => {
    const path = String(primer.pathAndQuery).split('?')[0]
    const header = (value: string): Rec => ({
      requestHeaders: withHeaders(primer, { [KEY_HEADER]: value }),
    })
    const bound: { readonly [K in Wrap]: Rec } = {
      header_scheme: header(`token ${CONTROL_KEY}`),
      header_parameter: header(`"${CONTROL_KEY}";v=1`),
      header_pair: header(`key=${CONTROL_KEY}`),
      query_scheme: { pathAndQuery: `${path}?idempotency_key=token%20${CONTROL_KEY}` },
      body_scheme: { requestJson: { action: 'delete', idempotency_key: `token ${CONTROL_KEY}` } },
    }
    return bound[wrap]
  })

/** Each hidden key and the XML that spells it. */
const HIDDEN: { readonly [K in Hide]: readonly [key: string, xml: string] } = {
  entity: ['clean&twin-df-1', '<delete><key>clean&amp;twin-df-1</key></delete>'],
  cdata: [CONTROL_KEY, '<delete><key>clean-<![CDATA[twin]]>-df-1</key></delete>'],
  comment: [CONTROL_KEY, '<delete><key>clean-<!-- x -->twin-df-1</key></delete>'],
  dtd: [
    CONTROL_KEY,
    '<!DOCTYPE delete [<!ENTITY t "twin">]><delete><key>clean-&t;-df-1</key></delete>',
  ],
}
const hideKeyInXml = (hide: Hide) => (s: FuzzSubject) =>
  primed(s, HIDDEN[hide][0], primer => ({
    requestHeaders: withHeaders(primer, { 'content-type': 'application/xml' }),
    requestJson: HIDDEN[hide][1],
  }))

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 204,
  variants: R305_DF_VARIANTS,
  factories: { wrapNamedKey, hideKeyInXml },
  families: {
    wrapNamedKey: 'r305_df_batch_wrapped_key',
    hideKeyInXml: 'r305_df_batch_wrapped_key',
  },
} as const satisfies ParameterizedMutatorFamily<R305DfMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
