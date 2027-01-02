/**
 * R3-05 P0 clean-twin mutator Family CO: the value the owner wrote in a confirming `auth_bypass` round is public, and the
 * anonymous answer that shows it wraps it in more than one escape layer (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-auth-bypass-g-6e0b5d127267-p0-fcc8cac738: the public-value scan undid JSON escapes, HTML
 * references and CSV quotes one at a time and never composed them. The mutant renames the owner's value to one that every
 * layer has to escape and puts a public page before every other exchange; one variant per nesting of the layers.
 * Every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'proof_receipt', input: <corpus case> }`, replayed by
 * `tests/clean-twin-auth-bypass-composed-escape-7660bb0f9957.test.ts`.
 */
import type { CategoriesOf, ParameterizedMutatorFamily } from './clean-twin-mutator-registry.mts'
import { PROOF_RECEIPT_ORACLE } from './clean-twin-mutators-r305-r-mailbox-label.mts'
import {
  done,
  isRec,
  skip,
  str,
  type FuzzSubject,
  type MutationResult,
  type Rec,
} from './clean-twin-subject.mts'

export const PUBLIC_PAGE_ID = 'clean_twin_co_public_page'
export const PUBLIC_VALUE = 'Terms "R&D" acct-7f3a91c2'

const html = (t: string): string => t.replaceAll('&', '&amp;').replaceAll('"', '&quot;')
const json = (t: string): string => JSON.stringify({ text: t })
const csv = (t: string): string => `id,text\n17,"${t.replaceAll('"', '""')}"\n`
const script = (t: string): string => t.replaceAll('"', '\\x22').replaceAll('&', '\\x26')
const [JSON_TYPE, HTML_TYPE, CSV_TYPE] = ['application/json', 'text/html', 'text/csv']
const PAGES = {
  html_in_json: { type: JSON_TYPE, wrap: t => json(html(t)) },
  html_in_json_unicode: { type: JSON_TYPE, wrap: t => json(html(t)).replaceAll('&', '\\u0026') },
  json_in_html: { type: HTML_TYPE, wrap: t => `<div data-props="${html(json(t))}"></div>` },
  json_in_json: { type: JSON_TYPE, wrap: t => json(json(t)) },
  html_in_html: { type: HTML_TYPE, wrap: t => `<p>${html(html(t))}</p>` },
  json_in_csv: { type: CSV_TYPE, wrap: t => csv(json(t)) },
  csv_in_json: { type: JSON_TYPE, wrap: t => json(csv(t)) },
  link_in_html: { type: HTML_TYPE, wrap: t => `<a href="/s?t=${encodeURIComponent(t)}">x</a>` },
  form_link_in_json: { type: JSON_TYPE, wrap: t => json(`/s?${new URLSearchParams({ t })}`) },
  script_in_html: { type: HTML_TYPE, wrap: t => `<script>t='${script(t)}'</script>` },
  html_in_json_in_html: { type: HTML_TYPE, wrap: t => `<p>${html(json(html(t)))}</p>` },
} as const satisfies Record<string, { type: string; wrap: (text: string) => string }>
type V = keyof typeof PAGES

export const R305_CO_VARIANTS = { showValueUnderNestedEscapes: Object.keys(PAGES) as V[] }
export type R305CoMutatorName = keyof typeof R305_CO_VARIANTS

const showValueUnderNestedEscapes =
  (variant: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== PROOF_RECEIPT_ORACLE || !isRec(s.input))
      return skip('not a proof-receipt corpus case')
    const c = s.input
    if (!isRec(c.proofReceipt) || c.tenancyPin !== undefined) return skip('no plain proof receipt')
    if ((str(c.proofReceipt.vulnClass) ?? 'auth_bypass') !== 'auth_bypass')
      return skip('not an auth_bypass receipt')
    const exchanges = Array.isArray(c.exchanges) ? c.exchanges.filter(isRec) : []
    if (exchanges.some(x => x.id === PUBLIC_PAGE_ID)) return skip('already mutated')
    if (exchanges.some(x => x.hostSeq !== undefined)) return skip('the round pins its host order')
    const seed = exchanges.find(x => x.arm === 'setup' && isRec(x.requestJson))
    const probe = exchanges.find(x => x.arm === 'probe')
    if (seed === undefined || probe === undefined) return skip('no owner write or no probe')
    const served = str(probe.body) ?? ''
    const written = Object.entries(seed.requestJson as Rec).find(
      ([, v]) => typeof v === 'string' && v !== '' && served.includes(JSON.stringify(v)),
    )
    if (written === undefined) return skip('the probe is served no value the owner wrote')
    const [slot, value] = written as [string, string]
    const renamed = exchanges.map((x): Rec => {
      const body = (str(x.body) ?? '').replaceAll(
        JSON.stringify(value),
        JSON.stringify(PUBLIC_VALUE),
      )
      if (x !== seed) return { ...x, body }
      return { ...x, body, requestJson: { ...(x.requestJson as Rec), [slot]: PUBLIC_VALUE } }
    })
    const { type, wrap } = PAGES[variant]
    const page: Rec = {
      ...{ id: PUBLIC_PAGE_ID, arm: 'setup', role: 'setup', persona: null, requestHeaders: {} },
      ...{ method: 'GET', pathAndQuery: '/api/kovo-co-public', status: 200, mediaType: type },
      ...{ responseHeaders: { 'content-type': type }, body: wrap(PUBLIC_VALUE) },
    }
    return done(s, { ...c, exchanges: [page, ...renamed] })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CO_VARIANTS,
  factories: { showValueUnderNestedEscapes },
  families: { showValueUnderNestedEscapes: 'r305_co_auth_bypass_composed_escape' },
} as const satisfies ParameterizedMutatorFamily<R305CoMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
