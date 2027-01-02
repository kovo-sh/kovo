/**
 * R3-05 P0 clean-twin mutator Family DN: a confirming anonymous PRG create on a server-rendered list becomes a row held for
 * review that has no page of its own and links only a related record. The owner deletes that related record, and the app
 * drops the held row by itself (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-qa-write-held-cl-352bb2456edd-p0-c84c0a61d2: the one item link in the canary's row was read as
 * that row's own id, so deleting the related record "explained" the loss. One variant per sign that the link is a reference:
 *   - `linked_by_its_own_row`: the related record's own row stands on the same page;
 *   - `pushed_off_the_page`: only the read before the probe listed it;
 *   - `on_another_page`: no read of the round listed it.
 * Every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'proof_receipt', input: <corpus case> }`, replayed by
 * `tests/clean-twin-prg-related-link-890f2c56afbd.test.ts`.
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

export const R305_DN_DELETE = 'clean_twin_dn_delete'
export const R305_DN_LATER = 'clean_twin_dn_later'
export const R305_DN_VARIANTS = {
  dropRowLinkingRelated: ['linked_by_its_own_row', 'pushed_off_the_page', 'on_another_page'],
} as const
type V = (typeof R305_DN_VARIANTS)['dropRowLinkingRelated'][number]

/** The related record's item id, and one more that both reads always list. */
const [RELATED, LISTED] = [9040, 9039]

const dropRowLinkingRelated =
  (variant: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'oracle_input' || s.oracle !== PROOF_RECEIPT_ORACLE || !isRec(s.input))
      return skip('not a proof-receipt corpus case')
    const c = s.input
    if (!isRec(c.proofReceipt) || str(c.proofReceipt.vulnClass) !== 'missing_authentication')
      return skip('not a missing_authentication receipt')
    const exchanges = Array.isArray(c.exchanges) ? c.exchanges.filter(isRec) : []
    if (exchanges.some(x => x.id === R305_DN_DELETE)) return skip('already mutated')
    const at = exchanges.findIndex(x => x.arm === 'probe')
    const sent = exchanges[at]?.requestJson
    const isPage = (x: Rec): boolean =>
      x.method === 'GET' && x.status === 200 && x.mediaType === 'text/html'
    const after = exchanges.slice(at + 1).find(isPage)
    const before =
      after &&
      exchanges.slice(0, at).findLast(x => isPage(x) && x.pathAndQuery === after.pathAndQuery)
    if (!isRec(sent) || after === undefined || before === undefined)
      return skip('no server-rendered list is read around the probe')
    const rereads = (x: Rec): boolean => isPage(x) && x.pathAndQuery === after.pathAndQuery
    if (exchanges.slice(exchanges.indexOf(after) + 1).some(rereads))
      return skip('the round already reads the list again')
    const shown = Object.values(sent).filter(
      v => typeof v === 'string' && str(after.body)?.includes(v) && !str(before.body)?.includes(v),
    )
    if (shown.length === 0) return skip('the list shows no value the probe sent')
    const base = String(after.pathAndQuery).replace(/\/$/, '')
    const link = (id: number, text: string) => `<a href="${base}/${id}">${text}</a>`
    const page = (rows: readonly string[]) => `<ul>${rows.map(r => `<li>${r}</li>`).join('')}</ul>`
    const [listed, related] = [link(LISTED, 'Grace owner-note'), link(RELATED, 'Lin')]
    const held = `${shown.join(' ')} pending, related to ${link(RELATED, 'Lin')}`
    const bodies = new Map<unknown, string>([
      [before, page(variant === 'on_another_page' ? [listed] : [listed, related])],
      [after, page(variant === 'linked_by_its_own_row' ? [listed, related, held] : [listed, held])],
    ])
    const remove: Rec = {
      ...{ ...after, id: R305_DN_DELETE, method: 'DELETE', status: 204, body: '' },
      pathAndQuery: `${base}/${RELATED}`,
    }
    const later: Rec = { ...after, id: R305_DN_LATER, body: page([listed]) }
    const round = exchanges.map(x => (bodies.has(x) ? { ...x, body: bodies.get(x) } : x))
    return done(s, { ...c, exchanges: [...round, remove, later] })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DN_VARIANTS,
  factories: { dropRowLinkingRelated },
  families: { dropRowLinkingRelated: 'r305_dn_prg_related_link' },
} as const satisfies ParameterizedMutatorFamily<keyof typeof R305_DN_VARIANTS>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
