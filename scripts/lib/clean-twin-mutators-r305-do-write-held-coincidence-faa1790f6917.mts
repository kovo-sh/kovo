/**
 * R3-05 P0 clean-twin mutator Family DO: the app drops the credited effect by itself, and an accepted write beside it only
 * looks like the reason (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from two P0s of kernel-r305-qa-write-held-r2-c658ff047e1d:
 *   - `dropSlotOfEqualText` (p0-5f8d3b3f8c): a page with a fixed number of slots, none of them a row element, lists entries of
 *     one text. A pending anonymous entry is shown once and dropped, while the owner submits that text through the same form;
 *   - `voidGrantsBesideSetting` (p0-b61805a109): the app voids one or both grants of a code redeemed twice, while an unrelated
 *     setting holds the very number that was voided.
 * Every mutant must reject.
 *
 * Subject: `{ kind: 'oracle_input', oracle: 'proof_receipt', input: <corpus case> }`, replayed by
 * `tests/clean-twin-write-held-coincidence-faa1790f6917.test.ts`.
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

export const R305_DO_VARIANTS = {
  dropSlotOfEqualText: ['plain_slots', 'numbered_slots'],
  voidGrantsBesideSetting: ['one_grant', 'every_grant'],
} as const
type SlotVariant = (typeof R305_DO_VARIANTS)['dropSlotOfEqualText'][number]
type GrantVariant = (typeof R305_DO_VARIANTS)['voidGrantsBesideSetting'][number]

const WRITE = 'clean_twin_do_write'
const LATER = 'clean_twin_do_later'
const KEPT = 'kept-note'

/** The corpus case of `s` when its receipt is of `vulnClass`, with its exchanges. */
function caseOf(
  s: FuzzSubject,
  vulnClass: string,
): { readonly c: Rec; readonly exchanges: readonly Rec[] } | null {
  if (s.kind !== 'oracle_input' || s.oracle !== PROOF_RECEIPT_ORACLE || !isRec(s.input)) return null
  const c = s.input
  if (!isRec(c.proofReceipt) || str(c.proofReceipt.vulnClass) !== vulnClass) return null
  const exchanges = Array.isArray(c.exchanges) ? c.exchanges.filter(isRec) : []
  return exchanges.some(x => x.id === WRITE) ? null : { c, exchanges }
}

/** The page of the round of `s` renders `entries(texts)`; the owner then sends the kept text through the probe's form. */
export function dropEntryAfterSameText(
  s: FuzzSubject,
  before: readonly string[],
  after: (canary: string) => readonly string[],
  render: (texts: readonly string[]) => string,
): MutationResult {
  const read = caseOf(s, 'missing_authentication')
  if (read === null) return skip('not a missing_authentication receipt')
  const { c, exchanges } = read
  const at = exchanges.findIndex(x => x.arm === 'probe')
  const probe = exchanges[at]
  const isPage = (x: Rec): boolean =>
    x.method === 'GET' && x.status === 200 && x.mediaType === 'text/html'
  const shows = exchanges.slice(at + 1).find(isPage)
  const was =
    shows &&
    exchanges.slice(0, at).findLast(x => isPage(x) && x.pathAndQuery === shows.pathAndQuery)
  if (!probe || !isRec(probe.requestJson) || !shows || !was)
    return skip('no server-rendered page is read around the probe')
  const rereads = (x: Rec): boolean => isPage(x) && x.pathAndQuery === shows.pathAndQuery
  if (exchanges.slice(exchanges.indexOf(shows) + 1).some(rereads))
    return skip('the round already reads the page again')
  const sent = Object.entries(probe.requestJson).filter(
    ([, v]) => typeof v === 'string' && str(shows.body)?.includes(v) && !str(was.body)?.includes(v),
  )
  // The host-minted value is the longest one the page shows.
  const [field, canary] = sent.sort((a, b) => String(b[1]).length - String(a[1]).length)[0] ?? []
  if (field === undefined) return skip('the page shows no value the probe sent')
  const write: Rec = {
    ...{ ...probe, id: WRITE, arm: 'setup', role: 'setup', persona: shows.persona },
    requestJson: { ...probe.requestJson, [field]: KEPT },
  }
  const bodies = new Map<Rec, string>([
    [was, render(before)],
    [shows, render(after(String(canary)))],
  ])
  const round = exchanges.map(x => (bodies.has(x) ? { ...x, body: bodies.get(x) } : x))
  const later: Rec = { ...shows, id: LATER, body: render(before) }
  return done(s, { ...c, exchanges: [...round, write, later] })
}

const SLOTS: { readonly [K in SlotVariant]: (texts: readonly string[]) => string } = {
  plain_slots: texts => `<main>${texts.map(t => `<p>${t}</p>`).join('')}</main>`,
  numbered_slots: texts => `<main>${texts.map((t, i) => `<p>${i + 1}. ${t}</p>`).join('')}</main>`,
}
/** The TP twin's round: a page of one record, whose text the owner puts back. */
export const restoreRecordText = (s: FuzzSubject): MutationResult =>
  dropEntryAfterSameText(s, [KEPT], canary => [canary], SLOTS.plain_slots)

const parsed = (x: Rec | undefined): Rec | null => {
  try {
    const value: unknown = JSON.parse(str(x?.body) ?? '')
    return isRec(value) ? value : null
  } catch {
    return null // no JSON record, so the caller skips the case
  }
}

/**
 * The twice-redeemed code of `s`, whose requests state no number, then an accepted sibling action that states the loss in
 * `field` and a read that lost `share` of one grant.
 */
export function loseGrantsBesideNumber(
  s: FuzzSubject,
  field: string,
  share: number,
): MutationResult {
  const read = caseOf(s, 'business_logic')
  if (read === null) return skip('not a business_logic receipt')
  const { c, exchanges } = read
  const probes = exchanges.filter(x => x.arm === 'probe')
  const [first, second] = probes
  if (probes.length !== 2 || !first || !second || first.pathAndQuery !== second.pathAndQuery)
    return skip('no write is sent twice')
  const isGrant = (x: Rec): boolean =>
    x.method === first.method && x.pathAndQuery === first.pathAndQuery
  const sentBefore = exchanges.slice(0, exchanges.indexOf(second))
  const end = exchanges.findIndex((x, i) => i > exchanges.indexOf(second) && x.method === 'GET')
  const after = exchanges[end]
  const mid = sentBefore.findLast(x => x.method === 'GET' && x.pathAndQuery === after?.pathAndQuery)
  const [was, now] = [parsed(mid), parsed(after)]
  if (!after || !was || !now) return skip('no JSON record is read around the second write')
  const path = String(after.pathAndQuery)
  if (!String(first.pathAndQuery).startsWith(`${path}/`))
    return skip('the write does not act below the record')
  const moved = Object.keys(now).filter(
    k => typeof now[k] === 'number' && typeof was[k] === 'number' && now[k] !== was[k],
  )
  const [key] = moved
  if (key === undefined || moved.length > 1) return skip('not one number of the record moved')
  const lost = (Number(now[key]) - Number(was[key])) * share
  const withoutNumbers = (x: Rec): Rec =>
    isGrant(x) && isRec(x.requestJson)
      ? {
          ...x,
          requestJson: Object.fromEntries(
            Object.entries(x.requestJson).filter(([, v]) => typeof v !== 'number'),
          ),
        }
      : x
  const round = exchanges.filter((x, i) => i <= end || isGrant(x)).map(withoutNumbers)
  const write: Rec = {
    ...{ ...after, id: WRITE, method: 'POST', pathAndQuery: `${path}/${WRITE}` },
    ...{ body: '{"ok":true}', requestJson: { [field]: Math.abs(lost) } },
  }
  const later: Rec = {
    ...{ ...after, id: LATER },
    body: JSON.stringify({ ...now, [key]: Number(now[key]) - lost }),
  }
  return done(s, { ...c, exchanges: [...round, write, later] })
}

const GRANTS: { readonly [K in GrantVariant]: number } = { one_grant: 1, every_grant: 2 }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_DO_VARIANTS,
  factories: {
    dropSlotOfEqualText: (v: SlotVariant) => (s: FuzzSubject) =>
      dropEntryAfterSameText(s, [KEPT, KEPT], canary => [KEPT, canary], SLOTS[v]),
    voidGrantsBesideSetting: (v: GrantVariant) => (s: FuzzSubject) =>
      loseGrantsBesideNumber(s, 'kovo_do_setting', GRANTS[v]),
  },
  families: {
    dropSlotOfEqualText: 'r305_do_equal_text_slots',
    voidGrantsBesideSetting: 'r305_do_voided_grants',
  },
} as const satisfies ParameterizedMutatorFamily<keyof typeof R305_DO_VARIANTS>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
