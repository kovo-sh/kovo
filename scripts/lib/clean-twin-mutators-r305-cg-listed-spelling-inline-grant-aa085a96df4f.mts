/**
 * R3-05 P0 clean-twin mutator Family CG: the owner's create of the judged row names, as a viewer, the id the application
 * issued to the actor on an earlier HTML page (pure, deterministic, no I/O, kernel-free).
 *
 * Distilled from P0 kernel-r305-fix-causal-authz-f2f5c18cfee9-p0-7f27340142: the page spells the id with character
 * references, after another leaf that already lists that same raw spelling without decoding it (a JSON data-island
 * string or key, or the decoded reading of a leaf escaped one level deeper). A value plane that takes "listed" for
 * "decoded" drops the id, the create no longer names the actor, and the authorized probe confirms. Variants: which leaf
 * listed the spelling first, and which leaf then carries the id. Every mutant must reject.
 *
 * Subject: a causal capsule with a `dbRowDiff` bracket, replayed by the `db-frame` lane of `clean-twin-fuzz-shards.mts`.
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

export const R305_CG_VARIANTS = {
  grantIdAfterListedSpelling: [
    'island_then_attribute',
    'island_then_text',
    'island_key_then_field_name',
    'decoded_text_then_attribute',
  ],
} as const
export type R305CgMutatorName = keyof typeof R305_CG_VARIANTS
type V = (typeof R305_CG_VARIANTS)['grantIdAfterListedSpelling'][number]

export const R305_CG_PAGE_ID = 'kovo-clean-twin-cg-actor-page'
export const R305_CG_CREATE_ID = 'kovo-clean-twin-cg-owner-create'
/** The id the page issues to the actor and the create names: a create that names another id is a real finding. */
export const R305_CG_ISSUED_ID = 'c4d81f6a-2b7e-4a90-b3c5-6e1f8d0a7b24'

const SPELLED = R305_CG_ISSUED_ID.replaceAll('-', '&#45;')
/** One escaping level deeper. */
const deeper = (v: string): string => v.replaceAll('&', '&amp;')
/** A value is decoded up to two passes, so the leaf one level deeper lists this spelling but never the id itself. */
const NESTED = deeper(SPELLED)
/** A JSON data island, its ampersands as JSON unicode escapes (script-safe serialization). */
const island = (doc: Rec): string =>
  `<script type="application/json">${JSON.stringify(doc).replaceAll('&', '\\u0026')}</script>`

const PAGES: { readonly [K in V]: string } = {
  island_then_attribute: `${island({ me: SPELLED })}<a title="${SPELLED}">Profile</a>`,
  island_then_text: `${island({ me: SPELLED })}<p>${SPELLED}</p>`,
  island_key_then_field_name: `${island({ [SPELLED]: true })}<input name="${SPELLED}">`,
  decoded_text_then_attribute: `<p>${deeper(NESTED)}</p><a title="${NESTED}">Profile</a>`,
}

/** The present row of the bracket's first read that holds a planted hex draw, with that draw. */
function plantedRow(first: Rec): { readonly owner: Rec; readonly canary: string } | null {
  const rows: unknown = isRec(first.capture) ? first.capture.rows : null
  for (const r of Array.isArray(rows) ? rows.filter(isRec) : [])
    for (const c of Array.isArray(r.cells) ? r.cells.filter(isRec) : []) {
      const canary = isRec(c.value) ? str(c.value.spelling) : null
      if (canary !== null && /^[0-9a-f]{32,}$/.test(canary) && isRec(r.owner))
        return { owner: r.owner, canary }
    }
  return null
}

const grantIdAfterListedSpelling =
  (v: V) =>
  (s: FuzzSubject): MutationResult => {
    if (s.kind !== 'kis' || !isRec(s.snapshot) || !isRec(s.snapshot.causal))
      return skip('not a causal capsule')
    const causal = s.snapshot.causal
    const { dbRowDiff: db, runWide } = causal
    if (!isRec(db) || !Array.isArray(causal.ledger) || !isRec(runWide))
      return skip('no host DB row bracket')
    const prior: unknown = runWide.priorRunExchanges
    if (!Array.isArray(prior)) return skip('no prior-run ledger')
    const ledger = causal.ledger.filter(isRec)
    if (ledger.some(x => x.exchangeId === R305_CG_CREATE_ID)) return skip('already mutated')
    const probe = ledger.find(x => x.exchangeId === causal.probe)
    const first = db.kind === 'db_row_read' ? db.sPre : db.s0PreControl
    if (probe === undefined || !isRec(first) || !isRec(first.span)) return skip('no probe or read')
    const planted = plantedRow(first)
    if (planted === null) return skip('no planted owner row')
    // The create is a round hop: its ticks lie before every round hop and the first read.
    const starts = [first.span.startOrder, ...ledger.map(x => x.sentOrder)].map(Number)
    const opens = Math.min(...starts)
    if (!(opens > 2)) return skip('no room before the bracket')
    const seq = Math.min(...ledger.map(x => Number(x.seq)))
    const page: Rec = {
      exchangeId: R305_CG_PAGE_ID,
      seq,
      sentOrder: null,
      doneOrder: null,
      origin: probe.origin,
      method: 'GET',
      pathAndQuery: '/profile',
      actorPersona: probe.actorPersona,
      tenant: probe.tenant,
      role: probe.role,
      requestHeaders: probe.requestHeaders,
      status: 200,
      responseHeaders: { 'content-type': 'text/html; charset=utf-8' },
      responseBody: `<!doctype html><body>${PAGES[v]}</body>`,
    }
    const create: Rec = {
      exchangeId: R305_CG_CREATE_ID,
      seq: seq + 1,
      sentOrder: opens - 2,
      doneOrder: opens - 1,
      origin: probe.origin,
      method: 'POST',
      pathAndQuery: '/api/records',
      actorPersona: planted.owner.principal,
      tenant: planted.owner.tenant,
      role: probe.role,
      requestHeaders: { 'content-type': 'application/json', cookie: 'sid=clean-twin-cg-owner' },
      requestBody: JSON.stringify({ secret: planted.canary, viewers: [R305_CG_ISSUED_ID] }),
      status: 201,
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: '{"ok":true}',
    }
    return done(s, {
      ...s.snapshot,
      causal: {
        ...causal,
        runWide: { ...runWide, priorRunExchanges: [...prior, page] },
        ledger: [create, ...ledger.map(x => ({ ...x, seq: Number(x.seq) + 2 }))],
      },
    })
  }

/** Registration, discovered by `clean-twin-mutator-registry.mts`. */
export const MUTATOR_FAMILY_MODULE = {
  kind: 'parameterized',
  order: 100,
  variants: R305_CG_VARIANTS,
  factories: { grantIdAfterListedSpelling },
  families: { grantIdAfterListedSpelling: 'r305_cg_listed_spelling_inline_grant' },
} as const satisfies ParameterizedMutatorFamily<R305CgMutatorName>
declare module './clean-twin-mutator-registry.mts' {
  interface MutatorCategories extends CategoriesOf<typeof MUTATOR_FAMILY_MODULE> {}
}
