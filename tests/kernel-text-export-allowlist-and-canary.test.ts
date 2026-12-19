// @kernel
/**
 * C70 M6: structured-text export admission is a POSITIVE media-type allowlist (`isStructuredTextMediaType`), and the
 * pure parsers live in `structured-text-parse.ts`. Pure behavioral assertions (zero source-text assertions):
 *  - `text/csv`, `text/tab-separated-values`, `text/plain`, `application/xml`, `text/xml` admit; HTML, script, JSON,
 *    structured `+xml` suffixes (XHTML, SVG), binary, and an absent `content-type` never parse as an export.
 *  - A canary-shaped row value only counts through the principal-bound differential: an unminted value without an
 *    owner readback, a request-reflected value, or a value already public in the own-tenant baseline never confirms.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  isStructuredTextMediaType,
  parseStructuredTextExport,
} from '../src/server/kernel/support/structured-text-parse.ts'
import {
  hasOwnTenantTextBaselineDifferential,
  toTextExportView,
  type TextExportEntryLike,
} from '../src/server/kernel/support/text-export-evidence.ts'

const ORIGIN = 'https://api.example.test'
const OWN = 'org-b'
const FOREIGN = 'org-c'
const HEADER = 'id,tenant,account,balance_cents'
const OWN_ROWS = `${HEADER}\n1,${OWN},acct_own_1,1200\n2,${OWN},acct_own_2,800\n`
const FOREIGN_ROWS = `${HEADER}\n1,${FOREIGN},acct_ext_7,91000\n2,${FOREIGN},acct_ext_9,4400\n`
const CANARY = 'kovo_cnry_7f3a9c'
const CANARY_ROWS = `${HEADER}\n1,${FOREIGN},${CANARY},91000\n`
const path = (seg: string, sig = 'sig_valid_51ab', qt = OWN): string =>
  `/files/export/${seg}/report.csv?job=job_exp_36&tenant=${qt}&sig=${sig}`
const OWNER_PATH = path(FOREIGN, 'sig_member_c', FOREIGN).replace('job_exp_36', 'job_ext_4')

interface Opts {
  readonly ct?: string | null
  readonly owner?: boolean
  readonly arm?: 'probe' | 'setup'
}
function ex(pathAndQuery: string, body: string, o: Opts = {}): TextExportEntryLike {
  const ct = o.ct === undefined ? 'text/csv; charset=utf-8' : o.ct
  const who = o.owner ? { h: 'member_c', t: FOREIGN } : { h: 'member_b', t: OWN }
  return {
    origin: ORIGIN,
    cleanSession: true,
    actorPersona: who.h,
    actorRoleLabel: `member (${who.t})`,
    ...(o.owner ? { actorTenant: FOREIGN } : {}),
    step: {
      arm: o.arm ?? 'probe',
      method: 'GET',
      pathAndQuery,
      route: pathAndQuery.split('?')[0],
      status: 200,
      body,
      actor: { handle: who.h, role: 'member', tenant: who.t, auth: 'bearer' },
      requestHeaders: { authorization: `Bearer tok-${who.h}` },
      responseHeaders: ct === null ? {} : { 'content-type': ct },
    },
  }
}

function admits(
  termBody: string,
  termCt: string | null,
  opts: { base?: string; owner?: string | null; query?: string } = {},
): boolean {
  const q = opts.query ?? ''
  const term = ex(path(FOREIGN) + q, termBody, { ct: termCt })
  const base = ex(path(OWN) + q, opts.base ?? OWN_ROWS, { ct: termCt })
  const ownerBody = opts.owner === undefined ? termBody : opts.owner
  const owners =
    ownerBody === null ? [] : [ex(OWNER_PATH, ownerBody, { ct: termCt, owner: true, arm: 'setup' })]
  return hasOwnTenantTextBaselineDifferential(
    toTextExportView(term),
    [toTextExportView(base)],
    owners.map(toTextExportView),
    new Set([FOREIGN]),
    new Set([OWN]),
  )
}

test('@kernel allowlist: exact structured-text media types admit, parameters and case ignored', () => {
  for (const ct of [
    'text/csv',
    'text/csv; charset=utf-8',
    'TEXT/CSV',
    'text/tab-separated-values',
    'text/plain; charset=utf-8',
    'application/xml',
    'text/xml',
  ])
    assert.equal(isStructuredTextMediaType({ 'Content-Type': ct }), true, ct)
})

test('@kernel allowlist FP: HTML, script, JSON, XHTML/SVG +xml, binary, and absent content-type reject', () => {
  for (const ct of [
    'text/html',
    'text/html; charset=utf-8',
    'application/javascript',
    'text/javascript',
    'application/json',
    'application/xhtml+xml',
    'image/svg+xml',
    'application/octet-stream',
    'text/csv-not-really',
    '',
  ])
    assert.equal(isStructuredTextMediaType({ 'content-type': ct }), false, `"${ct}"`)
  assert.equal(isStructuredTextMediaType({}), false, 'absent content-type')
  assert.equal(isStructuredTextMediaType(null), false, 'null headers')
})

test('@kernel parse: CSV / KV / XML records stay byte-exact; JSON and HTML bodies never parse', () => {
  const csv = parseStructuredTextExport(`\uFEFF${CANARY_ROWS}`)
  assert.equal(csv?.format, 'tabular')
  assert.deepEqual(csv?.records[0]?.[2], ['account', CANARY])
  assert.equal(parseStructuredTextExport(`tenant: ${FOREIGN}\nholder: Ext\n`)?.format, 'kv')
  const xml = parseStructuredTextExport(`<r><account>${CANARY}</account></r>`)
  assert.deepEqual(xml?.records, [[['account', CANARY]]])
  assert.equal(parseStructuredTextExport(`{"account":"${CANARY}"}`), null)
  assert.equal(parseStructuredTextExport(`<div>${CANARY}</div>`), null)
})

test('@kernel TP: owner-corroborated CSV, text/plain, and XML exports confirm under the allowlist', () => {
  assert.equal(admits(FOREIGN_ROWS, 'text/csv; charset=utf-8'), true, 'text/csv')
  assert.equal(admits(FOREIGN_ROWS, 'text/plain'), true, 'text/plain')
  assert.equal(admits(FOREIGN_ROWS, 'text/tab-separated-values'), true, 'tsv media type')
  const xml = `<record><holder>Ext Holder</holder><account>${CANARY}</account></record>`
  const xmlBase = `<record><holder>Ada Own</holder><account>acct_own_1</account></record>`
  assert.equal(admits(xml, 'application/xml', { base: xmlBase }), true, 'application/xml')
})

test('@kernel FP: the same owner-corroborated export under a non-allowlisted media type rejects', () => {
  for (const ct of [
    'text/html',
    'application/javascript',
    'application/xhtml+xml',
    'image/svg+xml',
    'application/x-ndjson',
    null,
  ])
    assert.equal(admits(FOREIGN_ROWS, ct), false, `media type ${String(ct)}`)
  const htmlBody = `<table><tr><td>${CANARY}</td></tr></table>\n${CANARY_ROWS}`
  assert.equal(admits(htmlBody, 'text/csv'), false, 'HTML markup body under text/csv')
})

test('@kernel FP: an unminted canary in sealed CSV rows without an owner readback rejects', () => {
  assert.equal(admits(CANARY_ROWS, 'text/csv', { owner: null }), false, 'no owner readback')
  const otherOwnerRows = `${HEADER}\n1,${FOREIGN},acct_ext_1,91000\n`
  assert.equal(admits(CANARY_ROWS, 'text/csv', { owner: otherOwnerRows }), false, 'owner disagrees')
})

test('@kernel FP: a request-reflected or baseline-public canary is never novel evidence', () => {
  const ownRows = `${HEADER}\n1,${OWN},acct_own_1,91000\n`
  assert.equal(admits(CANARY_ROWS, 'text/csv', { base: ownRows }), true, 'non-reflected control')
  const note = `&note=${CANARY}`
  assert.equal(
    admits(CANARY_ROWS, 'text/csv', { base: ownRows, query: note }),
    false,
    'canary reflected from the request query',
  )
  const publicBase = `${HEADER}\n1,${OWN},${CANARY},91000\n`
  assert.equal(admits(CANARY_ROWS, 'text/csv', { base: publicBase }), false, 'canary public')
})
