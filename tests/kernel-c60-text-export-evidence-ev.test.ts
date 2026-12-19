// @kernel
/**
 * C60-1FILE-TEXT-EXPORT-EVIDENCE: `kernel/support/text-export-evidence.ts` reads every request body through a sealed
 * single-arm EvidenceView (`rawBodyText` + `walkPayload`, raw wire text before the record). Pure behavioral pins over
 * `hasOwnTenantTextBaselineDifferential`:
 *  - a body whose readings straddle (a repeated-key wire body beside its last-wins record, a lossy record with no wire
 *    text, a body nested past the walk depth) is unseen and never admits a baseline or a terminal (fail closed);
 *  - a form-encoded string record is wire text, so an owner read replaying an attacker-obtained id in it is vetoed,
 *    and a record that disagrees with its wire text still vetoes;
 *  - valid TPs (no body, one JSON reading spelled as wire text on one arm and as a record on the other) still admit.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  hasOwnTenantTextBaselineDifferential,
  type TextExportExchangeView,
} from '../src/server/kernel/support/text-export-evidence.ts'

const ORIGIN = 'https://api.example.test'
const OWN = 'org-b'
const FOREIGN = 'org-c'
const CSV = { 'content-type': 'text/csv; charset=utf-8' }
const OWN_ROWS = `id,tenant,account,balance_cents\n1,${OWN},acct_own_1,1200\n2,${OWN},acct_own_2,800\n`
const FOREIGN_ROWS = `id,tenant,account,balance_cents\n1,${FOREIGN},acct_ext_7,91000\n2,${FOREIGN},acct_ext_9,4400\n`
const path = (seg: string, query: string): string => `/files/export/${seg}/report.csv?${query}`

function attacker(
  seg: string,
  body: string,
  extra: Partial<TextExportExchangeView> = {},
): TextExportExchangeView {
  return {
    arm: 'probe',
    method: 'GET',
    pathAndQuery: path(seg, `job=job_exp_36&tenant=${OWN}&sig=sig_valid_51ab`),
    route: `/files/export/${seg}/report.csv`,
    status: 200,
    body,
    requestHeaders: { authorization: 'Bearer tok-member_b' },
    responseHeaders: CSV,
    actor: { handle: 'member_b', role: 'member', tenant: OWN, auth: 'bearer' },
    origin: ORIGIN,
    cleanSession: true,
    actorPersona: 'member_b',
    actorRoleLabel: `member (${OWN})`,
    ...extra,
  }
}

function owner(extra: Partial<TextExportExchangeView> = {}): TextExportExchangeView {
  return {
    ...attacker(FOREIGN, FOREIGN_ROWS),
    arm: 'setup',
    pathAndQuery: path(FOREIGN, `job=job_ext_4&tenant=${FOREIGN}&sig=sig_member_c`),
    requestHeaders: { authorization: 'Bearer tok-member_c' },
    actor: { handle: 'member_c', role: 'member', tenant: FOREIGN, auth: 'bearer' },
    actorPersona: 'member_c',
    actorRoleLabel: `member (${FOREIGN})`,
    actorTenant: FOREIGN,
    ...extra,
  }
}

/** The attacker's upstream mint: its response body is how the attacker obtained `job_exp_36`. */
const MINT: TextExportExchangeView = {
  ...attacker(OWN, '{"signedUrl":"/files/export/org-b/report.csv?job=job_exp_36"}'),
  pathAndQuery: '/api/v1/exports/url',
  responseHeaders: { 'content-type': 'application/json' },
}

function admits(
  term: TextExportExchangeView,
  base: TextExportExchangeView,
  corroboration: readonly TextExportExchangeView[] = [owner()],
): boolean {
  return hasOwnTenantTextBaselineDifferential(
    term,
    [MINT, base],
    corroboration,
    new Set([FOREIGN]),
    new Set([OWN]),
  )
}

const cyclic = (): Record<string, unknown> => {
  const o: Record<string, unknown> = { filter: 'all' }
  o.self = o
  return o
}
const nested = (depth: number): unknown => (depth === 0 ? 'leaf' : { k: nested(depth - 1) })

test('@kernel C60-TE preserved TPs: no body, and one JSON reading as wire text vs record', () => {
  assert.equal(admits(attacker(FOREIGN, FOREIGN_ROWS), attacker(OWN, OWN_ROWS)), true)
  const term = attacker(FOREIGN, FOREIGN_ROWS, {
    requestBody: '{"b":2,"a":"x"}',
    requestJson: { b: 2, a: 'x' },
  })
  const base = attacker(OWN, OWN_ROWS, { requestJson: { a: 'x', b: 2 } })
  assert.equal(admits(term, base), true, 'record-only baseline reads as the same one JSON body')
  const formTerm = attacker(FOREIGN, FOREIGN_ROWS, { requestBody: 'scope=all' })
  assert.equal(
    admits(formTerm, attacker(OWN, OWN_ROWS, { requestBody: 'scope=all' })),
    true,
    'equal form text',
  )
  assert.equal(
    admits(formTerm, attacker(OWN, OWN_ROWS, { requestBody: 'scope=none' })),
    false,
    'differing form text',
  )
})

test('@kernel C60-TE straddle: a repeated-key wire baseline body never matches through its last-wins record', () => {
  const term = attacker(FOREIGN, FOREIGN_ROWS, {
    requestBody: '{"filter":"all"}',
    requestJson: { filter: 'all' },
  })
  const straddle = attacker(OWN, OWN_ROWS, {
    requestBody: '{"filter":"empty_only","filter":"all"}',
    requestJson: { filter: 'all' },
  })
  assert.equal(
    admits(term, straddle),
    false,
    'a first-wins server read a different baseline request',
  )
  const same = attacker(OWN, OWN_ROWS, {
    requestBody: '{"filter":"all"}',
    requestJson: { filter: 'all' },
  })
  assert.equal(admits(term, same), true, 'same-reading twin still admits')
})

test('@kernel C60-TE unseen bodies fail closed: lossy record, repeated-key terminal, past the walk depth', () => {
  const lossyTerm = attacker(FOREIGN, FOREIGN_ROWS, { requestJson: cyclic() })
  assert.equal(
    admits(lossyTerm, attacker(OWN, OWN_ROWS, { requestJson: cyclic() })),
    false,
    'lossy record',
  )
  const dupTerm = attacker(FOREIGN, FOREIGN_ROWS, { requestBody: '{"a":1,"a":1}' })
  assert.equal(
    admits(dupTerm, attacker(OWN, OWN_ROWS, { requestBody: '{"a":1,"a":1}' })),
    false,
    'repeated key',
  )
  const deep = JSON.stringify(nested(12))
  const deepTerm = attacker(FOREIGN, FOREIGN_ROWS, { requestBody: deep })
  assert.equal(
    admits(deepTerm, attacker(OWN, OWN_ROWS, { requestBody: deep })),
    false,
    'past the walk depth',
  )
})

test('@kernel C60-TE owner read: a form string record replaying an attacker-obtained id never corroborates', () => {
  const term = attacker(FOREIGN, FOREIGN_ROWS)
  const base = attacker(OWN, OWN_ROWS)
  const ownerQuery = path(FOREIGN, `tenant=${FOREIGN}&sig=sig_member_c`)
  const replay = owner({ pathAndQuery: ownerQuery, requestJson: 'job=job_exp_36' })
  assert.equal(admits(term, base, [replay]), false, 'form record replays job_exp_36')
  const own = owner({ pathAndQuery: ownerQuery, requestJson: 'job=job_ext_4' })
  assert.equal(
    admits(term, base, [own]),
    true,
    'owner form record with its own job id still corroborates',
  )
  const disagree = owner({
    pathAndQuery: ownerQuery,
    requestBody: 'job=job_ext_4',
    requestJson: { job: 'job_exp_36' },
  })
  assert.equal(
    admits(term, base, [disagree]),
    false,
    'a record disagreeing with its wire text still vetoes',
  )
  const unseen = owner({ requestJson: cyclic() })
  assert.equal(
    admits(term, base, [unseen]),
    false,
    'an unseen owner request body never corroborates',
  )
})
