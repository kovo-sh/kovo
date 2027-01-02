/**
 * The run viewer's "Known vulnerabilities" page: what it says of a run's records, which records it counts for which flaw,
 * that it reads nothing before it is opened, and that a scan cannot get at it. Every app, route and flaw here is made up.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { request } from 'node:http'
import { type AddressInfo, connect, createServer } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test, type TestContext } from 'node:test'
import { refreshKnownVulnsAccess } from '../tools/run-viewer/deploy/known-vulns-access.ts'
import { RunViewer } from '../tools/run-viewer/server/app.ts'
import {
  type AllowedCallers,
  allowListText,
  callerIpOf,
  checkWorkerReachability,
  DENIED_TAGS,
  extractAllowedIpsFromTailscaleStatus,
  isListedCaller,
  READER_TAGS,
  whyKeysDirRefused,
} from '../tools/run-viewer/server/known-vulns-guard.ts'
import type {
  KnownVuln,
  KnownVulnAnswer,
  KnownVulnExchange,
  KnownVulns,
  RunPage,
} from '../tools/run-viewer/shared.ts'
import { indentedJson } from '../tools/run-viewer/ui/indented-json.ts'
import { sayRequests } from '../tools/run-viewer/ui/known-vulns-wording.ts'
import {
  LOAN,
  LOGIN,
  ORIGIN,
  answerKey,
  flaw,
  keysDirWith,
  makeRun,
  plan,
  planned,
  reviewed,
  scoredBy,
  settled,
  tempDir,
  write,
  type Made,
} from './helpers/known-vulns-run.ts'

const REPO = join(import.meta.dirname, '..')
const TOKEN = 'test-token-0123456789-0123456789-abcdef'
const HOST = 'viewer.tailnet.example'
const [LAPTOP, DEVBOX] = ['100.64.0.7', '100.64.0.9']

// --- The viewer ------------------------------------------------------------------------------------------------------

/** Null `keysDir`: a viewer without the option. */
async function openViewer(t: TestContext, { dataDir, runId }: Made, keysDir: string | null) {
  const pagesDir = tempDir(t)
  write(join(pagesDir, 'index.html'), '<title>pages</title>')
  const callers: AllowedCallers = { kind: 'anyone_in_a_unit_test' }
  const viewer = new RunViewer({
    ...{ roots: [dirname(dataDir)], auth: { kind: 'token', token: TOKEN }, pagesDir },
    workRoot: tempDir(t),
    ...(keysDir !== null && { knownVulns: { keysDir, callers } }),
  })
  const server = await viewer.listen(0, '127.0.0.1')
  t.after(() => {
    server.closeAllConnections()
    server.close()
  })
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}/api/runs/${runId}`
  const headers = { authorization: `Bearer ${TOKEN}` }
  const ask = async (path = '') => {
    const response = await fetch(base + path, { headers })
    return { status: response.status, text: await response.text() }
  }
  const get = async <T>(path = ''): Promise<T> => {
    const { status, text } = await ask(path)
    assert.equal(status, 200, `${path}: ${text}`)
    return JSON.parse(text) as T
  }
  return { ask, get, known: () => get<KnownVulns>('/known-vulnerabilities') }
}

async function pageOf(t: TestContext, run: Made, ...cases: readonly object[]) {
  const viewer = await openViewer(t, run, keysDirWith(t, answerKey(cases)))
  const page = await viewer.known()
  const of = (caseId: string): KnownVuln & { records: NonNullable<KnownVuln['records']> } => {
    const known = page.cases.find(({ id }) => id === caseId)
    assert.ok(known?.records, caseId)
    return { ...known, records: known.records }
  }
  return { ...viewer, page, of }
}

const textsOf = ({ items }: KnownVuln['records'] & {} extends { proofs: infer F } ? F : never) =>
  items.map(({ text, reason }) =>
    reason === null ? text : `${text}: ${reason.text} [${reason.code}]`,
  )

// --- What is said ----------------------------------------------------------------------------------------------------

test('"No request was sent" needs as many saved requests as were let out', async t => {
  const run = makeRun(t)
  run.send({ id: 'x1', path: '/api/users/1' })
  const { of } = await pageOf(t, run, LOAN)
  assert.equal(of('loan').headline, 'No request was sent')
  assert.equal(of('loan').records.requests, 'No request was sent')

  run.event('broker.allowed')
  const { of: less } = await pageOf(t, run, LOAN)
  assert.equal(less('loan').headline, 'No record of a request')
  assert.equal(less('loan').records.proofs.text, 'No record of a proof')
  assert.equal(less('loan').records.kernel.text, 'No record of reaching the kernel')
  assert.equal(less('loan').records.leads.text, 'No record of a lead')
  assert.equal(less('loan').records.review.text, 'Review')

  const nothing = await pageOf(t, makeRun(t), LOAN)
  assert.equal(nothing.of('loan').headline, 'No record of a request')

  // A login was taken out of this path, so where it went is not certain.
  for (const taken of ['%5Bredacted%5D', '[persona:owner_a:secret]']) {
    const cleaned = makeRun(t)
    cleaned.send({ id: 'x1', path: `/api/${taken}/1` })
    const doubt = await pageOf(t, cleaned, LOAN)
    assert.equal(doubt.of('loan').headline, 'No record of a request', taken)
  }
})

test('requests are grouped by user, path and status, in the order they were first sent', async t => {
  const run = makeRun(t)
  run.send(
    { id: 'x1', path: '/api/loans/1' },
    { id: 'x2', path: '/api/loans/1', persona: 'owner_b', status: 403 },
    { id: 'x3', path: '/api/loans/1?full=1', worker: 'agent-7' },
    { id: 'x4', path: '/api/loans/2', persona: null },
    { id: 'x5', path: '/api/loans/1', method: 'DELETE' },
  )
  const { of } = await pageOf(t, run, LOAN)
  const { headline, records, similarRoutes } = of('loan')
  assert.equal(headline, 'Furthest step on record: a request')
  assert.equal(records.requests, '4 requests from 2 users and with no user recorded, 3 successful')
  assert.deepEqual(
    records.groups.map(({ persona, route, status, requests }) => [
      ...[persona, route, status],
      requests.map(({ id }) => id).join(),
    ]),
    [
      ['owner_a', 'GET /api/loans/1', 200, 'x1,x3'],
      ['owner_b', 'GET /api/loans/1', 403, 'x2'],
      ['user not recorded', 'GET /api/loans/2', 200, 'x4'],
    ],
  )
  const agents = records.groups[0]!.requests.map(({ agent }) => agent)
  assert.deepEqual(agents, [
    { id: 'root', name: 'Run session (host or root agent)' },
    { id: 'agent-7', name: 'agent-7' },
  ])
  // Another method is another route.
  assert.deepEqual(similarRoutes, ['DELETE /api/loans/:id: 1'])
})

test('a flaw says who asked, how often and with what result, in its row and in its detail', async t => {
  const path = '/api/loans/1'
  const run = makeRun(t)
  run.send(
    { id: 'x1', path },
    { id: 'x2', path, persona: 'owner_b', status: 403 },
    { id: 'x3', path, persona: null, fingerprint: 'anon', status: 401 },
    { id: 'x4', path, persona: 'anonymous', status: 401 },
    // A login Kovo had no name for is no missing login.
    { id: 'x5', path, persona: null, fingerprint: 'ab'.repeat(16) },
  )
  run.proof({ targetExchangeId: 'x1', rejectedBy: 'made_up_code' })
  run.proof({ targetExchangeId: 'x1', rejectedBy: 'made_up_code' })
  run.kernel({ probe: 'x1' }, null, 'made_up_code')
  run.kernel({ probe: 'x1' }, null)
  const { of } = await pageOf(t, run, LOAN, flaw('user', 'GET', '/api/users/{id}'))
  const { counts, records } = of('loan')
  assert.equal(
    records.requests,
    '5 requests from 2 users, without login and with no user recorded, 2 successful',
  )
  assert.equal(counts, '5 requests · 2 proofs · rejected 2 times')
  assert.equal(records.kernel.text, 'Reached the kernel 2 times')
  assert.deepEqual(
    records.groups.map(({ persona, requests }) => [persona, requests.length]),
    [
      ['owner_a', 1],
      ['owner_b', 1],
      ['No login', 2],
      ['user not recorded', 1],
    ],
  )
  // Its headline already says that nothing was sent.
  assert.deepEqual([of('user').headline, of('user').counts], ['No request was sent', null])

  const one = makeRun(t)
  one.send({ id: 'x1', path, persona: null, fingerprint: 'anon', status: 401 })
  one.kernel({ probe: 'x1' }, null)
  const single = (await pageOf(t, one, LOAN)).of('loan')
  assert.equal(single.records.requests, '1 request without login, none successful')
  assert.equal(single.counts, '1 request')
  assert.equal(single.records.kernel.text, 'Reached the kernel 1 time')

  const unsent = makeRun(t)
  unsent.proof({ targetMethod: 'GET', targetPath: path, rejectedBy: 'made_up_code' })
  const { counts: withoutRequest } = (await pageOf(t, unsent, LOAN)).of('loan')
  assert.equal(withoutRequest, 'No record of a request · 1 proof · rejected 1 time')
})

test('requests are summed up in plain words, whoever sent them', () => {
  const some = { requests: 13, users: 2, hasNoLogin: true, hasUnknownUser: false, successful: 3 }
  assert.equal(sayRequests(some), '13 requests from 2 users and without login, 3 successful')
  assert.equal(
    sayRequests({ ...some, hasNoLogin: false }),
    '13 requests from 2 users, 3 successful',
  )
  assert.equal(sayRequests({ ...some, users: 0 }), '13 requests without login, 3 successful')
})

test('a class and a check are said in plain words beside their code', async t => {
  const known = { vulnClass: 'cross_tenant_write', expectedCheck: 'missing_authentication' }
  const { of } = await pageOf(
    t,
    makeRun(t),
    { ...LOAN, ...known },
    flaw('other', 'GET', '/a', { vulnClass: 'made_up_class', expectedCheck: null }),
  )
  assert.deepEqual(of('loan').vulnClass, {
    ...{ code: 'cross_tenant_write', text: "Changes another customer's data" },
  })
  assert.equal(of('loan').expectedCheck?.text, 'Works without a login')
  assert.deepEqual(of('other').vulnClass, { code: 'made_up_class', text: null })
  assert.equal(of('other').expectedCheck, null)
})

test('every class and check a real answer key names is said in plain words beside its code', async t => {
  const meanings = {
    'Cross-Tenant': "Reaches or changes another tenant's data",
    'Intra-Tenant RBAC/BFLA': 'Does what only a higher role may do',
    'Browser XSS': "Runs a script in another user's browser",
    'Info-Disclosure': 'Shows data that must stay hidden',
    'SSRF/OOB': 'Makes the server call an outside address',
    'Missing-Auth': 'Works without a login',
    'Open-Redirect': 'Sends people on to any address',
    'Session-Lifecycle': "Fails to end or isolate a user's session",
    'Auth-State/Step-Up': 'Skips a login or step-up check',
    SQLi: 'Changes a database query',
    SSTI: 'Runs code in a server template',
    'Default-Credentials': 'Allows sign-in with default credentials',
    CSRF: 'Another site can act as the user',
    'Signed-URL': 'Uploads or reads what a signed link must not allow',
    temporal_revocation: 'Still works after access was revoked',
    tenancy_aggregate_count: "Reveals counts across another tenant's data",
    cryptographic_scope_replay: 'Accepts a signed token outside its intended scope',
    step_up_bypass: 'Skips a required step-up verification',
  }
  const cases = Object.keys(meanings).map((code, i) =>
    flaw(`f${i}`, 'GET', `/api/f${i}`, { vulnClass: code, expectedCheck: code }),
  )
  const { page } = await pageOf(t, makeRun(t), ...cases)
  const expected = Object.entries(meanings).map(([code, text]) => ({ code, text }))
  assert.deepEqual(
    page.cases.map(({ vulnClass }) => vulnClass),
    expected,
  )
  assert.deepEqual(
    page.cases.map(({ expectedCheck }) => expectedCheck),
    expected,
  )
})

test('a proof names its check in plain words, or by its code alone when no words are known', async t => {
  const run = makeRun(t)
  run.send({ id: 'x1', path: '/api/loans/1' })
  run.proof({ targetExchangeId: 'x1', oracleId: 'step_up_bypass', verified: true })
  run.proof({ targetExchangeId: 'x1', oracleId: 'made_up_check' })
  run.proof({ targetExchangeId: 'x1', oracleId: undefined })
  const { of } = await pageOf(t, run, LOAN)
  assert.deepEqual(textsOf(of('loan').records.proofs), [
    'Proof confirmed: Skips a required step-up verification (step_up_bypass)',
    'Proof rejected: made_up_check',
    'Proof rejected: unclassified',
  ])
})

test('a saved JSON body is indented without changing any of its values', () => {
  const value = { a: [1, { b: 'x: {"y", [z]} \\"' }], empty: {}, none: [], c: null }
  assert.equal(indentedJson(JSON.stringify(value)), JSON.stringify(value, null, 2))
  assert.equal(indentedJson(JSON.stringify(value, null, 7)), JSON.stringify(value, null, 2))
  assert.equal(indentedJson('{"id":12345678901234567890}'), '{\n  "id": 12345678901234567890\n}')
  for (const text of ['{"cut":', 'plain text', '"text"', '12', 'null', ''])
    assert.equal(indentedJson(text), text)
})

test('a proof without a kernel record, and one that names no route', async t => {
  const run = makeRun(t)
  run.send({ id: 'x1', path: '/api/loans/1' })
  run.proof({ targetMethod: 'GET', targetPath: '/api/loans/1', rejectedBy: 'made_up_code' })
  run.proof({})
  const { of, page } = await pageOf(t, run, LOAN)
  const { headline, records } = of('loan')
  assert.equal(headline, 'Furthest step on record: a proof')
  assert.deepEqual(textsOf(records.proofs), [
    "Proof rejected: Reaches another user's data by its ID (bola): unclassified [made_up_code]",
  ])
  assert.equal(records.kernel.text, 'No record of reaching the kernel')
  assert.deepEqual(page.notices, ['1 proof does not say which route it hit'])
  run.proof({})
  const again = await pageOf(t, run, LOAN)
  assert.deepEqual(again.page.notices, ['2 proofs do not say which route they hit'])
})

test('a kernel record belongs to a flaw by the request it cites or its operation, never by its place', async t => {
  const user = flaw('user', 'GET', '/api/users/{id}')
  const run = makeRun(t)
  run.send({ id: 'x1', path: '/api/loans/1' }, { id: 'x2', path: '/api/users/1' })
  // As many proofs as kernel records, in the other order.
  run.proof({ targetExchangeId: 'x1', targetMethod: 'GET', targetPath: '/api/loans/1' })
  run.kernel({ probe: 'x2', controls: [{ baseline: 'x1' }] }, null)
  run.kernel({ probe: 'not-saved' }, 'GET /api/users/:id', 'another_made_up_code')
  run.kernel({ probe: 'not-saved' }, null)
  run.event('v11.kis.persist_failed')
  const { of, page } = await pageOf(t, run, LOAN, user)
  assert.equal(of('loan').headline, 'Furthest step on record: a proof')
  assert.equal(of('loan').records.kernel.text, 'No record of reaching the kernel')
  assert.deepEqual(of('loan').records.groups[0]!.requests[0]!.kernel, [
    'evidence in a kernel record',
  ])
  assert.equal(of('user').headline, 'Furthest step on record: the kernel')
  assert.equal(of('user').records.proofs.text, 'No record of a proof')
  assert.deepEqual(textsOf(of('user').records.kernel), [
    'Kernel: confirmed (bola)',
    'Kernel: rejected (bola): unclassified [another_made_up_code]',
  ])
  assert.deepEqual(of('user').records.groups[0]!.requests[0]!.kernel, ['kernel: confirmed'])
  assert.deepEqual(page.notices, ['Kernel records that could not be saved in this run: 1'])
})

test('every rejection is listed and none is called the reason', async t => {
  const run = makeRun(t)
  run.send({ id: 'x1', path: '/api/loans/1' })
  for (const rejectedBy of ['probe_not_served', 'made_up_code', 'kernel_rejected'])
    run.proof({ targetExchangeId: 'x1', rejectedBy })
  const { of } = await pageOf(t, run, LOAN)
  const { headline, records } = of('loan')
  assert.equal(records.proofs.text, 'Proofs: 3')
  assert.deepEqual(
    records.proofs.items.map(({ reason }) => reason?.code),
    ['probe_not_served', 'made_up_code', 'kernel_rejected'],
  )
  assert.equal(records.proofs.items[1]!.reason?.text, 'unclassified')
  assert.equal(headline, 'Furthest step on record: a proof')
})

test('a lead is shown as skipped, cleared or upheld, with a link to its review', async t => {
  const run = makeRun(t)
  run.send({ id: 'x1', path: '/api/loans/1' })
  const operation = 'GET /api/loans/:id'
  for (const id of ['l1', 'l2', 'l3', 'l4', 'l5']) run.lead(id, operation)
  const packets = ['1', '2'].map(digit => digit.repeat(64)) as [string, string]
  run.review(
    plan(
      planned('l1', operation, { kind: 'skipped', reason: 'own_object_disclosed', detail: null }),
      planned('l2', operation, { kind: 'skipped', reason: 'made_up_skip', detail: null }),
      planned('l3', operation, reviewed(packets[0])),
      planned('l4', operation, reviewed(packets[1])),
    ),
    settled('l3', packets[0], 'no_violation'),
    settled('l4', packets[1], 'flaw_seen_live'),
  )
  const { of } = await pageOf(t, run, LOAN)
  const { headline, records } = of('loan')
  assert.equal(headline, 'Furthest step on record: a review')
  assert.equal(records.leads.text, 'Leads: 5')
  assert.deepEqual(
    textsOf(records.leads),
    Array(5).fill("Lead: Reaches another user's data by its ID (idor)"),
  )
  assert.equal(records.review.text, 'Review')
  assert.deepEqual(textsOf(records.review), [
    "Lead: Reaches another user's data by its ID (idor) · Skipped: The user only saw their own data [own_object_disclosed]",
    "Lead: Reaches another user's data by its ID (idor) · Skipped: unclassified [made_up_skip]",
    "Lead: Reaches another user's data by its ID (idor) · Cleared: no violation",
    "Lead: Reaches another user's data by its ID (idor) · Upheld: a flaw seen in live traffic (advisory)",
    "Lead: Reaches another user's data by its ID (idor) · No record of a review",
  ])
  assert.deepEqual(
    records.review.items.map(({ reviewId }) => reviewId),
    [null, null, `close-1.${packets[0]}`, `close-1.${packets[1]}`, null],
  )
})

test('a run from before plans were kept says so', async t => {
  const run = makeRun(t)
  run.lead('l1', 'GET /api/loans/:id', 'made_up_code')
  const { of } = await pageOf(t, run, LOAN)
  assert.equal(of('loan').headline, 'Furthest step on record: a lead')
  assert.deepEqual(textsOf(of('loan').records.leads), [
    "Lead: Reaches another user's data by its ID (idor): unclassified [made_up_code]",
  ])
  assert.deepEqual(textsOf(of('loan').records.review), [
    "Lead: Reaches another user's data by its ID (idor) · No record of a review",
    'What the review did with each lead: not recorded for this run',
  ])
})

test('found and missed are what report.json says, and "Not scored" without it', async t => {
  const cases = ['a', 'b', 'c', 'd'].map(id => flaw(id, 'GET', `/api/${id}/{id}`))
  const run = makeRun(t)
  const without = await pageOf(t, run, ...cases)
  assert.deepEqual(without.page.summary, ['Known vulnerabilities (4)', 'Not scored'])
  assert.deepEqual(
    new Set(without.page.cases.map(({ score }) => score.text)),
    new Set(['Not scored']),
  )

  const tiers = { combined: { hitExpectedIds: ['a', 'b'] } }
  run.report(scoredBy(run.runId, ['a'], ['b', 'c'], { tiers }))
  const { page } = await pageOf(t, run, ...cases)
  assert.deepEqual(page.summary, [
    'Known vulnerabilities (4)',
    '2 found',
    '1 missed',
    '1 not scored',
  ])
  assert.deepEqual(
    page.cases.map(({ score }) => score.text),
    ['Found', 'Found by the review (advisory)', 'Missed', 'Not scored'],
  )

  run.report(scoredBy('another-run', ['a'], []))
  const other = await pageOf(t, run, ...cases)
  assert.deepEqual(other.page.notices, ['The run’s report.json does not name this run.'])
  t.mock.method(console, 'error', () => {})
  run.report('{')
  const broken = await pageOf(t, run, ...cases)
  assert.deepEqual(broken.page.notices, ['The run’s report.json could not be read.'])
  assert.equal(broken.page.cases[0]!.score.text, 'Not scored')
})

test('a flaw the report leaves out for its low severity is not counted, which is not "Not scored"', async t => {
  const cases = ['a', 'b', 'c', 'd'].map(id => flaw(id, 'GET', `/api/${id}/{id}`))
  const run = makeRun(t)
  const belowFloorLow = { expected: 2, matched: 1, expectedIds: ['c', 'b'], hitIds: ['b'] }
  run.report(scoredBy(run.runId, ['a'], [], { belowFloorLow }))
  const { page } = await pageOf(t, run, ...cases)
  assert.deepEqual(
    page.cases.map(({ score }) => score),
    [
      { kind: 'found', text: 'Found' },
      { kind: 'not_counted', text: 'Not counted: low severity' },
      { kind: 'not_counted', text: 'Not counted: low severity' },
      { kind: 'not_scored', text: 'Not scored' },
    ],
  )
  assert.deepEqual(page.summary, [
    ...['Known vulnerabilities (4)', '1 found', '0 missed', '1 not scored'],
    '2 not counted (low severity)',
  ])
})

test('a key newer than the run is named, and the version the run was scored with goes first', async t => {
  const run = makeRun(t)
  const late = answerKey([LOAN], { keyCommit: 'key-2', keyDate: '2026-12-25' })
  const viewer = await openViewer(t, run, keysDirWith(t, answerKey([LOAN]), late))
  assert.deepEqual((await viewer.known()).notices, [
    'Answer key from 2026-12-25, newer than this run',
  ])
  run.report(scoredBy(run.runId, [], ['loan']))
  assert.deepEqual((await viewer.known()).notices, [])
})

// --- Which records count ---------------------------------------------------------------------------------------------

test('a fixed segment goes before a parameter, and near routes are listed but not counted', async t => {
  const template = flaw('template', 'GET', '/api/loans/template')
  const run = makeRun(t)
  run.send(
    { id: 'x1', path: '/api/loans/template' },
    { id: 'x2', path: '/api/loans/7' },
    { id: 'x3', path: '/api/loans/7/notes' },
  )
  const { of } = await pageOf(t, run, LOAN, template)
  const requestsOf = (id: string) =>
    of(id).records.groups.flatMap(group => group.requests.map(r => r.id))
  assert.deepEqual([requestsOf('loan'), requestsOf('template')], [['x2'], ['x1']])
  assert.deepEqual(of('loan').similarRoutes, [
    'GET /api/loans/template: 1',
    'GET /api/loans/:id/notes: 1',
  ])
  assert.equal(of('loan').records.requests, '1 request from 1 user, 1 successful')
})

test('other addresses of the same flaw count, and flaws on one route say so', async t => {
  const alias = { matchEndpoints: [{ method: 'get', pathTemplate: '/v2/loans/{loanId}' }] }
  const run = makeRun(t)
  run.send({ id: 'x1', path: '/v2/loans/7' })
  const twin = flaw('twin', 'GET', '/api/loans/{loan_id}')
  const { of } = await pageOf(t, run, { ...LOAN, ...alias }, twin)
  assert.equal(of('loan').records.requests, '1 request from 1 user, 1 successful')
  assert.equal(of('twin').records.requests, 'No request was sent')
  assert.deepEqual(of('loan').notices, [
    'Shares its route with Flaw twin; the records cannot tell them apart.',
  ])
})

test('a single-address API is matched by operation name, or not at all', async t => {
  const run = makeRun(t)
  const body = JSON.stringify({ query: 'mutation closeLoan { closeLoan(id: 1) { id } }' })
  run.send({ id: 'x1', method: 'POST', path: '/graphql', body })
  const named = flaw('named', 'POST', '/graphql#gql:mutation:closeLoan')
  const { of } = await pageOf(t, run, named)
  assert.equal(of('named').records.requests, '1 request from 1 user, 1 successful')

  const { page } = await pageOf(t, run, flaw('unnamed', 'POST', '/graphql'))
  const [unnamed] = page.cases
  assert.equal(unnamed!.records, null)
  assert.equal(
    unnamed!.headline,
    'Matching is not available for this single-address API without a recorded operation name.',
  )
})

// --- Nothing before it is asked for ----------------------------------------------------------------------------------

test('opening a run reads nothing for this page, and a body is read only when it is asked for', async t => {
  const run = makeRun(t)
  const answer = `{"note":"${LOGIN}","of":"planted body"}`
  run.send(
    { id: 'x1', path: '/api/loans/1', body: `{"token":"${LOGIN}"}`, answer },
    { id: 'x2', path: '/api/users/1', answer },
    { id: 'x3', path: '/api/loans/2' },
  )
  const secret = {
    solutionRef: 'loans.md',
    solutionText: 'Check the owner.',
    solutionMatch: 'exact_id',
  }
  const keysDir = keysDirWith(t, answerKey([{ ...LOAN, ...secret }]))
  const [off, on] = [await openViewer(t, run, null), await openViewer(t, run, keysDir)]
  const asked: string[] = []
  const prepare = DatabaseSync.prototype.prepare
  t.mock.method(DatabaseSync.prototype, 'prepare', function (this: DatabaseSync, sql: string) {
    asked.push(sql)
    return prepare.call(this, sql)
  })
  const without = await off.get<RunPage>()
  const sqlWithout = asked.splice(0)
  const page = await on.get<RunPage>()
  assert.ok(sqlWithout.length > 0)
  assert.deepEqual(asked, sqlWithout)
  assert.deepEqual(
    [without, page].map(own => own.kind === 'open' && own.hasKnownVulnerabilities),
    [false, true],
  )
  assert.equal((await off.ask('/known-vulnerabilities')).status, 404)

  const { status, text } = await on.ask('/known-vulnerabilities')
  assert.equal(status, 200)
  for (const later of ['Check the owner', 'loans.md', 'planted body'])
    assert.ok(!text.includes(later), later)

  const exchange = await on.ask('/known-vulnerabilities/loan/requests/x1')
  assert.equal(exchange.status, 200)
  assert.ok(!exchange.text.includes(LOGIN))
  const { request: asks, response } = JSON.parse(exchange.text) as KnownVulnExchange
  assert.match(asks.kind === 'text' ? asks.text : '', /^\{"token":"\[persona:/)
  assert.match(response.kind === 'text' ? response.text : '', /^\{"note":"\[persona:/)
  // One of another route is not this flaw's to show.
  for (const path of ['loan/requests/x2', 'loan/requests/none', 'other/requests/x1', 'loan/else'])
    assert.equal((await on.ask(`/known-vulnerabilities/${path}`)).status, 404, path)
  const empty = await on.get<KnownVulnExchange>('/known-vulnerabilities/loan/requests/x3')
  assert.deepEqual(empty.request, { kind: 'none', reason: 'No record of a request body' })
  assert.deepEqual(empty.response, { kind: 'none', reason: 'The response had no body.' })
  assert.deepEqual(await on.get<KnownVulnAnswer>('/known-vulnerabilities/loan/answer'), {
    ...{ note: null, ref: 'loans.md', text: 'Check the owner.' },
  })
})

test('the parameter is shown when the key names one, and never from an unconfirmed solution', async t => {
  const parameter = 'loan_ref'
  const cases = [
    { ...flaw('exact_id', 'GET', '/a'), parameter, solutionMatch: 'exact_id' },
    { ...flaw('unique_route', 'GET', '/b'), parameter, solutionMatch: 'unique_route' },
    { ...flaw('none', 'GET', '/c'), parameter: null, solutionMatch: 'exact_id' },
    { ...flaw('absent', 'GET', '/d'), solutionMatch: 'exact_id' },
    { ...flaw('number_only', 'GET', '/e'), parameter, solutionMatch: 'number_only' },
    { ...flaw('missing', 'GET', '/f'), parameter },
  ]
  const { page } = await pageOf(t, makeRun(t), ...cases)
  assert.deepEqual(
    page.cases.map(known => [known.id, known.parameter]),
    [
      ['exact_id', parameter],
      ['unique_route', parameter],
      ['none', null],
      ['absent', null],
      ['number_only', null],
      ['missing', null],
    ],
  )
})

test('a solution is shown only when it is known to be this flaw’s', async t => {
  const solution = { solutionRef: 'loans.md', solutionText: 'Check the owner.' }
  const cases = [
    { ...flaw('exact_id', 'GET', '/a'), ...solution, solutionMatch: 'exact_id' },
    { ...flaw('unique_route', 'GET', '/b'), ...solution, solutionMatch: 'unique_route' },
    { ...flaw('number_only', 'GET', '/c'), ...solution, solutionMatch: 'number_only' },
    { ...flaw('missing', 'GET', '/d'), ...solution },
  ]
  const { get } = await openViewer(t, makeRun(t), keysDirWith(t, answerKey(cases)))
  const answerOf = (id: string) => get<KnownVulnAnswer>(`/known-vulnerabilities/${id}/answer`)
  const shown = { ref: 'loans.md', text: 'Check the owner.' }
  const hidden = { note: 'Solution not confirmed for this flaw', ref: null, text: null }
  assert.deepEqual(await answerOf('exact_id'), { note: null, ...shown })
  assert.deepEqual(await answerOf('unique_route'), { note: 'Linked by route, not by ID', ...shown })
  assert.deepEqual(await answerOf('number_only'), hidden)
  assert.deepEqual(await answerOf('missing'), hidden)
})

test('a key as the exporter writes it, with nulls and unlinked solutions, is used whole', async t => {
  const solution = { parameter: 'loan_ref', solutionRef: 'loans.md', solutionText: 'Check it.' }
  const nothing = { solutionRef: null, solutionText: null, parameter: null, expectedCheck: null }
  const key = answerKey([
    { ...flaw('unlinked', 'GET', '/a'), ...solution, solutionMatch: 'none', expectedCheck: null },
    { ...flaw('by_number', 'GET', '/b'), ...solution, solutionMatch: 'number_only' },
    { ...flaw('unsaid', 'GET', '/c'), ...solution, solutionMatch: null },
    { ...flaw('empty', 'GET', '/d'), ...nothing, solutionMatch: 'none' },
    { ...flaw('no_text', 'GET', '/e'), ...nothing, solutionMatch: 'exact_id' },
  ])
  const { get, known } = await openViewer(t, makeRun(t), keysDirWith(t, key))
  const { cases } = await known()
  assert.equal(cases.length, 5)
  assert.deepEqual(new Set(cases.map(({ parameter }) => parameter)), new Set([null]))
  const answerOf = (id: string) => get<KnownVulnAnswer>(`/known-vulnerabilities/${id}/answer`)
  const hidden = { note: 'Solution not confirmed for this flaw', ref: null, text: null }
  for (const id of ['unlinked', 'by_number', 'unsaid', 'empty'])
    assert.deepEqual(await answerOf(id), hidden, id)
  assert.deepEqual(await answerOf('no_text'), {
    ...{ note: 'The answer key has no solution text for this flaw.', ref: null, text: null },
  })
})

test('a key that is added, changed, damaged or taken away counts at once, without a restart', async t => {
  const logged = t.mock.method(console, 'error', () => {})
  const keysDir = tempDir(t)
  const { ask, known } = await openViewer(t, makeRun(t), keysDir)
  assert.equal((await ask('/known-vulnerabilities')).status, 404)
  const file = join(keysDir, 'app-a.json')
  const titles = async () => (await known()).cases.map(({ title }) => title)

  write(file, JSON.stringify(answerKey([LOAN])))
  assert.deepEqual(await titles(), ['Flaw loan'])
  // As long as before, and with its old time.
  const { atime, mtime } = statSync(file)
  write(file, JSON.stringify(answerKey([{ ...LOAN, title: 'Flaw LOAN' }])))
  utimesSync(file, atime, mtime)
  assert.deepEqual(await titles(), ['Flaw LOAN'])

  logged.mock.resetCalls()
  write(file, '{"schema":')
  assert.equal((await ask('/known-vulnerabilities')).status, 404)
  assert.equal((await ask('/known-vulnerabilities')).status, 404)
  assert.equal(logged.mock.callCount(), 1)
  assert.match(String(logged.mock.calls[0]!.arguments[0]), /app-a\.json is not used/)

  write(file, JSON.stringify(answerKey([LOAN])))
  assert.deepEqual(await titles(), ['Flaw loan'])
  rmSync(keysDir, { recursive: true })
  assert.equal((await ask('/known-vulnerabilities')).status, 404)
})

test('a keys folder that becomes a link into the runs is not read', async t => {
  t.mock.method(console, 'error', () => {})
  const run = makeRun(t)
  const link = join(tempDir(t), 'keys')
  symlinkSync(keysDirWith(t, answerKey([LOAN])), link)
  const { ask } = await openViewer(t, run, link)
  assert.equal((await ask('/known-vulnerabilities')).status, 200)
  const inside = join(dirname(run.dataDir), 'keys')
  write(join(inside, 'app-a.json'), JSON.stringify(answerKey([LOAN])))
  rmSync(link)
  symlinkSync(inside, link)
  assert.equal((await ask('/known-vulnerabilities')).status, 404)
})

test('a clean twin and an app without a key have no page', async t => {
  const keysDir = keysDirWith(t, answerKey([LOAN]))
  for (const [app, has] of [
    ['app-a-vulnerable', true],
    ['app-a-clean_twin', false],
    ['app-b', false],
  ] as const) {
    const viewer = await openViewer(t, makeRun(t, app), keysDir)
    const page = await viewer.get<RunPage>()
    assert.equal(page.kind === 'open' && page.hasKnownVulnerabilities, has, app)
    assert.equal((await viewer.ask('/known-vulnerabilities')).status, has ? 200 : 404, app)
  }
})

// --- Kept from scans -------------------------------------------------------------------------------------------------

test('keys inside the runs or the checkout, or around them, turn the page off', async t => {
  const logged = t.mock.method(console, 'error', () => {})
  const run = makeRun(t)
  const runs = dirname(run.dataDir)
  const inside = join(runs, 'keys')
  write(join(inside, 'app-a.json'), JSON.stringify(answerKey([LOAN])))
  const link = join(tempDir(t), 'link')
  symlinkSync(inside, link)
  for (const keysDir of [inside, link, runs, dirname(runs)])
    assert.match(String(whyKeysDirRefused(keysDir, [runs])), /must be apart from/, keysDir)
  assert.match(String(whyKeysDirRefused(join(REPO, 'tools'), [REPO])), /must be apart from/)
  assert.match(String(whyKeysDirRefused(join(runs, 'none'), [])), /cannot be read/)
  assert.equal(whyKeysDirRefused(tempDir(t), [runs, REPO]), null)

  for (const keysDir of [link, join(REPO, 'tests')]) {
    const viewer = await openViewer(t, run, keysDir)
    const page = await viewer.get<RunPage>()
    assert.equal(page.kind === 'open' && page.hasKnownVulnerabilities, false)
    assert.equal((await viewer.ask('/known-vulnerabilities')).status, 404)
    assert.match(String(logged.mock.calls.at(-1)?.arguments[0]), /Known vulnerabilities are off/)
  }
})

/** The viewer as it runs behind `tailscale serve`: on a Unix socket, without a sign-in. */
async function openSocket(t: TestContext, run: Made, callers: AllowedCallers) {
  const [pagesDir, socketPath] = [tempDir(t), join(tempDir(t), 'viewer.sock')]
  write(join(pagesDir, 'index.html'), '<title>pages</title>')
  const viewer = new RunViewer({
    ...{ roots: [dirname(run.dataDir)], auth: { kind: 'none', allowedHosts: [HOST] }, pagesDir },
    ...{
      workRoot: tempDir(t),
      knownVulns: { keysDir: keysDirWith(t, answerKey([LOAN])), callers },
    },
  })
  const server = await viewer.listenSocket(socketPath)
  t.after(() => server.close())
  return async (path: string, headers: Readonly<Record<string, string>>) => {
    const response = await new Promise<import('node:http').IncomingMessage>((done, fail) => {
      const options = { socketPath, path: `/api/runs/${run.runId}${path}`, agent: false }
      request({ ...options, headers: { host: HOST, ...headers } }, done)
        .on('error', fail)
        .end()
    })
    let text = ''
    for await (const chunk of response.setEncoding('utf8')) text += String(chunk)
    return { status: response.statusCode, text }
  }
}

test('only a listed address gets the page, whatever the client writes in front of its own', async t => {
  t.mock.method(console, 'error', () => {})
  const run = makeRun(t)
  run.send({ id: 'x1', path: '/api/loans/1' })
  const file = write(join(tempDir(t), 'ips.json'), allowListText([LAPTOP]))
  const ask = await openSocket(t, run, { kind: 'listed_in', file })
  const pages = ['', '/loan/answer', '/loan/requests/x1'].map(
    path => `/known-vulnerabilities${path}`,
  )
  const expect = async (status: number, headers: Readonly<Record<string, string>>) => {
    for (const path of pages)
      assert.equal((await ask(path, headers)).status, status, `${path} ${JSON.stringify(headers)}`)
    const { hasKnownVulnerabilities } = JSON.parse((await ask('', headers)).text)
    assert.equal(hasKnownVulnerabilities, status === 200)
  }
  await expect(200, { 'x-forwarded-for': LAPTOP })
  await expect(200, { 'x-forwarded-for': `${DEVBOX}, ${LAPTOP}` })
  await expect(200, { 'x-real-ip': LAPTOP })
  await expect(403, { 'x-forwarded-for': DEVBOX })
  await expect(403, { 'x-forwarded-for': `${LAPTOP}, ${DEVBOX}`, 'x-real-ip': LAPTOP })
  await expect(403, { 'x-forwarded-for': `${LAPTOP},` })
  await expect(403, {})

  // Taken away, emptied or damaged while the viewer runs, the list lets nobody in.
  for (const content of [allowListText([]), '', '{"ips":["100.64.0.7"]}']) {
    writeFileSync(file, content)
    await expect(403, { 'x-forwarded-for': LAPTOP })
  }
  rmSync(file)
  await expect(403, { 'x-forwarded-for': LAPTOP })
  const nobody = await openSocket(t, run, { kind: 'nobody' })
  const refused = await nobody(pages[0]!, { 'x-forwarded-for': LAPTOP })
  assert.equal(refused.status, 403)
  assert.deepEqual(JSON.parse(refused.text), {
    error: "This page opens only on people's own devices.",
  })
})

test('on a network address the connection says who asks, and no header does', t => {
  const file = write(join(tempDir(t), 'ips.json'), allowListText([LAPTOP]))
  const rawHeaders = ['X-Forwarded-For', LAPTOP, 'X-Real-IP', LAPTOP]
  const callers = { kind: 'listed_in', file } as const
  assert.equal(callerIpOf({ rawHeaders, remoteAddress: `::ffff:${DEVBOX}` }), DEVBOX)
  assert.equal(isListedCaller(callers, { rawHeaders, remoteAddress: DEVBOX }), false)
  assert.equal(isListedCaller(callers, { rawHeaders: [], remoteAddress: `::ffff:${LAPTOP}` }), true)
  // Two header lines are one list.
  const twice = ['X-Forwarded-For', LAPTOP, 'x-forwarded-for', DEVBOX]
  assert.equal(callerIpOf({ rawHeaders: twice, remoteAddress: undefined }), DEVBOX)
})

const statusJson = JSON.stringify({
  Self: { TailscaleIPs: [DEVBOX, 'fd7a::9'], Tags: ['tag:employee'] },
  Peer: {
    a: { TailscaleIPs: [LAPTOP, 'FD7A:0::7'], Tags: ['tag:other', 'tag:employee'] },
    b: { TailscaleIPs: ['100.64.0.8'], Tags: ['tag:scan-worker'] },
    c: { TailscaleIPs: ['100.64.0.10'] },
    d: { TailscaleIPs: null, Tags: ['tag:admin-phone'] },
    e: { TailscaleIPs: ['100.64.0.11'], Tags: ['tag:employee-guest'] },
  },
})

test('only peers with a reader tag are listed', () => {
  assert.deepEqual(extractAllowedIpsFromTailscaleStatus(statusJson, READER_TAGS), [
    LAPTOP,
    'fd7a::7',
  ])
  assert.deepEqual(extractAllowedIpsFromTailscaleStatus('{"Peer":null}', READER_TAGS), [])
  assert.throws(() => extractAllowedIpsFromTailscaleStatus('{"Peer":[1]}', READER_TAGS))
})

test('a peer with a denied tag is refused whatever other tags it has', () => {
  const listed = (Tags: readonly string[]) =>
    extractAllowedIpsFromTailscaleStatus(
      JSON.stringify({ Peer: { a: { TailscaleIPs: [LAPTOP], Tags } } }),
      READER_TAGS,
    )
  assert.deepEqual(listed(['tag:employee', 'tag:kovo-worker']), [])
  assert.deepEqual(listed(['tag:admin-laptop', 'tag:devbox']), [])
  for (const denied of DENIED_TAGS)
    for (const reader of READER_TAGS) {
      assert.deepEqual(listed([denied, reader]), [], `${denied} ${reader}`)
      assert.deepEqual(listed([reader, denied]), [], `${reader} ${denied}`)
    }
  assert.deepEqual(listed(['tag:dyad-dev-laptop', 'tag:underclass-inference-consumer']), [LAPTOP])
})

test('one worker that can connect, or cannot be asked, closes the page', async t => {
  const server = createServer(socket => socket.end())
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  t.after(() => server.close())
  const { port } = server.address() as AddressInfo
  const reach = () =>
    new Promise<'connected' | 'no_connection'>(done => {
      const socket = connect(port, '127.0.0.1')
        .on('connect', () => (socket.destroy(), done('connected')))
        .on('error', () => done('no_connection'))
    })
  const onlyFromSecond = async (worker: string) => (worker === 'w2' ? reach() : 'no_connection')
  assert.equal(
    await checkWorkerReachability(['w1', 'w2'], onlyFromSecond),
    'w2 can connect to the viewer.',
  )
  await new Promise(done => server.close(done))
  assert.equal(await checkWorkerReachability(['w1', 'w2'], reach), null)
  const lost = await checkWorkerReachability(['w1'], () => Promise.reject(new Error('no route')))
  assert.match(String(lost), /w1 .*could not be checked/)
  assert.match(String(await checkWorkerReachability([], reach)), /none was checked/)
})

test('the updater writes the list only when every worker says it cannot connect', async t => {
  const bin = tempDir(t)
  // Its folder is not there yet.
  const file = join(tempDir(t), 'viewer-access/ips.json')
  const program = (name: string, body: string) => {
    write(join(bin, name), `#!/usr/bin/env bash\n${body}\n`)
    chmodSync(join(bin, name), 0o755)
  }
  const path = process.env.PATH
  process.env.PATH = `${bin}:${path}`
  t.after(() => (process.env.PATH = path))
  program('tailscale', `cat <<'END'\n${statusJson}\nEND`)
  const refresh = () =>
    refreshKnownVulnsAccess({ file, workers: ['w1', 'w2'], url: `https://${HOST}/` })
  const curlSays = (code: number, time: string) =>
    program(
      'ssh',
      `echo "$@" >>'${bin}/asked'\n[[ "$*" == *' w1 '* ]] && { echo 0.000; exit 28; }\necho ${time}; exit ${code}`,
    )
  const isListed = () =>
    existsSync(file) &&
    isListedCaller(
      { kind: 'listed_in', file },
      {
        ...{ rawHeaders: ['X-Forwarded-For', LAPTOP], remoteAddress: undefined },
      },
    )

  curlSays(28, '0.000')
  assert.equal(await refresh(), null)
  assert.ok(isListed())
  assert.equal(statSync(dirname(file)).mode & 0o777, 0o700)
  // Each worker tries the viewer's own addresses, so a name it cannot look up vouches for nothing.
  assert.ok(readFileSync(join(bin, 'asked'), 'utf8').includes(`${HOST}:443:${DEVBOX},[fd7a::9]`))
  for (const [code, time, why] of [
    [0, '0.012', /w2 can connect/],
    [60, '0.012', /w2 can connect/],
    [6, '0.000', /w2 .*could not be checked/],
    [255, '', /w2 .*could not be checked/],
    // Not curl's own words, so nothing says that it ran.
    [28, '', /w2 .*could not be checked/],
    [7, 'curl: command not found', /w2 .*could not be checked/],
  ] as const) {
    curlSays(7, '0.000')
    assert.equal(await refresh(), null)
    curlSays(code, time)
    assert.match(String(await refresh()), why)
    assert.equal(existsSync(file), false)
  }
  curlSays(7, '0.000')
  assert.equal(await refresh(), null)
  program('tailscale', 'exit 1')
  assert.match(String(await refresh()), /could not be made/)
  assert.equal(existsSync(file), false)
})

test('the command itself writes the list or takes it away, and says which', t => {
  const [bin, home] = [tempDir(t), tempDir(t)]
  const file = join(home, 'viewer-access/ips.json')
  const program = (name: string, body: string) => {
    write(join(bin, name), `#!/usr/bin/env bash\n${body}\n`)
    chmodSync(join(bin, name), 0o755)
  }
  program('tailscale', `cat <<'END'\n${statusJson}\nEND`)
  const command = (...args: readonly string[]) =>
    spawnSync(
      process.execPath,
      [join(REPO, 'tools/run-viewer/deploy/known-vulns-access.ts'), ...args],
      { encoding: 'utf8', env: { ...process.env, PATH: `${bin}:${process.env.PATH}` } },
    )
  const url = ['--url', `https://${HOST}`]
  const whole = ['--file', file, '--workers', 'w1,w2', ...url]

  program('ssh', 'echo 0.000; exit 28')
  const written = command(...whole)
  assert.equal(written.status, 0, written.stderr)
  assert.deepEqual(JSON.parse(written.stdout), { ok: true, file })
  assert.deepEqual(JSON.parse(readFileSync(file, 'utf8')).ips, [LAPTOP, 'fd7a::7'])

  program('ssh', 'exit 255')
  const refused = command(...whole)
  assert.equal(refused.status, 1)
  const { ok, error } = JSON.parse(refused.stdout)
  assert.equal(ok, false)
  assert.match(error, /w1 .*could not be checked.* w2 .*could not be checked/)
  assert.equal(existsSync(file), false)

  for (const wrong of [
    ['--file', file, ...url],
    ['--workers', 'w1', ...url],
    ['--file', file, '--workers', '-oProxyCommand=x', ...url],
    ['--file', file, '--workers', 'w1', '--url', `http://${HOST}`],
    [...whole, '--else'],
  ])
    assert.equal(command(...wrong).status, 2, wrong.join(' '))
})
