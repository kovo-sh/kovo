/**
 * V6B-01 Rung-1 (`$0`, no network): explore leads on one GraphQL endpoint are keyed, deduplicated and vetoed by decoded
 * operation and object, never by the bare `/graphql` path or the HTTP status alone.
 *   TP     a peer-refused `invoice` read admits beside an anonymous in-band refusal or an unrelated anonymous serve;
 *   CLEAN  a genuine anonymous serve of the same object (however it is spelled), or one the host cannot read, vetoes.
 */
import { brokerHeaderFields } from '../src/server/boundary/transport/broker-types.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { BROKER_CUT_MARK_HEADER } from '../src/server/core/http/stream-horizon.ts'
import { createSeamTrace } from '../src/server/core/ports/run-graph.ts'
import { settleRunSessionLeads } from '../src/server/orchestration/run-session-leads.ts'
import { Store } from '../src/server/store.ts'
import { recordWireExchange } from '../src/server/verify/exchange-recorder.ts'
import {
  type ExploreExchangeRow,
  selectUnprovedExploreLeads,
} from '../src/server/verify/leads/explore-lead-admission.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'
import { evidenceOf } from './helpers/lead-witness.ts'

const ORIGIN = 'http://127.0.0.1:4431'
const JSON_TYPE = { 'content-type': 'application/json' }
const INVOICE = '{ invoice(id: 7) { total } }'
const AUDIT = '{ adminAuditLog { id } }'
const INVOICE_DATA = '{"data":{"invoice":{"total":100}}}'
const AUDIT_DATA = '{"data":{"adminAuditLog":[{"id":"1"}]}}'
const FORBIDDEN = '{"error":"forbidden"}'
const IN_BAND_REFUSAL = '{"data":null,"errors":[{"extensions":{"code":"FORBIDDEN"}}]}'
const LEAD_KEY = 'POST /graphql#gql:query:invoice'

const doc = (query: string, variables?: Record<string, unknown>): string =>
  JSON.stringify({ query, variables })

/** One recorded `POST /graphql` exchange; `body` is the raw request body. */
const post = (
  id: string,
  personaHandle: string | null,
  status: number,
  body: string | undefined,
  responseBody: string | undefined,
  over: Partial<ExploreExchangeRow> = {},
): ExploreExchangeRow => ({
  id,
  origin: ORIGIN,
  finalOrigin: ORIGIN,
  method: 'POST',
  pathAndQuery: '/graphql',
  personaHandle,
  status,
  requestHeaders: JSON_TYPE,
  requestBody: body,
  responseHeaders: JSON_TYPE,
  responseBody,
  ...over,
})
const anon = (body: string | undefined, response: string | undefined, over = {}) =>
  post('anon', null, 200, body, response, over)

/** `member_a` reads an invoice `member_b` is refused, and is itself refused the audit log `admin` reads. */
const WITNESSED: readonly ExploreExchangeRow[] = [
  post('adm_ok', 'admin', 200, doc(AUDIT), AUDIT_DATA),
  post('ma_sib', 'member_a', 403, doc(AUDIT), FORBIDDEN),
  post('ma_inv', 'member_a', 200, doc(INVOICE), INVOICE_DATA),
  post('mb_inv', 'member_b', 403, doc(INVOICE), FORBIDDEN),
]
const run = (
  rows: readonly ExploreExchangeRow[],
  settled: Partial<Parameters<typeof selectUnprovedExploreLeads>[0]> = {},
) =>
  selectUnprovedExploreLeads({
    rows,
    attempted: [],
    confirmed: [],
    ...settled,
  })
const keysOf = (rows: readonly ExploreExchangeRow[]) => run(rows).leads.map(l => l.operationKey)

describe('TP: distinct operations on one endpoint stay distinct', () => {
  test('sibling operations witness each other with no anonymous exchange at all', () => {
    const { leads } = run(WITNESSED)
    assert.deepEqual(
      leads.map(l => l.operationKey),
      [LEAD_KEY],
    )
    assert.deepEqual(leads[0]!.witnesses[0]!.exchangeIds, ['ma_inv', 'mb_inv'])
  })

  const harmless: Record<string, ExploreExchangeRow> = {
    'an in-band refusal': anon(doc(INVOICE), IN_BAND_REFUSAL),
    __typename: anon(doc('{ __typename }'), '{"data":{"__typename":"Query"}}'),
    'a public login mutation': anon(
      doc('mutation { login(user: "u") { ok } }'),
      '{"data":{"login":{"ok":true}}}',
    ),
    'another invoice': anon(doc('{ invoice(id: 8) { total } }'), INVOICE_DATA),
    'the endpoint landing page': anon(undefined, '<p>explorer</p>', { method: 'GET' }),
  }
  for (const [name, row] of Object.entries(harmless))
    test(`${name} served to anonymous vetoes nothing`, () =>
      assert.deepEqual(keysOf([...WITNESSED, row]), [LEAD_KEY]))

  test('a later object of the same operation is not deduplicated away: the refused object is the probe', () => {
    const { leads } = run([
      post('ma_other', 'member_a', 200, doc('{ invoice(id: 8) { total } }'), INVOICE_DATA),
      ...WITNESSED,
    ])
    assert.deepEqual(
      leads.map(l => l.probeExchangeId),
      ['ma_inv'],
    )
  })

  test('a query-carried GET operation keeps its own key', () => {
    const viaGet = WITNESSED.map(r => ({
      ...r,
      method: 'GET',
      pathAndQuery: `/graphql?query=${encodeURIComponent(
        (JSON.parse(String(r.requestBody)) as { query: string }).query,
      )}`,
      requestBody: undefined,
    }))
    assert.deepEqual(keysOf(viaGet), ['GET /graphql#gql:query:invoice'])
  })

  test('only the settled operation is suppressed', () => {
    const at = (operationKey: string) => ({ origin: ORIGIN, operationKey })
    const tried = (operationKey: string) => ({ ...at(operationKey), oracle: 'tenancy_canary' })
    const other = run(WITNESSED, { attempted: [tried('POST /graphql#gql:query:me')] })
    assert.equal(other.leads.length, 1)
    const same = run(WITNESSED, { attempted: [tried(LEAD_KEY)] })
    assert.equal(same.drops.get('operation_prove_attempted'), 1)
    const confirmed = run(WITNESSED, {
      confirmed: [{ ...at(LEAD_KEY), vulnClass: 'bola' }],
    })
    assert.equal(confirmed.drops.get('operation_already_confirmed'), 1)
  })
})

describe('CLEAN twin: an anonymous serve of the object vetoes', () => {
  const byVariable = 'query I($x: ID!) { invoice(id: $x) { total } }'
  const batch = `[${doc('{ news { id } }')},${doc(INVOICE)}]`
  const open: Record<string, ExploreExchangeRow> = {
    'the same request': anon(doc(INVOICE), INVOICE_DATA),
    'the id as a variable': anon(doc(byVariable, { x: '7' }), INVOICE_DATA),
    'an aliased field': anon(doc('{ a: invoice(id: 7) { total } }'), '{"data":{"a":{"total":1}}}'),
    'a document with a second root field': anon(
      doc('{ news { id } invoice(id: 7) { total } }'),
      '{"data":{"news":[],"invoice":{"total":100}}}',
    ),
    'a batch': anon(batch, `[{"data":{"news":[]}},${INVOICE_DATA}]`),
    'a broker-cut response': anon(doc(INVOICE), '{"data":null', {
      responseHeaders: { ...JSON_TYPE, [BROKER_CUT_MARK_HEADER]: '1' },
    }),
    'a response with no body custody': anon(doc(INVOICE), undefined),
    'an undecodable request': anon('{"query":"{ invoice(', INVOICE_DATA),
    'an unrecorded request body': anon(undefined, INVOICE_DATA),
    'an ambiguous document': anon(doc('query A { a } query B { b }'), INVOICE_DATA),
  }
  for (const [name, row] of Object.entries(open))
    test(name, () => {
      const { leads, drops } = run([...WITNESSED, row])
      assert.deepEqual(leads, [])
      assert.ok((drops.get('operation_anon_2xx') ?? 0) >= 1)
    })

  test('a persona answered only by an in-band refusal was never served', () => {
    const refused = WITNESSED.map(r =>
      r.id === 'ma_inv' ? { ...r, responseBody: IN_BAND_REFUSAL } : r,
    )
    assert.deepEqual(keysOf(refused), [])
  })

  test('an operation every principal reads has no denial witness', () => {
    const everyone = WITNESSED.map(r =>
      r.id === 'mb_inv' ? { ...r, status: 200, responseBody: INVOICE_DATA } : r,
    )
    assert.equal(run(everyone).leads.length, 0)
  })
})

describe('real store: settlement hydrates the recorded request and response bodies', () => {
  async function settled(t: TestContext, rows: readonly ExploreExchangeRow[], breakBlobs = false) {
    const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    const dir = mkdtempSync(join(tmpdir(), 'kovo-gql-explore-'))
    const storage = new Store(dir)
    t.after(() => {
      storage.close()
      rmSync(dir, { recursive: true, force: true })
      env[Symbol.dispose]()
    })
    const { run: approved } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
    const worker = storage.makeWorker(
      approved,
      'investigation',
      approved.candidates[0]!,
      'Explore',
      'Explore',
    )
    for (const r of rows) {
      const text = typeof r.requestBody === 'string' ? r.requestBody : null
      recordWireExchange(storage, {
        run: approved,
        assignmentId: worker.id,
        secrets: [],
        exchange: {
          origin: r.origin,
          method: r.method,
          pathAndQuery: r.pathAndQuery,
          personaHandle: r.personaHandle,
          status: r.status!,
          reqHeaders: brokerHeaderFields(JSON_TYPE),
          respHeaders: brokerHeaderFields(JSON_TYPE),
          mediaType: 'application/json',
          body: r.responseBody ?? '',
          reqBody:
            text === null ? null : { text, truncated: false, wireBytes: Buffer.byteLength(text) },
        },
      })
    }
    if (breakBlobs)
      storage.client.exec(
        "UPDATE broker_exchanges SET req_body_artifact_id = 'gone' WHERE persona_handle IS NULL",
      )
    const trace = createSeamTrace()
    settleRunSessionLeads({ storage, trace }, approved, evidenceOf({ storage, trace }, approved.id))
    return {
      keys: storage.listVerificationLeadsForRun(approved.id).map(l => l.operationKey),
      unreadable: trace.get('seam.lead.explore_request_unreadable'),
    }
  }

  test('TP: the invoice lead persists beside an anonymous in-band refusal', async t => {
    const { keys } = await settled(t, [...WITNESSED, anon(doc(INVOICE), IN_BAND_REFUSAL)])
    assert.deepEqual(keys, [LEAD_KEY])
  })
  test('CLEAN: an anonymously readable invoice persists nothing', async t => {
    const { keys } = await settled(t, [...WITNESSED, anon(doc(INVOICE), INVOICE_DATA)])
    assert.deepEqual(keys, [])
  })
  test('CLEAN: an unreadable anonymous request body is counted and vetoes the endpoint', async t => {
    const news = anon(doc('{ news { id } }'), '{"data":{"news":[{"id":1}]}}')
    const { keys, unreadable } = await settled(t, [...WITNESSED, news], true)
    assert.deepEqual(keys, [])
    assert.equal(unreadable, 1)
  })
})
