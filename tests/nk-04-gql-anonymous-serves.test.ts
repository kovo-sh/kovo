/**
 * V6B-01 Rung-1 (`$0`, no network): an anonymous exchange beside a sealed read of one GraphQL endpoint is told apart by
 * decoded operation and object, never by the bare `/graphql` path or the HTTP status alone.
 *   TP     a sealed `invoice` read stays a lead beside an anonymous in-band refusal or an unrelated anonymous serve;
 *   CLEAN  an anonymous serve of the same object (however it is spelled), or whose answer it cannot read, vetoes it.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { BROKER_CUT_MARK_HEADER } from '../src/server/core/http/stream-horizon.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'

const ORIGIN = 'http://127.0.0.1:4431'
const JSON_TYPE = { 'content-type': 'application/json' }
const INVOICE = '{ invoice(id: 7) { total } }'
const INVOICE_DATA = '{"data":{"invoice":{"total":100}}}'
const IN_BAND_REFUSAL = '{"data":null,"errors":[{"extensions":{"code":"FORBIDDEN"}}]}'
const LEAD_KEY = 'POST /graphql#gql:query:invoice'

const doc = (query: string, variables?: Record<string, unknown>): string =>
  JSON.stringify({ query, ...(variables ? { variables } : {}) })
const post = (
  exchangeId: string,
  who: string | null,
  body: string | undefined,
  responseBody: string | undefined,
  over: Partial<KisFact> = {},
): KisFact => ({
  exchangeId,
  seq: null,
  origin: ORIGIN,
  method: 'POST',
  path: '/graphql',
  requestHeaders: JSON_TYPE,
  ...(body === undefined ? {} : { requestBody: body }),
  status: 200,
  responseHeaders: JSON_TYPE,
  ...(responseBody === undefined ? {} : { responseBody }),
  actorPersona: who,
  actorTenant: who === null ? null : 'tenant-a',
  isAnonymous: who === null,
  ...over,
})
const anon = (
  body: string | undefined,
  response: string | undefined,
  over: Partial<KisFact> = {},
) => post('anon', null, body, response, over)

/** The leads of one rejected round: `member_a`'s invoice read beside `anonymous`. */
function run(anonymous: KisFact) {
  const reasonCode = 'missing_role_restriction_premise'
  const snapshot: KernelInputSnapshotV1 = {
    ...{ schemaVersion: 1, oracle: 'access_control', opId: null, outcome: 'rejected' },
    ...{ reasonCode, failedStage: null, personas: [], canaries: [], policyPremise: null },
    facts: [post('probe', 'member_a', doc(INVOICE), INVOICE_DATA), anonymous],
    claims: { probe: 'probe', anonControls: ['anon'], controls: [], transcript: null },
    verdict: { confirmed: false, reasonCode, rejectedBy: reasonCode, reason: reasonCode },
  }
  return selectWireLeads({ rows: [{ id: 'kis-0', snapshot }], confirmed: [] })
}

describe('TP: an anonymous exchange that served another call or object vetoes nothing', () => {
  const harmless: Record<string, KisFact> = {
    'an in-band refusal': anon(doc(INVOICE), IN_BAND_REFUSAL),
    __typename: anon(doc('{ __typename }'), '{"data":{"__typename":"Query"}}'),
    'a public login mutation': anon(
      doc('mutation { login(user: "u") { ok } }'),
      '{"data":{"login":{"ok":true}}}',
    ),
    'the endpoint landing page': anon(undefined, '<p>explorer</p>', { method: 'GET' }),
  }
  for (const [name, fact] of Object.entries(harmless))
    test(name, () =>
      assert.deepEqual(
        run(fact).leads.map(l => l.operationKey),
        [LEAD_KEY],
      ),
    )
})

describe('CLEAN twin: an anonymous serve of the object vetoes', () => {
  const byVariable = 'query I($x: ID!) { invoice(id: $x) { total } }'
  const open: Record<string, KisFact> = {
    'the same request': anon(doc(INVOICE), INVOICE_DATA),
    'the id as a variable': anon(doc(byVariable, { x: '7' }), INVOICE_DATA),
    'an aliased field': anon(doc('{ a: invoice(id: 7) { total } }'), '{"data":{"a":{"total":1}}}'),
    'a broker-cut response': anon(doc(INVOICE), '{"data":null', {
      responseHeaders: { ...JSON_TYPE, [BROKER_CUT_MARK_HEADER]: '1' },
    }),
    'another invoice of a round with no mint to tell the two apart': anon(
      doc('{ invoice(id: 8) { total } }'),
      INVOICE_DATA,
    ),
    'a response with no body custody': anon(doc(INVOICE), undefined),
  }
  for (const [name, fact] of Object.entries(open))
    test(name, () => {
      const { leads, drops } = run(fact)
      assert.deepEqual(leads, [])
      assert.equal(drops.get('operation_anon_2xx'), 1)
    })
})
