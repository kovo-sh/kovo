/**
 * Rung-1 (`$0`, no network): lead intake reads every status through the canonical wire fold.
 *   TP     a login redirect of a live session and a typed in-band GraphQL refusal witness an explore lead, and a judged
 *          explore capsule keeps the operation its lead was keyed by;
 *   CLEAN  an expired session, a refusal of another document, an untyped error body, and a redirect that commits nothing
 *          admit no lead.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { createSeamTrace } from '../src/server/core/ports/run-graph.ts'
import { leadSnapshotSource } from '../src/server/orchestration/judged-lead-snapshots.ts'
import { settleRunSessionLeads } from '../src/server/orchestration/run-session-leads.ts'
import { Store } from '../src/server/store.ts'
import { recordWireExchange } from '../src/server/verify/exchange-recorder.ts'
import {
  selectUnprovedExploreLeads,
  type ExploreExchangeRow,
} from '../src/server/verify/leads/explore-lead-admission.ts'
import {
  createConfirmedOperationLedger,
  selectWireLeads,
  type SealedKisRow,
} from '../src/server/verify/leads/lead-admission.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://127.0.0.1:4432'
const JSON_TYPE = { 'content-type': 'application/json' }

const hit = (
  id: string,
  personaHandle: string | null,
  status: number,
  pathAndQuery: string,
  over: Partial<ExploreExchangeRow> = {},
): ExploreExchangeRow => ({
  id,
  origin: ORIGIN,
  finalOrigin: ORIGIN,
  method: 'GET',
  pathAndQuery,
  personaHandle,
  status,
  requestHeaders: {},
  requestBody: undefined,
  responseHeaders: JSON_TYPE,
  responseBody: status < 300 ? '{"id":1}' : '',
  ...over,
})
const bounce = (id: string, persona: string | null, path: string, location = '/login') =>
  hit(id, persona, 302, path, { responseHeaders: { location } })
const run = (rows: readonly ExploreExchangeRow[]) =>
  selectUnprovedExploreLeads({ rows, attempted: [], confirmed: [] })
const keysOf = (rows: readonly ExploreExchangeRow[]) => run(rows).leads.map(l => l.operationKey)

/** `member_a` reads a billing record `member_b` is bounced from, and is itself refused the admin list. */
const BILLING = '/api/orgs/7/billing'
const refusedByLogin = (location?: string): readonly ExploreExchangeRow[] => [
  hit('adm', 'admin', 200, '/api/admin/users'),
  hit('ma_sib', 'member_a', 403, '/api/admin/users'),
  hit('ma_bill', 'member_a', 200, BILLING),
  bounce('mb_bill', 'member_b', BILLING, location),
]
const ANON_ME = bounce('anon_me', null, '/api/me')
const LIVE_B = hit('mb_me', 'member_b', 200, '/api/me')

describe('login redirects', () => {
  test('TP: a bounce of a session later served an anonymously refused object is a refusal', () => {
    const { leads } = run([...refusedByLogin(), ANON_ME, LIVE_B])
    assert.deepEqual(
      leads.map(l => l.operationKey),
      ['GET /api/orgs/:id/billing'],
    )
    assert.deepEqual(leads[0]!.witnesses[0]!.exchangeIds, ['ma_bill', 'mb_bill'])
  })
  const clean: Record<string, readonly ExploreExchangeRow[]> = {
    'an expired session': refusedByLogin(),
    'a session last served before the bounce': [ANON_ME, LIVE_B, ...refusedByLogin()],
    'a later serve of an object nobody was refused (the login page)': [
      ...refusedByLogin(),
      ANON_ME,
      hit('mb_login', 'member_b', 200, '/login'),
    ],
    'another persona proven live': [
      ...refusedByLogin(),
      ANON_ME,
      hit('ma_me', 'member_a', 200, '/api/me'),
    ],
    'a redirect to no login sink': [...refusedByLogin('/api/orgs/7/summary'), ANON_ME, LIVE_B],
  }
  for (const [name, rows] of Object.entries(clean))
    test(`CLEAN: ${name} refuses nothing`, () => assert.deepEqual(keysOf(rows), []))
})

const FORBIDDEN = '{"data":null,"errors":[{"extensions":{"code":"FORBIDDEN"}}]}'
const gql = (id: string, persona: string | null, query: string, responseBody: string) =>
  hit(id, persona, 200, '/graphql', {
    method: 'POST',
    requestHeaders: JSON_TYPE,
    requestBody: JSON.stringify({ query }),
    responseBody,
  })
const INVOICE = '{ invoice(id: 7) { total } }'
const AUDIT = '{ adminAuditLog { id } }'
const inBand = (peerQuery: string, refusal = FORBIDDEN): readonly ExploreExchangeRow[] => [
  gql('adm', 'admin', AUDIT, '{"data":{"adminAuditLog":[{"id":"1"}]}}'),
  gql('ma_sib', 'member_a', AUDIT, FORBIDDEN),
  gql('ma_inv', 'member_a', INVOICE, '{"data":{"invoice":{"total":100}}}'),
  gql('mb_inv', 'member_b', peerQuery, refusal),
]

describe('typed in-band refusals', () => {
  test('TP: a clean typed FORBIDDEN of the same document witnesses the lead', () => {
    const { leads } = run(inBand(INVOICE))
    assert.deepEqual(
      leads.map(l => [l.operationKey, l.witnesses[0]!.exchangeIds]),
      [['POST /graphql#gql:query:invoice', ['ma_inv', 'mb_inv']]],
    )
  })
  test('CLEAN: a refusal over another field of the object says nothing about the served one', () =>
    assert.deepEqual(keysOf(inBand('{ invoice(id: 7) { total internalNote } }')), []))
  test('CLEAN: an error stated in prose only, or beside served data, is no refusal', () => {
    for (const body of [
      '{"data":null,"errors":[{"message":"forbidden"}]}',
      '{"data":{"invoice":{"total":100}},"errors":[{"extensions":{"code":"FORBIDDEN"}}]}',
    ])
      assert.deepEqual(keysOf(inBand(INVOICE, body)), [])
  })
  test('TP: a persona served a narrower document after another one keeps both reads', () => {
    const wide = gql(
      'ma_wide',
      'member_a',
      '{ invoice(id: 7) { id } }',
      '{"data":{"invoice":{"id":7}}}',
    )
    assert.deepEqual(run([wide, ...inBand(INVOICE)]).leads[0]?.probeExchangeId, 'ma_inv')
  })
})

describe('real store: settlement and the judged capsule', () => {
  async function settled(t: TestContext, rows: readonly ExploreExchangeRow[]) {
    const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
    const dir = mkdtempSync(join(tmpdir(), 'kovo-cwire-leads-'))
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
          reqHeaders: { ...r.requestHeaders } as Record<string, string>,
          respHeaders: { ...r.responseHeaders } as Record<string, string>,
          mediaType: 'application/json',
          body: r.responseBody ?? '',
          reqBody:
            text === null ? null : { text, truncated: false, wireBytes: Buffer.byteLength(text) },
        },
      })
    }
    const trace = createSeamTrace()
    settleRunSessionLeads({ storage, trace }, approved, createConfirmedOperationLedger())
    const leads = storage.listVerificationLeadsForRun(approved.id)
    const source = leadSnapshotSource({ storage, runId: approved.id, leads, personas: new Map() })
    const opIds = leads.map(l => source.snapshotOf(l)?.opId)
    source.dispose()
    return { leads, opIds, admitted: trace.get('seam.lead.explore_admitted') }
  }

  test('TP: a hydrated login bounce admits a REST lead, whose capsule names no protocol operation', async t => {
    const { leads, opIds, admitted } = await settled(t, [...refusedByLogin(), ANON_ME, LIVE_B])
    assert.equal(admitted, 1)
    assert.deepEqual(
      leads.map(l => [l.method, l.pathTemplate]),
      [['GET', '/api/orgs/:id/billing']],
    )
    assert.deepEqual(opIds, [null])
  })
  test('TP: an in-band refusal admits a GraphQL lead, whose capsule keeps its operation', async t => {
    const { opIds, admitted } = await settled(t, inBand(INVOICE))
    assert.equal(admitted, 1)
    assert.deepEqual(opIds, ['gql:query:invoice'])
  })
  test('CLEAN: an expired session persists nothing', async t => {
    assert.equal((await settled(t, refusedByLogin())).admitted, 0)
  })
})

describe('sealed capsules', () => {
  const sealed = (
    probe: { status: number; location?: string },
    anon: { status: number; location?: string },
    over: { oracle?: string; reasonCode?: string } = {},
  ): SealedKisRow => {
    const reasonCode = over.reasonCode ?? 'missing_role_restriction_premise'
    const fact = (
      exchangeId: string,
      f: { status: number; location?: string },
      actorPersona: string | null,
    ) => ({
      exchangeId,
      seq: null,
      origin: ORIGIN,
      method: 'POST',
      path: '/items',
      status: f.status,
      actorPersona,
      actorTenant: null,
      isAnonymous: actorPersona === null,
      ...(f.location === undefined ? {} : { responseHeaders: { location: f.location } }),
    })
    return {
      id: 'kis-1',
      snapshot: {
        schemaVersion: 1,
        oracle: over.oracle ?? 'intra_tenant_rbac',
        opId: null,
        outcome: 'rejected',
        reasonCode,
        failedStage: null,
        facts: [fact('p', probe, 'member_a'), fact('n', anon, null)],
        personas: [],
        claims: { probe: 'p', anonControls: ['n'], controls: [], transcript: null },
        canaries: [],
        policyPremise: null,
        verdict: { confirmed: false, reasonCode, rejectedBy: reasonCode, reason: 'x' },
      },
    }
  }
  const leadsOf = (row: SealedKisRow) => selectWireLeads({ rows: [row], confirmed: [] }).leads

  test('TP: a write bounced to its created object, or back to its own page, stays a live probe', () => {
    for (const location of ['/items/9', '/items', '/items?saved=1'])
      assert.equal(leadsOf(sealed({ status: 303, location }, { status: 401 })).length, 1, location)
  })
  test('CLEAN: a login sink, a canonical path move or another origin commits nothing', () => {
    for (const location of ['/login', '/items/', '/en/items', 'http://127.0.0.1:9999/items/9'])
      assert.equal(leadsOf(sealed({ status: 302, location }, { status: 401 })).length, 0, location)
  })
  test('an anonymous login bounce proves the anchor is not public; any other redirect does not', () => {
    const anchored = (location: string) =>
      leadsOf(
        sealed(
          { status: 200 },
          { status: 302, location },
          {
            oracle: 'tenancy_canary',
            reasonCode: 'victim_anchor_public_or_shared',
          },
        ),
      ).map(l => l.admitClass)
    assert.deepEqual(anchored('/login?next=/items'), ['unseedable_custody'])
    assert.deepEqual(anchored('/items/public'), [])
  })
})
