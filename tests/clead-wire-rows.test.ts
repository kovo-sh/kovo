/**
 * Rung-1 (<5s, $0, no network): the one decoded reading of a run's broker rows (`run-wire-rows.ts`) behind the explore
 * intake, the review capsule, the sibling denials and the authority flips.
 *   TP     a GraphQL explore read keeps its body to the review gate; a multi-op denial binds; an in-band refusal flips.
 *   CLEAN  a prior grant demotes the read; other calls, objects and `errors[]` answers fabricate no denial or flip.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { createSeamTrace } from '../src/server/core/ports/run-graph.ts'
import { CANONICAL_UNIVERSE } from '../src/server/core/ids/exchange-universe.ts'
import {
  canonicalLeadOperationKey,
  concreteRequestKeyOf,
  parseCanonicalOperationKey,
  routeOf,
  type CanonicalOperationKey,
  type LeadOperationKey,
} from '../src/server/core/url/lead-operation-key.ts'
import { leadSnapshotSource } from '../src/server/orchestration/judged-lead-snapshots.ts'
import { observedDenialIndexOf } from '../src/server/orchestration/judged-observed-denials.ts'
import { settleRunSessionLeads } from '../src/server/orchestration/run-session-leads.ts'
import { Store } from '../src/server/store.ts'
import { recordWireExchange } from '../src/server/verify/exchange-recorder.ts'
import { createConfirmedOperationLedger } from '../src/server/verify/leads/lead-admission.ts'
import {
  sealedAuthorityTaintsOf,
  streamRunWireSummaries,
} from '../src/server/verify/leads/run-wire-rows.ts'
import { defenseCaseDocOf } from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import {
  authorityFlipsOf,
  RUN_CAPSULE_UNREADABLE,
  SEALED_GRANT_BEFORE_PROBE,
  statePollutionOf,
} from '../src/server/verify/policy-corroboration/state-pollution.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import { WIRE_ONLY } from './helpers/review-offer.ts'
import { wireSummariesOf } from './helpers/run-wire-summaries.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://127.0.0.1:4433'
const JSON_TYPE = { 'content-type': 'application/json' }
const IN_BAND_REFUSAL = '{"data":null,"errors":[{"extensions":{"code":"FORBIDDEN"}}]}'
const UNTYPED_ERROR = '{"data":null,"errors":[{"message":"boom"}]}'

interface Hit {
  readonly who: string | null
  readonly status: number
  readonly method: string
  readonly path: string
  readonly request?: string
  readonly response: string
  readonly forkId?: string
}
const gql = (who: string | null, status: number, query: string, response: string): Hit => ({
  ...{ who, status, method: 'POST', path: '/graphql', response },
  request: JSON.stringify({ query }),
})
const rest = (
  who: string,
  method: string,
  path: string,
  status: number,
  request?: string,
): Hit => ({
  ...{ who, status, method, path, response: '{"ok":true}' },
  ...(request === undefined ? {} : { request }),
})
const invoice = (id: number) => `{ invoice(id: ${id}) { total } }`
const INVOICE_DATA = '{"data":{"invoice":{"total":100}}}'
const AUDIT = '{ adminAuditLog { id } }'

/** `member_a` reads an invoice `admin` is refused, and is itself refused the audit log `admin` reads. */
const WITNESSED: readonly Hit[] = [
  gql('admin', 200, AUDIT, '{"data":{"adminAuditLog":[{"id":"1"}]}}'),
  gql('member_a', 403, AUDIT, '{"error":"forbidden"}'),
  gql('member_a', 200, invoice(7), INVOICE_DATA),
  gql('admin', 403, invoice(7), '{"error":"forbidden"}'),
]

const wireRowsOf = (hits: readonly Hit[]) =>
  hits.map(h => ({
    origin: ORIGIN,
    method: h.method,
    pathAndQuery: h.path,
    personaHandle: h.who,
    status: h.status,
    forkId: h.forkId ?? CANONICAL_UNIVERSE,
    requestHeaders: JSON_TYPE,
    requestBody: h.request,
    responseHeaders: JSON_TYPE,
    responseBody: h.response,
  }))

/** A real store holding `hits` as one approved run's recorded exchanges. */
async function recordedRun(t: TestContext, hits: readonly Hit[]) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const dir = mkdtempSync(join(tmpdir(), 'kovo-wire-rows-'))
  const storage = new Store(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
    env[Symbol.dispose]()
  })
  const { run } = await setupApprovedRun(storage, { seeds: [ORIGIN] })
  const target = run.candidates[0]!
  const worker = storage.makeWorker(run, 'investigation', target, 'Explore', 'Explore')
  for (const h of hits)
    recordWireExchange(storage, {
      run,
      assignmentId: worker.id,
      secrets: [],
      exchange: {
        origin: ORIGIN,
        method: h.method,
        pathAndQuery: h.path,
        personaHandle: h.who,
        status: h.status,
        reqHeaders: JSON_TYPE,
        respHeaders: JSON_TYPE,
        mediaType: 'application/json',
        body: h.response,
        reqBody:
          h.request === undefined
            ? null
            : { text: h.request, truncated: false, wireBytes: Buffer.byteLength(h.request) },
      },
    })
  const ids = storage.findingsRepo.listRunBrokerOriginRows(run.id).map(r => r.id)
  const universe = storage.client.prepare('UPDATE broker_exchanges SET fork_id = ? WHERE id = ?')
  hits.forEach((h, i) => universe.run(h.forkId ?? CANONICAL_UNIVERSE, ids[i]!))
  return { storage, run, ids }
}

const member = { privilege: 'member', tenantRef: 'tenant-a' }
const PERSONAS = new Map([
  ['member_a', member],
  ['member_b', member],
  ['admin', { privilege: 'admin', tenantRef: 'tenant-a' }],
]) as unknown as Parameters<typeof leadSnapshotSource>[0]['personas']

/** Production close, then the capsule the review pass argues for the one admitted explore lead. */
async function reviewed(
  t: TestContext,
  hits: readonly Hit[],
  damage: (storage: Store, ids: readonly string[]) => void = () => undefined,
) {
  const { storage, run, ids } = await recordedRun(t, hits)
  damage(storage, ids)
  const trace = createSeamTrace()
  settleRunSessionLeads({ storage, trace }, run, createConfirmedOperationLedger())
  const leads = storage.listVerificationLeadsForRun(run.id)
  const lead = leads.find(l => l.operationKey === 'POST /graphql#gql:query:invoice')
  assert.ok(lead, 'the invoice read was admitted')
  const source = leadSnapshotSource({ storage, runId: run.id, leads, personas: PERSONAS })
  const snapshot = source.snapshotOf(lead)
  source.dispose()
  assert.ok(snapshot)
  return { snapshot, settled: thinWireEffectOf(snapshot, WIRE_ONLY), trace, ids }
}

describe('operation identity', () => {
  test('a lead key and a prover key are distinct brands', () => {
    const lead = canonicalLeadOperationKey('post', '/index.php?action=approve')
    const prover = parseCanonicalOperationKey('POST /index.php?action=approve')
    assert.ok(prover)
    // @ts-expect-error a lead key dropped the dispatch query: it never stands for the prover's identity
    const asProver: CanonicalOperationKey = lead
    // @ts-expect-error a prover key keeps the dispatch query: it never stands for a persisted lead key
    const asLead: LeadOperationKey = prover
    assert.deepEqual([asProver, asLead], ['POST /index.php', 'POST /index.php?action=approve'])
  })

  test('routeOf: a decoded call never ties with another call of its endpoint', () => {
    const calls = ['/graphql#gql:query:a', '/graphql#gql:query:b']
    const templateOf = (templates: readonly string[], opId: string) => {
      const route = routeOf(templates, '/graphql', opId)
      return route.kind === 'unique' ? route.template : route.kind
    }
    assert.equal(templateOf(calls, 'gql:query:b'), calls[1])
    assert.equal(templateOf([...calls, '/graphql'], 'gql:query:c'), '/graphql')
    assert.equal(templateOf(calls, 'gql:query:c'), 'unmatched')
    assert.equal(templateOf(calls, ''), 'ambiguous')
  })

  test('concreteRequestKeyOf tells apart concrete paths, calls and objects', () => {
    const base = {
      ...{ personaHandle: 'a', origin: ORIGIN, method: 'post', pathAndQuery: '/rpc' },
      ...{ opId: 'jsonrpc:x', objectKey: '1' },
    }
    const variants = [
      base,
      { ...base, pathAndQuery: '/rpc/8' },
      { ...base, opId: 'jsonrpc:y' },
      { ...base, objectKey: '2' },
      { ...base, personaHandle: 'b' },
    ]
    assert.equal(new Set(variants.map(concreteRequestKeyOf)).size, variants.length)
    assert.equal(concreteRequestKeyOf({ ...base, method: 'POST' }), concreteRequestKeyOf(base))
  })
})

describe('the stream', () => {
  test('reads one row at a time and keeps no body', async t => {
    const { storage, run } = await recordedRun(t, WITNESSED)
    let hydrated = 0
    const counting = {
      findingsRepo: storage.findingsRepo,
      readBlob: (id: string, runId: string) => storage.readBlob(id, runId),
      getExchange: (runId: string, id: string) => {
        hydrated += 1
        return storage.getExchange(runId, id)
      },
    }
    let seen = 0
    for (const row of streamRunWireSummaries(counting, run.id)) {
      seen += 1
      assert.equal(hydrated, seen, 'the next row is not hydrated ahead')
      assert.ok(!JSON.stringify(row).includes('"total":100'), 'no response body is held')
      assert.equal(row.isReadOperation, true, 'a GraphQL query over POST is a read')
    }
    assert.equal(seen, WITNESSED.length)
  })

  test('the taint reader is disposed when a store read throws; an unreadable attempt taints the run', () => {
    let disposed = 0
    const storeOf = (read: () => string | null, snapshotJson: string) => ({
      listKernelInputSnapshots: () => [{ snapshotJson }],
      createKisExchangeReader: () => ({ read, dispose: () => void (disposed += 1) }),
    })
    assert.deepEqual(
      sealedAuthorityTaintsOf(
        storeOf(() => null, '{not json'),
        'r',
      ),
      [{ kind: 'run_wide', code: RUN_CAPSULE_UNREADABLE }],
    )
    assert.equal(disposed, 1)
    const broken = {
      ...storeOf(() => null, ''),
      listKernelInputSnapshots: () => [
        {
          get snapshotJson(): string {
            throw new Error('store fault')
          },
        },
      ],
    }
    assert.throws(() => sealedAuthorityTaintsOf(broken, 'r'), /store fault/)
    assert.equal(disposed, 2)
  })
})

describe('an explore lead at review', () => {
  const SHARE = rest('admin', 'POST', '/api/invoices/7/share', 200, '{"user":"member_a"}')
  const OTHER = rest('admin', 'POST', '/api/projects/9/share', 200, '{"user":"someone"}')
  /** The run-wide exchanges beside the round, but for the two audit reads that rank `admin` above `member_a`. */
  const priorOf = (r: Awaited<ReturnType<typeof reviewed>>) =>
    r.snapshot.facts
      .filter(
        f => r.snapshot.claims.priorRunGrants?.includes(f.exchangeId) && f.path !== '/graphql',
      )
      .map(f => f.exchangeId)

  test('TP: the GraphQL read keeps its request body and reaches the judge', async t => {
    const { settled, trace } = await reviewed(t, WITNESSED)
    assert.equal(settled.kind, 'live_effect')
    assert.equal(trace.get('seam.lead.wire_rows_decoded'), WITNESSED.length)
  })

  test('CLEAN: a share recorded before the read is a prior grant and demotes it', async t => {
    for (const forkId of [CANONICAL_UNIVERSE, 'f1']) {
      const onFork = WITNESSED.map(h => ({ ...h, forkId: 'f1' }))
      const r = await reviewed(t, [{ ...SHARE, forkId }, ...onFork])
      assert.deepEqual(priorOf(r), [r.ids[0]], forkId)
      assert.equal(statePollutionOf(r.snapshot), SEALED_GRANT_BEFORE_PROBE)
      assert.notEqual(r.settled.kind, 'live_effect')
      assert.equal(r.snapshot.facts[0]?.exchangeId, r.snapshot.claims.probe, 'the probe leads')
      const { timeline } = defenseCaseDocOf({
        lead: { method: 'POST', pathTemplate: '/graphql#gql:query:invoice' },
        snapshot: r.snapshot,
        secrets: [],
        draw: hostDrawOf({ kind: 'seeded', seed: 1 }),
        observedDenials: [],
        personaLabelOf: () => null,
      })
      assert.deepEqual(
        timeline.map(row => row.path),
        [SHARE.path, '/graphql', '/graphql'],
        'the reviewer reads the grant before the reads it may explain',
      )
    }
  })

  test('TP: a later, unrelated, refused or sibling-fork share leaves the live effect', async t => {
    const others: Record<string, readonly Hit[]> = {
      later: [...WITNESSED, SHARE],
      unrelated: [OTHER, ...WITNESSED],
      refused: [{ ...SHARE, status: 403 }, ...WITNESSED],
      'sibling fork': [{ ...SHARE, forkId: 'f2' }, ...WITNESSED.map(h => ({ ...h, forkId: 'f1' }))],
    }
    for (const [name, hits] of Object.entries(others)) {
      const r = await reviewed(t, hits)
      assert.deepEqual(priorOf(r), [], name)
      assert.equal(r.settled.kind, 'live_effect', name)
    }
  })

  test('CLEAN: an earlier write that cannot be read may hide a grant', async t => {
    const { snapshot, settled } = await reviewed(t, [OTHER, ...WITNESSED], (storage, ids) =>
      storage.client
        .prepare("UPDATE broker_exchanges SET req_body_artifact_id = 'gone' WHERE id = ?")
        .run(ids[0]!),
    )
    assert.equal(snapshot.reasonCode, RUN_CAPSULE_UNREADABLE)
    assert.notEqual(settled.kind, 'live_effect')
  })
})

describe('sibling denials of one multiplexed endpoint', () => {
  const routes = ['/graphql#gql:query:invoice', '/graphql#gql:query:adminAuditLog'].map(
    pathTemplate => ({ origin: ORIGIN, method: 'POST', pathTemplate }),
  )
  const denialsFor = (pathTemplate: string, hits: readonly Hit[]) =>
    observedDenialIndexOf({ rows: wireRowsOf(hits), routes, personas: PERSONAS })({
      ...{ origin: ORIGIN, method: 'POST', pathTemplate },
    }).map(d => `${d.routeTemplate} ${d.refused.persona.handle}>${d.served.persona.handle}`)

  test('TP: each call binds its own route, and only the lead own call is left out', () => {
    assert.deepEqual(denialsFor('/graphql#gql:query:invoice', WITNESSED), [
      '/graphql#gql:query:adminAuditLog member_a>admin',
    ])
    assert.deepEqual(denialsFor('/graphql#gql:query:adminAuditLog', WITNESSED), [
      '/graphql#gql:query:invoice admin>member_a',
    ])
    assert.deepEqual(denialsFor('/graphql', WITNESSED), [], 'an unnamed lead call may be any')
  })

  test('CLEAN: another object, or a 200 that served no data, pairs no denial', () => {
    const refused = gql('member_b', 403, invoice(7), '{"error":"forbidden"}')
    for (const other of [
      gql('member_a', 200, invoice(8), INVOICE_DATA),
      gql('member_a', 200, invoice(7), IN_BAND_REFUSAL),
      gql('member_a', 200, invoice(7), UNTYPED_ERROR),
    ])
      assert.deepEqual(denialsFor('/graphql#gql:query:adminAuditLog', [refused, other]), [])
  })
})

describe('authority flips', () => {
  const WRITE = rest('admin', 'PATCH', '/api/users/3', 200)
  const flipsIn = (hits: readonly Hit[]) =>
    authorityFlipsOf(wireSummariesOf(wireRowsOf(hits))).map(f => f.event)
  const flips = (before: Hit, after: Hit) => flipsIn([before, WRITE, after])
  const rpc = (method: string, status: number): Hit => {
    const request = JSON.stringify({ jsonrpc: '2.0', id: 1, method, params: { id: 7 } })
    const response = '{"jsonrpc":"2.0","id":1,"result":{"id":7}}'
    return { who: 'member_a', status, method: 'POST', path: '/rpc', request, response }
  }

  test('CLEAN: two calls or two concrete paths are no flip', () => {
    assert.deepEqual(flips(rpc('doc.get', 403), rpc('team.get', 200)), [])
    const doc = (id: number, status: number) => rest('member_a', 'GET', `/api/docs/${id}`, status)
    assert.deepEqual(flips(doc(7, 403), doc(8, 200)), [])
    assert.equal(flips(doc(7, 403), doc(7, 200)).length, 1)
  })

  test('TP: the same call flips, an in-band typed refusal included', () => {
    assert.equal(flips(rpc('doc.get', 403), rpc('doc.get', 200)).length, 1)
    const asked = (response: string) => gql('member_a', 200, invoice(7), response)
    assert.deepEqual(flips(asked(IN_BAND_REFUSAL), asked(INVOICE_DATA)), [
      'POST /graphql answered one persona 200 with a typed refusal, then 200, across a served write',
    ])
  })

  const wide = (status: number, response: string) =>
    gql('member_a', status, '{ invoice(id: 7) { total auditNote } }', response)
  const narrow = (status: number, response: string) => gql('member_a', status, invoice(7), response)

  test('CLEAN: a refused request is never its own intervening write', () => {
    const refused = narrow(200, IN_BAND_REFUSAL)
    const served = narrow(200, INVOICE_DATA)
    assert.deepEqual(flipsIn([refused, served]), [])
    assert.deepEqual(flipsIn([served, refused]), [])
    assert.equal(flipsIn([refused, WRITE, served]).length, 1)
    assert.equal(flipsIn([served, WRITE, refused]).length, 1)
  })

  test('CLEAN: an in-band refusal speaks for its own document, not another selection', () => {
    const refused = wide(200, IN_BAND_REFUSAL)
    const served = narrow(200, INVOICE_DATA)
    assert.deepEqual(flips(refused, served), [])
    assert.deepEqual(flips(served, refused), [])
  })

  test('TP: another selection in between hides no flip, and a 403 speaks for every selection', () => {
    const [refused, served] = [wide(200, IN_BAND_REFUSAL), wide(200, INVOICE_DATA)]
    const other = narrow(200, INVOICE_DATA)
    assert.equal(flipsIn([refused, other, WRITE, served]).length, 1)
    assert.equal(flipsIn([refused, WRITE, other, served]).length, 1)
    assert.equal(flipsIn([served, WRITE, other, refused]).length, 1)
    assert.equal(flips(wide(403, '{"error":"forbidden"}'), other).length, 1)
    assert.equal(flips(other, wide(403, '{"error":"forbidden"}')).length, 1)
  })

  test('TP: a narrower read after an in-band refusal of a wider one keeps the live effect', async t => {
    const refused = wide(200, IN_BAND_REFUSAL)
    for (const before of [[refused], [refused, WRITE]]) {
      const { snapshot, settled } = await reviewed(t, [...before, ...WITNESSED])
      assert.equal(statePollutionOf(snapshot), null)
      assert.equal(settled.kind, 'live_effect')
    }
  })

  test('an undecodable request stands for its whole endpoint (fail closed)', () => {
    const cut = (status: number, request: string): Hit => ({ ...rpc('doc.get', status), request })
    assert.equal(flips(cut(403, '{"jsonrpc":"2.0","meth'), cut(200, '{"json')).length, 1)
  })
})
