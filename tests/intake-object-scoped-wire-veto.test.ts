/**
 * Rung-1 (<5s, no network, no LLM): a wire refutation speaks for the one object it was recorded on. A published document
 * served to an anonymous caller never closes a board post about the private documents of the same route, while a post
 * naming that very document (or a route that names no object at all) stays `refuted_on_wire`.
 * Board, lead persistence, store, selector and intake are the real ones.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { bindSwarmLeadPersistence } from '../src/server/engine/live-adapters.ts'
import { SourceLeadEmitter } from '../src/server/engine/coding-swarm/source-leads.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type { MinimalSwarmRuntime } from '../src/server/engine/coding-swarm/worker-loop.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import { Store } from '../src/server/store.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import {
  selectUnifiedReviewCandidates,
  type BoardLeadPost,
  type SourceReviewFactsOfRun,
} from '../src/server/verify/policy-corroboration/unified-intake.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { hostOnlyPlaneOf } from '../src/server/engine/coding-swarm/run-artifacts.ts'
import { leadWitness } from './helpers/lead-witness.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'http://app-a.test'
const RBAC = 'intra_tenant_rbac'

/** SYNTHETIC: a rejected round on `path`, whose object an anonymous caller was served too. */
function publicObject(path: string, over: Partial<KisFact> = {}): KernelInputSnapshotV1 {
  const body = { id: 1, title: 'Published plan' }
  const probe: KisFact = {
    exchangeId: 'p',
    seq: null,
    origin: ORIGIN,
    method: 'GET',
    path,
    requestHeaders: {},
    status: 200,
    actorPersona: 'member_a',
    actorTenant: 'team-a',
    responseBody: JSON.stringify(body),
    responseJson: body,
    ...over,
  }
  const anonymous = { ...probe, exchangeId: 'anon', actorPersona: null, isAnonymous: true }
  return {
    schemaVersion: 1,
    oracle: RBAC,
    opId: null,
    outcome: 'rejected',
    reasonCode: 'missing_role_restriction_premise',
    failedStage: null,
    facts: [probe, { ...anonymous, actorTenant: null }],
    personas: [],
    claims: { probe: 'p', anonControls: [], controls: [], transcript: ['p', 'anon'] },
    canaries: [],
    policyPremise: null,
    verdict: { confirmed: false, reasonCode: 'r', rejectedBy: 'r', reason: 'rejected' },
  }
}

const vetoesOf = (...snapshots: KernelInputSnapshotV1[]) =>
  selectWireLeads({
    rows: snapshots.map((snapshot, i) => ({ id: `kis-${i}`, snapshot })),
    confirmed: [],
  }).wireVetoes

const post = (route: string, routePath: string | null, id = 'post-1'): BoardLeadPost => ({
  ...{ id, area: 'src', route, routePath },
  ...{ oracle: RBAC, text: `No role check (${id}).` },
})

/** The decision on every board post: an exclusion reason, or the claims its one source review argues. */
function boardOf(
  source: Partial<SourceReviewFactsOfRun>,
  refusedLead: readonly KernelInputSnapshotV1[] = [],
): readonly (string | readonly string[])[] {
  const lead = {
    ...{ id: 'lead-1', origin: ORIGIN, method: 'GET', pathTemplate: '/api/docs/:id' },
    ...{ operationKey: 'GET /api/docs/:id', vulnClass: RBAC, kisSnapshotId: 'kis-0' },
    ...{ rejectCode: 'missing_role_restriction_premise', admitClass: 'premise_gap' },
  } as StoredVerificationLead
  return selectUnifiedReviewCandidates(
    {
      leads: refusedLead.length === 0 ? [] : [lead],
      witnessesOf: () => ({
        readable: refusedLead.map((snapshot, i) => leadWitness(lead, snapshot, `kis-${i}`)),
        complete: true,
      }),
      observedDenialsOf: () => [],
      authority: NO_RUN_AUTHORITY,
      effects: WIRE_ONLY,
      secrets: [],
      personaLabelOf: () => null,
      source: { ...NO_SOURCE_FACTS, approvedOrigins: [ORIGIN], ...source },
    },
    hostDrawOf({ kind: 'seeded', seed: 1 }),
  ).flatMap(e => {
    if (e.kind === 'excluded') return [e.reason]
    if (e.kind === 'source_review' && e.case.origin.kind === 'board_lead')
      return [e.case.origin.claims]
    assert.equal(e.kind, 'refused')
    return []
  })
}

const ROUTE = 'GET /api/docs/:id'
const CLAIM = ['No role check (post-1).']

test('one public object closes only the post that names it, from a veto and from a refused lead alike', () => {
  const doc1 = publicObject('/api/docs/1')
  const decide = (p: BoardLeadPost) => [
    boardOf({ wireVetoes: vetoesOf(doc1), boardLeads: [p] }),
    boardOf({ boardLeads: [p] }, [doc1]),
  ]
  // TP twin: another document, or the route as a whole, is still argued from source.
  for (const path of ['/api/docs/2', '/api/docs/:id', '/api/docs/{id}', null])
    assert.deepEqual(decide(post(ROUTE, path)), [[CLAIM], [CLAIM]], String(path))
  // Clean twin: the public document itself never comes back as a source-only claim.
  for (const path of ['/api/docs/1', '/api/docs/1?view=full'])
    assert.deepEqual(decide(post(ROUTE, path)), [['refuted_on_wire'], ['refuted_on_wire']], path)
})

test('posts sharing one case are decided on their own objects', () => {
  const boardLeads = [post(ROUTE, '/api/docs/1', 'public'), post(ROUTE, '/api/docs/2', 'private')]
  const wireVetoes = vetoesOf(publicObject('/api/docs/1'))
  assert.deepEqual(boardOf({ wireVetoes, boardLeads }), [['No role check (private).']])
})

test('every refuted object of an operation keeps its own veto', () => {
  const wireVetoes = vetoesOf(publicObject('/api/docs/1'), publicObject('/api/docs/3'))
  assert.deepEqual(
    wireVetoes.map(v => v.target.path),
    ['/api/docs/1', '/api/docs/3'],
  )
  for (const path of ['/api/docs/1', '/api/docs/3'])
    assert.deepEqual(boardOf({ wireVetoes, boardLeads: [post(ROUTE, path)] }), ['refuted_on_wire'])
})

test('a route that names no object is refuted as a whole', () => {
  const wireVetoes = vetoesOf(publicObject('/api/catalog'))
  assert.deepEqual(
    boardOf({ wireVetoes, boardLeads: [post('GET /api/catalog', '/api/catalog')] }),
    ['refuted_on_wire'],
  )
})

test('a GraphQL object named in arguments closes no post: only an argument-free operation does', () => {
  const data = { data: { result: { id: 1, title: 'Published plan' } } }
  const graphql = (query: string) =>
    publicObject('/graphql', {
      method: 'POST',
      requestHeaders: { 'content-type': 'application/json' },
      requestBody: { query },
      responseBody: JSON.stringify(data),
      responseJson: data,
    })
  const decide = (query: string) => {
    const wireVetoes = vetoesOf(graphql(query))
    assert.equal(wireVetoes.length, 1, query)
    const [method, path] = wireVetoes[0]!.operationKey.split(' ') as [string, string]
    assert.match(path, /^\/graphql#gql:/)
    return boardOf({ wireVetoes, boardLeads: [post(`${method} ${path}`, path)] })
  }
  assert.deepEqual(decide('query Doc { doc(id: 1) { id title } }'), [CLAIM])
  assert.deepEqual(decide('query Feed { feed { id title } }'), ['refuted_on_wire'])
})

/** `kovo-board lead` through the real board, emitter and store; the posts the intake reads back. */
async function postedLeads(t: TestContext, routes: readonly string[]) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-object-veto-'))
  const store = new Store(dir)
  t.after(() => {
    store.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { runId } = await setupApprovedRun(store, { seeds: [ORIGIN] })
  const postSourceLead = bindSwarmLeadPersistence(store, store.run(runId), [])
  const emitter = new SourceLeadEmitter({
    rt: { kernel: { postSourceLead } } as unknown as MinimalSwarmRuntime,
    board: new SwarmBoard(() => assert.fail('nothing is cut')),
    workerId: 'w1',
    area: 'src',
    role: { kind: 'subworker', brief: 'read handlers', coverage: null },
    plane: hostOnlyPlaneOf(dir),
    ledger: { sourceRoutes: new SourceRouteSink() },
  })
  const replies = routes.map(route => {
    const argv = ['lead', 'src', '--route', route, '--oracle', RBAC, 'No role check.']
    const out = emitter.runBoardCommand(argv, undefined)
    assert.equal(out.exitCode, 0, out.text)
    return out.text
  })
  return { replies, boardLeads: store.listBoardLeads(runId) }
}

test('the object a worker names survives the board fold and the store', async t => {
  const { replies, boardLeads } = await postedLeads(t, [
    'GET /api/docs/1',
    'GET /api/docs/2',
    'GET /api/docs/2',
  ])
  // The same words about another object are another lead; the exact repeat is not.
  assert.match(replies[1]!, /^posted lead/)
  assert.match(replies[2]!, /already on the board/)
  assert.deepEqual(
    boardLeads.map(l => [l.route, l.routePath]),
    [
      [ROUTE, '/api/docs/1'],
      [ROUTE, '/api/docs/2'],
    ],
  )
  const wireVetoes = vetoesOf(publicObject('/api/docs/1'))
  const [published, secret] = boardLeads
  assert.deepEqual(boardOf({ wireVetoes, boardLeads: [published!] }), ['refuted_on_wire'])
  assert.deepEqual(boardOf({ wireVetoes, boardLeads: [secret!] }), [['No role check.']])
})
