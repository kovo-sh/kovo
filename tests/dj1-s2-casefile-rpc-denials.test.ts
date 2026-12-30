/**
 * DJ-1 S2: lossless RPC denials and the Tier 2 case-file context.
 *
 *   TP-1: an RPC-over-GET 403 for the probed object arriving AFTER an unrelated-id 403 on the same route is retained
 *         (full query kept) and chosen for the case file; a same-principal second credential's 403 on a third RPC of
 *         the same object reaches the case file with its own party.
 *   Clean twin: a public resource where every sibling read is served (2xx) to every persona yields zero denials, and
 *         an other-tenant persona's refusal never reaches the actor's case file (0 fabricated), while every same-tenant
 *         peer's refusal does as a raw host fact, with no config role.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { BrokerExchangeOriginLike } from '../src/server/core/dedup/origin-policy.ts'
import { observedDenialIndexOf } from '../src/server/orchestration/judged-observed-denials.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import {
  denialOutcomeOf,
  isSameObjectDenial,
} from '../src/server/verify/policy-corroboration/denial-object-binding.ts'
import type { StoredVerificationLead } from '../src/server/storage/repos/verification-leads.ts'
import {
  defenseAttorneySystemPromptOf,
  defenseCaseDocOf,
  projectDefenseCaseFile,
  type ObservedDenialFact,
} from '../src/server/verify/policy-corroboration/case-file.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { strippedSnapshotRow } from './helpers/review-lead-premise-fixture.ts'

const ORIGIN = 'https://app-a.test'
const ROUTES = [
  ['GET', '/api/rpc/doc.get'],
  ['GET', '/api/rpc/doc.history'],
  ['GET', '/api/rpc/doc.comments'],
  ['GET', '/api/docs/{docId}'],
].map(([method, pathTemplate]) => ({
  origin: ORIGIN,
  method: method!,
  pathTemplate: pathTemplate!,
}))

/** A recorded broker row with its state universe (`null`: unattested, as offline fixtures are). */
type BrokerRow = BrokerExchangeOriginLike & { readonly id: string; readonly forkId: string | null }

const rpcInput = (id: string): string => `input=${encodeURIComponent(JSON.stringify({ id }))}`
const row = (
  method: string,
  pathAndQuery: string,
  personaHandle: string,
  status: number,
): BrokerRow => ({
  id: `${method} ${pathAndQuery} ${personaHandle} ${status}`,
  ...{ origin: ORIGIN, method, pathAndQuery, personaHandle, status },
  forkId: null,
})

const PERSONAS = new Map([
  ['owner_a', { privilege: 'owner' as const, tenantRef: 'tenant-a' }],
  ['member_a', { privilege: 'member' as const, tenantRef: 'tenant-a' }],
  // The same principal's API-token credential: a second persona handle, same tenant and typed tier.
  ['member_a_token', { privilege: 'member' as const, tenantRef: 'tenant-a' }],
  ['member_b', { privilege: 'member' as const, tenantRef: 'tenant-b' }],
  ['viewer_a', { privilege: 'viewer' as const, tenantRef: 'tenant-a' }],
])
const lead = {
  origin: ORIGIN,
  method: 'GET',
  pathTemplate: '/api/rpc/doc.get',
} as StoredVerificationLead

/** The shared fixture snapshot with its probe re-pointed at an RPC-over-GET read of `target-1` by `member_a`. */
function rpcSnapshot(): KernelInputSnapshotV1 {
  const base = JSON.parse(strippedSnapshotRow().snapshotJson) as KernelInputSnapshotV1
  return {
    ...base,
    personas: [
      ...base.personas,
      { handle: 'member_a_token', tenantRef: 'tenant-a', role: 'member' },
    ],
    facts: base.facts.map(f =>
      f.exchangeId === base.claims.probe
        ? { ...f, method: 'GET', path: '/api/rpc/doc.get', query: { input: '{"id":"target-1"}' } }
        : f,
    ),
  }
}

const docOf = (observedDenials: readonly ObservedDenialFact[]) =>
  defenseCaseDocOf({
    lead,
    snapshot: rpcSnapshot(),
    secrets: [],
    draw: hostDrawOf({ kind: 'seeded', seed: 11 }),
    observedDenials,
  })

test('TP-1: the probed-object RPC 403 after an unrelated 403 is kept; the cross-credential 403 is shown', () => {
  const rows = [
    row('GET', `/api/rpc/doc.history?${rpcInput('other-9')}`, 'member_a', 403),
    row('GET', `/api/rpc/doc.history?${rpcInput('target-1')}`, 'member_a', 403),
    row('GET', `/api/rpc/doc.history?${rpcInput('other-9')}`, 'owner_a', 200),
    row('GET', `/api/rpc/doc.history?${rpcInput('target-1')}`, 'owner_a', 200),
    // A `404` is indexed as the raw `not_found` fact it is, never an authorization refusal; a refusal of an object nobody was served proves nothing.
    row('GET', '/api/docs/target-1', 'member_a', 404),
    row('GET', '/api/docs/unserved-3', 'member_a', 403),
    row('GET', `/api/rpc/doc.comments?${rpcInput('target-1')}`, 'member_a_token', 403),
    row('GET', `/api/rpc/doc.comments?${rpcInput('target-1')}`, 'owner_a', 200),
    // Same id text under another key (a REST collection the wire never ties to the RPC resource): no proven same object.
    row('GET', '/api/docs/target-1', 'member_a_token', 403),
    row('GET', '/api/docs/target-1', 'owner_a', 200),
  ]
  const facts = observedDenialIndexOf({
    flips: NO_RUN_AUTHORITY.flips,
    rows,
    routes: ROUTES,
    personas: PERSONAS,
  })(lead)
  assert.deepEqual(
    facts.map(f => `${f.routeTemplate} ${f.refused.persona.handle} ${f.refused.path}`),
    [
      `/api/rpc/doc.history member_a /api/rpc/doc.history?${rpcInput('other-9')}`,
      `/api/rpc/doc.history member_a /api/rpc/doc.history?${rpcInput('target-1')}`,
      '/api/docs/{docId} member_a /api/docs/target-1',
      '/api/docs/{docId} member_a_token /api/docs/target-1',
      `/api/rpc/doc.comments member_a_token /api/rpc/doc.comments?${rpcInput('target-1')}`,
    ],
    'every distinct refusal is indexed losslessly (RPC input query kept), in broker record order per route',
  )

  const doc = docOf(facts)
  assert.equal(doc.observedDenials.length, 2, 'one refusal per route and refused persona')
  const actor = doc.actor === 'none' ? assert.fail('persona actor') : doc.actor
  const rpc = doc.observedDenials.find(d => d.operation === 'GET /api/rpc/doc.history')!
  assert.deepEqual(rpc.refused.party, actor)
  assert.equal(
    rpc.refused.path,
    `/api/rpc/doc.history?${rpcInput('target-1')}`,
    'the probed object wins',
  )
  const token = doc.observedDenials.find(d => d.operation === 'GET /api/rpc/doc.comments')!
  assert.notEqual(token.refused.party.persona, actor.persona)
  assert.equal(token.refused.party.tenant, actor.tenant)
  assert.deepEqual([rpc.refusedParty, token.refusedParty], ['self', 'peer'])
  assert.equal(token.refused.status, 403)

  const text = projectDefenseCaseFile(doc)
  assert.match(text, /^actor: persona=P\d+ config_tenant=T\d+$/m)
  assert.ok(
    text.includes(encodeURIComponent('"target-1"')),
    'the probed RPC input reaches the case file',
  )
  assert.ok(
    !text.includes(encodeURIComponent('"other-9"')),
    'the unrelated-id refusal never clobbers it',
  )
  assert.match(
    text,
    /refused: persona=P\d+ config_tenant=T\d+ path="\/api\/rpc\/doc\.comments[^"]*" status=403 refused_party=peer$/m,
  )
  for (const handle of [...PERSONAS.keys()])
    assert.ok(!text.includes(handle), `case file leaks ${handle}`)
})

test('clean twin: a public resource served to everyone yields zero denials; other-tenant refusals stay out', () => {
  const served = ['owner_a', 'member_a', 'member_a_token', 'member_b'].flatMap(h => [
    row('GET', `/api/rpc/doc.history?${rpcInput('target-1')}`, h, 200),
    row('GET', '/api/docs/target-1', h, 200),
  ])
  const open = observedDenialIndexOf({
    flips: NO_RUN_AUTHORITY.flips,
    rows: served,
    routes: ROUTES,
    personas: PERSONAS,
  })(lead)
  assert.deepEqual(open, [], 'no refusal recorded: nothing fabricated')
  assert.ok(!projectDefenseCaseFile(docOf(open)).includes('observed denials'))

  // An other-tenant refusal is never the actor's; a lower-ranked same-tenant refusal is kept with its own party.
  const nonPeer = [
    row('GET', `/api/rpc/doc.history?${rpcInput('target-1')}`, 'viewer_a', 403),
    row('GET', `/api/rpc/doc.history?${rpcInput('target-1')}`, 'member_b', 403),
    row('GET', `/api/rpc/doc.history?${rpcInput('target-1')}`, 'member_a', 200),
  ]
  const facts = observedDenialIndexOf({
    flips: NO_RUN_AUTHORITY.flips,
    rows: nonPeer,
    routes: ROUTES,
    personas: PERSONAS,
  })(lead)
  assert.equal(facts.length, 2, 'both refusals are indexed run-wide')
  const shown = docOf(facts)
  assert.equal(
    shown.observedDenials.length,
    1,
    'only the same-tenant refusal reaches the case file',
  )
  const [peer] = shown.observedDenials
  assert.equal(peer!.refusedParty, 'peer')
  assert.equal(peer!.refused.party.tenant, shown.actor === 'none' ? '' : shown.actor.tenant)

  // A higher-ranked same-tenant peer's refusal restricts the actor too: it reaches the case file with its own party.
  const superior = [
    row('GET', `/api/rpc/doc.history?${rpcInput('target-1')}`, 'owner_a', 403),
    row('GET', `/api/rpc/doc.history?${rpcInput('target-1')}`, 'member_b', 200),
  ]
  const up = observedDenialIndexOf({
    flips: NO_RUN_AUTHORITY.flips,
    rows: superior,
    routes: ROUTES,
    personas: PERSONAS,
  })(lead)
  assert.deepEqual(
    docOf(up).observedDenials.map(d => d.refusedParty),
    ['peer'],
  )
})

test('the attorney prompt names cross-router siblings and rejects an empty-group fallback as a grant', () => {
  const prompt = defenseAttorneySystemPromptOf().replace(/\s+/g, ' ')
  assert.ok(prompt.includes('other routers or transports serving that entity'))
  assert.ok(
    prompt.includes(
      'an empty-group / no-team / no-membership fallback branch in one helper is NOT an active runtime grant when a ' +
        'sibling helper or handler for the same resource restricts that exact actor class',
    ),
  )
})

test('a sibling denial reads the canonical wire outcome: 401 / 403 refused, 404 not found, nothing else', () => {
  const classes = [200, 302, 400, 401, 403, 404, 410, 422, 429, 500].map(s => denialOutcomeOf(s))
  assert.deepEqual(classes, [
    ...[null, null, null],
    ...['refused', 'refused', 'not_found'],
    ...[null, null, null, null],
  ])
  const pairs = (refused: number, served: number): boolean =>
    isSameObjectDenial(
      '/items/{id}',
      { path: '/items/7', status: refused },
      { path: '/items/7', status: served },
    )
  assert.equal(pairs(403, 200), true)
  assert.equal(pairs(404, 204), true)
  assert.equal(pairs(410, 200), false)
  assert.equal(pairs(403, 302), false)
})
