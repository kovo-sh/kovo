/**
 * Rung 1 ($0, pure, SYNTHETIC app): a GraphQL endpoint answers every refusal `200` and names its object in the arguments,
 * so the Tier 2 sibling facts read both off the decoded call, exactly as they read a REST status and path.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { GRAPHQL_DOCUMENT_PARSE_BUDGETS } from '../src/server/core/graphql/lexer.ts'
import { CANONICAL_UNIVERSE } from '../src/server/core/ids/exchange-universe.ts'
import { siblingFactIndexOf } from '../src/server/orchestration/judged-observed-denials.ts'
import { actorOwnerRelationOf } from '../src/server/verify/policy-corroboration/actor-standing.ts'
import { authorityFlipReader } from '../src/server/verify/policy-corroboration/authority-flips.ts'
import {
  namesSameObject,
  requestObjectOf,
} from '../src/server/verify/policy-corroboration/denial-object-binding.ts'
import {
  preWriteRecordOf,
  targetObjectOf,
} from '../src/server/verify/policy-corroboration/pre-write-owner.ts'
import { protocolCallOf } from '../src/server/verify/policy-corroboration/protocol-call.ts'
import {
  probeObjectSiblingDenied,
  shownSiblingsOf,
  type ObservedDenialFact,
  type ObservedExchangeFact,
} from '../src/server/verify/policy-corroboration/sibling-facts.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { wireSummariesOf } from './helpers/run-wire-summaries.ts'

const ORIGIN = 'https://app-a.test'
const [ACTOR, OWNER] = ['principal_b', 'principal_a']
const JSON_TYPE = { 'content-type': 'application/json' }
const REFUSED = { data: null, errors: [{ message: 'no', extensions: { code: 'FORBIDDEN' } }] }
const UNTYPED = { data: null, errors: [{ message: 'forbidden' }] }

interface Hit {
  readonly who: string
  readonly query: string
  readonly variables?: object
  readonly body: unknown
  readonly status?: number
}
const factOf = (h: Hit, exchangeId: string, seq: number | null): KisFact => ({
  ...{ exchangeId, seq, origin: ORIGIN, method: 'POST', path: '/graphql', status: h.status ?? 200 },
  ...{ actorPersona: h.who, actorTenant: 'tenant-a', stateUniverse: { kind: 'canonical' } },
  ...{ requestHeaders: JSON_TYPE, responseHeaders: JSON_TYPE },
  requestBody: JSON.stringify({ query: h.query, variables: h.variables }),
  responseBody: JSON.stringify(h.body),
})

const snapshotOf = (round: readonly Hit[]): KernelInputSnapshotV1 => ({
  ...{ schemaVersion: 1, oracle: 'access_control', opId: null, outcome: 'rejected' },
  ...{ reasonCode: null, failedStage: null, policyPremise: null, canaries: [] },
  facts: round.map((h, i) => factOf(h, `r${i}`, i + 1)),
  personas: [ACTOR, OWNER].map(handle => ({ handle, tenantRef: 'tenant-a', role: null })),
  claims: {
    ...{ probe: `r${round.length - 1}`, anonControls: [], transcript: null },
    controls: round.slice(0, -1).map((_, i) => `r${i}`),
  },
  verdict: { confirmed: false, reasonCode: null, rejectedBy: null, reason: 'r' },
})

const LEAD = {
  ...{ origin: ORIGIN, method: 'POST' },
  pathTemplate: '/graphql#gql:mutation:updateRecord',
}
const WRITE: Hit = {
  who: ACTOR,
  query: 'mutation W($r: ID!, $t: String) { updateRecord(recordId: $r, title: $t) { id title } }',
  variables: { r: '5', t: 'x' },
  body: { data: { updateRecord: { id: '5', title: 'x' } } },
}

/** `routes`: one bare endpoint, or a route per call. */
function indexed(hits: readonly Hit[], templates: readonly string[] = ['/graphql']) {
  const facts = new Map(hits.map((h, i) => [`x${i}`, factOf(h, `x${i}`, null)]))
  const rows = wireSummariesOf(
    [...facts].map(([id, f]) => ({
      ...{ id, forkId: CANONICAL_UNIVERSE, origin: ORIGIN, method: 'POST', status: f.status },
      ...{ pathAndQuery: f.path, personaHandle: f.actorPersona },
      ...{ requestHeaders: JSON_TYPE, requestBody: f.requestBody },
      ...{ responseHeaders: JSON_TYPE, responseBody: f.responseBody },
    })),
  )
  return siblingFactIndexOf({
    identities: new Map([[ACTOR, ['7']]]),
    ...{ rows, flips: authorityFlipReader(rows) },
    routes: templates.map(pathTemplate => ({ origin: ORIGIN, method: 'POST', pathTemplate })),
    personas: new Map([ACTOR, OWNER].map(handle => [handle, { tenantRef: 'tenant-a' }])),
    readExchange: id => facts.get(id) ?? null,
  })(LEAD)
}
const denialsIn = (hits: readonly Hit[], templates?: readonly string[]) =>
  indexed(hits, templates).filter(d => d.kind !== 'identity_read')
const scopesOf = (hits: readonly Hit[]) =>
  shownSiblingsOf({
    ...{ lead: LEAD, snapshot: snapshotOf([WRITE]) },
    observedDenials: indexed(hits, [LEAD.pathTemplate, '/graphql#gql:query:record', '/graphql']),
  }).denials.map(d => `${d.scope} ${d.outcome} ${d.refusedParty}`)

const ask = (who: string, query: string, body: unknown, status = 200): Hit => ({
  ...{ who, query, body, status },
})
const record = (who: string, id: number, body?: unknown): Hit =>
  ask(who, `{ record(id: ${id}) { id title } }`, body ?? { data: { record: { id: `${id}` } } })
const records = (who: string, body: unknown): Hit => ask(who, '{ records { id } }', body)
const LISTED = { data: { records: [{ id: '5' }] } }
const ROUTES = [LEAD.pathTemplate, '/graphql#gql:query:record', '/graphql#gql:query:records']
const oversized = (query: string): string =>
  `${'#'.repeat(GRAPHQL_DOCUMENT_PARSE_BUDGETS.maxDocumentChars)}\n${query}`

describe('a typed refusal inside a 200', () => {
  test('an outlined read pairs only with a serve of its whole recorded document', () => {
    const query = oversized('{ records { id } }')
    const refused = ask(ACTOR!, query, REFUSED)
    const served = ask(OWNER!, query, LISTED)
    assert.deepEqual(
      denialsIn([refused, served], ROUTES).map(d => d.kind),
      ['route_denial'],
    )
    const other = ask(OWNER!, oversized('{ records { title } }'), LISTED)
    assert.deepEqual(
      denialsIn([refused, other], ROUTES).map(d => d.kind),
      ['unpaired_denial'],
    )
  })
  test('TP: it is indexed as a denial of the object another persona was served', () => {
    const facts = denialsIn([record(ACTOR, 5, REFUSED), record(OWNER, 5)], ROUTES)
    assert.deepEqual(
      facts.map(d => [d.kind, d.refused.persona.handle, d.refused.status]),
      [['object_denial', ACTOR, 200]],
    )
    assert.deepEqual(scopesOf([record(ACTOR, 5, REFUSED), record(OWNER, 5)]), [
      'same_object refused self',
    ])
    const snapshot = snapshotOf([WRITE])
    assert.equal(probeObjectSiblingDenied(facts, snapshot, LEAD), true)
  })

  test('TP: a lone one of a read naming no object is kept, and shown beside a probe of any collection', () => {
    const hits = [records(ACTOR, REFUSED)]
    assert.deepEqual(
      denialsIn(hits, ROUTES).map(d => d.kind),
      ['unpaired_denial'],
    )
    assert.deepEqual(scopesOf(hits), ['collection_or_role refused self'])
    assert.deepEqual(scopesOf([ask(ACTOR, '{ invoices { id } }', REFUSED)]), [
      'collection_or_role refused self',
    ])
  })

  test('CLEAN: a served, untyped or partial answer is no denial', () => {
    const partial = { data: { records: null, me: { id: 1 } }, errors: REFUSED.errors }
    for (const body of [LISTED, UNTYPED, partial, { data: null }, 'forbidden'])
      assert.deepEqual(denialsIn([records(ACTOR, body), records(OWNER, LISTED)]), [])
  })

  test('CLEAN: a lone one of an object, a write, or a read the persona was also served is none', () => {
    assert.deepEqual(denialsIn([record(ACTOR, 5, REFUSED)]), [])
    assert.deepEqual(denialsIn([ask(ACTOR, 'mutation { purge { ok } }', REFUSED)]), [])
    assert.deepEqual(denialsIn([records(ACTOR, LISTED), records(ACTOR, REFUSED)]), [])
    // A `403` of the transport may be a missing anti-forgery token.
    assert.deepEqual(denialsIn([ask(ACTOR, '{ records { id } }', {}, 403)]), [])
  })

  test('CLEAN: it speaks for its own document and object alone', () => {
    const wide = ask(ACTOR, '{ record(id: 5) { id auditNote } }', REFUSED)
    assert.deepEqual(denialsIn([wide, record(OWNER, 5)]), [])
    assert.equal(
      denialsIn([wide, record(OWNER, 5), { ...wide, who: OWNER, body: record(OWNER, 5).body }])
        .length,
      1,
    )
    assert.deepEqual(denialsIn([record(ACTOR, 5, REFUSED), record(OWNER, 6)]), [])
  })

  test('CLEAN: a refusal of another record, or of another kind of record with that id, never binds', () => {
    assert.deepEqual(scopesOf([record(ACTOR, 6, REFUSED), record(OWNER, 6)]), [])
    const invoice = (who: string, body: unknown) => ask(who, '{ invoice(id: 5) { id } }', body)
    assert.deepEqual(
      scopesOf([invoice(ACTOR, REFUSED), invoice(OWNER, { data: { invoice: { id: '5' } } })]),
      [],
    )
  })
})

describe('the object a decoded call names', () => {
  const objectOf = (query: string, variables?: object) =>
    requestObjectOf(
      ...(['/graphql', '/graphql', undefined] as const),
      protocolCallOf(factOf({ ...{ who: ACTOR, query, body: {} }, variables }, 'x', 1)),
    )
  const targetOf = (query: string, variables?: object) => targetObjectOf(objectOf(query, variables))

  test('TP: an inline literal, a variable and an input object bind alike', () => {
    const opId = 'gql:mutation:settleTransaction'
    const target = { kind: 'protocol_arg', opId, key: 'transactionId', id: '9' }
    const sent = 'settleTransaction(transactionId:'
    assert.deepEqual(targetOf(`mutation { ${sent} 9) { id } }`), target)
    assert.deepEqual(targetOf(`mutation M($x: ID!) { ${sent} $x) { id } }`, { x: '9' }), target)
    const input = { transactionId: '9', note: 'n' }
    assert.deepEqual(
      targetOf('mutation M($i: I!) { settleTransaction(input: $i) { id } }', { i: input }),
      { ...target, key: 'input.transactionId' },
    )
    assert.deepEqual(targetObjectOf(requestObjectOf('/records/{id}', '/records/5')), {
      ...{ kind: 'rest_path', collection: 'records', id: '5' },
    })
  })

  test('TP: `recordId` of one call is the `id` of the call named `record`', () => {
    const write = objectOf('mutation { updateRecord(recordId: 5, title: "x") { id } }')
    assert.equal(namesSameObject(write, objectOf('{ x: record(id: "5") { id } }')), true)
    for (const other of ['record(id: 6)', 'invoice(id: 5)', 'record(ownerId: 5)'])
      assert.equal(namesSameObject(write, objectOf(`{ ${other} { id } }`)), false, other)
  })

  test('CLEAN: several objects, or an id of no stated kind, name none', () => {
    for (const query of [
      '{ record(id: 5) { id } invoice(id: 6) { id } }',
      '{ a: record(id: 5) { id } b: record(id: 6) { id } }',
      '{ record(id: 5) { id comments(id: 7) { id } } }',
      'mutation { link(recordId: 5, invoiceId: 6) { id } }',
      'mutation { addNote(target: { id: 5 }) { id } }',
      'mutation { archive(recordIds: [5]) { ok } }',
      '{ record(slug: "a") { id } }',
    ])
      assert.equal(targetOf(query), null, query)
  })

  test('adjacent 64-bit ids stay two objects', () => {
    const at = (id: string) => objectOf(`{ record(id: ${id}) { id } }`)
    assert.equal(namesSameObject(at('9007199254740992'), at('9007199254740993')), false)
  })
})

describe('whose record a mutation changed', () => {
  const owned = (id: string, field = 'record', arg = 'id'): Hit =>
    ask(OWNER, `{ ${field}(${arg}: 5) { id owner { id } } }`, {
      data: { [field]: { id, owner: { id: 'u-1' } } },
    })
  const statedBy = (...before: readonly Hit[]) => {
    const snapshot = snapshotOf([...before, WRITE])
    const probe = { ...snapshot.facts.at(-1)!, actorPersona: ACTOR! }
    const probed = requestObjectOf('/graphql', '/graphql', undefined, protocolCallOf(probe))
    const stated = preWriteRecordOf(snapshot, probe, probed, new Set(['u-1', 'u-2']))
    const ids = new Map([
      [OWNER!, new Set(['u-1'])],
      [ACTOR!, new Set(['u-2'])],
    ])
    return stated === null
      ? null
      : [stated.references, actorOwnerRelationOf(snapshot, probe, stated, probed, ids)]
  }
  const STATED = [[{ name: 'owner', value: 'u-1' }], 'is_not_owner']

  test('TP: the read of the record before the write states its owner', () => {
    assert.deepEqual(statedBy(owned('5')), STATED)
    assert.deepEqual(statedBy(owned('5', 'record', 'recordId')), STATED)
  })

  test('TP: an update the owner made states it, and is no creation', () => {
    const update: Hit = {
      ...{ ...WRITE, who: OWNER! },
      body: { data: { updateRecord: { id: '5', teamId: 2 } } },
    }
    const [references, relation] = statedBy(update)!
    assert.deepEqual([references, relation], [[{ name: 'team', value: '2' }], 'unstated'])
  })

  test('CLEAN: another record, another kind of record, or no stated id states nothing', () => {
    assert.equal(statedBy(owned('6')), null)
    assert.equal(statedBy(owned('5', 'invoice')), null)
    assert.equal(statedBy(owned('5', 'latestComment', 'recordId')), null)
    const unselected = { data: { record: { owner: { id: '5' } } } }
    assert.equal(statedBy({ ...owned('5'), body: unselected }), null)
  })

  test('CLEAN: a write in between that sends the id ends it, whatever it calls it', () => {
    const between = (id: number): Hit =>
      ask(OWNER, `mutation { reassign(target: { id: ${id} }) { ok } }`, {
        data: { reassign: { ok: true } },
      })
    assert.equal(statedBy(owned('5'), between(5)), null)
    assert.deepEqual(statedBy(owned('5'), between(6)), STATED)
  })
})

describe('a Server Action posted to the page of the record it changes', () => {
  const PAGE = '/records/{id}/edit'
  const rest = (seq: number, who: string, path: string, status: number, body: object): KisFact => ({
    ...factOf({ who, query: '', body, status }, `r${seq}`, seq),
    ...{ method: 'GET', path, requestHeaders: {}, requestBody: undefined },
  })
  const actionOn = (path: string, args: readonly unknown[]): KisFact => ({
    ...{ ...factOf({ who: ACTOR!, query: '', body: { ok: true } }, 'r2', 2), path },
    requestHeaders: { 'next-action': 'a'.repeat(40), 'content-type': 'text/plain;charset=UTF-8' },
    requestBody: JSON.stringify(args),
  })
  const objectOf = (template: string, probe: KisFact) =>
    requestObjectOf(template, probe.path, undefined, protocolCallOf(probe))

  /** The probe changes record 5; beside it, `read` answers a REST read of `/records/<read>`. */
  function shownBeside(args: readonly unknown[], read: number) {
    const probe = actionOn('/records/5/edit', args)
    assert.ok(protocolCallOf(probe)?.args, 'the action and its arguments are decoded')
    const path = `/records/${read}`
    const stated = rest(1, OWNER!, path, 200, { id: read, ownerId: 'u-1' })
    const me = (seq: number, who: string, id: string) =>
      rest(seq, who, '/me', 200, { id, login: who })
    const base = snapshotOf([WRITE, WRITE])
    const claims = { ...base.claims, probe: 'r2', controls: ['r1'] }
    const snapshot = { ...base, claims, facts: [stated, probe] }
    const lead = { method: 'POST', pathTemplate: PAGE }
    const at = (who: string, status: number): ObservedExchangeFact => ({
      ...{ persona: { handle: who, tenantRef: 'tenant-a' }, path, status },
      universe: { kind: 'canonical' },
    })
    const observedDenials: ObservedDenialFact[] = [
      {
        ...{ kind: 'object_denial', method: 'GET', routeTemplate: '/records/{id}' },
        ...{ refused: at(ACTOR!, 403), served: at(OWNER!, 200) },
      },
      { kind: 'identity_read', read: me(3, OWNER!, 'u-1') },
      { kind: 'identity_read', read: me(4, ACTOR!, 'u-2') },
    ]
    const shown = shownSiblingsOf({ lead, snapshot, observedDenials })
    return {
      denied: probeObjectSiblingDenied(observedDenials, snapshot, lead),
      scopes: shown.denials.map(d => d.scope),
      references: shown.preWrite?.references ?? null,
      actor: shown.preWrite?.actor ?? null,
    }
  }

  for (const [sent, args] of [
    ['the same record', [{ recordId: '5', title: 'x' }]],
    ['another object', [{ assigneeId: '9' }]],
    ['no object', [{ title: 'x' }]],
  ] as const) {
    test(`TP: its REST owner and refusal still count when it sends the id of ${sent}`, () => {
      assert.deepEqual(shownBeside(args, 5), {
        ...{ denied: true, scopes: ['same_object'] },
        ...{ references: [{ name: 'owner', value: 'u-1' }], actor: 'is_not_owner' },
      })
    })
    test(`CLEAN: those of another record do not when it sends the id of ${sent}`, () => {
      assert.deepEqual(shownBeside(args, 6), {
        ...{ denied: false, scopes: [], references: null, actor: null },
      })
    })
  }

  test('an argument still names the object where the path names none, or only the container of an endpoint', () => {
    const action = actionOn('/records', [{ recordId: '5' }])
    assert.equal(targetObjectOf(objectOf('/records', action))?.kind, 'protocol_arg')
    const nested = { ...factOf(WRITE, 'x', 1), path: '/orgs/1/graphql' }
    assert.deepEqual(targetObjectOf(objectOf('/orgs/{id}/graphql', nested)), {
      ...{ kind: 'protocol_arg', opId: 'gql:mutation:updateRecord', key: 'recordId', id: '5' },
    })
  })
})

describe('a persona read of its own record by its id', () => {
  const user = (id: number, name: string = ACTOR!): Hit => ({
    ...{ who: ACTOR!, query: 'query U($id: ID!) { user(id: $id) { id login } }' },
    ...{ variables: { id }, body: { data: { user: { id: String(id), login: name } } } },
  })
  const readsOf = (hits: readonly Hit[]) =>
    indexed(hits).flatMap(d => (d.kind === 'identity_read' ? [d.read.exchangeId] : []))

  test('TP: the read of its own id is kept, after one of another id by the same document', () => {
    assert.deepEqual(readsOf([user(8, 'someone'), user(7)]), ['x1'])
    const me = ask(ACTOR!, '{ me { id login } }', { data: { me: { id: '7', login: ACTOR } } })
    const shown = shownSiblingsOf({
      ...{ lead: LEAD, snapshot: snapshotOf([WRITE]), observedDenials: indexed([me, user(7)]) },
    })
    assert.deepEqual(
      shown.identityReads.map(r => r.exchangeId),
      ['x0', 'x1'],
    )
  })

  test('CLEAN: another id, or one sent beside another argument, is not', () => {
    assert.deepEqual(readsOf([user(8)]), [])
    const beside = ask(ACTOR!, '{ user(id: 7, orgId: 3) { id } }', { data: { user: { id: '7' } } })
    assert.deepEqual(readsOf([beside]), [])
  })

  test('only a complete, selectorless outlined answer enters the identity wire rows', () => {
    const body = { data: { profile: { id: '7', login: ACTOR } } }
    const match = ask(ACTOR!, oversized('{ profile: me { id login } }'), body)
    const mismatched = ask(ACTOR!, oversized('{ profile: me { id login } }'), {
      data: { me: body.data.profile },
    })
    const addressed = ask(ACTOR!, oversized('{ profile: me { details(id: 7) } }'), body)
    assert.deepEqual(readsOf([mismatched, addressed, match]), ['x2'])
  })
})
