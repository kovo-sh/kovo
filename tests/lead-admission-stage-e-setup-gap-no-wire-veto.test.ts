/**
 * Rung-1: a write capsule Stage E could not settle holds its sealed lead back but refutes nothing, so a board post on the
 * operation still reaches source review. The clean twin (a complete, ordered 2xx after-read without the canary: the
 * write never persisted) and a public object stay strict wire vetoes.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import type {
  KernelInputSnapshotV1,
  KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { boardOf, ORIGIN, post, vetoesOf } from './helpers/wire-veto-intake.ts'

const NOTE = '/api/notes/42'
const CANARY = 'kovo-note-7f3a91c2'
const POST = post('PUT /api/notes/:id', NOTE)
const ARGUED = [[POST.text]]

const fact = (
  exchangeId: string,
  order: number,
  method: string,
  persona: string | null,
  body: string,
): KisFact => ({
  exchangeId,
  seq: order,
  sentOrder: order * 10,
  doneOrder: order * 10 + 1,
  origin: ORIGIN,
  method,
  path: NOTE,
  requestHeaders: {},
  status: 200,
  actorPersona: persona,
  actorTenant: persona === null ? null : 'team-a',
  isAnonymous: persona === null,
  responseBody: body,
})

/** SYNTHETIC: a member's 200 write with owner reads around it; the default after-read shows the canary persisted. */
function write(
  after: Partial<KisFact> = {},
  extra: readonly KisFact[] = [],
  before = '{"id":42,"body":"old"}',
): KernelInputSnapshotV1 {
  const reasonCode = 'missing_role_restriction_premise'
  const persisted = JSON.stringify({ id: 42, body: CANARY })
  return {
    schemaVersion: 1,
    oracle: 'intra_tenant_rbac',
    opId: null,
    outcome: 'rejected',
    reasonCode,
    failedStage: null,
    facts: [
      fact('before', 1, 'GET', 'owner_a', before),
      fact('probe', 2, 'PUT', 'member_a', '{"ok":true}'),
      { ...fact('after', 3, 'GET', 'owner_a', persisted), ...after },
      ...extra,
    ],
    personas: [],
    claims: {
      mode: 'write',
      probe: 'probe',
      before: 'before',
      after: 'after',
      mutationCanary: CANARY,
      anonControls: [],
      controls: [],
      transcript: null,
    },
    canaries: [],
    policyPremise: null,
    verdict: { confirmed: false, reasonCode, rejectedBy: reasonCode, reason: 'rejected' },
  }
}

const NOT_PERSISTED: Partial<KisFact> = { responseBody: '{"id":42,"body":"old"}' }
const UNREADABLE: Partial<KisFact> = { status: 500, responseBody: '{"error":"unavailable"}' }

const select = (...snapshots: KernelInputSnapshotV1[]) =>
  selectWireLeads({
    rows: snapshots.map((snapshot, i) => ({ id: `kis-${i}`, snapshot })),
    confirmed: [],
  })

const GAPS: Readonly<Record<string, KernelInputSnapshotV1>> = {
  'after-read not 2xx': write(UNREADABLE),
  'after-read an HTML error page read by the prober': write({
    status: 500,
    actorPersona: 'member_a',
    responseBody: '<html><body><h1>Error</h1></body></html>',
  }),
  'after-read cut by the broker': write({
    ...NOT_PERSISTED,
    responseHeaders: { 'x-kovo-truncated': 'true' },
  }),
  'after-read in flight beside the probe': write({ ...NOT_PERSISTED, sentOrder: 20 }),
  'after-read never recorded': write({ exchangeId: 'other' }),
  'canary already there before the probe': write({}, [], JSON.stringify({ body: CANARY })),
  "canary only in the prober's own markup echo": write({
    actorPersona: 'member_a',
    responseBody: `<html><body><p>${CANARY}</p></body></html>`,
  }),
}

for (const [name, gap] of Object.entries(GAPS))
  test(`Stage E gap (${name}): no lead, no wire veto, the board post is argued`, () => {
    const { leads, drops, wireVetoes } = select(gap)
    assert.equal(leads.length, 0)
    assert.deepEqual(Object.fromEntries(drops), { operation_kernel_refuted: 1 })
    assert.deepEqual(wireVetoes, [])
    assert.deepEqual(boardOf({ wireVetoes, boardLeads: [POST] }), ARGUED)
  })

test('the capsule without a gap admits its lead', () => {
  assert.equal(select(write()).leads.length, 1)
})

test('clean twin: an observed no-op write stays a strict veto, alone or beside a gap in either order', () => {
  const noop = write(NOT_PERSISTED)
  const gap = write(UNREADABLE)
  for (const rows of [[noop], [noop, gap], [gap, noop]]) {
    assert.equal(select(...rows).leads.length, 0)
    const wireVetoes = vetoesOf(...rows)
    assert.equal(wireVetoes.length, 1)
    assert.deepEqual(boardOf({ wireVetoes, boardLeads: [POST] }), ['refuted_on_wire'])
  }
})

test('a gap still holds back a settled attempt on the same object, without a veto', () => {
  const { leads, wireVetoes } = select(write(UNREADABLE), write())
  assert.equal(leads.length, 0)
  assert.deepEqual(wireVetoes, [])
})

test('clean twin: a gap never hides that an anonymous caller was served the same operation', () => {
  const anon = fact('anon', 4, 'PUT', null, '{"id":42,"body":"public"}')
  const { leads, drops, wireVetoes } = select(write(UNREADABLE, [anon]))
  assert.equal(leads.length, 0)
  assert.deepEqual(Object.fromEntries(drops), { operation_anon_2xx: 1 })
  assert.deepEqual(boardOf({ wireVetoes, boardLeads: [POST] }), ['refuted_on_wire'])
})
