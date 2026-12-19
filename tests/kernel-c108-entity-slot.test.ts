/**
 * @kernel
 * C108 W0 K2 (R3-05): the unique-value-position address slot of a server-minted entity handle
 * (`src/server/kernel/causal/entity-slot-codec.ts`) and its wiring into `assessEntityRequestCustody`. The handle must
 * occur at exactly one position across path, query, JSON body and GraphQL inline arguments, and that position must be
 * the item path segment after the create's collection; a second position, a repeated key, a re-create of the collection
 * or a collection-endpoint query / body / rpc position (CE-01 constant aliasing) never addresses the victim's entity.
 */
import assert from 'node:assert/strict'
import { withPeerSelfSuccess } from './helpers/peer-forgery-plane.ts'
import { describe, test } from 'node:test'
import type { HostDeltaMint } from '../src/server/kernel/causal/delta-witness.ts'
import type { CodecPath, EntityHandle } from '../src/server/kernel/causal/entity-binding.ts'
import {
  bindsServerMintedHandleAtSlot,
  type SlotBinding,
} from '../src/server/kernel/causal/entity-slot-codec.ts'
import {
  evaluateCausalProof,
  type CausalEffect,
  type CausalProofEvaluation,
} from '../src/server/kernel/causal/evaluator.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { projectFactEvidence } from '../src/server/kernel/support/typed-outcome.ts'

const ORIGIN = 'https://app.example.test'
const JSON_HDR = { 'content-type': 'application/json' }
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>

const MINT = '1'.repeat(64) + '0'.repeat(64) + '1'
const MINTS: readonly HostDeltaMint[] = [
  { kind: 'string', mintId: 'm-1', alphabet: '01', length: MINT.length, value: MINT },
]
const key = (k: string): CodecPath => [{ kind: 'key', key: k }]
const HANDLE: EntityHandle = { kind: 'string', value: 'n-7f3a' }

const headers = (who: string, extra: Record<string, string> = {}): Record<string, string> => ({
  accept: 'application/json',
  'content-type': 'application/json',
  'x-csrf-token': 't-1',
  origin: ORIGIN,
  cookie: `sid=${who}`,
  ...extra,
})
const res = (status: number, body: unknown) => ({
  status,
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify(body),
})
const req = (
  method: string,
  pathAndQuery: string,
  body?: unknown,
  extra: Record<string, string> = {},
): Raw => ({
  method,
  pathAndQuery,
  requestHeaders: headers('owner', extra),
  ...(body === undefined
    ? {}
    : { requestBody: typeof body === 'string' ? body : JSON.stringify(body) }),
  ...res(200, { id: HANDLE.value }),
})
const REST_CREATE: Raw = {
  ...req('POST', '/api/notes', { code: '0' }),
  ...res(201, { id: HANDLE.value }),
}

/** Binds `addressed` against `create` in one sealed projection. */
function slotOf(create: Raw, addressed: Raw, handle: EntityHandle = HANDLE): SlotBinding {
  const exchanges = [create, addressed].map((r, i) => ({
    origin: ORIGIN,
    ...r,
    exchangeId: `ex-${i}`,
    seq: i,
  }))
  const facts = buildEvidenceFactGraph({ exchanges }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const [c, a] = facts.map(f => p.arm(f))
  assert.ok(c && a)
  return bindsServerMintedHandleAtSlot(p, c, a, handle)
}
const rejects = (b: SlotBinding, reason: Extract<SlotBinding, { ok: false }>['reason']): void =>
  assert.deepEqual(b, { ok: false, reason })

describe('unique-value slot: only the anchored item path segment addresses', () => {
  test('path_segment: the segment right after the create collection', () => {
    assert.deepEqual(
      slotOf(REST_CREATE, req('PATCH', `/api/notes/${HANDLE.value}`, { code: 'x' })),
      {
        ok: true,
        slot: { kind: 'path_segment', index: 2 },
      },
    )
  })

  test('a numeric handle binds its item segment', () => {
    const numeric: EntityHandle = { kind: 'number', value: 41 }
    assert.deepEqual(slotOf(REST_CREATE, req('PATCH', '/api/notes/41', { code: 'x' }), numeric), {
      ok: true,
      slot: { kind: 'path_segment', index: 2 },
    })
  })

  test('REJECT (CE-01): a unique query value on the create endpoint, under any key, never addresses', () => {
    for (const k of ['id', 'ref', 'zz9'])
      rejects(slotOf(REST_CREATE, req('GET', `/api/notes?${k}=${HANDLE.value}`)), 'slot_unbound')
    // Reviewer counterexample shape: a response constant as one query value beside the real address.
    rejects(
      slotOf(REST_CREATE, req('PATCH', `/api/notes?id=own-1&ref=${HANDLE.value}`, { code: 'x' })),
      'slot_unbound',
    )
  })

  test('REJECT (CE-01): a unique JSON body leaf on the create endpoint never addresses', () => {
    rejects(
      slotOf(REST_CREATE, req('PATCH', '/api/notes', { note: { ref: HANDLE.value }, code: 'x' })),
      'slot_unbound',
    )
    const numeric: EntityHandle = { kind: 'number', value: 41 }
    rejects(
      slotOf(REST_CREATE, req('PATCH', '/api/notes', { target: 41 }), numeric),
      'slot_unbound',
    )
  })

  test('REJECT (CE-01): a unique GraphQL inline argument or variable never addresses', () => {
    const create: Raw = {
      ...req('POST', '/graphql', { query: 'mutation { createNote(code: "0") { id } }' }),
      ...res(200, { data: { createNote: { id: HANDLE.value } } }),
    }
    const write = req('POST', '/graphql', {
      query: `mutation { updateNote(target: "${HANDLE.value}", code: "x") { id } }`,
    })
    rejects(slotOf(create, write), 'slot_unbound')
    const viaVars = req('POST', '/graphql', {
      query: 'mutation Up($t: ID!) { updateNote(target: $t) { id } }',
      variables: { t: HANDLE.value },
    })
    rejects(slotOf(create, viaVars), 'slot_unbound')
  })
})

describe('unique-value slot: fail closed', () => {
  const gqlCreate: Raw = {
    ...req('POST', '/graphql', { query: 'mutation { createNote(code: "0") { id } }' }),
    ...res(200, { data: { createNote: { id: HANDLE.value } } }),
  }

  test('REJECT: two positions across planes (path + query, path + body, query + header)', () => {
    rejects(
      slotOf(REST_CREATE, req('GET', `/api/notes/${HANDLE.value}?parent=${HANDLE.value}`)),
      'slot_ambiguous_or_duplicate_key',
    )
    rejects(
      slotOf(REST_CREATE, req('PATCH', `/api/notes/${HANDLE.value}`, { parent: HANDLE.value })),
      'slot_ambiguous_or_duplicate_key',
    )
    rejects(
      slotOf(
        REST_CREATE,
        req('GET', `/api/notes/${HANDLE.value}`, undefined, { 'x-entity': HANDLE.value }),
      ),
      'slot_ambiguous_or_duplicate_key',
    )
  })

  test('REJECT: a repeated JSON key or query key hides a second reading', () => {
    rejects(
      slotOf(
        REST_CREATE,
        req('PATCH', `/api/notes/${HANDLE.value}`, `{"id":"own-1","id":"${HANDLE.value}"}`),
      ),
      'slot_ambiguous_or_duplicate_key',
    )
    rejects(
      slotOf(REST_CREATE, req('GET', `/api/notes/${HANDLE.value}?id=own-1&id=x`)),
      'slot_ambiguous_or_duplicate_key',
    )
  })

  test('REJECT: GraphQL duplicate argument, duplicate variables key, inline + variables collision', () => {
    // The GraphQL codec already refuses a repeated argument in one call; an aliased second call is the slot codec's.
    const dupArg = `mutation { updateNote(target: "own-1", target: "${HANDLE.value}") { id } }`
    rejects(slotOf(gqlCreate, req('POST', '/graphql', { query: dupArg })), 'slot_request_undecoded')
    const aliased = `mutation { a: updateNote(target: "own-1") { id } b: updateNote(target: "${HANDLE.value}") { id } }`
    rejects(
      slotOf(gqlCreate, req('POST', '/graphql', { query: aliased })),
      'slot_ambiguous_or_duplicate_key',
    )
    const dupVars = `{"query":"mutation U($t: ID!) { updateNote(target: $t) { id } }","variables":{"t":"own-1"},"variables":{"t":"${HANDLE.value}"}}`
    rejects(slotOf(gqlCreate, req('POST', '/graphql', dupVars)), 'slot_ambiguous_or_duplicate_key')
    const both = req('POST', '/graphql', {
      query: `mutation U($t: ID!) { updateNote(target: "${HANDLE.value}", other: $t) { id } }`,
      variables: { t: HANDLE.value },
    })
    rejects(slotOf(gqlCreate, both), 'slot_ambiguous_or_duplicate_key')
  })

  test('REJECT: a re-create into the collection (the create operation key) never addresses the entity', () => {
    rejects(
      slotOf(REST_CREATE, req('POST', '/api/notes', { parent: HANDLE.value })),
      'slot_unbound',
    )
    const recreate = req('POST', '/graphql', {
      query: `mutation { createNote(parent: "${HANDLE.value}") { id } }`,
    })
    rejects(slotOf(gqlCreate, recreate), 'slot_unbound')
  })

  test('REJECT: an unanchored position (static literal, foreign route, query off the endpoint)', () => {
    rejects(slotOf(REST_CREATE, req('GET', `/api/v2/projects/${HANDLE.value}`)), 'slot_unbound')
    rejects(slotOf(REST_CREATE, req('GET', `/api/notes/own-1?ref=${HANDLE.value}`)), 'slot_unbound')
    rejects(
      slotOf(REST_CREATE, req('PATCH', '/api/projects', { ref: HANDLE.value })),
      'slot_unbound',
    )
  })

  test('REJECT: a key equal to the handle, a form value, an opaque body, or no occurrence', () => {
    rejects(
      slotOf(REST_CREATE, req('PATCH', '/api/notes', { [HANDLE.value]: 'x' })),
      'slot_ambiguous_or_duplicate_key',
    )
    // The shared address grammar decodes a form body into slots: a unique form value is a CE-01 non-address position.
    const form = { 'content-type': 'application/x-www-form-urlencoded' }
    rejects(
      slotOf(REST_CREATE, req('PATCH', '/api/notes', `ref=${HANDLE.value}&code=x`, form)),
      'slot_unbound',
    )
    const opaque = { 'content-type': 'text/plain' }
    rejects(
      slotOf(REST_CREATE, req('PATCH', '/api/notes', `ref=${HANDLE.value}`, opaque)),
      'slot_request_undecoded',
    )
    rejects(slotOf(REST_CREATE, req('GET', '/api/notes?id=own-1')), 'slot_unbound')
  })
})

/** The entity's response fields beside `code`, and the path its handle sits at (default: `id` = HANDLE). */
interface RoundEntity {
  readonly entityPath: CodecPath
  readonly created: Readonly<Record<string, string>>
  readonly read: Readonly<Record<string, string>>
}
const ID_ENTITY: RoundEntity = {
  entityPath: key('id'),
  created: { id: HANDLE.value },
  read: { id: HANDLE.value },
}

/** Owner create, owner baseline, a peer denied, the attacker's served write, the owner readback (C108 planes). */
function evaluateRound(
  read: Raw,
  write: (who: string, status: number) => Raw,
  entity: RoundEntity = ID_ENTITY,
): CausalProofEvaluation {
  const reading = (code: string): Raw => ({ ...read, ...res(200, { ...entity.read, code }) })
  const raws = [
    { ...REST_CREATE, ...res(201, { ...entity.created, code: '0' }) },
    reading('0'),
    write('peer', 403),
    write('attacker', 200),
    reading(MINT),
  ]
  const exchanges = withPeerSelfSuccess(
    raws.map((r, i) => ({ origin: ORIGIN, ...r, exchangeId: `ex-${i}`, seq: i })),
  )
  const facts = buildEvidenceFactGraph({ exchanges }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const [create, baseline, control, probe, readback] = facts.map(f => p.arm(f))
  assert.ok(create && baseline && control && probe && readback)
  const effect: Extract<CausalEffect, { kind: 'typed_state_delta' }> = {
    kind: 'typed_state_delta',
    entityOrigin: { kind: 'served_create' },
    create,
    entityPath: entity.entityPath,
    fieldPath: key('code'),
    hostMints: MINTS,
    rounds: [{ mintId: 'm-1', baseline, write: probe, readback }],
    otherWrites: [],
  }
  return evaluateCausalProof(
    {
      claim: { dimension: 'cross_tenant', probe },
      control: { kind: 'peer_denied', ctrl: control, tenancy: 'cross_tenant' },
      entitlement: {
        kind: 'victim_tenancy',
        victim: create,
        tenancy: 'cross_tenant',
        canaryCustody: { kind: 'owner_canary_veto' },
      },
      effect,
      premises: [],
    },
    p,
  )
}
const writeAt =
  (method: string, pathAndQuery: string, body: unknown) =>
  (who: string, status: number): Raw => ({
    method,
    pathAndQuery,
    requestHeaders: headers(who),
    requestBody: typeof body === 'string' ? body : JSON.stringify(body),
    ...res(status, status === 200 ? { id: HANDLE.value, code: MINT } : { error: 'denied' }),
  })
const readAt = (pathAndQuery: string): Raw => ({
  method: 'GET',
  pathAndQuery,
  requestHeaders: headers('owner'),
  ...res(200, {}),
})

function unslotted(r: CausalProofEvaluation): void {
  assert.equal(r.ok, false, JSON.stringify(r))
  assert.ok(!r.ok && 'kind' in r.unsat && r.unsat.kind === 'primitive', JSON.stringify(r))
  assert.equal(r.unsat.reason, 'entity_slot_unbound')
}

describe('assessEntityRequestCustody: C108 slots through evaluateCausalProof', () => {
  test('TP: an item-path write and readback confirm', () => {
    const at = `/api/notes/${HANDLE.value}`
    const r = evaluateRound(readAt(at), writeAt('PATCH', at, { code: MINT }))
    assert.equal(r.ok, true, JSON.stringify(r))
  })

  test('FP twin (R3-05 CE-01 endpoint constant alias): a response constant as a query value never confirms', () => {
    // The create response's constant `schemaVersion: "v2"` occurs once, as a query value on the create endpoint, but
    // the write addresses the attacker's own shared note through `id`; the item-path rule rejects it.
    const at = '/api/notes?id=note_beta&schemaVersion=v2'
    const entity: RoundEntity = {
      entityPath: key('schemaVersion'),
      created: { id: HANDLE.value, schemaVersion: 'v2' },
      read: { id: 'note_beta', schemaVersion: 'v2' },
    }
    unslotted(evaluateRound(readAt(at), writeAt('PATCH', at, { code: MINT }), entity))
  })

  test('FP twin: a unique query-slot write and readback on the create endpoint never confirm', () => {
    const at = `/api/notes?id=${HANDLE.value}`
    unslotted(evaluateRound(readAt(at), writeAt('PATCH', at, { code: MINT })))
  })

  test('FP twin: a duplicate-key write body (own id shadowing the victim id) never confirms', () => {
    // The sealed outcome fold already refuses the contradicted probe; the slot codec refuses it again on its own.
    const at = `/api/notes/${HANDLE.value}`
    const dup = `{"id":"own-1","id":"${HANDLE.value}","code":"${MINT}"}`
    const r = evaluateRound(readAt(at), writeAt('PATCH', at, dup))
    assert.ok(!r.ok && 'kind' in r.unsat && r.unsat.kind === 'primitive', JSON.stringify(r))
    assert.equal(r.unsat.reason, 'probe_not_served')
  })

  test('FP twin: a write naming the handle twice (path + parent leaf) never confirms', () => {
    const write = writeAt('PATCH', `/api/notes/${HANDLE.value}`, {
      parent: HANDLE.value,
      code: MINT,
    })
    unslotted(evaluateRound(readAt(`/api/notes/${HANDLE.value}`), write))
  })

  test('FP twin: a re-create into the restricted collection naming the handle never confirms', () => {
    const at = `/api/notes?id=${HANDLE.value}`
    unslotted(evaluateRound(readAt(at), writeAt('POST', at, { code: MINT })))
  })

  test('FP twin: the handle also in a write header never confirms (multi-plane collision)', () => {
    const at = `/api/notes/${HANDLE.value}`
    const write = (who: string, status: number): Raw => ({
      ...writeAt('PATCH', at, { code: MINT })(who, status),
      requestHeaders: headers(who, { 'x-parent': HANDLE.value }),
    })
    unslotted(evaluateRound(readAt(at), write))
  })

  test('FP twin: a peer control refused only for a missing CSRF header never confirms', () => {
    const at = `/api/notes/${HANDLE.value}`
    const write = (who: string, status: number): Raw => {
      const w = writeAt('PATCH', at, { code: MINT })(who, status)
      if (status === 200) return w
      const { 'x-csrf-token': _csrf, ...rest } = headers(who)
      return { ...w, requestHeaders: rest }
    }
    const r = evaluateRound(readAt(at), write)
    assert.ok(!r.ok && 'kind' in r.unsat && r.unsat.kind === 'primitive', JSON.stringify(r))
    assert.equal(r.rejectCode, 'causal_boundary_uncontrolled')
    assert.equal(r.unsat.reason, 'control_not_denied:header_plane_drift')
  })
})
