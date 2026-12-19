/**
 * @kernel
 * C84-W1 (M4): unified object addressing (`support/object-address.ts` + `object-address-planes.ts`) and first-sight wire
 * provenance (`support/first-sight.ts`), against the c84 clean-twin checklist rows 1, 2, 3 and 5:
 *   1. self-ID attestation: an unattested handle never binds; the observer's own minted id and a requester-echoed value
 *      are never a foreign mint;
 *   2. parent / FK aliasing: a parent segment or a write-body reference never reads as the target, and a value the wire
 *      shows in >= 2 slots or to >= 2 principals collides;
 *   3. unmodeled envelopes and ambiguous planes are explicit gaps (never an empty plane);
 *   5. create into a collection: `undecidable` never credits a create and never lifts a veto.
 * Each rejecting arm has a twin that still credits, so the guards are exact rather than blanket refusals.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { AttestedExchangeRef } from '../src/shared/brands.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import type { EvidenceView, SealInput, WireBody } from '../src/server/kernel/evidence-view/types.ts'
import {
  publicLiteralObjectHandle,
  victimPrivateObjectHandle,
  workerClaimObjectHandle,
} from '../src/server/kernel/support/entity-handle.ts'
import {
  firstSight,
  type SightingExchange,
  type ValueProvenance,
} from '../src/server/kernel/support/first-sight.ts'
import {
  extractRequestAddressSurface,
  objectScopeAdmits,
  touchOf,
  type ObjectTouch,
} from '../src/server/kernel/support/object-address.ts'
import {
  foldRequestHeaders,
  type AddressRequest,
} from '../src/server/kernel/support/object-address-planes.ts'
import { repeatsHeaderName } from '../src/server/kernel/support/request-credentials.ts'

const VICTIM_NOTE = 'nt_8f3kq2wz'
const victimNote = victimPrivateObjectHandle(VICTIM_NOTE)

type RawReq = Partial<Omit<AddressRequest, 'headers'>> & {
  readonly target: string
  readonly headers?: Readonly<Record<string, string>>
}
const req = ({ headers, ...over }: RawReq): AddressRequest => ({
  method: 'GET',
  attestedAuthHeaders: [],
  body: null,
  ...over,
  headers: foldRequestHeaders(headers ?? {}),
})
const jsonReq = (method: string, target: string, body: unknown): AddressRequest =>
  req({
    method,
    target,
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body),
  })
const touch = (r: AddressRequest, h = victimNote): ObjectTouch =>
  touchOf(extractRequestAddressSurface(r), h)
const credits = (t: ObjectTouch): boolean => objectScopeAdmits(t, 'credit')
const vetoes = (t: ObjectTouch): boolean => objectScopeAdmits(t, 'veto')

const raw = (text: string): WireBody => ({
  kind: 'raw_wire',
  text,
  wireBytes: Buffer.byteLength(text),
  declaredBytes: null,
  captureTruncated: false,
})
interface Arm {
  readonly id: string
  readonly principal: string | null
  readonly request: AddressRequest
  readonly response: WireBody
  readonly unstamped?: true
}
const arm = (
  id: string,
  principal: string | null,
  request: AddressRequest,
  responseJson: unknown,
): Arm => ({
  id,
  principal,
  request,
  response: raw(JSON.stringify(responseJson)),
})
const EPOCH = { id: 'epoch-1' }
/** Seals the arms (host stamps in array order) and returns the view plus its first-sight ledger. */
function sealed(arms: readonly Arm[]): {
  readonly view: EvidenceView
  readonly ledger: readonly SightingExchange[]
} {
  const inputs: SealInput[] = arms.map((a, i) => ({
    exchangeId: a.id,
    epoch: EPOCH,
    seq: i + 1,
    sent: a.unstamped ? null : i * 10 + 1,
    done: a.unstamped ? null : i * 10 + 5,
    target: a.request.target,
    status: 200,
    responseBody: a.response,
  }))
  const view = sealLiveEvidenceView(inputs)
  const ledger = arms.map(a => {
    const ref = view.ref(a.id)
    assert.ok(!('kind' in ref), a.id)
    return { ref: ref as AttestedExchangeRef, principal: a.principal, request: a.request }
  })
  return { view, ledger }
}
const sightOf = (
  value: string,
  arms: readonly Arm[],
  observer: string,
): { p: ValueProvenance; refs: AttestedExchangeRef[] } => {
  const { view, ledger } = sealed(arms)
  return { p: firstSight(view, value, ledger, observer), refs: ledger.map(l => l.ref) }
}
/** Asserts the provenance kind and that `at` is exactly the ref of arm `atIndex` (identity, never structure). */
function assertAt(
  r: { p: ValueProvenance; refs: AttestedExchangeRef[] },
  kind: ValueProvenance['kind'],
  atIndex: number,
) {
  assert.equal(r.p.kind, kind)
  assert.ok('at' in r.p && r.p.at === r.refs[atIndex])
}

test('exact terminal path leaf credits; the same leaf under a worker claim or public literal never binds (row 1)', () => {
  const read = req({ target: `/api/notes/${VICTIM_NOTE}` })
  const leaf = touch(read)
  assert.equal(leaf.kind, 'exact_leaf')
  assert.equal(credits(leaf), true)
  for (const h of [workerClaimObjectHandle(VICTIM_NOTE), publicLiteralObjectHandle(VICTIM_NOTE)]) {
    const t = touch(read, h)
    assert.deepEqual(t, { kind: 'undecidable', gap: 'handle_not_attested' })
    assert.equal(credits(t), false)
    assert.equal(vetoes(t), true)
  }
})

test('first sight: own minted id is observer_owns_mint, an echoed self-supplied value is requester_supplied (row 1)', () => {
  const login = arm(
    'x1',
    'member_a',
    jsonReq('POST', '/api/session', { email: 'a@example.test' }),
    {
      membership: { id: 'mem_99x', user_id: 'usr_1q7k' },
    },
  )
  assertAt(sightOf('usr_1q7k', [login], 'member_a'), 'observer_owns_mint', 0)
  const echo = arm('x2', 'member_b', jsonReq('POST', '/api/notes', { ref: 'usr_1q7k' }), {
    id: 'n1',
    ref: 'usr_1q7k',
  })
  assertAt(sightOf('usr_1q7k', [echo], 'member_a'), 'requester_supplied', 0)
  // Twin: a value minted for another principal is a foreign server mint.
  const foreign = sightOf('usr_1q7k', [login], 'member_b')
  assertAt(foreign, 'server_minted', 0)
  assert.equal(foreign.p.kind === 'server_minted' && foreign.p.owner, 'member_a')
})

test('parent segment and write-body foreign key never masquerade as the target; two path slots collide (row 2)', () => {
  const parent = touch(req({ target: `/api/orgs/${VICTIM_NOTE}/notes/7` }))
  assert.equal(parent.kind, 'parent_ancestor')
  assert.equal(credits(parent), false)
  assert.equal(vetoes(parent), true)
  const alias = touch(req({ target: `/api/orgs/${VICTIM_NOTE}/notes/${VICTIM_NOTE}` }))
  assert.deepEqual(alias, { kind: 'undecidable', gap: 'value_collision' })
  const fk = touch(jsonReq('POST', '/api/comments', { id: '901', post_id: VICTIM_NOTE }))
  assert.equal(fk.kind, 'parent_ancestor')
  assert.equal(credits(fk), false)
  // Twins: a body that only echoes the terminal path id, and a non-English query key on a read, still credit.
  assert.equal(
    credits(touch(jsonReq('PATCH', `/api/notes/${VICTIM_NOTE}`, { id: VICTIM_NOTE, t: 'x' }))),
    true,
  )
  assert.equal(credits(touch(req({ target: `/api/klanten?klantNummer=${VICTIM_NOTE}` }))), true)
})

test('embedded, listed or encoded occurrences never credit and never prove absence (row 2)', () => {
  const embedded = touch(req({ target: `/api/notes?ids=nt_1,${VICTIM_NOTE}` }))
  assert.deepEqual(embedded, { kind: 'undecidable', gap: 'embedded_value' })
  assert.equal(vetoes(embedded), true)
  const encoded = touch(
    req({
      target: `/api/notes?cursor=${Buffer.from(`{"after":"${VICTIM_NOTE}"}`).toString('base64')}`,
    }),
  )
  assert.equal(encoded.kind, 'undecidable')
  const batch = touch(
    req({
      target: '/api/notes/read',
      method: 'GET',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ ids: [VICTIM_NOTE, 'nt_2'] }),
    }),
  )
  assert.deepEqual(batch.kind === 'exact_leaf' && batch.exclusivity, 'shares_slot_shape')
  assert.equal(credits(batch), false)
})

test('first sight: >= 2 response slots or >= 2 principals collide, a credential-free sighting is public (row 2)', () => {
  const create = jsonReq('POST', '/api/comments', { body: 'hi' })
  const twoSlots = arm('c1', 'victim', create, { id: '42', post_id: '42' })
  assert.deepEqual(sightOf('42', [twoSlots], 'attacker').p, {
    kind: 'value_collision',
    reason: 'multi_slot',
  })
  const mint = arm('c1', 'victim', create, { id: '42', body: 'hi' })
  const other = arm('c2', 'carol', req({ target: '/api/feed' }), { items: [{ rank: 42 }] })
  assert.deepEqual(sightOf('42', [mint, other], 'attacker').p, {
    kind: 'value_collision',
    reason: 'multi_principal',
  })
  const anon = arm('c3', null, req({ target: '/api/public' }), { featured: '42' })
  assertAt(sightOf('42', [mint, anon], 'attacker'), 'public', 1)
  assertAt(sightOf('42', [mint], 'attacker'), 'server_minted', 0)
  const unordered: Arm = { ...anon, unstamped: true }
  assert.deepEqual(sightOf('42', [mint, unordered], 'attacker').p, {
    kind: 'unplaceable',
    why: 'unordered',
  })
  const cutBody: WireBody = {
    kind: 'raw_wire',
    text: '{"id":"42"}',
    wireBytes: 11,
    declaredBytes: null,
    captureTruncated: true,
  }
  const cut: Arm = { ...mint, response: cutBody }
  assert.deepEqual(sightOf('42', [cut], 'attacker').p, {
    kind: 'unplaceable',
    why: 'unreadable_plane',
  })
  const embedded = arm('c4', 'victim', create, { url: '/comments/42' })
  assert.deepEqual(sightOf('42', [embedded], 'attacker').p, {
    kind: 'unplaceable',
    why: 'unslotted',
  })
})

test('unmodeled envelopes and ambiguous planes are explicit gaps that never credit (row 3)', () => {
  const cases: ReadonlyArray<readonly [AddressRequest, string]> = [
    [
      req({
        method: 'POST',
        target: '/api/notes',
        headers: { 'content-type': 'multipart/form-data; boundary=x' },
        body: `--x\r\n\r\n${VICTIM_NOTE}\r\n--x--`,
      }),
      'unmodeled_envelope',
    ],
    [
      req({
        method: 'POST',
        target: '/api/notes',
        headers: { 'content-type': 'application/xml' },
        body: `<id>${VICTIM_NOTE}</id>`,
      }),
      'unmodeled_envelope',
    ],
    [req({ target: `/api/notes/${VICTIM_NOTE}#frag` }), 'unmodeled_envelope'],
    [req({ target: `/api/notes/../notes/${VICTIM_NOTE}` }), 'unmodeled_envelope'],
    [req({ target: `/api/notes/${VICTIM_NOTE};v=1` }), 'unmodeled_envelope'],
    [req({ target: `/api/notes?id=${VICTIM_NOTE}&ID=nt_other` }), 'duplicate_key'],
    [
      req({ target: `/api/notes/${VICTIM_NOTE}`, headers: { 'X-Org': 'a', ' x-org': 'b' } }),
      'duplicate_key',
    ],
    [
      req({
        method: 'POST',
        target: '/api/notes',
        headers: { 'content-type': 'application/json' },
        body: `{"id":"${VICTIM_NOTE}","id":"nt_x"}`,
      }),
      'duplicate_key',
    ],
    [
      req({
        method: 'POST',
        target: '/api/notes',
        headers: { 'content-type': 'application/json' },
        body: `{"id":"${VICTIM_NOTE}"`,
      }),
      'unreadable_plane',
    ],
    [req({ target: `/api/notes/%E0%A4%A` }), 'unreadable_plane'],
    [
      req({ method: 'POST', target: '/api/notes', body: { kind: 'pre_parsed_lossy' } }),
      'unreadable_plane',
    ],
  ]
  for (const [r, gap] of cases) {
    const t = touch(r)
    assert.deepEqual(t, { kind: 'undecidable', gap }, r.target)
    assert.equal(credits(t), false)
    assert.equal(vetoes(t), true)
  }
  // Twin: the modeled GraphQL GET envelope binds its variable slot.
  const gql = req({
    target: `/graphql?query=${encodeURIComponent('query($id:ID!){note(id:$id){t}}')}&id=${VICTIM_NOTE}`,
  })
  assert.equal(credits(touch(gql)), true)
})

test('create into a collection: only a proven does_not_address lifts the veto; undecidable never credits (row 5)', () => {
  const create = jsonReq('POST', '/api/projects/own_proj/notes', { title: 'mine' })
  const proven = touch(create)
  assert.equal(proven.kind, 'does_not_address')
  assert.equal(!objectScopeAdmits(proven, 'veto'), true)
  assert.equal(credits(proven), false)
  const opaque = touch(
    req({
      method: 'POST',
      target: '/api/projects/own_proj/notes',
      headers: { 'content-type': 'text/plain' },
      body: 'mine',
    }),
  )
  assert.equal(opaque.kind, 'undecidable')
  assert.equal(!objectScopeAdmits(opaque, 'veto'), false)
  // `?org=` collection listings are not object-scoped for a handle they do not carry.
  assert.equal(touch(req({ target: '/api/v1/charges?org=acme' })).kind, 'does_not_address')
  // The created id is the prober's own mint, never a victim object.
  const made = arm('p1', 'prober', create, { id: 'nt_new9', title: 'mine' })
  assertAt(sightOf('nt_new9', [made], 'prober'), 'observer_owns_mint', 0)
})

test('JSON envelopes share one grammar: a write-body variable (GraphQL, persisted or not) is never the target', () => {
  for (const extra of [{}, { extensions: { persistedQuery: { version: 1 } } }]) {
    const t = touch(
      jsonReq('POST', '/graphql', {
        query: 'mutation($id:ID!){deleteNote(id:$id){ok}}',
        variables: { id: VICTIM_NOTE },
        ...extra,
      }),
    )
    assert.equal(t.kind, 'parent_ancestor')
    assert.equal(credits(t), false)
    assert.equal(vetoes(t), true)
  }
  // An inline literal inside the document is a slot embedding, never a sole target.
  const inline = touch(
    req({ target: `/graphql?query=${encodeURIComponent(`{note(id:"${VICTIM_NOTE}"){t}}`)}` }),
  )
  assert.deepEqual(inline, { kind: 'undecidable', gap: 'embedded_value' })
})

test('credential and volatile headers are never address carriers; repeatsHeaderName keeps its fold', () => {
  // R3-05 review: a credential header is never a slot, but a value riding in it (a cookie-held workspace selector) is
  // never proven absent: the veto stands, nothing credits, and first sight reads it as requester-supplied.
  const credHeaders: ReadonlyArray<Readonly<Record<string, string>>> = [
    { authorization: VICTIM_NOTE },
    { cookie: `sid=s1; ws=${VICTIM_NOTE}` },
  ]
  for (const headers of credHeaders) {
    const cred = touch(req({ target: '/api/notes', method: 'POST', headers }))
    assert.deepEqual(cred, { kind: 'undecidable', gap: 'embedded_value' })
    assert.equal(credits(cred), false)
    assert.equal(vetoes(cred), true)
  }
  const cookieSel = req({ target: '/api/me', headers: { cookie: `ws=${VICTIM_NOTE}` } })
  const listing = arm('p1', 'member_b', req({ target: '/api/ws' }), [{ id: VICTIM_NOTE }])
  assertAt(
    sightOf(VICTIM_NOTE, [arm('p0', 'prober', cookieSel, {}), listing], 'prober'),
    'requester_supplied',
    0,
  )
  // Twin: without the cookie-held selector the other principal's leaf is still a server mint.
  assert.equal(sightOf(VICTIM_NOTE, [listing], 'prober').p.kind, 'server_minted')
  assert.equal(
    touch(req({ target: '/api/me', headers: { 'x-request-id': VICTIM_NOTE } })).kind,
    'does_not_address',
  )
  assert.equal(
    credits(touch(req({ target: '/api/notes', headers: { 'x-note': VICTIM_NOTE } }))),
    true,
  )
  assert.equal(repeatsHeaderName({ requestHeaders: { Prefer: 'a', prefer: 'b' } }), true)
  assert.equal(repeatsHeaderName({ requestHeaders: { ' Accept': 'a', accept: 'b' } }), true)
  assert.equal(repeatsHeaderName({ requestHeaders: { accept: 'a', prefer: 'b' } }), false)
  assert.equal(repeatsHeaderName({ requestHeaders: null }), false)
})
