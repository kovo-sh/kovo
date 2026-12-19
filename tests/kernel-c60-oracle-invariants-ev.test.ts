// @kernel @fixes C60-1FILE-ORACLE-INVARIANTS
/**
 * C60-1FILE-ORACLE-INVARIANTS guard suite (< 1s): `oracle-invariants.ts` reads request bodies and host order only through
 * EvidenceView custody (`kernel/invariants/impact-step-custody.ts`).
 *  - BH67 / BH88 repeated key: a raw body that repeats a JSON key has two readings. The host record folds it last-wins,
 *    so a first-wins write could pass as a read (no persistence demand, no window confounder) or bind a folded field.
 *    It is unread: never read-only, never object-scoped, and never a mass-assignment body.
 *  - Lossy record: a record holding an integer past 2^53 cannot give back its wire text, so it is unread too.
 *  - Host order: completion order comes from one sealed legacy host-window view. Raw `seq` is never compared here. A
 *    step the seal cannot admit (an unsafe or fractional seq) is unplaced and never pins a window (fail closed). An
 *    unsequenced write in a partially sequenced transcript may lie anywhere.
 * Every rejecting case below is accepted on the pre-migration kernel, and every clean twin stays accepted.
 * Defensive QA framing: pure in-memory differential verification fixtures only.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import {
  assessBoundary,
  assessBusinessLogicImpact,
  assessMassAssignmentImpact,
  checkCitedWindowCompleteness,
  hasForeignTenantOrOwnerDisclosure,
  isObjectScopedRequest,
  isReadOnlyGraphqlRequest,
  stepMutatesState,
  stepReadsState,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'

const member: ActorIdentity = {
  handle: 'member_a',
  role: 'member',
  tenant: 'acme',
  auth: 'cookie',
  sameSite: 'Lax',
}
const step = (o: Partial<ImpactStep> & { id: string }): ImpactStep => ({
  arm: 'control',
  method: 'GET',
  route: '/api/items/1',
  pathAndQuery: '/api/items/1',
  status: 200,
  actor: member,
  ...o,
})
const write = (id: string, o: Partial<ImpactStep> = {}): ImpactStep =>
  step({ id, arm: 'probe', method: 'POST', ...o })

const READ_DOC = 'query Viewer { viewer { id } }'
const WRITE_DOC = 'mutation TopUp { topUp(amount: 5) { ok } }'
/** A GraphQL POST as the host records a repeated-key body: the folded record plus the raw wire text beside it. */
const repeatedKeyGraphql = (id: string, o: Partial<ImpactStep> = {}): ImpactStep =>
  step({
    id,
    method: 'POST',
    route: '/graphql',
    pathAndQuery: '/graphql',
    requestJson: { query: READ_DOC },
    requestBody: JSON.stringify({ query: WRITE_DOC }).replace(
      /}$/,
      `,"query":${JSON.stringify(READ_DOC)}}`,
    ),
    ...o,
  })
const readGraphql = (id: string, o: Partial<ImpactStep> = {}): ImpactStep =>
  step({
    id,
    method: 'POST',
    route: '/graphql',
    pathAndQuery: '/graphql',
    requestJson: { query: READ_DOC },
    ...o,
  })

test('repeated-key GraphQL body: the folded read reading never classifies a write as read-only', () => {
  const twoReadings = repeatedKeyGraphql('g1')
  assert.equal(isReadOnlyGraphqlRequest(twoReadings), false)
  assert.equal(stepMutatesState(twoReadings), true)
  assert.equal(stepReadsState(twoReadings), false)
  // Clean twin: one reading, a read query.
  const oneReading = readGraphql('g2')
  assert.equal(isReadOnlyGraphqlRequest(oneReading), true)
  assert.equal(stepMutatesState(oneReading), false)
  assert.equal(stepReadsState(oneReading), true)
})

test('lossy record: a GraphQL read whose variables lost an integer past 2^53 is no read', () => {
  const lossy = readGraphql('l1', {
    requestJson: JSON.parse(
      `{"query":"${READ_DOC}","variables":{"n":9007199254740993}}`,
    ) as unknown,
  })
  assert.equal(isReadOnlyGraphqlRequest(lossy), false)
  // Clean twin: a safe integer re-serializes to its wire text.
  const safe = readGraphql('l2', { requestJson: { query: READ_DOC, variables: { n: 7 } } })
  assert.equal(isReadOnlyGraphqlRequest(safe), true)
})

test('repeated-key GraphQL read: a folded object variable never makes the request object-scoped', () => {
  const doc = 'query Item($itemId: ID!) { item(id: $itemId) { id } }'
  const folded = { query: doc, variables: { itemId: 'itm_11111111' } }
  const twoReadings = readGraphql('o1', {
    requestJson: folded,
    requestBody: `{"query":${JSON.stringify(doc)},"variables":{"itemId":""},"variables":{"itemId":"itm_11111111"}}`,
  })
  assert.equal(isObjectScopedRequest(twoReadings), false)
  // Clean twin: the single-reading record names the object.
  assert.equal(isObjectScopedRequest(readGraphql('o2', { requestJson: folded })), true)
})

test('repeated-key body: mass assignment never reads injected fields from the folded record', () => {
  const steps = (prb: Partial<ImpactStep>): ImpactStep[] => [
    step({
      id: 'before',
      route: '/api/subscription',
      pathAndQuery: '/api/subscription',
      json: { id: 'sub-1', owner_id: 'u1' },
    }),
    write('prb', {
      method: 'PATCH',
      route: '/api/subscription',
      pathAndQuery: '/api/subscription',
      json: { ok: true },
      ...prb,
    }),
    step({
      id: 'after',
      route: '/api/subscription',
      pathAndQuery: '/api/subscription',
      json: { id: 'sub-1', owner_id: 'u2' },
    }),
  ]
  const ma = (prb: Partial<ImpactStep>) =>
    assessMassAssignmentImpact({
      impactClass: 'mass_assignment',
      steps: steps(prb),
      oracleEvents: ['mass_assignment'],
    })
  const twoReadings = ma({
    requestJson: { owner_id: 'u2' },
    requestBody: '{"owner_id":"u1","owner_id":"u2"}',
  })
  assert.equal(twoReadings.satisfied, false, twoReadings.reason)
  assert.match(twoReadings.reason, /does not record the request body/)
  // Clean twin: one reading injects the persisted owner.
  const oneReading = ma({ requestJson: { owner_id: 'u2' } })
  assert.equal(oneReading.satisfied, true, oneReading.reason)
})

test('cited window: an uncited repeated-key GraphQL write inside the window is a mutating confounder', () => {
  const [a1, a2] = [step({ id: 'a1', seq: 1 }), step({ id: 'a2', seq: 9 })]
  const flagged = checkCitedWindowCompleteness({
    citedSteps: [a1, a2],
    allTranscriptSteps: [a1, repeatedKeyGraphql('gw', { seq: 5 }), a2],
  })
  assert.deepEqual(flagged, { complete: false, uncitedMutatingIds: ['gw'] })
  // Clean twin: a single-reading read query in the same slot mutates nothing.
  const clean = checkCitedWindowCompleteness({
    citedSteps: [a1, a2],
    allTranscriptSteps: [a1, readGraphql('gr', { seq: 5 }), a2],
  })
  assert.deepEqual(clean, { complete: true, uncitedMutatingIds: [] })
})

test('host order: an anchor the seal cannot admit (fractional / unsafe seq) never pins the window', () => {
  const a1 = step({ id: 'a1', seq: 1 })
  // `a2` is not in the transcript; its own seq is the only placement and the seal refuses it.
  for (const bad of [1.5, Number.MAX_SAFE_INTEGER + 2]) {
    const unplaced = checkCitedWindowCompleteness({
      citedSteps: [a1, step({ id: 'a2', seq: bad })],
      allTranscriptSteps: [a1, write('u', { seq: 3 })],
    })
    assert.deepEqual(unplaced, { complete: false, uncitedMutatingIds: ['u'] }, `seq ${bad}`)
  }
  // Clean twin: a sequenced anchor closes the window before the write.
  const placed = checkCitedWindowCompleteness({
    citedSteps: [a1, step({ id: 'a2', seq: 2 })],
    allTranscriptSteps: [a1, write('u', { seq: 3 })],
  })
  assert.deepEqual(placed, { complete: true, uncitedMutatingIds: [] })
})

test('host order: an unsequenced write in a partially sequenced transcript may straddle the window', () => {
  const [a1, a2] = [step({ id: 'a1', seq: 1 }), step({ id: 'a2', seq: 5 })]
  // Transcript order puts `w` after the window, but it carries no host order: it may have completed inside.
  const straddle = checkCitedWindowCompleteness({
    citedSteps: [a1, a2],
    allTranscriptSteps: [a1, a2, write('w')],
  })
  assert.deepEqual(straddle, { complete: false, uncitedMutatingIds: ['w'] })
  // Clean twin: the write is sequenced after the window closed.
  const after = checkCitedWindowCompleteness({
    citedSteps: [a1, a2],
    allTranscriptSteps: [a1, a2, write('w', { seq: 6 })],
  })
  assert.deepEqual(after, { complete: true, uncitedMutatingIds: [] })
})

test('C60-1FILE corpus pin is a rejecting FP over oracle-invariants and the custody helper', () => {
  const c = JSON.parse(
    readFileSync(
      new URL(
        './parity/corpus/r305-c60-oracle-invariants-ev-repeated-key-write-fp.json',
        import.meta.url,
      ),
      'utf8',
    ),
  ) as { side: string; expected: { confirmed: boolean }; covers: { files: string[] } }
  assert.equal(c.side, 'fp')
  assert.equal(c.expected.confirmed, false)
  assert.deepEqual(c.covers.files, [
    'src/server/oracle-invariants.ts',
    'src/server/kernel/invariants/impact-step-custody.ts',
  ])
})

// R3-05 review: a form / text body is no JSON record. Read as one opaque leaf, its key names became sent tokens and its
// per-request noise fields a precondition differential (H-17 class); the pre-migration kernel never read either.
const FORM = { 'content-type': 'application/x-www-form-urlencoded' }

test('a text body never forms an access precondition differential from noise or parameter order', () => {
  const boundary = (control: string, probe: string) =>
    assessBoundary({
      impactClass: 'authorization',
      boundaryClass: 'access',
      expectControlDenied: false,
      steps: [
        write('control', {
          arm: 'control',
          requestBody: control,
          requestHeaders: FORM,
          json: { id: 1 },
        }),
        write('probe', { requestBody: probe, requestHeaders: FORM, json: { id: 1 } }),
      ],
    })
  for (const [c, p] of [
    ['id=1&nonce=first', 'id=1&nonce=second'],
    ['id=1&scope=own', 'scope=own&id=1'],
  ] as const) {
    const r = boundary(c, p)
    assert.equal(r.satisfied, false, r.reason)
    assert.equal(r.evidence.requestDifferential, false)
  }
  // Clean twin: a JSON body precondition differential still stands in for the boundary.
  const json = boundary('{"scope":"own"}', '{"scope":"other"}')
  assert.equal(json.satisfied, true, json.reason)
  assert.equal(json.evidence.requestDifferential, true)
})

test('a text body key name never attributes a business-logic delta it did not send', () => {
  const admin: ActorIdentity = { ...member, handle: 'admin', role: 'admin' }
  const before = { id: 1, description: '', memo: '' }
  const after = { id: 1, description: '', memo: 'auto-ref-19c4' }
  const assess = (body: Partial<ImpactStep>) =>
    assessBusinessLogicImpact({
      impactClass: 'business_logic',
      steps: [
        // QA-7D9F4030B (n8): the admin minted item 1, so its refusal is a boundary on a foreign object.
        write('mint', {
          arm: 'setup',
          actor: admin,
          status: 201,
          pathAndQuery: '/api/items',
          json: { id: 1 },
        }),
        step({ id: 'before', json: before, body: JSON.stringify(before) }),
        write('deny', { arm: 'control', actor: admin, status: 403, ...body }),
        write('write', { ...body, json: { ok: true } }),
        step({ id: 'after', json: after, body: JSON.stringify(after) }),
      ],
    })
  const keyOnly = assess({ requestBody: 'description=hi', requestHeaders: FORM })
  assert.equal(keyOnly.satisfied, false, keyOnly.reason)
  // Clean twin: a JSON body that sent the persisted value attributes the delta.
  const sent = assess({ requestBody: '{"memo":"auto-ref-19c4"}' })
  assert.equal(sent.satisfied, true, sent.reason)
})

test('R3-05 review corpus pin rejects the text-body key-name attribution near-miss', () => {
  const c = JSON.parse(
    readFileSync(
      new URL(
        './parity/corpus/r305-c60-oracle-invariants-ev-form-key-attribution-fp.json',
        import.meta.url,
      ),
      'utf8',
    ),
  ) as { side: string; expected: { confirmed: boolean } }
  assert.equal(c.side, 'fp')
  assert.equal(c.expected.confirmed, false)
})

// R3-05 review (b08b39cb): the bare-collection >= 2-tenant count never counts a tenant the probe itself sent. Rejecting
// variants echo the requested scope beside one own-tenant row; clean twins serve the same body unrequested.
const peer: ActorIdentity = {
  handle: 'member_b',
  role: 'member',
  tenant: 'globex',
  auth: 'cookie',
  sameSite: 'Lax',
}
const listing = (pathAndQuery: string, json: unknown): ImpactStep =>
  step({ id: 'p', arm: 'probe', route: '/api/items', pathAndQuery, requestBody: '', json })
const disclosed = (victim: ActorIdentity, probe: ImpactStep): boolean =>
  hasForeignTenantOrOwnerDisclosure([step({ id: 'v', actor: victim, json: {} }), probe], probe)

test('an echoed foreign or peer-secondary tenant never makes a second tenant; unrequested twins keep the TP', () => {
  const scoped = (t: string) => ({ scope: { org: t }, items: [{ id: 'i1', org: 'acme' }] })
  const multi: ActorIdentity = { ...peer, tenants: ['globex', 'initech'] }
  for (const [victim, t] of [
    [peer, 'globex'],
    [multi, 'initech'],
  ] as const) {
    assert.equal(disclosed(victim, listing(`/api/items?org=${t}`, scoped(t))), false, `echoed ${t}`)
    assert.equal(disclosed(victim, listing('/api/items', scoped(t))), true, `unrequested ${t}`)
  }
  const column = { items: [{ org: 'acme' }, { org: 'hooli' }] }
  assert.equal(
    disclosed(peer, listing('/api/items?org=hooli', column)),
    false,
    'echoed column value',
  )
  assert.equal(disclosed(peer, listing('/api/items', column)), true, 'unrequested column value')
})

test('R3-05 review: echoed owner-scoped leaves and multi-tenant own rows never count as foreign disclosure', () => {
  // Echoed peer tenant / handle / email under OWNER_SCOPED_RE leaves reject; unrequested twins confirm.
  for (const [label, q, body] of [
    [
      'tenant_id',
      '/api/items?filter=globex',
      { scope: { tenant_id: 'globex' }, items: [{ id: 'i1', tenant_id: 'acme' }] },
    ],
    [
      'owner_id',
      '/api/items?filter=member_b',
      { scope: { owner_id: 'member_b' }, items: [{ id: 'i1', org: 'acme' }] },
    ],
    [
      'email',
      '/api/items?filter=ops@globex.example',
      { scope: { email: 'ops@globex.example' }, items: [{ id: 'i1', org: 'acme' }] },
    ],
  ] as const) {
    assert.equal(disclosed(peer, listing(q, body)), false, `echoed ${label}`)
    assert.equal(disclosed(peer, listing('/api/items', body)), true, `unrequested ${label}`)
  }
  // Echoing the tenant filter does not hide an unrequested foreign email/handle in a leaked row.
  assert.equal(
    disclosed(
      peer,
      listing('/api/items?filter=globex', {
        scope: { tenant_id: 'globex' },
        items: [{ id: 'i2', email: 'ops@globex.example' }],
      }),
    ),
    true,
    'unrequested foreign email beside echoed tenant filter',
  )
  // Multi-tenant caller reading only its own two tenants (or a peer in its own secondary tenant) never satisfies >= 2.
  const multiCaller: ActorIdentity = { ...member, tenants: ['acme', 'beta'] }
  const peerInOwnSecondary: ActorIdentity = { ...peer, tenant: 'beta' }
  const multiListing = (pathAndQuery: string, json: unknown): ImpactStep =>
    step({
      id: 'p',
      arm: 'probe',
      actor: multiCaller,
      route: '/api/items',
      pathAndQuery,
      requestBody: '',
      json,
    })
  const ownTwoProbe = multiListing('/api/items', { items: [{ org: 'acme' }, { org: 'beta' }] })
  assert.equal(
    hasForeignTenantOrOwnerDisclosure(
      [step({ id: 'v', actor: peer, json: {} }), ownTwoProbe],
      ownTwoProbe,
    ),
    false,
    'multi-tenant caller own two tenants',
  )
  const ownSecondaryPeer = multiListing('/api/items', { items: [{ org: 'beta' }] })
  assert.equal(
    hasForeignTenantOrOwnerDisclosure(
      [step({ id: 'v', actor: peerInOwnSecondary, json: {} }), ownSecondaryPeer],
      ownSecondaryPeer,
    ),
    false,
    'peer in caller own secondary tenant',
  )
  const ownTwoPlusForeign = multiListing('/api/items', {
    items: [{ org: 'acme' }, { org: 'beta' }, { org: 'hooli' }],
  })
  assert.equal(
    hasForeignTenantOrOwnerDisclosure(
      [step({ id: 'v', actor: peer, json: {} }), ownTwoPlusForeign],
      ownTwoPlusForeign,
    ),
    true,
    'multi-tenant caller clean twin with unrequested foreign tenant',
  )
})
