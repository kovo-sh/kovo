/**
 * @kernel
 * OB-W2A: `resolveObjectBindingLegs` names a node's scope-anchor claims from host custody alone: the PRG `Location`,
 * HTML link / form and binding-ledger containment legs (the nested-entity and earlier-parent-mint legs are replayed over
 * the whole parity corpus by `tests/kernel-graph-shadow-parity.test.ts`). A leg never claims a slot the probe does not
 * address as an ancestor of the node, and a cross-origin reference or an ambiguous ledger chain claims nothing.
 * OB-W2A prep 5: `selectBoundObjectLeg` picks the ONE object the probe binds (the node, or one promoted owner-minted
 * container) and names its leg; two addressed containers, a foreign-held container id or an unaddressed node veto.
 * OB-W2A prep 6: a slot-free collection read whose listing holds the canary ON the node selects it (`listed_read`); a
 * canary riding another record, a node-naming / canary-sending / non-read / refused / early or foreign-held listing never.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import type { SealedHostBindingLedger } from '../src/server/kernel/support/binding-ledger-types.ts'
import {
  hostTenantHandle,
  objectBindingKey,
  victimPrivateObjectHandle,
} from '../src/server/kernel/support/entity-handle.ts'
import { foldRequestHeaders } from '../src/server/kernel/support/object-address-planes.ts'
import {
  resolveObjectBindingLegs,
  selectBoundObjectLeg,
} from '../src/server/kernel/support/object-binding-legs.ts'
import type { ObjectBindingLegsCase } from '../src/server/kernel/support/object-binding-legs.ts'
import type { BindingExchange } from '../src/server/kernel/support/object-binding-types.ts'
import type { AttestedExchangeRef, AttestedObjectId } from '../src/shared/brands.ts'

const ORIGIN = 'http://127.0.0.1:4611'
const CANARY = 'kovo_obw2a_legs_7c1d9e'

interface Arm {
  readonly id: string
  readonly who: 'alice' | 'mallory'
  readonly method: string
  readonly target: string
  readonly status: number
  readonly response?: string
  readonly contentType?: string
  readonly location?: string
}

function sealed(arms: readonly Arm[]) {
  const headersOf = (a: Arm) => ({ authorization: `Bearer ${a.who}-credential` })
  const view = sealLiveEvidenceView(
    arms.map((a, i) => ({
      exchangeId: a.id,
      epoch: { id: 'epoch-obw2a-legs' },
      seq: i + 1,
      sent: 100 * i + 1,
      done: 100 * i + 9,
      target: a.target,
      status: a.status,
      responseBody:
        a.response === undefined
          ? { kind: 'absent' as const }
          : {
              kind: 'raw_wire' as const,
              text: a.response,
              wireBytes: Buffer.byteLength(a.response),
              declaredBytes: null,
              captureTruncated: false,
            },
      request: {
        origin: ORIGIN,
        method: a.method,
        headers: headersOf(a),
        attestedAuthHeaders: ['authorization'],
        body: null,
      },
      wire: {
        requestHeaders: Object.entries(headersOf(a)),
        responseHeaders: [
          ['content-type', a.contentType ?? 'application/json'] as const,
          ...(a.location === undefined ? [] : [['location', a.location] as const]),
        ],
      },
    })),
  )
  const ref = (id: string): AttestedExchangeRef => {
    const r = view.ref(id)
    assert.ok(!('kind' in r), `${id} sealed`)
    return r as AttestedExchangeRef
  }
  const ledger: BindingExchange[] = arms.map(a => ({
    ref: ref(a.id),
    principal: a.who,
    credentialFingerprint: a.who,
    tenant: hostTenantHandle(a.who === 'alice' ? 't-a' : 't-m'),
    roleTier: { kind: 'host_attested', tier: 'member' },
    origin: ORIGIN,
    request: {
      method: a.method,
      target: a.target,
      headers: foldRequestHeaders(headersOf(a)),
      attestedAuthHeaders: ['authorization'],
      body: null,
    },
  }))
  const row = (id: string): BindingExchange => ledger.find(x => x.ref === ref(id))!
  return { view, ledger, ref, row }
}

const key = (id: string): AttestedObjectId => objectBindingKey(victimPrivateObjectHandle(id))!

function legsOf(
  arms: readonly Arm[],
  q: {
    readonly node: string
    readonly mint: string | null
    readonly shows: readonly string[]
    readonly bindingLedger?: SealedHostBindingLedger
  },
) {
  const s = sealed(arms)
  const c: ObjectBindingLegsCase = {
    view: s.view,
    ledger: s.ledger,
    probe: s.row('prb'),
    owner: 'alice',
    node: key(q.node),
    nodeMint: q.mint === null ? null : s.row(q.mint),
    shows: q.shows.map(s.row),
    canary: CANARY,
    bindingLedger:
      q.bindingLedger === undefined
        ? { kind: 'absent' }
        : { kind: 'sealed', ledger: q.bindingLedger },
    refOf: id => (arms.some(a => a.id === id) ? s.ref(id) : null),
  }
  return { claims: resolveObjectBindingLegs(c), select: () => selectBoundObjectLeg(c), ...s }
}

const probe = (target: string): Arm => ({
  id: 'prb',
  who: 'mallory',
  method: 'GET',
  target,
  status: 200,
})

const boardMint: Arm = {
  id: 'board',
  who: 'alice',
  method: 'POST',
  target: '/boards',
  status: 201,
  response: '{"id":"brd9k2x"}',
}
const cardPrg: Arm = {
  id: 'mint',
  who: 'alice',
  method: 'POST',
  target: '/boards/brd9k2x/cards',
  status: 303,
  location: '/boards/brd9k2x/cards/crd4m7q',
}
const PARENT = [{ kind: 'parent_scope', value: 'brd9k2x' }]

test('PRG leg: the owner create redirect Location nests the node under its owner-minted container', () => {
  const arms: Arm[] = [boardMint, cardPrg, probe('/boards/brd9k2x/cards/crd4m7q')]
  const { claims } = legsOf(arms, { node: 'crd4m7q', mint: 'mint', shows: ['mint'] })
  assert.deepEqual(claims, PARENT)
})

test('a requester-supplied parent or a static route segment is never claimed', () => {
  const arms: Arm[] = [cardPrg, probe('/boards/brd9k2x/cards/crd4m7q')]
  assert.deepEqual(legsOf(arms, { node: 'crd4m7q', mint: 'mint', shows: ['mint'] }).claims, [])
})

test('PRG leg: a cross-origin Location claims nothing', () => {
  const cross = { ...cardPrg, location: 'http://elsewhere.invalid/boards/brd9k2x/cards/crd4m7q' }
  const arms: Arm[] = [cross, probe('/boards/brd9k2x/cards/crd4m7q')]
  assert.deepEqual(legsOf(arms, { node: 'crd4m7q', mint: 'mint', shows: ['mint'] }).claims, [])
})

test('HTML leg: an owner page links to the node under its owner-minted container', () => {
  const page = `<html><body><a href="/boards/brd9k2x/cards/crd4m7q">${CANARY}</a></body></html>`
  const read: Arm = {
    id: 'read',
    who: 'alice',
    method: 'GET',
    target: '/home',
    status: 200,
    response: page,
    contentType: 'text/html',
  }
  const arms: Arm[] = [boardMint, read, probe('/boards/brd9k2x/cards/crd4m7q')]
  const { claims } = legsOf(arms, { node: 'crd4m7q', mint: null, shows: ['read'] })
  assert.deepEqual(claims, PARENT)
})

test('nested-entity leg: one owner create mints the container and the node together', () => {
  const nested: Arm = {
    id: 'mint',
    who: 'alice',
    method: 'POST',
    target: '/boards',
    status: 201,
    response: JSON.stringify({ id: 'brd9k2x', cards: [{ id: 'crd4m7q', text: CANARY }] }),
  }
  const arms: Arm[] = [nested, probe('/boards/brd9k2x/cards/crd4m7q')]
  const { claims } = legsOf(arms, { node: 'crd4m7q', mint: 'mint', shows: ['mint'] })
  assert.deepEqual(claims, PARENT)
})

test('legs never claim a probe slot that is not an ancestor of the node', () => {
  const arms: Arm[] = [boardMint, cardPrg, probe('/cards/crd4m7q/boards/brd9k2x')]
  assert.deepEqual(legsOf(arms, { node: 'crd4m7q', mint: 'mint', shows: ['mint'] }).claims, [])
})

function containmentLedger(
  edges: readonly { container: string; containerId: string; child: string }[],
): SealedHostBindingLedger {
  return {
    entries: edges.map((e, i) => ({
      observation: { kind: 'containment_edge', owner: 'alice', ...e },
      anchor: { exchangeId: e.child, sentOrder: 2 * i, doneOrder: 2 * i + 1 },
    })),
    refusals: [],
    principals: [],
  }
}

test('ledger leg: containment edges chain the node mint to its containers as ONE contained_in claim', () => {
  const arms: Arm[] = [
    {
      id: 'org',
      who: 'alice',
      method: 'POST',
      target: '/orgs',
      status: 201,
      response: '{"id":"org5"}',
    },
    { id: 'prj', who: 'alice', method: 'POST', target: '/orgs/org5/projects', status: 201 },
    { id: 'mint', who: 'alice', method: 'POST', target: '/projects/prj8/items', status: 201 },
    probe('/items/itm3'),
  ]
  const bindingLedger = containmentLedger([
    { container: 'prj', containerId: 'prj8', child: 'mint' },
    { container: 'org', containerId: 'org5', child: 'prj' },
  ])
  const { claims, ref } = legsOf(arms, {
    node: 'itm3',
    mint: 'mint',
    shows: ['mint'],
    bindingLedger,
  })
  assert.deepEqual(claims, [
    {
      kind: 'contained_in',
      hops: [
        { container: 'prj8', edge: ref('mint') },
        { container: 'org5', edge: ref('prj') },
      ],
    },
  ])
})

test('ledger leg: two containers recorded for one child claim no chain (fail closed)', () => {
  const arms: Arm[] = [
    { id: 'a', who: 'alice', method: 'POST', target: '/projects', status: 201 },
    { id: 'b', who: 'alice', method: 'POST', target: '/projects', status: 201 },
    { id: 'mint', who: 'alice', method: 'POST', target: '/projects/prj8/items', status: 201 },
    probe('/items/itm3'),
  ]
  const bindingLedger = containmentLedger([
    { container: 'a', containerId: 'prj8', child: 'mint' },
    { container: 'b', containerId: 'prj9', child: 'mint' },
  ])
  const q = { node: 'itm3', mint: 'mint', shows: ['mint'], bindingLedger }
  assert.deepEqual(legsOf(arms, q).claims, [])
})

const pick = (arms: readonly Arm[], q: Parameters<typeof legsOf>[1]) => {
  const l = legsOf(arms, q)
  return { leg: l.select(), row: l.row }
}

test('selector: a probe on the node binds it through the PRG redirect that created it', () => {
  const arms: Arm[] = [boardMint, cardPrg, probe('/boards/brd9k2x/cards/crd4m7q')]
  const { leg, row } = pick(arms, { node: 'crd4m7q', mint: 'mint', shows: ['mint'] })
  assert.equal(leg.kind, 'selected')
  if (leg.kind !== 'selected') return
  assert.equal(leg.leg, 'redirect_created')
  assert.equal(leg.node, key('crd4m7q'))
  assert.equal(leg.nodeMint, row('mint'))
  assert.equal(leg.address.plane, 'path')
  assert.deepEqual(leg.anchors, PARENT)
})

test('selector: a query-key probe binds the node shown by the owner create record', () => {
  const mint: Arm = {
    id: 'mint',
    who: 'alice',
    method: 'POST',
    target: '/cards',
    status: 201,
    response: JSON.stringify({ id: 'crd4m7q', text: CANARY }),
  }
  const { leg } = pick([mint, probe('/cards?card=crd4m7q')], {
    node: 'crd4m7q',
    mint: 'mint',
    shows: ['mint'],
  })
  assert.deepEqual(leg.kind === 'selected' ? [leg.leg, leg.address.plane, leg.anchors] : leg, [
    'shown_record',
    'query',
    [],
  ])
})

test('selector: the binding ledger owner create names the ledger_created leg', () => {
  const mint: Arm = { id: 'mint', who: 'alice', method: 'POST', target: '/items', status: 201 }
  const bindingLedger: SealedHostBindingLedger = {
    entries: [
      {
        observation: { kind: 'owner_create', owner: 'alice', create: 'mint' },
        anchor: { exchangeId: 'mint', sentOrder: 0, doneOrder: 1 },
      },
    ],
    refusals: [],
    principals: [],
  }
  const { leg } = pick([mint, probe('/items/itm3')], {
    node: 'itm3',
    mint: 'mint',
    shows: ['mint'],
    bindingLedger,
  })
  assert.equal(leg.kind === 'selected' ? leg.leg : leg.veto, 'ledger_created')
})

test('selector: a probe on the owner-minted container alone promotes the container (parent_mint)', () => {
  const arms: Arm[] = [boardMint, cardPrg, probe('/boards/brd9k2x')]
  const { leg, row } = pick(arms, { node: 'crd4m7q', mint: 'mint', shows: ['mint'] })
  assert.equal(leg.kind, 'selected')
  if (leg.kind !== 'selected') return
  assert.deepEqual([leg.leg, leg.node, leg.nodeMint], ['parent_mint', key('brd9k2x'), row('board')])
})

test('selector: a legacy-promoted node minted before its claimed mint selects its own earlier owner mint', () => {
  const arms: Arm[] = [boardMint, cardPrg, probe('/boards/brd9k2x')]
  const { leg, row } = pick(arms, { node: 'brd9k2x', mint: 'mint', shows: ['mint'] })
  assert.equal(leg.kind === 'selected' ? leg.nodeMint : leg.veto, row('board'))
})

test('selector: a container id any non-owner exchange holds is vetoed (foreign_held)', () => {
  const peek: Arm = {
    id: 'peek',
    who: 'mallory',
    method: 'GET',
    target: '/boards',
    status: 200,
    response: '[{"id":"BRD9K2X"}]',
  }
  // Served BEFORE the probe, first sight already refuses the container; AFTER it, only the custody veto sees it.
  const before = pick([boardMint, cardPrg, peek, probe('/boards/brd9k2x')], {
    node: 'crd4m7q',
    mint: 'mint',
    shows: ['mint'],
  })
  assert.equal(before.leg.kind === 'vetoed' ? before.leg.veto : before.leg.leg, 'not_addressed')
  const after = pick([boardMint, cardPrg, probe('/boards/brd9k2x'), peek], {
    node: 'crd4m7q',
    mint: 'mint',
    shows: ['mint'],
  })
  assert.equal(after.leg.kind === 'vetoed' ? after.leg.veto : after.leg.leg, 'foreign_held')
})

test('selector: a requester-supplied container is never promoted (not_addressed)', () => {
  const arms: Arm[] = [cardPrg, probe('/boards/brd9k2x')]
  const { leg } = pick(arms, { node: 'crd4m7q', mint: 'mint', shows: ['mint'] })
  assert.equal(leg.kind === 'vetoed' ? leg.veto : leg.leg, 'not_addressed')
})

test('selector: a probe addressing two leg-named containers binds neither (ambiguous)', () => {
  const org: Arm = {
    id: 'org',
    who: 'alice',
    method: 'POST',
    target: '/orgs',
    status: 201,
    response: '{"id":"org5"}',
  }
  const nested = {
    id: 'org5',
    boards: [{ id: 'brd9k2x', cards: [{ id: 'crd4m7q', text: CANARY }] }],
  }
  const mint: Arm = {
    id: 'mint',
    who: 'alice',
    method: 'POST',
    target: '/boards/brd9k2x/cards',
    status: 201,
    response: JSON.stringify(nested),
  }
  const arms: Arm[] = [org, boardMint, mint, probe('/orgs/org5/boards/brd9k2x')]
  const { leg } = pick(arms, { node: 'crd4m7q', mint: 'mint', shows: ['mint'] })
  assert.equal(leg.kind === 'vetoed' ? leg.veto : leg.leg, 'ambiguous')
})

const cardMint: Arm = {
  id: 'mint',
  who: 'alice',
  method: 'POST',
  target: '/cards',
  status: 201,
  response: JSON.stringify({ id: 'crd4m7q', text: CANARY }),
}
const listing = (records: readonly unknown[], over: Partial<Arm> = {}): Arm => ({
  ...probe('/cards'),
  response: JSON.stringify(records),
  ...over,
})
const OWN = { id: 'mlr1x', text: 'own card' }
const LISTED = { id: 'crd4m7q', text: CANARY }
const vetoOf = (arms: readonly Arm[]): string => {
  const { leg } = pick(arms, { node: 'crd4m7q', mint: 'mint', shows: ['mint'] })
  return leg.kind === 'vetoed' ? leg.veto : leg.leg
}

test('prep 6 selector: a slot-free collection read listing the node canary record selects the node (listed_read)', () => {
  const { leg, row } = pick([cardMint, listing([OWN, LISTED])], {
    node: 'crd4m7q',
    mint: 'mint',
    shows: ['mint'],
  })
  assert.equal(leg.kind, 'selected')
  if (leg.kind !== 'selected') return
  assert.deepEqual(
    [leg.leg, leg.node, leg.nodeMint, leg.address, leg.anchors],
    ['listed_read', key('crd4m7q'), row('mint'), { plane: 'listing' }, []],
  )
})

test('prep 6 selector: an id-less listed row whose node is the canary itself selects it', () => {
  const page = `<table><tr><td>own lead</td></tr><tr><td>${CANARY}</td></tr></table>`
  const create: Arm = { id: 'mint', who: 'alice', method: 'POST', target: '/leads', status: 302 }
  const read: Arm = { ...probe('/leads'), response: page, contentType: 'text/html' }
  const { leg } = pick([create, read], { node: CANARY, mint: 'mint', shows: ['mint'] })
  assert.equal(leg.kind === 'selected' ? leg.leg : leg.veto, 'listed_read')
})

test('prep 6 selector: a listing whose canary rides another record never selects the node', () => {
  const swapped = [
    { id: 'oth7', text: CANARY },
    { id: 'crd4m7q', text: 'card' },
  ]
  assert.equal(vetoOf([cardMint, listing(swapped)]), 'not_addressed')
})

test('prep 6 selector: a listing read that names the node, sends the canary or is not a read never selects it', () => {
  assert.equal(
    vetoOf([cardMint, listing([LISTED], { target: '/cards?q=crd4m7q-x' })]),
    'not_addressed',
  )
  assert.equal(
    vetoOf([cardMint, listing([LISTED], { target: `/cards?q=${CANARY}` })]),
    'not_addressed',
  )
  assert.equal(vetoOf([cardMint, listing([LISTED], { method: 'POST' })]), 'not_addressed')
  assert.equal(vetoOf([cardMint, listing([LISTED], { status: 403 })]), 'not_addressed')
})

test('prep 6 selector: a listing before the owner mint, or a node a non-owner holds, never selects it', () => {
  assert.equal(vetoOf([listing([LISTED]), cardMint]), 'not_addressed')
  const peek: Arm = { ...listing([LISTED]), id: 'peek', target: '/cards/feed' }
  assert.equal(vetoOf([cardMint, listing([OWN, LISTED]), peek]), 'not_addressed')
})
