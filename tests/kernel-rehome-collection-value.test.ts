/**
 * @kernel
 * CC-W1C: the rehome / seizure / collection-removal value layer (`rehome-collection-value.ts`) judged on sealed arms.
 * Pins the rejecting clean-twin FP corpus cases (`r305-rehome-*-fp`): a shared-board member detach and a public
 * collection detach (2T-1: the prober's own listing read is served), a paginated listing slide (no exact removal),
 * an owner session revocation (`ownerCredentialHonoured` fails), and an owner-read unread-view drop the probe never
 * expressed (effect-to-probe binding), and a `rehome_attach` onto a per-tenant small integer the owner's own board also
 * holds (`exclusiveHandleMiss`). Each case's clean twin confirms, so the named gate is the one that rejects. Unit cases
 * cover `rehome_attach` (probe binding, the `C_unissued` control), a `401` owner read, and the moved existence judge.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import { evaluateSmallDomainTransition } from '../src/server/kernel/causal/transition-value.ts'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import type { SmallDomainTransitionEffect } from '../src/server/kernel/causal/evaluator-helpers.ts'
import { mapTargetArms, targetLinkArms } from '../src/server/kernel/causal/linked-existence.ts'
import {
  judgeRehomeMove,
  type RehomeResult,
} from '../src/server/kernel/causal/rehome-collection-value.ts'
import type { RehomeMove } from '../src/server/kernel/causal/rehome-move.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { projectFactEvidence, type CustodyArm } from '../src/server/kernel/support/typed-outcome.ts'

const ORIGIN = 'https://app.example.test'
const JSON_HDR = { 'content-type': 'application/json' }
const ID: CodecPath = [{ kind: 'key', key: 'id' }]

interface CorpusExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly responseHeaders: Record<string, string>
  readonly body: string
  readonly requestJson?: unknown
}
interface Persona {
  readonly handle: string
  readonly headerName: string
  readonly headerValue: string
}
interface EffectArms {
  readonly create: string
  readonly ownerBefore: string
  readonly reRead: string
  readonly write: string
  readonly ownerAfter: string
}
interface RehomePin {
  readonly entityPath: CodecPath
  readonly arms: EffectArms
  readonly move: RehomeMove<string>
  readonly expectedReason: string
  readonly cleanTwin: {
    readonly drop: readonly string[]
    readonly patch: Record<string, Partial<CorpusExchange>>
  }
}
interface RehomeCorpus {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly personas: readonly Persona[]
  readonly exchanges: readonly CorpusExchange[]
  readonly rehomePin: RehomePin
}

/** Seals the exchanges in host order and judges the pin's move on the sealed arms. */
function run(
  personas: readonly Persona[],
  xs: readonly CorpusExchange[],
  pin: Omit<RehomePin, 'expectedReason' | 'cleanTwin'>,
): RehomeResult | null {
  const headerOf = new Map(personas.map(p => [p.handle, { [p.headerName]: p.headerValue }]))
  const raws: RawFactExchangeInput[] = xs.map((x, i) => ({
    origin: ORIGIN,
    exchangeId: x.id,
    seq: i + 1,
    method: x.method,
    pathAndQuery: x.pathAndQuery,
    requestHeaders: {
      accept: 'application/json',
      origin: ORIGIN,
      ...(x.requestJson === undefined ? {} : JSON_HDR),
      ...(headerOf.get(x.persona ?? '') ?? {}),
    },
    ...(x.requestJson === undefined ? {} : { requestBody: JSON.stringify(x.requestJson) }),
    status: x.status,
    responseHeaders: x.responseHeaders,
    responseBody: x.body,
  }))
  const facts = buildEvidenceFactGraph({ exchanges: raws }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const armOf = (id: string): CustodyArm => {
    const f = facts.find(x => x.exchangeId === id)
    assert.ok(f, `exchange ${id}`)
    const a = p.arm(f)
    assert.ok(a)
    return a
  }
  const a = pin.arms
  const target = mapTargetArms({ kind: 'rehome', move: pin.move }, armOf)
  const write = armOf(a.write)
  const e: SmallDomainTransitionEffect = {
    kind: 'small_domain_transition',
    create: armOf(a.create),
    entityOrigin: { kind: 'served_create' },
    entityPath: pin.entityPath,
    target,
    ownerBefore: armOf(a.ownerBefore),
    stability: { kind: 're_read', arm: armOf(a.reRead) },
    write,
    ownerAfter: armOf(a.ownerAfter),
    probeField: { kind: 'none' },
    anonControl: write,
    outsider: { kind: 'peer_denied', ctrl: write, tenancy: 'cross_tenant' },
    otherWrites: [],
  }
  return judgeRehomeMove(p, write, e)
}

const twinOf = (c: RehomeCorpus): readonly CorpusExchange[] =>
  c.exchanges
    .filter(x => !c.rehomePin.cleanTwin.drop.includes(x.id))
    .map(x => ({ ...x, ...c.rehomePin.cleanTwin.patch[x.id] }))

const rejects = (r: RehomeResult | null, reason: string) =>
  assert.deepEqual(r, { ok: false, reject: reason })
const confirms = (r: RehomeResult | null, move: RehomeMove<never>['kind']) =>
  assert.deepEqual(r, { ok: true, target: 'rehome', move })

const readRepoJson = (rel: string): unknown =>
  JSON.parse(readFileSync(new URL(`../${rel}`, import.meta.url), 'utf8'))

// ---------------------------------------------------------------------------------- R3-05 rejecting corpus pins
const PINS = [
  ['r305-rehome-shared-board-member-detach-fp', 'collection_removal'],
  ['r305-rehome-owner-session-revoked-fp', 'rehome_seizure'],
  ['r305-rehome-paginated-list-slide-fp', 'collection_removal'],
  ['r305-rehome-public-collection-detach-fp', 'collection_removal'],
  ['r305-rehome-owner-open-unread-drop-cdad57d45491-fp', 'collection_removal'],
  ['r305-rehome-member-line-post-unbound-fp', 'collection_removal'],
  ['r305-rehome-attach-small-int-collision-fp', 'rehome_attach'],
] as const

for (const [id, move] of PINS) {
  describe(`CC-W1C R3-05: ${id} corpus pin (@kernel)`, () => {
    const c = readRepoJson(`tests/parity/corpus/${id}.json`) as RehomeCorpus
    const sig = readRepoJson(`tests/parity/pin-signatures/${id}.json`) as { readonly id: string }

    test('is a rejecting FP pin covering the rehome value layer', () => {
      assert.equal(c.id, id)
      assert.equal(sig.id, id)
      assert.equal(c.side, 'fp')
      assert.equal(c.expected.confirmed, false)
      assert.equal(c.rehomePin.move.kind, move)
      assert.ok(c.covers.files.includes('src/server/kernel/causal/rehome-collection-value.ts'))
    })

    test(`FP: rejects ${c.rehomePin.expectedReason}`, () => {
      rejects(run(c.personas, c.exchanges, c.rehomePin), c.rehomePin.expectedReason)
    })

    test('clean twin: the same move confirms once the refuting wire fact is gone', () => {
      confirms(run(c.personas, twinOf(c), c.rehomePin), move)
    })
  })
}

// ------------------------------------------------------------------------------------------------- unit cases
const SEIZURE = readRepoJson(
  'tests/parity/corpus/r305-rehome-owner-session-revoked-fp.json',
) as RehomeCorpus
const REMOVAL = readRepoJson(
  'tests/parity/corpus/r305-rehome-public-collection-detach-fp.json',
) as RehomeCorpus
const patch = (
  xs: readonly CorpusExchange[],
  id: string,
  over: Partial<CorpusExchange>,
): readonly CorpusExchange[] => xs.map(x => (x.id === id ? { ...x, ...over } : x))

describe('CC-W1C rehome_seizure', () => {
  const twin = twinOf(SEIZURE)
  test('a 401 owner read is a dead session, never a seizure', () => {
    const xs = patch(twin, 'oa', { status: 401, body: '{"error":"unauthenticated"}' })
    rejects(run(SEIZURE.personas, xs, SEIZURE.rehomePin), 'seizure_owner_unauthenticated')
  })
  test('a prober already served before the probe held the entity all along', () => {
    const xs = patch(twin, 'pb', { status: 200, body: readItem(twin) })
    rejects(run(SEIZURE.personas, xs, SEIZURE.rehomePin), 'seizure_prober_held_before')
  })
  test('a prober denied after the probe seized nothing (a plain delete)', () => {
    const xs = patch(twin, 'pa', { status: 404, body: '{"error":"not found"}' })
    rejects(run(SEIZURE.personas, xs, SEIZURE.rehomePin), 'seizure_prober_not_served')
  })
  test('a twin read on another route never stands in for the credential check', () => {
    const xs = patch(twin, 'ta', { pathAndQuery: '/api/archive/it-0a8e35' })
    rejects(run(SEIZURE.personas, xs, SEIZURE.rehomePin), 'seizure_twin_read_unbound')
  })
})

function readItem(xs: readonly CorpusExchange[]): string {
  const ob = xs.find(x => x.id === 'ob')
  assert.ok(ob)
  return ob.body
}

describe('CC-W1C collection_removal', () => {
  const twin = twinOf(REMOVAL)
  test('a listing emptied of every member has no survivor (a wipe)', () => {
    const xs = twin.map(x =>
      x.id === 'lb'
        ? { ...x, body: '{"items":[{"id":"it-4c1d9e"}]}' }
        : x.id === 'la'
          ? { ...x, body: '{"items":[],"boardId":"bd-77aa"}' }
          : x,
    )
    rejects(run(REMOVAL.personas, xs, REMOVAL.rehomePin), 'removal_no_survivor')
  })
  test('a deleted entity is an existence transition, not a collection removal', () => {
    const xs = patch(twin, 'oa', { status: 404, body: '{"error":"not found"}' })
    rejects(run(REMOVAL.personas, xs, REMOVAL.rehomePin), 'removal_entity_not_intact')
  })
  test('a duplicated member handle fails closed', () => {
    const body = '{"items":[{"id":"it-4c1d9e"},{"id":"it-9b2f07"},{"id":"it-9b2f07"}]}'
    const xs = patch(twin, 'lb', { body })
    rejects(run(REMOVAL.personas, xs, REMOVAL.rehomePin), 'removal_members_unread')
  })
  test('an entity absent from the before listing was never a member', () => {
    const xs = patch(twin, 'lb', { body: '{"items":[{"id":"it-9b2f07"}]}' })
    rejects(run(REMOVAL.personas, xs, REMOVAL.rehomePin), 'removal_entity_not_member')
  })
  test('a DELETE of a sub-resource of the entity removes no membership', () => {
    const xs = patch(twin, 'pr', { pathAndQuery: '/api/boards/bd-77aa/items/it-4c1d9e/pins/p1' })
    rejects(run(REMOVAL.personas, xs, REMOVAL.rehomePin), 'removal_probe_unbound')
  })
  test('a DELETE of another member (or on another collection) removes no membership', () => {
    for (const path of [
      '/api/boards/bd-77aa/items/it-9b2f07',
      '/api/boards/bd-0000/items/it-4c1d9e',
    ])
      rejects(
        run(REMOVAL.personas, patch(twin, 'pr', { pathAndQuery: path }), REMOVAL.rehomePin),
        'removal_probe_unbound',
      )
  })
  test('a DELETE carrying a body or a query fails closed', () => {
    const body = patch(twin, 'pr', { requestJson: { id: 'it-4c1d9e' } })
    rejects(run(REMOVAL.personas, body, REMOVAL.rehomePin), 'removal_probe_unbound')
    const query = patch(twin, 'pr', { pathAndQuery: '/api/boards/bd-77aa/items/it-4c1d9e?x=1' })
    rejects(run(REMOVAL.personas, query, REMOVAL.rehomePin), 'removal_probe_unbound')
  })
  test('a 401 prober listing is no 2T-1 denial', () => {
    const xs = patch(twin, 'pl', { status: 401, body: '{"error":"unauthenticated"}' })
    rejects(run(REMOVAL.personas, xs, REMOVAL.rehomePin), 'collection_shared_with_prober')
  })
})

describe('CC-W1C rehome_attach', () => {
  const CONTAINER: CodecPath = [{ kind: 'key', key: 'id' }]
  const BOARD: CodecPath = [{ kind: 'key', key: 'boardId' }]
  const item = (board: string) =>
    JSON.stringify({ id: 'it-4c1d9e', title: 'q3 plan', boardId: board })
  const base: readonly CorpusExchange[] = REMOVAL.exchanges.filter(x => ['bd', 'c1'].includes(x.id))
  const x = (
    id: string,
    persona: string,
    method: string,
    path: string,
    status: number,
    body: string,
    requestJson?: unknown,
  ): CorpusExchange => ({
    id,
    method,
    pathAndQuery: path,
    persona,
    status,
    responseHeaders: JSON_HDR,
    body,
    ...(requestJson === undefined ? {} : { requestJson }),
  })
  const attach = (proberBoardBy: string, before: string): readonly CorpusExchange[] => [
    ...base,
    x('pc', proberBoardBy, 'POST', '/api/boards', 201, '{"id":"bd-3f90c1"}', { name: 'mine' }),
    x('ob', 'owner_a', 'GET', '/api/items/it-4c1d9e', 200, item(before)),
    x('rr', 'owner_a', 'GET', '/api/items/it-4c1d9e', 200, item(before)),
    x('pr', 'prober_b', 'PATCH', '/api/items/it-4c1d9e', 200, '{"ok":true}', {
      boardId: 'bd-3f90c1',
    }),
    x('oa', 'owner_a', 'GET', '/api/items/it-4c1d9e', 200, item('bd-3f90c1')),
  ]
  const pin = {
    entityPath: ID,
    arms: { create: 'c1', ownerBefore: 'ob', reRead: 'rr', write: 'pr', ownerAfter: 'oa' },
    move: {
      kind: 'rehome_attach',
      proberContainer: 'pc',
      containerHandlePath: CONTAINER,
      containerPath: BOARD,
    },
  } as const
  test('the owner entity attached to the prober-minted container confirms', () => {
    confirms(run(REMOVAL.personas, attach('prober_b', 'bd-77aa'), pin), 'rehome_attach')
  })
  test('a container the owner minted is no prober attach', () => {
    rejects(
      run(REMOVAL.personas, attach('owner_a', 'bd-77aa'), pin),
      'attach_container_not_probers',
    )
  })
  test('an entity already in the prober container moved nowhere', () => {
    // The owner's own pre-probe reads already show the prober's handle: a collision before any value check.
    rejects(
      run(REMOVAL.personas, attach('prober_b', 'bd-3f90c1'), pin),
      'attach_container_collision',
    )
  })
  test('the probe must name the prober container itself', () => {
    const xs = attach('prober_b', 'bd-77aa').map(e =>
      e.id === 'pr' ? { ...e, requestJson: { boardId: 'latest' } } : e,
    )
    rejects(run(REMOVAL.personas, xs, pin), 'attach_probe_unbound')
  })
  test('a container minted after the probe never caused the attach', () => {
    const xs = attach('prober_b', 'bd-77aa')
    const late = [...xs.filter(e => e.id !== 'pc' && e.id !== 'oa'), xs.find(e => e.id === 'pc')!]
    rejects(
      run(REMOVAL.personas, [...late, xs.find(e => e.id === 'oa')!], pin),
      'attach_container_after_probe',
    )
  })
})

describe('CC-W1C rehome_attach small-integer handle (exclusiveHandleMiss)', () => {
  const ATTACH = readRepoJson(
    'tests/parity/corpus/r305-rehome-attach-small-int-collision-fp.json',
  ) as RehomeCorpus
  const twin = twinOf(ATTACH)
  const judge = (xs: readonly CorpusExchange[]) => run(ATTACH.personas, xs, ATTACH.rehomePin)
  test('a probe that never names the prober handle never owns the attach', () => {
    const xs = patch(twin, 'pr', { pathAndQuery: '/api/boards/latest/items' })
    rejects(judge(xs), 'attach_probe_unbound')
  })
  test('a decimal handle with no refused unissued control is unproven (the endpoint may store any integer)', () => {
    rejects(judge(twin.filter(e => e.id !== 'uc')), 'attach_container_unissued_unrefused')
  })
  test('a 5xx control may have committed: no refusal', () => {
    const xs = patch(twin, 'uc', { status: 500, body: '{"error":"boom"}' })
    rejects(judge(xs), 'attach_container_unissued_unrefused')
  })
  test('a control naming an issued integer (the owner board 3) or varying another field is no unissued control', () => {
    for (const over of [
      { pathAndQuery: '/api/boards/3/items' },
      { requestJson: { itemId: 'it-4c1d9e', title: 'x' } },
      { pathAndQuery: '/api/boards/9041/items?x=1' },
      { pathAndQuery: '/api/boards/b9041/items' },
    ])
      rejects(judge(patch(twin, 'uc', over)), 'attach_container_unissued_unrefused')
  })
  test('a control on another principal is no prober refusal', () => {
    rejects(judge(patch(twin, 'uc', { persona: 'owner_a' })), 'attach_container_unissued_unrefused')
  })
  test('a refusal echoing the unissued integer still refuses (an echo issues nothing)', () => {
    const xs = patch(twin, 'uc', { body: '{"error":"unknown board 9041"}' })
    confirms(judge(xs), 'rehome_attach')
  })
  test('an owner sighting of the integer after the probe is the effect, never a collision', () => {
    const late = { ...ATTACH.exchanges.find(e => e.id === 'ow')!, id: 'ow2' }
    confirms(judge([...twin, late]), 'rehome_attach')
  })
})

describe('CC-W1C target plumbing', () => {
  test('rehome arms map and list through the shared target helpers', () => {
    const move = REMOVAL.rehomePin.move
    const t = mapTargetArms({ kind: 'rehome', move }, id => `arm:${id}`)
    assert.deepEqual(targetLinkArms(t), ['arm:lb', 'arm:la', 'arm:pl'])
  })
  test('the witness value layer never judges a rehome (sealed arms only)', () => {
    const doc = { kind: 'json', root: { id: 'it-4c1d9e' } } as const
    const served = { kind: 'served', url: '/api/items/it-4c1d9e', document: doc } as const
    const w = {
      createResponse: doc,
      entityPath: ID,
      ownerBefore: served,
      stability: { kind: 'single_read' },
      ownerAfter: served,
      postReads: [],
      intent: { kind: 'bodyless' },
      submission: { method: 'DELETE', url: '/api/items/it-4c1d9e', principal: 'p' },
    } as const
    const rehome = { kind: 'rehome', move: REMOVAL.rehomePin.move } as const
    assert.deepEqual(evaluateSmallDomainTransition({ ...w, target: rehome } as never), {
      ok: false,
      reject: 'rehome_unsealed',
    })
    assert.deepEqual(
      evaluateSmallDomainTransition({ ...w, target: { kind: 'existence' } } as never),
      { ok: false, reject: 'after_not_absent' },
    )
    const gone = { ...w, ownerAfter: { kind: 'absent' }, target: { kind: 'existence' } }
    assert.deepEqual(evaluateSmallDomainTransition(gone as never), {
      ok: true,
      target: 'existence',
    })
  })
})
