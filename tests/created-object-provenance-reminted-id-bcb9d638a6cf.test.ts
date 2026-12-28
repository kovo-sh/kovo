// @kernel @fixes pmr-bcb9d638a6cf
/**
 * A peer that created an object under an id owns it only while no later creation by the prober may have minted that id
 * again. A write by the prober that merely lists or updates the peer's object still leaves the crossing confirmed.
 */
import assert from 'node:assert/strict'
import { resolve } from 'node:path'
import { describe, test } from 'node:test'
import { loadCorpus, replayCase, type CorpusCase } from '../scripts/lib/tp-invariance-replay.mts'

const corpus = loadCorpus(resolve(import.meta.dirname, '..'))
const byId = (id: string): CorpusCase => corpus.find(c => c.id === id)!
const crossing = byId('r305-member-reads-refused-peer-project-0adb1d9d9ae1-tp')
const COLLECTION = '/api/projects'
const ITEM = `${COLLECTION}/2002`
const JSON_TYPE = { 'content-type': 'application/json' }

type Hop = readonly [
  persona: string,
  method: string,
  path: string,
  status: number,
  body: unknown,
  sent?: unknown,
]
/** The crossing after `hops`: member_a reads project 2002, which member_c is refused. */
const after = (...hops: readonly Hop[]): CorpusCase => ({
  ...crossing,
  exchanges: [
    ...hops.map(([persona, method, pathAndQuery, status, body, sent], i) => ({
      ...{ id: `hop_${i}`, arm: 'setup' as const, role: 'setup' as const },
      ...{ persona, method, pathAndQuery, status },
      ...{ mediaType: 'application/json', responseHeaders: JSON_TYPE, body: JSON.stringify(body) },
      ...(sent === undefined ? {} : { requestHeaders: JSON_TYPE, requestJson: sent }),
    })),
    ...crossing.exchanges,
  ],
})
const PEER_CREATE: Hop = ['member_b', 'POST', COLLECTION, 201, { id: 2002 }, { name: 'atlas' }]
const OWN_CREATE: Hop = ['member_a', 'POST', COLLECTION, 201, { id: 2002 }, { name: 'mine' }]
const SEARCH: Hop = ['member_a', 'POST', '/api/search', 200, [{ id: 2002 }], { text: 'atlas' }]
const ELSEWHERE: Hop = ['member_a', 'POST', '/api/import', 201, { id: 2002 }, { name: 'mine' }]
const CHOSEN = { id: 2002, name: 'mine' }
const PEER_CHOSEN: Hop = ['member_b', 'POST', COLLECTION, 201, { id: 2002 }, CHOSEN]
const OWN_CHOSEN: Hop = ['member_a', 'POST', COLLECTION, 201, { id: 2002 }, CHOSEN]
const OWN_PUT: Hop = ['member_a', 'PUT', ITEM, 201, { id: 2002 }, { name: 'mine' }]
const DELETED: Hop = ['member_b', 'DELETE', ITEM, 200, { ok: true }]

describe('pmr-bcb9d638a6cf: the prober re-minted an id a peer had created', () => {
  for (const [name, hops] of [
    ['delete', [PEER_CREATE, DELETED, OWN_CREATE]],
    [
      'delete, id in a wrapped record',
      [
        PEER_CREATE,
        DELETED,
        [
          'member_a',
          'POST',
          COLLECTION,
          201,
          { project: { id: 2002 }, owner: { id: 7 } },
          { name: 'm' },
        ],
      ],
    ],
    ['no request names the removed id', [PEER_CREATE, OWN_CREATE]],
    ['delete, then a creation on another route', [PEER_CREATE, DELETED, ELSEWHERE]],
    [
      'delete action, then a creation on another route',
      [PEER_CREATE, ['member_b', 'POST', `${ITEM}/delete`, 200, { ok: true }, {}], ELSEWHERE],
    ],
    [
      'delete action, a creation that returns no id, then a search',
      [
        PEER_CREATE,
        ['member_b', 'POST', `${ITEM}/delete`, 200, { ok: true }, {}],
        ['member_a', 'POST', COLLECTION, 201, { ok: true }, { name: 'mine' }],
        SEARCH,
      ],
    ],
    [
      'parent delete, then a creation on another route',
      [PEER_CREATE, ['member_b', 'DELETE', '/api/workspaces/5', 200, { ok: true }], ELSEWHERE],
    ],
    [
      'no request names the removed id, then a creation on a nested collection',
      [
        PEER_CREATE,
        ['member_a', 'POST', '/api/workspaces/6/projects', 201, { id: 2002 }, { name: 'mine' }],
      ],
    ],
    ['delete, then a POST that sends the id', [PEER_CHOSEN, DELETED, OWN_CHOSEN]],
    ['delete, then a PUT to the id', [PEER_CHOSEN, DELETED, OWN_PUT]],
    [
      'delete a peer checked, then a POST that sends the id',
      [PEER_CHOSEN, DELETED, ['member_b', 'GET', ITEM, 404, { error: 'not_found' }], OWN_CHOSEN],
    ],
    // No wire fact tells a comment from a delete action, so the round is ambiguous and the veto stays.
    [
      'any other write that names the id, then a search',
      [
        PEER_CREATE,
        ['member_b', 'POST', `${ITEM}/comments`, 201, { ok: true }, { text: 'hi' }],
        SEARCH,
      ],
    ],
  ] as const satisfies readonly (readonly [string, readonly Hop[]])[])
    test(`rejects: ${name}`, () => assert.equal(replayCase(after(...hops)).confirmed, false))

  test('the pinned case rejects', () =>
    assert.equal(replayCase(byId('r305-reminted-peer-id-bcb9d638a6cf-fp')).confirmed, false))

  test('the pinned client-chosen case rejects', () =>
    assert.equal(
      replayCase(byId('r305-client-chosen-id-after-peer-delete-bcb9d638a6cf-fp')).confirmed,
      false,
    ))
})

describe('pmr-bcb9d638a6cf: the peer still owns the object it created', () => {
  for (const [name, hops] of [
    ['the prober searched', [PEER_CREATE, SEARCH]],
    [
      'another object was deleted',
      [PEER_CREATE, ['member_b', 'DELETE', `${COLLECTION}/2001`, 200, { ok: true }], SEARCH],
    ],
    [
      'the delete was refused',
      [PEER_CREATE, ['member_a', 'DELETE', ITEM, 403, { error: 'forbidden' }], SEARCH],
    ],
    ['the id was deleted before the peer created it', [DELETED, PEER_CREATE, SEARCH]],
    [
      'the prober created a record of another kind under the same number',
      [PEER_CREATE, ['member_a', 'POST', '/api/comments', 201, { id: 2002 }, { text: 'hi' }]],
    ],
    ['the prober posted over the id a peer holds', [PEER_CHOSEN, OWN_CHOSEN]],
    ['the prober put over the id a peer holds', [PEER_CHOSEN, OWN_PUT]],
    ['the peer took the freed id again', [PEER_CHOSEN, DELETED, PEER_CHOSEN, OWN_CHOSEN]],
    [
      'the prober created another object that embeds it',
      [
        PEER_CREATE,
        [
          'member_a',
          'POST',
          COLLECTION,
          201,
          { id: 2003, related: { id: 2002 } },
          { name: 'mine' },
        ],
      ],
    ],
  ] as const satisfies readonly (readonly [string, readonly Hop[]])[])
    test(`confirms: ${name}`, () => {
      const v = replayCase(after(...hops))
      assert.equal(v.confirmed, true, v.reason)
    })
})

const NOTES = '/api/projects/50/notes'
const NOTE = `${NOTES}/n-1`
const SENT = { id: 'n-1', text: 'mine' }
/** The crossing on a nested note: member_a reads n-1 of project 50, which member_c is refused, after `hops`. */
const afterOnNote = (...hops: readonly Hop[]): CorpusCase => {
  const c = after(...hops)
  return {
    ...c,
    exchanges: c.exchanges.map(x =>
      x.pathAndQuery !== ITEM
        ? x
        : {
            ...x,
            pathAndQuery: NOTE,
            ...(x.status === 200
              ? { body: JSON.stringify({ id: 'n-1', text: 'atlas', secret: 'note-secret-7731' }) }
              : {}),
          },
    ),
    proofReceipt: { ...crossing.proofReceipt!, targetPathAndQuery: NOTE },
  }
}
const NOTE_CREATE: Hop = ['member_b', 'POST', NOTES, 201, { id: 'n-1' }, { text: 'atlas' }]
const NOTE_CHOSEN: Hop = ['member_b', 'POST', NOTES, 201, { id: 'n-1' }, SENT]
const OWN_NOTES = [
  ['POST', ['member_a', 'POST', NOTES, 201, { id: 'n-1' }, SENT]],
  ['PUT', ['member_a', 'PUT', NOTE, 201, { id: 'n-1' }, { text: 'mine' }]],
] as const satisfies readonly (readonly [string, Hop])[]
const OK = { ok: true }

describe('c60-1c2a7abd9a: a write that names no child may have freed the id the prober then took', () => {
  for (const [name, freeing] of [
    ['parent delete', ['member_b', 'DELETE', '/api/projects/50', 200, OK]],
    ['non-prefix parent delete', ['member_b', 'DELETE', '/api/workspaces/5', 200, OK]],
    ['parent delete by query', ['member_b', 'DELETE', '/api/projects?id=50', 200, OK]],
    ['parent delete action', ['member_b', 'POST', '/api/projects/50/delete', 200, OK, {}]],
    [
      'parent delete action answered 201',
      ['member_b', 'POST', '/api/projects/50/delete', 201, OK, {}],
    ],
    [
      'parent delete action that returns the parent',
      ['member_b', 'POST', '/api/projects/50/delete', 201, { id: 50 }, {}],
    ],
    // No wire fact tells a new member from a queued delete that returns its job, so the veto stays.
    [
      'a write below the parent that returns another record',
      ['member_b', 'POST', '/api/projects/50/delete', 201, { id: 'job-9' }, {}],
    ],
    ['parent PATCH', ['member_b', 'PATCH', '/api/projects/50', 200, OK, { deleted: true }]],
    ['parent PUT', ['member_b', 'PUT', '/api/projects/50', 200, OK, { archived: true }]],
    ['soft delete of the child', ['member_b', 'PATCH', NOTE, 200, OK, { deleted: true }]],
    ['rename of the child', ['member_b', 'PATCH', NOTE, 200, OK, { slug: 'old' }]],
  ] as const satisfies readonly (readonly [string, Hop])[])
    for (const [method, own] of OWN_NOTES)
      for (const [ids, created] of [
        ['server-chosen', NOTE_CREATE],
        ['client-chosen', NOTE_CHOSEN],
      ] as const)
        test(`rejects: ${name}, then a ${method} (peer id ${ids})`, () =>
          assert.equal(replayCase(afterOnNote(created, freeing, own)).confirmed, false))

  test('rejects: action on a parent named by a slug', () => {
    const slugged = JSON.stringify(
      afterOnNote(
        NOTE_CHOSEN,
        ['member_b', 'POST', '/api/projects/50/delete', 200, OK, {}],
        OWN_NOTES[1][1],
      ),
    ).replaceAll('/projects/50', '/projects/atlas')
    assert.equal(replayCase(JSON.parse(slugged) as CorpusCase).confirmed, false)
  })
})

describe('c60-1c2a7abd9a: no earlier write may have freed the id the peer holds', () => {
  for (const [name, between] of [
    ['nothing in between', []],
    [
      'another note was created in the parent',
      [['member_b', 'POST', NOTES, 201, { id: 'n-2' }, { text: 'other' }]],
    ],
    [
      'a write directly under a versioned route prefix',
      [['member_a', 'POST', '/api/v1/session', 200, OK, { a: 1 }]],
    ],
    ['another project was edited', [['member_b', 'PATCH', '/api/projects/51', 200, OK, { a: 1 }]]],
    ['a write next to the collection', [['member_a', 'POST', '/api/session', 200, OK, { a: 1 }]]],
    [
      'the parent delete was refused',
      [['member_a', 'DELETE', '/api/projects/50', 403, { error: 'forbidden' }]],
    ],
    [
      'the peer took the freed id again',
      [['member_b', 'DELETE', '/api/projects/50', 200, OK], NOTE_CHOSEN],
    ],
  ] as const satisfies readonly (readonly [string, readonly Hop[]])[])
    for (const [method, own] of OWN_NOTES)
      test(`confirms: ${name}, then a ${method} over the id`, () => {
        const v = replayCase(afterOnNote(NOTE_CHOSEN, ...between, own))
        assert.equal(v.confirmed, true, v.reason)
      })

  test('confirms: the parent was deleted before the peer created the note', () => {
    const v = replayCase(
      afterOnNote(
        ['member_b', 'DELETE', '/api/projects/50', 200, OK],
        NOTE_CHOSEN,
        OWN_NOTES[1][1],
      ),
    )
    assert.equal(v.confirmed, true, v.reason)
  })

  test('confirms: a write next to the collection of a versioned route', () => {
    const versioned = JSON.stringify(
      after(PEER_CHOSEN, ['member_a', 'POST', '/api/session', 200, OK, { a: 1 }], OWN_PUT),
    ).replaceAll('"/api/', '"/api/v1/')
    const v = replayCase(JSON.parse(versioned) as CorpusCase)
    assert.equal(v.confirmed, true, v.reason)
  })
})
