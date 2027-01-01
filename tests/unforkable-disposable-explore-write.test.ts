/**
 * P24-BS1a: on an unforkable local-lab DB, a `shared_explore` hop may DELETE/PATCH an object the host attests the run
 * itself created over the wire (`RunDisposableObjectLedger`), and may POST a benign create on a high-risk subject route;
 * seeded `S_0` rows, read-observed IDs, privilege / credential routes and destructive RPC stay refused.
 */
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import assert from 'node:assert/strict'
import { after, describe, it } from 'node:test'
import { isPrivilegeOrCredentialPath } from '../src/domain/approval.ts'
import { authorizeStateChange } from '../src/server/boundary/transport/approval-judge.ts'
import type { StateChangeApprovalContext } from '../src/server/boundary/transport/approval-judge.ts'
import { sharedReconDestructiveRefused } from '../src/server/boundary/transport/request-admission.ts'
import {
  decodedIdReading,
  NOT_DISPOSABLE_TARGET,
  RunDisposableObjectLedger,
} from '../src/server/boundary/transport/run-disposable-objects.ts'
import {
  UNTRACKED_DISPOSABLE_OBJECTS,
  type DisposableTargetAttestation,
  type RunDisposableObjectPort,
} from '../src/server/boundary/transport/run-disposable-objects.ts'
import type { LiveRunGraph } from '../src/server/engine/live-adapters.ts'
import { feedDisposableObjects } from '../src/server/engine/live-egress-disposable.ts'
import { buildV9Grant } from '../src/server/engine/live-seam-helpers.ts'
import {
  openRunDisposableObjects,
  type RunDisposableObjectSeeds,
} from '../src/server/orchestration/run-disposable-objects-seed.ts'
import { assignments } from '../src/server/storage/schema.ts'
import { realRunStore } from './helpers/real-run-store.ts'

const LAB = requireCanonicalOrigin('http://127.0.0.1:4013')

function create(
  ledger: RunDisposableObjectLedger,
  pathAndQuery: string,
  responseJson: unknown,
  extra: { status?: number; location?: string | null; mints?: string[]; origin?: string } = {},
) {
  ledger.recordCreateExchange({
    origin: extra.origin ?? LAB,
    method: 'POST',
    pathAndQuery,
    status: extra.status ?? 201,
    locationHeader: extra.location ?? null,
    response: decodedIdReading(responseJson),
    exchangeId: `ex-${pathAndQuery}`,
    roundMints: extra.mints ?? [],
  })
}

function exploreWrite(
  method: string,
  pathAndQuery: string,
  disposableTarget: DisposableTargetAttestation,
  body: string | null = null,
  headers: Record<string, string> = { 'content-type': 'application/json' },
) {
  const context: StateChangeApprovalContext = {
    hopCustody: 'shared_explore',
    body,
    headers,
    disposableTarget,
  }
  return authorizeStateChange({
    origin: LAB,
    method,
    pathAndQuery,
    context,
    localLabAutoApproval: true,
  })
}

describe('RunDisposableObjectLedger binds only host-attested run-created objects', () => {
  it('binds a JSON create response at the shallowest self-ID depth, never FK keys', () => {
    const ledger = new RunDisposableObjectLedger()
    create(ledger, '/api/items', { data: { id: 9876, ownerId: 7, owner: { id: 7 } } })
    const hit = ledger.lookup(LAB, '/api/items/9876')
    assert.equal(hit.kind, 'disposable_run_created')
    assert.deepEqual(hit, {
      kind: 'disposable_run_created',
      collectionPath: '/api/items',
      resourceId: '9876',
      createdByExchangeId: 'ex-/api/items',
    })
    assert.equal(ledger.lookup(LAB, '/api/items/7').kind, 'not_disposable')
    assert.equal(
      ledger.lookup('HTTP://127.0.0.1:4013/', '/api/items/9876').kind,
      'disposable_run_created',
    )
    assert.equal(ledger.lookup('http://127.0.0.1:4014', '/api/items/9876').kind, 'not_disposable')
  })

  it('fails closed on an ambiguous shallowest depth and on FK-only responses', () => {
    const ledger = new RunDisposableObjectLedger()
    create(ledger, '/api/items', { item: { id: 11 }, owner: { id: 12 } })
    create(ledger, '/api/notes', { ownerId: 13, tenantId: 14 })
    assert.equal(ledger.lookup(LAB, '/api/items/11').kind, 'not_disposable')
    assert.equal(ledger.lookup(LAB, '/api/items/12').kind, 'not_disposable')
    assert.equal(ledger.lookup(LAB, '/api/notes/13').kind, 'not_disposable')
  })

  it('binds a same-origin Location under the POST collection, never a foreign origin or sibling route', () => {
    const ledger = new RunDisposableObjectLedger()
    create(ledger, '/api/invoices', null, { status: 303, location: '/api/invoices/5001' })
    create(ledger, '/api/orders', null, { status: 302, location: 'http://evil.test/api/orders/77' })
    create(ledger, '/api/carts', null, { status: 302, location: '/api/users/78' })
    assert.equal(ledger.lookup(LAB, '/api/invoices/5001').kind, 'disposable_run_created')
    assert.equal(ledger.lookup(LAB, '/api/orders/77').kind, 'not_disposable')
    assert.equal(ledger.lookup(LAB, '/api/users/78').kind, 'not_disposable')
  })

  it('never binds a non-POST, a non-create status, a seeded PK or a read-observed ID', () => {
    const ledger = new RunDisposableObjectLedger()
    ledger.seedBaseline(LAB, ['7', 'seed-marker'])
    ledger.recordReadExchange({
      origin: LAB,
      method: 'GET',
      pathAndQuery: '/api/entries/42',
      status: 200,
      response: decodedIdReading([{ id: 43 }, { nested: { _id: '64b7f0c2a1b2c3d4e5f60718' } }]),
    })
    create(ledger, '/api/entries', { id: 7 })
    create(ledger, '/api/entries', { id: 42 })
    create(ledger, '/api/entries', { id: 43 })
    create(ledger, '/api/entries', { id: '64b7f0c2a1b2c3d4e5f60718' })
    create(ledger, '/api/entries', { id: 44 }, { status: 400 })
    ledger.recordCreateExchange({
      origin: LAB,
      method: 'PUT',
      pathAndQuery: '/api/entries',
      status: 201,
      locationHeader: null,
      response: decodedIdReading({ id: 45 }),
      exchangeId: 'ex-put',
      roundMints: [],
    })
    for (const id of ['7', '42', '43', '64b7f0c2a1b2c3d4e5f60718', '44', '45']) {
      assert.equal(ledger.lookup(LAB, `/api/entries/${id}`).kind, 'not_disposable', id)
    }
  })

  it('keeps a created object disposable when the run reads it back, and binds echoed round mints', () => {
    const ledger = new RunDisposableObjectLedger()
    create(ledger, '/api/items', { id: 9876 })
    ledger.recordReadExchange({
      origin: LAB,
      method: 'GET',
      pathAndQuery: '/api/items/9876',
      status: 200,
      response: decodedIdReading({ id: 9876 }),
    })
    assert.equal(ledger.lookup(LAB, '/api/items/9876').kind, 'disposable_run_created')
    const mint = 'kovo_canary1234abcd'
    create(
      ledger,
      '/api/tags',
      { tags: [{ id: mint }, { id: 'kovo_other5678efgh' }] },
      { mints: [mint] },
    )
    assert.equal(ledger.lookup(LAB, `/api/tags/${mint}`).kind, 'disposable_run_created')
    assert.equal(ledger.lookup(LAB, '/api/tags/kovo_other5678efgh').kind, 'not_disposable')
  })

  // Recorded live miss (2026-12-31): the app's IDs were 10 hex characters, so the run's own row was refused to it.
  it('an ID of any shape binds from the create answer, and stays refused once it was seen before', () => {
    for (const id of ['eb47467206', 'V1StGXR8_Z', 'c3f9a1', 'my-first-post']) {
      const ledger = new RunDisposableObjectLedger()
      const read = (pathAndQuery: string, json: unknown) =>
        ledger.recordReadExchange({
          ...{ origin: LAB, method: 'GET', pathAndQuery, status: 200 },
          response: decodedIdReading(json),
        })
      create(ledger, '/api/bookmarks', { id, ownerId: 'ufd354d7478', title: 't' })
      create(ledger, '/api/files', null, { location: `/api/files/${id}` })
      for (const at of [`/api/bookmarks/${id}`, `/api/files/${id}`]) {
        const target = ledger.lookup(LAB, at)
        assert.equal(target.kind, 'disposable_run_created', at)
        assert.equal(exploreWrite('DELETE', at, target).approved, true, at)
      }
      // The same ID in another collection was never created there.
      assert.equal(ledger.lookup(LAB, `/api/boards/${id}`).kind, 'not_disposable')

      // A seeded row, seen in a list or only by its address, is never the run's own, also when a create names it.
      const listed = new RunDisposableObjectLedger()
      listed.recordReadExchange({
        ...{ origin: LAB, method: 'GET', pathAndQuery: '/api/bookmarks', status: 200 },
        response: decodedIdReading([{ id }]),
      })
      const addressed = new RunDisposableObjectLedger()
      addressed.recordReadExchange({
        ...{ origin: LAB, method: 'GET', pathAndQuery: `/api/bookmarks/${id}`, status: 200 },
        response: decodedIdReading({ title: 't' }),
      })
      for (const seen of [listed, addressed]) {
        create(seen, '/api/bookmarks', { id }, { status: 200 })
        assert.equal(seen.lookup(LAB, `/api/bookmarks/${id}`).kind, 'not_disposable')
      }

      // A row of somebody else below the run's own object stays theirs; an action on the object does not.
      read('/api/me', { id: 'bo' })
      read(`/api/bookmarks/${id}/tags`, [])
      assert.equal(ledger.lookup(LAB, `/api/bookmarks/${id}/members/bo`).kind, 'not_disposable')
      assert.equal(ledger.lookup(LAB, `/api/bookmarks/${id}/tags`).kind, 'disposable_run_created')
    }
    const odd = new RunDisposableObjectLedger()
    for (const id of ['7/comments', '..', 'a?b', 'a#b', '*', ''])
      create(odd, '/api/bookmarks', { id })
    for (const at of ['7/comments', 'a', '..', ''])
      assert.equal(odd.lookup(LAB, `/api/bookmarks/${at}`).kind, 'not_disposable', at)
    // A redirect after a create may lead to any page.
    create(odd, '/api/orders', null, { status: 303, location: '/api/orders/thanks' })
    assert.equal(odd.lookup(LAB, '/api/orders/thanks').kind, 'not_disposable')
  })

  it('reading back its own object never costs the run the same ID in the next collection', () => {
    const ledger = new RunDisposableObjectLedger()
    const read = (pathAndQuery: string) =>
      ledger.recordReadExchange({
        ...{ origin: LAB, method: 'GET', pathAndQuery, status: 200 },
        response: decodedIdReading({ title: 't' }),
      })
    create(ledger, '/api/boards', { id: 7 })
    read('/api/boards/7')
    read('/boards/7')
    create(ledger, '/api/cards', { id: 7 })
    for (const at of ['/api/boards/7', '/api/cards/7']) {
      const target = ledger.lookup(LAB, at)
      assert.equal(target.kind, 'disposable_run_created', at)
      assert.equal(exploreWrite('DELETE', at, target).approved, true, at)
    }

    // A row that already stood at the address is not the run's, whatever it created under that ID elsewhere.
    read('/api/labels/7')
    create(ledger, '/api/labels', { id: 7 }, { status: 200 })
    const seeded = ledger.lookup(LAB, '/api/labels/7')
    assert.equal(seeded.kind, 'not_disposable')
    assert.equal(exploreWrite('DELETE', '/api/labels/7', seeded).approved, false)
  })

  it('one created object may name itself twice, but a uid beside another ID may be its owner', () => {
    const uuid = '3f2b8c1e-5d4a-4c6b-9e8f-7a6b5c4d3e2f'
    const bound = (json: unknown, id: string) => {
      const ledger = new RunDisposableObjectLedger()
      create(ledger, '/api/items', json)
      return ledger.lookup(LAB, `/api/items/${id}`).kind === 'disposable_run_created'
    }
    assert.equal(bound({ id: 9876, uid: 'x7Kq2' }, '9876'), true)
    assert.equal(bound({ data: { id: 9876, uid: 'my-item' } }, '9876'), true)
    assert.equal(bound({ id: 'x7Kq2', uuid }, uuid), true)
    assert.equal(bound({ id: 'x7Kq2', uuid }, 'x7Kq2'), true)
    assert.equal(bound({ uid: 'x7Kq2' }, 'x7Kq2'), true)

    assert.equal(bound({ id: 9876, uid: 3 }, '3'), false)
    assert.equal(bound({ id: 'my-item', uid: 3 }, '3'), false)
    // Two objects at one depth: either could be the created one.
    const pair = { item: { id: 'my-item' }, owner: { id: 3 } }
    assert.equal(bound(pair, '3'), false)
    assert.equal(bound(pair, 'my-item'), false)
  })

  describe('one row under several names binds under all of them or none', () => {
    const uuid = '3f2b8c1e-5d4a-4c6b-9e8f-7a6b5c4d3e2f'
    const mint = 'kovo_canary1234abcd'
    const read = (ledger: RunDisposableObjectLedger, pathAndQuery: string, json: unknown) =>
      ledger.recordReadExchange({
        ...{ origin: LAB, method: 'GET', pathAndQuery, status: 200 },
        response: decodedIdReading(json),
      })
    const isRunCreated = (ledger: RunDisposableObjectLedger, at: string) => {
      const target = ledger.lookup(LAB, at)
      const { approved } = exploreWrite('DELETE', at, target)
      assert.equal(approved, target.kind === 'disposable_run_created', at)
      return approved
    }

    it('a seeded, listed or addressed row never becomes the run own under its other name (pmr-105fa1b2ed89)', () => {
      const knownBy: [string, (ledger: RunDisposableObjectLedger) => void][] = [
        ['seeded', ledger => ledger.seedBaseline(LAB, ['7'])],
        ['listed', ledger => read(ledger, '/api/items', [{ id: 7 }])],
        ['addressed', ledger => read(ledger, '/items/7', { title: 't' })],
      ]
      const answers: [string, unknown, Parameters<typeof create>[3]][] = [
        ['two IDs', { id: 7, uuid }, { status: 200 }],
        ['two IDs, 201', { data: { uuid, id: 7 } }, {}],
        ['Location beside the body', { id: 7 }, { location: `/api/items/${uuid}` }],
        ['ID beside the Location', { uuid }, { location: '/api/items/7' }],
        ['uid of a found row', { id: uuid, uid: 7 }, { status: 200 }],
      ]
      for (const [how, know] of knownBy) {
        for (const [what, json, extra] of answers) {
          const ledger = new RunDisposableObjectLedger()
          know(ledger)
          create(ledger, '/api/items', json, extra)
          // The refused answer tied the two names together: showing one alone changes nothing.
          create(ledger, '/api/items', { uuid }, { status: 200 })
          for (const id of ['7', uuid])
            assert.equal(isRunCreated(ledger, `/api/items/${id}`), false, `${how}, ${what}: ${id}`)
        }
        const minted = new RunDisposableObjectLedger()
        know(minted)
        create(minted, '/api/items', { id: 7, uuid: mint }, { status: 200, mints: [mint] })
        assert.equal(isRunCreated(minted, `/api/items/${mint}`), false, how)
      }
    })

    it('a name no path can carry, a rounded one, or one in the POST route refuses the others too', () => {
      const slashed = new RunDisposableObjectLedger()
      read(slashed, '/api/items', [{ id: 'org/7' }])
      create(slashed, '/api/items', { id: 'org/7', uuid }, { status: 200 })
      assert.equal(isRunCreated(slashed, `/api/items/${uuid}`), false)

      const rounded = new RunDisposableObjectLedger()
      const location = `/api/items/${uuid}`
      create(rounded, '/api/items', { id: 2 ** 60 }, { status: 200, location })
      assert.equal(isRunCreated(rounded, location), false)

      const parent = new RunDisposableObjectLedger()
      create(parent, '/api/items/7/archive', { id: 7, uuid }, { status: 200 })
      assert.equal(isRunCreated(parent, `/api/items/7/archive/${uuid}`), false)
    })

    it('a baseline ID seeded later refuses every name of the object', () => {
      const ledger = new RunDisposableObjectLedger()
      create(ledger, '/api/items', { id: 9876, uuid })
      assert.equal(isRunCreated(ledger, `/api/items/${uuid}`), true)
      ledger.seedBaseline(LAB, ['9876'])
      assert.equal(isRunCreated(ledger, `/api/items/${uuid}`), false)
    })

    it('the run keeps both names of its own row, also when a number repeats (pmr-37897a181acb)', () => {
      const ledger = new RunDisposableObjectLedger()
      read(ledger, '/api/me', { id: 3 })
      read(ledger, '/items/1/edit', {})
      create(ledger, '/api/boards', { id: 7 })
      read(ledger, '/api/boards/7', { id: 7 })
      create(ledger, '/api/cards', { id: 7, uuid, uid: 3 })
      create(ledger, '/api/items', { id: 8 }, { location: '/api/items/8/edit' })
      create(ledger, '/api/tags', { id: mint, uid: 3 }, { status: 200, mints: [mint] })
      const own = ['boards/7', 'cards/7', `cards/${uuid}`, 'items/8', `tags/${mint}`]
      for (const at of own) assert.equal(isRunCreated(ledger, `/api/${at}`), true, at)
      // Its owner's ID is no name of the card.
      assert.equal(isRunCreated(ledger, '/api/cards/3'), false)
    })
  })

  it('fails closed on globs, nested concrete IDs and parent IDs named by the POST route', () => {
    const ledger = new RunDisposableObjectLedger()
    create(ledger, '/api/items', { id: 9876 })
    create(ledger, '/api/projects/7/archive', { id: 7 })
    assert.equal(ledger.lookup(LAB, '/api/items/*').kind, 'not_disposable')
    assert.equal(ledger.lookup(LAB, '/api/items/**').kind, 'not_disposable')
    assert.equal(ledger.lookup(LAB, '/api/items/9876/attachments/5').kind, 'not_disposable')
    assert.equal(ledger.lookup(LAB, '/api/items/9876/archive').kind, 'disposable_run_created')
    assert.equal(ledger.lookup(LAB, '/api/projects/7/archive/7').kind, 'not_disposable')
  })
})

describe('sharedReconStateChangeRefusal admits disposable local-lab explore writes only', () => {
  const ledger = new RunDisposableObjectLedger()
  ledger.seedBaseline(LAB, ['7'])
  create(ledger, '/api/items', { id: 9876 })
  create(ledger, '/api/invoices', { invoice: { id: 5001 } })
  create(ledger, '/api/admin/users', { id: 9877 })

  it('Arm A: DELETE / PATCH of a run-created object is admitted', () => {
    assert.deepEqual(
      exploreWrite('DELETE', '/api/items/9876', ledger.lookup(LAB, '/api/items/9876')),
      {
        approved: true,
        via: 'local_lab',
      },
    )
    const patch = exploreWrite(
      'PATCH',
      '/api/invoices/5001',
      ledger.lookup(LAB, '/api/invoices/5001'),
      '{"memo":"recon"}',
    )
    assert.deepEqual(patch, { approved: true, via: 'local_lab' })
  })

  it('Arm B: a benign POST create on a high-risk subject route is admitted', () => {
    assert.deepEqual(
      exploreWrite('POST', '/api/invoices', NOT_DISPOSABLE_TARGET, '{"memo":"recon"}'),
      {
        approved: true,
        via: 'local_lab',
      },
    )
  })

  it('seeded rows, destructive RPC, privilege / credential routes and multipart stay refused', () => {
    const refused = [
      exploreWrite('DELETE', '/api/entries/7', ledger.lookup(LAB, '/api/entries/7')),
      exploreWrite(
        'PATCH',
        '/api/invoices/7',
        ledger.lookup(LAB, '/api/invoices/7'),
        '{"memo":"x"}',
      ),
      exploreWrite('POST', '/api/rpc/organisation.delete', NOT_DISPOSABLE_TARGET, '{"id":"org_1"}'),
      exploreWrite('DELETE', '/api/admin/users/9877', ledger.lookup(LAB, '/api/admin/users/9877')),
      exploreWrite('POST', '/api/roles', NOT_DISPOSABLE_TARGET, '{"name":"x"}'),
      exploreWrite('POST', '/api/users/reset-password', NOT_DISPOSABLE_TARGET, '{"email":"a@b.c"}'),
      exploreWrite('DELETE', '/api/items/9876', NOT_DISPOSABLE_TARGET),
      exploreWrite(
        'POST',
        '/api/invoices',
        NOT_DISPOSABLE_TARGET,
        '--b\r\nContent-Disposition: form-data; name="f"\r\n\r\nx\r\n--b--\r\n',
        { 'content-type': 'multipart/form-data; boundary=b' },
      ),
    ]
    for (const verdict of refused) {
      assert.equal(verdict.approved, false)
      assert.equal(verdict.via, 'local_lab_recon_refused')
      assert.equal(verdict.refusal?.code, 'shared_recon_destructive_refused')
    }
  })

  it('admitted arms still clear the query / body carrier scan (pmr-dd5f9b13747c)', () => {
    const run = ledger.lookup(LAB, '/api/invoices/5001')
    const refused = [
      // Arm B: high-risk POST create whose body or query carries a privilege / destructive field.
      exploreWrite('POST', '/api/invoices', NOT_DISPOSABLE_TARGET, '{"memo":"x","isAdmin":true}'),
      exploreWrite('POST', '/api/invoices', NOT_DISPOSABLE_TARGET, '{"action":"delete","id":7}'),
      exploreWrite('POST', '/api/invoices?role=owner', NOT_DISPOSABLE_TARGET, '{"memo":"x"}'),
      exploreWrite('POST', '/api/invoices', NOT_DISPOSABLE_TARGET, '{"memo":'),
      // Arm A: run-created object, but the body carries a privilege / destructive field.
      exploreWrite('PATCH', '/api/invoices/5001', run, '{"role":"admin"}'),
      exploreWrite('PATCH', '/api/invoices/5001', run, '{"op":"purge"}'),
    ]
    for (const verdict of refused) {
      assert.equal(verdict.approved, false)
      assert.equal(verdict.via, 'local_lab_recon_refused')
      assert.equal(verdict.refusal?.code, 'shared_recon_destructive_refused')
    }
  })

  it('an isolated prove round stays unrestricted and the refusal text names the disposable admission', () => {
    const prove = authorizeStateChange({
      origin: LAB,
      method: 'DELETE',
      pathAndQuery: '/api/entries/7',
      context: { hopCustody: 'isolated_prove' },
      localLabAutoApproval: true,
    })
    assert.deepEqual(prove, { approved: true, via: 'local_lab' })
    const verdict = exploreWrite('DELETE', '/api/entries/7', NOT_DISPOSABLE_TARGET)
    assert.ok(verdict.refusal)
    const decision = sharedReconDestructiveRefused(
      'DELETE',
      '/api/entries/7',
      verdict.refusal,
      'prove_or_fork',
    )
    assert.equal(decision.kind, 'denied')
    assert.match(decision.kind === 'denied' ? decision.message : '', /freshly POST-created/)
  })
})

describe('isPrivilegeOrCredentialPath', () => {
  it('a malformed % never re-admits an encoded privilege route the lab refused', () => {
    const post = (path: string) => exploreWrite('POST', path, NOT_DISPOSABLE_TARGET, '{"memo":"x"}')
    assert.equal(post('/api/caf%C3%A9/billing').approved, true)
    assert.equal(post('/api/%61dmin/billing').approved, false)
    assert.equal(post('/api/%61dmin/billing/%zz').approved, false)
    assert.equal(post('/api/%61dmin/%zz').approved, false)
  })

  it('flags privilege / credential subjects at word boundaries and worker globs', () => {
    for (const path of [
      '/api/admin/users',
      '/api/userRoles/1',
      '/api/reset-password',
      '/api/apikeys',
      '/api/x/*',
    ]) {
      assert.equal(isPrivilegeOrCredentialPath(path), true, path)
    }
    for (const path of ['/api/invoices/5001', '/api/items/9876', '/api/entries']) {
      assert.equal(isPrivilegeOrCredentialPath(path), false, path)
    }
  })
})

type Phase0Frame = RunDisposableObjectSeeds['phase0Frames'][number]

const phase0Frame = (over: Partial<Phase0Frame>): Phase0Frame => ({
  ...{ origin: LAB, method: 'GET', pathAndQuery: '/api/home', status: 200, entityIds: [] },
  ...{ responseHeaders: {}, rawResponseBody: null, responseBodyTruncated: false },
  ...over,
})

describe('rows seen on the wire before the session are baseline whatever their ID looks like', () => {
  const ledgerAfter = (frame: Partial<Phase0Frame>): RunDisposableObjectLedger => {
    const port = openRunDisposableObjects({
      ...{ environment: 'local-lab', approvedOrigins: [LAB], personas: new Map() },
      phase0Frames: [phase0Frame(frame)],
    })
    assert.ok(port.kind === 'tracked')
    return port.ledger
  }
  // `entityIds` stays empty below: its grammar takes neither ID.
  for (const id of ['V1StGXR8_Z', 'general']) {
    const at = `/api/boards/${id}`
    const bodies: [string, Partial<Phase0Frame>][] = [
      ['listed', { pathAndQuery: '/api/boards', rawResponseBody: JSON.stringify([{ id }]) }],
      ['named by a write', { method: 'POST', rawResponseBody: JSON.stringify({ board: { id } }) }],
      ['addressed', { pathAndQuery: at, rawResponseBody: '{"title":"t"}' }],
    ]
    for (const [how, frame] of bodies)
      it(`${id}, ${how}: a create answer naming it never makes it the run's own`, () => {
        const ledger = ledgerAfter(frame)
        create(ledger, '/api/boards', { id })
        assert.equal(ledger.lookup(LAB, at).kind, 'not_disposable')
        create(ledger, '/api/boards', { id: 'fresh-one' })
        assert.equal(ledger.lookup(LAB, '/api/boards/fresh-one').kind, 'disposable_run_created')
      })
  }

  it('a listing the host could not read in full binds a 201 only', () => {
    for (const frame of [
      { rawResponseBody: '[{"id":"gen', responseBodyTruncated: true },
      { rawResponseBody: '<a href="/api/boards/general">General</a>' },
    ]) {
      const ledger = ledgerAfter({ pathAndQuery: '/api/boards', ...frame })
      create(ledger, '/api/boards', { id: 'general' }, { status: 200 })
      assert.equal(ledger.lookup(LAB, '/api/boards/general').kind, 'not_disposable')
      create(ledger, '/api/boards', { id: 'fresh-one' })
      assert.equal(ledger.lookup(LAB, '/api/boards/fresh-one').kind, 'disposable_run_created')
    }
  })
})

describe('P24-BS1b: run session seeds + live egress feed + production v9 grant (end to end)', () => {
  function labGrant(disposableObjects: RunDisposableObjectPort) {
    const { store, events } = realRunStore(after, {
      project: { environment: 'local-lab' },
      runs: [
        {
          ...{ id: 'run-lab', approved: ['c1'], capabilityTier: 3, approvalPolicy: 'auto_review' },
          candidates: [{ id: 'c1', origin: LAB, source: 'seed', thirdParty: false }],
          ...{ scopeRevision: 1, maxRpsPerOrigin: 10 },
        },
      ],
    })
    store.db
      .insert(assignments)
      .values({
        ...{ id: 'asg-lab', runId: 'run-lab', phase: 'investigation', status: 'running' },
        ...{ scopeRevision: 1, goalRevision: 0, sessionId: 's', title: 't', objective: 'o' },
        ...{ parentFactIds: [], sourceOrigins: [LAB], createdAt: 1 },
      })
      .run()
    const host = {
      storage: store,
      canaryBroker: {},
      signal: new AbortController().signal,
      permitted: () => true,
    } as unknown as LiveRunGraph
    const grant = buildV9Grant(
      host,
      store.run('run-lab'),
      'asg-lab',
      new Map(),
      [],
      'prove_or_fork',
      disposableObjects,
    )
    return { approve: grant.isStateChangeApproved!, events }
  }
  const explore = (body: string | null = null): StateChangeApprovalContext => ({
    hopCustody: 'shared_explore',
    body,
    headers: body !== null ? { 'content-type': 'application/json' } : {},
  })
  const egress = (
    port: RunDisposableObjectPort,
    method: string,
    pathAndQuery: string,
    status: number,
    responseJson: unknown,
    respHeaders: Record<string, string> = {},
  ) =>
    feedDisposableObjects(
      port,
      {},
      {
        ...{ origin: LAB, method, pathAndQuery, status, respHeaders, finalOrigin: LAB },
        ...{ body: JSON.stringify(responseJson) ?? '', bodyTruncated: false },
      },
      responseJson,
      `ex-${method}-${pathAndQuery}`,
    )

  it('admits DELETE / PATCH on an egress-created object (evented), refuses seeded / read-observed IDs', t => {
    const prior = process.env.KOVO_ALLOW_LOCAL_LAB
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
    t.after(() => {
      if (prior === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
      else process.env.KOVO_ALLOW_LOCAL_LAB = prior
    })
    const seeds = {
      approvedOrigins: [LAB],
      phase0Frames: [],
      personas: new Map(),
    }
    assert.equal(
      openRunDisposableObjects({ ...seeds, environment: 'public' }),
      UNTRACKED_DISPOSABLE_OBJECTS,
    )
    const port = openRunDisposableObjects({
      environment: 'local-lab',
      approvedOrigins: [LAB],
      personas: new Map([
        [
          'alice',
          {
            canaryMarkers: ['cnry_a1'],
            plantedRows: [{ plaintext: 'cnry_a1', table: 'items', pk: '41' }],
          },
        ],
      ]),
      phase0Frames: [phase0Frame({ entityIds: ['43'] })],
    })
    // The run reads a seeded list, then creates two objects (JSON body + same-origin Location redirect).
    egress(port, 'GET', '/api/items', 200, [{ id: 44 }])
    egress(port, 'POST', '/api/items', 201, { id: 9876 })
    egress(port, 'POST', '/api/invoices', 303, undefined, { Location: `${LAB}/api/invoices/5001` })
    // A create echoing a seeded / read-observed ID never makes it disposable.
    egress(port, 'POST', '/api/items', 201, { id: 44 })
    const { approve, events } = labGrant(port)

    assert.deepEqual(approve(LAB, 'DELETE', '/api/items/9876', explore()), { kind: 'approved' })
    assert.deepEqual(approve(LAB, 'PATCH', '/api/invoices/5001', explore('{"memo":"x"}')), {
      kind: 'approved',
    })
    const admitted = events('v9.local_lab_disposable_write_admitted')
    assert.equal(admitted.length, 2)
    assert.equal(admitted[0]?.detail.collectionPath, '/api/items')
    assert.equal(admitted[0]?.detail.createdByExchangeId, 'ex-POST-/api/items')

    for (const id of ['41', '43', '44']) {
      const verdict = approve(LAB, 'DELETE', `/api/items/${id}`, explore())
      assert.equal(verdict.kind, 'denied', id)
      assert.equal(
        verdict.kind === 'denied' ? verdict.reason : null,
        'shared_recon_destructive_refused',
      )
    }
    // An untracked run and a forged caller-supplied attestation stay refused: the host stamps the target.
    const untracked = labGrant(UNTRACKED_DISPOSABLE_OBJECTS)
    assert.equal(untracked.approve(LAB, 'DELETE', '/api/items/9876', explore()).kind, 'denied')
    const forged: StateChangeApprovalContext = {
      ...explore(),
      disposableTarget: {
        kind: 'disposable_run_created',
        collectionPath: '/api/items',
        resourceId: '41',
        createdByExchangeId: 'forged',
      },
    }
    assert.equal(approve(LAB, 'DELETE', '/api/items/41', forged).kind, 'denied')
    assert.equal(untracked.events('v9.local_lab_disposable_write_admitted').length, 0)
  })
})
