/**
 * A redirect that stores a cookie, and a write answered by Post/Redirect/Get, stay in front of the model as raw facts
 * (Rung 1, `$0`, no internal mocks): real tap projection, surface adapter, ledger, checkpoint and board. Each comes with
 * its clean twin.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { redirectTargetOf } from '../src/server/core/http/redirect-location.ts'
import { parseVariantOperationKey } from '../src/server/core/url/lead-operation-key.ts'
import { rootFrontierOf } from '../src/server/engine/coding-swarm/root-surface-facts.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import {
  parseSurfaceCheckpoint,
  surfaceCheckpointOf,
} from '../src/server/engine/coding-swarm/seam-surface-checkpoint.ts'
import { servedLeadRowsOf } from '../src/server/engine/coding-swarm/served-lead-rows.ts'
import {
  openActedWritesOf,
  openOpOf,
  owingOf,
} from '../src/server/engine/coding-swarm/unproved-operations.ts'
import { tappedHop } from './helpers/route-hops.ts'
import { factBoundBoard } from './helpers/swarm-board-test-factory.ts'

const APP = 'http://app-a.test'
const SESSION = 'sid=issued-1; Path=/; HttpOnly'
const CALLBACK = 'GET /auth/oidc/callback'
const PAST = 'Expires=Thu, 01 Jan 1970 00:00:00 GMT'

function effectOf(location: string, setCookie?: string, date?: string) {
  const headers = {
    location,
    ...(setCookie === undefined ? {} : { 'Set-Cookie': setCookie }),
    ...(date === undefined ? {} : { Date: date }),
  }
  const to = redirectTargetOf({ status: 302, headers, requestUrl: `${APP}/x` }, part => part)
  assert.ok(to?.kind === 'route')
  return to.effect
}

function surface(ledger = new RunSurfaceLedger()) {
  const adapter = new RunSurfaceAdapter({
    ...{ target: APP, ledger, counter: () => {}, onAnomaly: () => {} },
    personas: [
      { id: 'mia', authenticated: true },
      { id: 'bob', authenticated: true },
      { id: 'anonymous', authenticated: false },
    ],
  })
  let n = 0
  return {
    ledger,
    send: (
      op: string,
      persona: string,
      status: number,
      answer: { location?: string; setCookie?: string } = {},
    ) => {
      const [method = '', path = ''] = op.split(' ')
      const sent = { url: `${APP}${path}`, method, persona, status, exchangeId: `x${++n}` }
      adapter.recordHop(tappedHop({ ...sent, ...answer }))
    },
    /** The kernel refuted the access claim of `persona`. */
    refute: (op: string, persona: string) => {
      const [method = '', path = ''] = op.split(' ')
      const out = ledger.recordProve({
        ...{ origin: APP, method, path, oracle: 'intra_tenant_rbac', persona },
        ...{ attestedOwners: [], wireObservedServedIdParams: [] },
        verdict: { kind: 'kernel_judged', outcome: 'enforced_control' },
        reasonCode: 'public_operation_veto',
      })
      assert.equal(out.kind, 'recorded')
    },
    row: (op: string) => {
      const row = adapter.tally().open.find(r => `${r.method} ${r.pathTemplate}` === op)
      assert.ok(row !== undefined, op)
      return row
    },
    redirectOps: () => rootFrontierOf(adapter.tally()).unprovedRedirectOps,
    /** The acted writes, and those of them whose access claim is open. */
    actedWrites: () => openActedWritesOf(adapter.tally().open).map(openOpOf),
    servedWrites: () => owingOf(openActedWritesOf(adapter.tally().open), 'authz').map(openOpOf),
    /** The routes of the `served_2xx` rows that one anchored lead on each of `routes` gets. */
    leadRows: (...routes: string[]) => {
      const { board } = factBoundBoard()
      for (const route of routes) {
        const key = parseVariantOperationKey(route)
        assert.ok(key !== null)
        const names = { origin: null, route: key, oracle: 'intra_tenant_rbac' } as const
        board.postLead('w1', 'src', `no guard on ${route}`, { kind: 'model_authored' }, names)
      }
      const surface = () => ledger.snapshot()
      return servedLeadRowsOf(board.leads.openRows(), () => true, surface).map(r => r.op)
    },
  }
}

const checkpointOf = (ledger: RunSurfaceLedger): string =>
  JSON.stringify(surfaceCheckpointOf(ledger.snapshot()))

function resumedFrom(checkpoint: string) {
  const read = parseSurfaceCheckpoint(JSON.parse(checkpoint))
  assert.ok(read.kind === 'loaded')
  const ledger = new RunSurfaceLedger()
  ledger.restore(read.surface)
  return surface(ledger)
}

describe('the effect of a redirect', () => {
  it('is an issued cookie when the answer stores one', () => {
    for (const cookie of [
      SESSION,
      `${SESSION}; Max-Age=3600`,
      `${SESSION}; Max-Age=60; ${PAST}`,
      `old=; Max-Age=0, ${SESSION}`,
      `sid=; ${PAST}\n${SESSION}`,
      `${SESSION}\nsid=; Path=/; Domain=app-a.test; Max-Age=0`,
    ])
      assert.equal(effectOf('/', cookie), 'session_cookie_issued', cookie)
  })

  it('reads Expires against the Date of the answer', () => {
    const cookie = `${SESSION}; Expires=Wed, 01 Jan 2020 01:00:00 GMT`
    assert.equal(effectOf('/', cookie, 'Wed, 01 Jan 2020 00:00:00 GMT'), 'session_cookie_issued')
    assert.equal(effectOf('/', cookie, 'Wed, 01 Jan 2020 02:00:00 GMT'), 'none')
  })

  it('clean twin: no cookie, a cleared one or one a browser rejects leaves the target to tell', () => {
    for (const cookie of [
      undefined,
      'sid=; Path=/',
      'sid=""; Path=/',
      'sid=gone; Max-Age=0',
      'sid=gone; Max-Age=-1',
      `sid=gone; ${PAST}`,
      `${SESSION}\nsid=; Path=/; Max-Age=0`,
      '__Host-sid=issued-1; Path=/',
      'HttpOnly',
    ]) {
      assert.equal(effectOf('/login', cookie), 'sign_in_bounce', cookie ?? 'no cookie')
      assert.equal(effectOf('/', cookie), 'none', cookie ?? 'no cookie')
    }
  })
})

describe('a signed-out redirect that stores a cookie', () => {
  it('is a redirect-only operation with an open access claim, across a checkpoint too', () => {
    const s = surface()
    s.send(CALLBACK, 'anonymous', 302, { location: '/', setCookie: SESSION })
    for (const run of [s, resumedFrom(checkpointOf(s.ledger))]) {
      assert.equal(run.row(CALLBACK).personaCoverage, 'redirect_only')
      assert.deepEqual(run.redirectOps(), [CALLBACK])
    }
    assert.ok(!checkpointOf(s.ledger).includes('issued-1'), 'the value never surfaces')
  })

  it('stays a fact after the verdict of another persona, until its own', () => {
    const s = surface()
    s.send(CALLBACK, 'anonymous', 302, { location: '/', setCookie: SESSION })
    s.refute(CALLBACK, 'bob')
    const facts = () => [s.redirectOps(), s.row(CALLBACK).accessOpen]
    assert.deepEqual(facts(), [[], [{ persona: 'anonymous', reason: 'anonymous_untested' }]])
    s.refute(CALLBACK, 'anonymous')
    assert.deepEqual(facts(), [[], undefined])
  })

  it('clean twin: a sign-in bounce, with or without a cookie, and a plain redirect stay unserved', () => {
    for (const answer of [
      { location: '/login' },
      { location: '/login', setCookie: 'sid=; Max-Age=0' },
      { location: '/login', setCookie: 'visitor=v1; Path=/' },
      { location: '/welcome' },
      { location: '/welcome', setCookie: 'sid=; Max-Age=0' },
      { location: '/auth/oidc/callback', setCookie: SESSION },
    ]) {
      const s = surface()
      s.send(CALLBACK, 'anonymous', 302, answer)
      assert.equal(s.row(CALLBACK).personaCoverage, 'unserved', JSON.stringify(answer))
      assert.deepEqual(s.redirectOps(), [])
    }
  })

  it('a checkpoint saved with the older reading still loads', () => {
    const s = surface()
    s.send('GET /a', 'anonymous', 302, { location: '/login' })
    s.send('GET /b', 'mia', 302, { location: '/c' })
    const older = checkpointOf(s.ledger)
      .replace('"effect":"sign_in_bounce"', '"bounce":"sign_in"')
      .replace('"effect":"none"', '"bounce":"none"')
    assert.equal(older.split('"bounce"').length, 3)
    const { operations } = resumedFrom(older).ledger.snapshot()
    assert.deepEqual(
      operations.flatMap(o => o.answers.map(a => a.redirectTarget?.effect)),
      ['sign_in_bounce', 'none'],
    )
  })
})

describe('a write answered by Post/Redirect/Get', () => {
  const WRITES = ['PATCH /profile', 'POST /admin/config']

  it('is an unproved served write and gives its lead a row, beside the 2xx ones', () => {
    const s = surface()
    s.send(WRITES[0]!, 'mia', 302, { location: '/profile/view' })
    s.send(WRITES[1]!, 'mia', 303, { location: '/admin', setCookie: SESSION })
    s.send('DELETE /notes', 'mia', 204)
    assert.deepEqual(s.servedWrites(), ['DELETE /notes', ...WRITES])
    assert.deepEqual(s.leadRows(...WRITES, 'DELETE /notes'), [...WRITES, 'DELETE /notes'])
    s.refute(WRITES[0]!, 'mia')
    assert.deepEqual(s.servedWrites(), ['DELETE /notes', WRITES[1]], 'a settled claim leaves')
    assert.deepEqual(s.actedWrites(), ['DELETE /notes', ...WRITES], 'its other claims stay')
  })

  it('clean twin: a write bounced to a sign-in, moved on, or a redirected read is neither', () => {
    const s = surface()
    s.send('POST /bounced', 'mia', 302, { location: '/login' })
    s.send('POST /cleared', 'mia', 302, { location: '/login', setCookie: 'sid=; Max-Age=0' })
    s.send('POST /visitor', 'anonymous', 302, { location: '/login', setCookie: 'v=1' })
    s.send('POST /moved', 'mia', 307, { location: '/v2/moved' })
    s.send('GET /read', 'mia', 302, { location: '/other' })
    s.send('POST /nowhere', 'mia', 302)
    for (const op of ['POST /bounced', 'POST /cleared', 'POST /visitor'])
      assert.deepEqual(s.row(op).actedBasis, { kind: 'not_acted' }, op)
    assert.deepEqual(s.actedWrites(), [])
    const ops = [
      'POST /bounced',
      'POST /cleared',
      'POST /visitor',
      'POST /moved',
      'GET /read',
      'POST /nowhere',
    ]
    assert.deepEqual(s.leadRows(...ops), [])
  })

  it('clean twin: an earlier session alone gives a lead no row', () => {
    const s = surface()
    s.send(WRITES[0]!, 'mia', 302, { location: '/profile/view' })
    assert.deepEqual(resumedFrom(checkpointOf(s.ledger)).leadRows(WRITES[0]!), [])
  })
})
