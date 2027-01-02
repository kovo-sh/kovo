/**
 * One reading of what the app acted on (`ActedBasis`) feeds every open-work list (Rung 1, `$0`, no internal mocks: real tap
 * projection, adapter, ledger and board):
 *   - a verdict on access control hides no other open claim of an operation the app acted on;
 *   - a `GET` that issued a session by redirect is listed like a write, and gives its lead a row;
 *   - a plain read of one persona is listed like any other;
 *   - a bounce to a login challenge and a settled write are named nowhere.
 */
import { NO_PROVES } from './helpers/root-surface-host.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { parseVariantOperationKey } from '../src/server/core/url/lead-operation-key.ts'
import {
  FRESH_OPEN_WORK,
  renderRootOpenWork,
  rootOpenWorkOf,
} from '../src/server/engine/coding-swarm/root-open-work-lines.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { servedLeadRowsOf } from '../src/server/engine/coding-swarm/served-lead-rows.ts'
import {
  openActedWritesOf,
  openOpOf,
} from '../src/server/engine/coding-swarm/unproved-operations.ts'
import { differentialsOf } from '../src/server/engine/coding-swarm/seam-surface-anomaly.ts'
import { signInMountsOf } from '../src/server/core/http/prg-write-redirect.ts'
import { closingVerdictOf } from './helpers/closing-verdict.ts'
import { declareClosedSchema } from './helpers/closed-schema.ts'
import { tappedHop } from './helpers/route-hops.ts'
import { factBoundBoard } from './helpers/swarm-board-test-factory.ts'

const APP = 'http://app-a.test'
const COOKIE = 'sid=issued-1; Path=/; HttpOnly'
const CALLBACK = 'GET /auth/oidc/callback'
const JOB = 'POST /admin/job'

function surface() {
  const ledger = new RunSurfaceLedger()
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
    adapter,
    ledger,
    /** One answered request; returns its exchange id. */
    send(
      op: string,
      persona: string,
      status: number,
      answer: { location?: string; setCookie?: string } = {},
    ): string {
      const [method = '', path = ''] = op.split(' ')
      const exchangeId = `x${++n}`
      const sent = { url: `${APP}${path}`, method, persona, status, exchangeId }
      adapter.recordHop(tappedHop({ ...sent, ...answer }))
      return exchangeId
    },
    /** The claim of each of `oracles` closed for `persona` (`closingVerdictOf`). */
    settle(op: string, persona: string, ...oracles: string[]) {
      const [method = '', path = ''] = op.split(' ')
      for (const oracle of oracles) {
        const out = ledger.recordProve({
          ...{ origin: APP, method, path, oracle, persona },
          ...{ attestedOwners: [], wireObservedServedIdParams: [] },
          ...closingVerdictOf(oracle),
        })
        assert.equal(out.kind, 'recorded')
      }
    },
    bound: (op: string) => declareClosedSchema(ledger, APP, op),
    basis: (op: string) =>
      adapter.tally().open.find(r => openOpOf(r) === op)?.actedBasis.kind ?? 'no open row',
    /** The rows of the `[host facts]` line a fresh session reads (`''`: no line). */
    named: () =>
      /unproved_served_claims=\d+ \[(.*)\]/.exec(
        renderRootOpenWork(rootOpenWorkOf(adapter.tally(), [], [], NO_PROVES), FRESH_OPEN_WORK),
      )?.[1] ?? '',
    writes: () => openActedWritesOf(adapter.tally().open).map(openOpOf),
    /** Whether an anchored lead on `route` gets a `served_2xx` row. */
    hasLeadRow(route: string): boolean {
      const { board } = factBoundBoard()
      const key = parseVariantOperationKey(route)
      assert.ok(key !== null)
      const names = { origin: null, route: key, oracle: 'intra_tenant_rbac' } as const
      board.postLead('w1', 'src', `no guard on ${route}`, { kind: 'model_authored' }, names)
      const surface = () => ledger.snapshot()
      return servedLeadRowsOf(board.leads.openRows(), () => true, surface).length > 0
    },
  }
}

describe('a GET that issues a session by redirect', () => {
  // `/auth/session` is an auth page and no login challenge: the sign-in went on.
  for (const location of ['/auth/complete', '/auth/session', '/login/mfa'])
    it(`TP: stays listed under protocol_state once access control is settled (${location})`, () => {
      const s = surface()
      s.send(CALLBACK, 'anonymous', 302, { location, setCookie: COOKIE })
      assert.equal(s.basis(CALLBACK), 'credential_issuing_3xx')
      const ALL = '(authz,input_execution,header_contract,cross_site,protocol_state)'
      const reach = 'coverage=redirect_only served=none untested=mia,bob'
      assert.equal(s.named(), `${CALLBACK} ${ALL} ${reach} proves=0`)
      s.settle(CALLBACK, 'anonymous', 'intra_tenant_rbac')
      assert.equal(s.named(), `${CALLBACK} ${ALL.replace('authz,', '')} ${reach} proves=1`)
      assert.equal(s.hasLeadRow(CALLBACK), true)
      assert.deepEqual(s.writes(), [], 'it is no write')
    })

  it('clean twin: a bounce to a login challenge is not surfaced, signed in or not', () => {
    for (const persona of ['anonymous', 'mia'])
      for (const answer of [
        { location: '/auth/login' },
        { location: '/auth/login', setCookie: 'visitor=v1; Path=/' },
        { location: '/login?next=%2Forders', setCookie: 'visitor=v1; Path=/' },
      ]) {
        const s = surface()
        s.send(CALLBACK, persona, 302, answer)
        const label = `${persona} ${JSON.stringify(answer)}`
        assert.equal(s.basis(CALLBACK), 'not_acted', label)
        assert.equal(s.named(), '', label)
        assert.equal(s.hasLeadRow(CALLBACK), false, label)
      }
  })
})

describe('a write the app acted on', () => {
  const ANSWERS = [
    ['served_2xx', 200, {}, 'coverage=single_persona_2xx served=mia'],
    ['prg_write_3xx', 303, { location: '/admin/jobs' }, 'coverage=redirect_only served=none'],
  ] as const
  for (const [basis, status, answer, reach] of ANSWERS)
    it(`TP: stays listed under input_execution once access control is settled (${basis})`, () => {
      const s = surface()
      s.send(JOB, 'mia', status, answer)
      assert.equal(s.basis(JOB), basis)
      s.settle(JOB, 'mia', 'intra_tenant_rbac', 'header_contract')
      assert.equal(s.named(), `${JOB} (input_execution) ${reach} untested=anonymous,bob proves=2`)
      assert.deepEqual(s.writes(), [JOB])
    })

  it('clean twin: it leaves every list once each claim is settled', () => {
    const s = surface()
    s.send(JOB, 'mia', 200)
    s.bound(JOB)
    s.settle(JOB, 'mia', 'intra_tenant_rbac', 'header_contract', 'xss_stored')
    assert.equal(s.named(), '')
    assert.deepEqual(s.writes(), [])
  })

  it('clean twin: a refused write and one bounced to a sign-in are no acted write', () => {
    const s = surface()
    s.send(JOB, 'bob', 403)
    s.send('POST /orders', 'mia', 302, { location: '/login' })
    assert.equal(s.named(), '')
    assert.deepEqual(s.writes(), [])
  })
})

describe('a read served to one persona', () => {
  it('TP: is named beside the writes, in the order served', () => {
    const s = surface()
    s.send('GET /token', 'mia', 200, { setCookie: COOKIE })
    const writeExchangeId = s.send('PATCH /profile', 'bob', 200)
    const sinkExchangeId = s.send('GET /members', 'mia', 200)
    s.adapter.noteSinkLandings([
      {
        ...{ writeOp: 'PATCH /profile', field: 'bio', sinkMethod: 'GET', sinkPage: '/members' },
        ...{ viewer: 'mia', context: { kind: 'text', element: 'p' }, excerpt: '[mint]' },
        ...{ writeExchangeId, sinkExchangeId, presentBeforeWrite: false, universe: 'canonical' },
      },
    ])
    assert.deepEqual(
      s
        .named()
        .split('; ')
        .map(row => row.replace(/ \(.*/, '')),
      ['PATCH /profile', 'GET /token', 'GET /members'],
    )
  })

  it('TP: a plain one is named with its open claims, as the counts have it', () => {
    const s = surface()
    for (const path of ['/about', '/profile', '/help']) s.send(`GET ${path}`, 'mia', 200)
    const ALL =
      '(authz,input_execution,header_contract,disclosure) coverage=single_persona_2xx served=mia untested=anonymous,bob proves=0'
    assert.equal(s.named(), `GET /about ${ALL}; GET /profile ${ALL}; GET /help ${ALL}`)
    assert.equal(s.adapter.tally().openWork.unprovedReadsCount, 3)
  })
})

describe('a signed-out write answered by Post/Redirect/Get', () => {
  const ITEMS = 'POST /items'
  const [FILE, OTHER] = ['src/routes/items.ts', 'src/routes/tags.ts']

  function app() {
    const s = surface()
    for (const [op, at] of [
      [ITEMS, `${FILE}:3`],
      ['DELETE /items/:id', `${FILE}:9`],
      ['DELETE /tags/:id', `${OTHER}:4`],
    ] as const) {
      const [method = '', path = ''] = op.split(' ')
      const route = { origin: APP, method, path }
      s.ledger.recordDiscovery({ source: 'source_attested', ...route })
      assert.equal(s.ledger.recordSourceHandler(route, at, '').kind, 'recorded')
    }
    return {
      ...s,
      anonymousFacts: () => {
        const { operations, mounts } = s.ledger.snapshot()
        return operations.flatMap(o =>
          differentialsOf(o.identity, o.answers, 3, signInMountsOf(mounts)).flatMap(d =>
            d.kind.startsWith('anon_') ? [d.kind] : [],
          ),
        )
      },
      besideOf: () =>
        Object.fromEntries(
          s.adapter
            .coverage()
            .unsent_mutating_ops.map(r => [r.op, [...r.handlerFileSiblingsActed]]),
        ),
    }
  }

  for (const status of [302, 303])
    for (const location of ['/items/1', '/thanks', '/', '/lists/7/items'])
      it(`TP: ${status} to ${location} is an acted write, named beside the unsent ones of its file`, () => {
        const s = app()
        s.send(ITEMS, 'anonymous', status, { location })
        assert.equal(s.basis(ITEMS), 'prg_write_3xx')
        assert.deepEqual(s.writes(), [ITEMS])
        assert.deepEqual(s.anonymousFacts(), ['anon_prg_write'])
        assert.deepEqual(s.besideOf(), { 'DELETE /items/:id': [ITEMS], 'DELETE /tags/:id': [] })
      })

  for (const [label, status, location] of [
    ['a login bounce', 302, '/login'],
    ['a login bounce that names the way back', 302, '/login?next=%2Fitems'],
    ['a trailing-slash redirect', 302, '/items/'],
    ['a same-path bounce', 303, '/items'],
    ['a same-path bounce on a full URL', 303, `${APP}/items`],
    ['the same route under a mount', 302, '/en/items'],
    ['a move of the request', 307, '/thanks'],
  ] as const)
    it(`clean twin: ${label} acted on nothing`, () => {
      const s = app()
      s.send(ITEMS, 'anonymous', status, { location })
      assert.equal(s.basis(ITEMS), 'not_acted')
      assert.deepEqual(s.writes(), [])
      assert.deepEqual(s.anonymousFacts(), [])
      assert.deepEqual(s.besideOf()['DELETE /items/:id'], [])
    })

  it('clean twin: a login bounce that stored a visitor cookie, and a read sent on, are no write', () => {
    const s = app()
    s.send(ITEMS, 'anonymous', 302, { location: '/login', setCookie: 'visitor=v1; Path=/' })
    s.send('GET /old', 'anonymous', 302, { location: '/new' })
    assert.deepEqual(s.writes(), [])
    assert.deepEqual(s.anonymousFacts(), [])
  })
})
