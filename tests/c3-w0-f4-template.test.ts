/**
 * C3 W0 F4 (Rung 1, hermetic, `$0`, < 5s), over the REAL `SwarmRouteLedger` and hop tap: a live read on a slug path
 * joins the declared write templates it instantiates, with its concrete path as the exemplar, and no template match
 * ever retires an unprobed parameterized template.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import {
  noWriteSiblingRowsOf,
  unprobedWriteRoutesOf,
} from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import { SwarmRouteLedger } from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'
import { type HopSpec, tappedHop } from './helpers/route-hops.ts'

const JOINED = 'route_ledger.template_joined_write_siblings'

function ledgerOf(declared: readonly string[]) {
  const counters = new Map<string, number>()
  const ledger = new SwarmRouteLedger({
    target: 'http://app-a.test',
    counter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
    personas: [{ id: 'alice', authenticated: true, tenant: 't1', role: 'member' }],
    onAnomaly: () => {},
  })
  ledger.seedDeclaredRoutes(
    declared.map(op => {
      const [method, pathTemplate] = op.split(' ') as [string, string]
      return { method, pathTemplate }
    }),
  )
  let n = 0
  const send = (method: string, path: string, status: number, o: Partial<HopSpec> = {}) =>
    ledger.recordHop(
      tappedHop({
        exchangeId: `x${++n}`,
        persona: 'alice',
        method,
        url: `http://app-a.test${path}`,
        status,
        ...o,
      }),
    )
  const rows = () => noWriteSiblingRowsOf(ledger.coverage())
  return { ledger, send, rows, joined: () => counters.get(JOINED) ?? 0 }
}

const REPO = '/orgs/{org}/repos/{repo}'
const REPO_OPS = [`GET ${REPO}`, `PATCH ${REPO}`, `DELETE ${REPO}`]

describe('slug paths join their declared write siblings', () => {
  test('GET /orgs/acme/repos/core (200) joins PATCH and DELETE with the live exemplar', () => {
    const { ledger, send, rows, joined } = ledgerOf([...REPO_OPS, 'POST /audit'])
    send('GET', '/orgs/acme/repos/core', 200)
    assert.deepEqual(rows(), [
      {
        op: 'GET /orgs/acme/repos/core',
        liveExemplar: '/orgs/acme/repos/core',
        unsentWriteSiblings: [`PATCH ${REPO}`, `DELETE ${REPO}`],
        sentAs: [],
      },
    ])
    rows()
    assert.equal(joined(), 2, 'one count per joined pair, however often coverage is read')
    const facts = { ...ledger.coverage(), untouchedDirs: [], thrashRoutes: [] }
    assert.equal(unprobedWriteRoutesOf(facts).at(-1), 'POST /audit', 'joined writes rank first')
  })

  test('handles, emails, dates and a collection path join; a read that is not 2xx does not', () => {
    const { send, rows } = ledgerOf([
      'PUT /members/{email}/profile',
      'DELETE /reports/{day}/rows',
      ...REPO_OPS,
    ])
    send('GET', '/members/ann@example.test/profile', 200)
    send('GET', '/reports/2026-01-02/rows', 200)
    send('GET', '/orgs/acme/repos', 200)
    send('GET', '/orgs/other/repos/core', 404)
    assert.deepEqual(
      rows().map(r => r.unsentWriteSiblings),
      [
        ['PUT /members/{email}/profile'],
        ['DELETE /reports/{day}/rows'],
        [`PATCH ${REPO}`, `DELETE ${REPO}`],
      ],
    )
  })

  test('a mounted slug read joins under the inferred mount', () => {
    const { send, rows } = ledgerOf([...REPO_OPS, 'GET /health', 'GET /version'])
    send('GET', '/ctx/health', 200)
    send('GET', '/ctx/version', 200)
    send('GET', '/ctx/orgs/acme/repos/core', 200)
    assert.deepEqual(rows()[0]?.unsentWriteSiblings, [`PATCH /ctx${REPO}`, `DELETE /ctx${REPO}`])
  })
})

describe('a template match never retires', () => {
  test('undeclared /users/search leaves every /users/{id} template unprobed', () => {
    const { ledger, send } = ledgerOf(['GET /users/{id}', 'DELETE /users/{id}'])
    send('GET', '/users/search', 200)
    send('DELETE', '/users/search', 204)
    assert.deepEqual(ledger.coverage().unprobedRoutes, ['GET /users/{id}', 'DELETE /users/{id}'])
  })

  test('a concrete write is only noted as sentAs', () => {
    const { ledger, send, rows } = ledgerOf(REPO_OPS)
    send('GET', '/orgs/acme/repos/core', 200)
    send('PATCH', '/orgs/acme/repos/core', 200)
    assert.deepEqual(rows()[0]?.sentAs, ['PATCH /orgs/acme/repos/core'])
    assert.ok(ledger.coverage().unprobedRoutes.includes(`PATCH ${REPO}`))
  })
})

describe('no join is guessed', () => {
  test('a declared literal route is never a slug; an all-placeholder template matches nothing', () => {
    const { send, rows, joined } = ledgerOf([
      'GET /users/search',
      'DELETE /users/{id}',
      'DELETE /{owner}/{name}',
    ])
    send('GET', '/users/search', 200)
    send('GET', '/pages/about', 200)
    assert.deepEqual(rows(), [])
    assert.equal(joined(), 0)
  })

  test('a lab-fork or host-scrubbed answer is no live exemplar; a later canonical one is', () => {
    const { send, rows } = ledgerOf(['DELETE /items/{id}'])
    const forkDial = {
      forkId: 'f1',
      loopbackOrigin: 'http://127.0.0.1:9',
      canonicalOrigin: 'http://app-a.test',
    }
    send('GET', '/items/6', 200, { req: { forkDial } })
    send('GET', '/items/7', 200, { wireRoute: '/items/:id' })
    assert.equal(rows()[0]?.liveExemplar, null)
    send('GET', '/items/8', 200)
    assert.equal(rows()[0]?.liveExemplar, '/items/8')
  })
})
