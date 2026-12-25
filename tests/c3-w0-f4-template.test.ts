/**
 * C3 W0 F4 (Rung 1, hermetic, `$0`, < 5s), over the REAL `SwarmRouteLedger` and hop tap: write siblings join on the
 * exact route shape only, so a literal path (slug or undeclared route) is never guessed to instantiate a declared
 * template and never retires one; an exact-shape read carries its concrete path as the live exemplar.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { noWriteSiblingRowsOf } from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import { SwarmRouteLedger } from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'
import { type HopSpec, tappedHop } from './helpers/route-hops.ts'

function ledgerOf(declared: readonly string[]) {
  const ledger = new SwarmRouteLedger({
    target: 'http://app-a.test',
    counter: () => {},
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
  return { ledger, send, rows }
}

const REPO = '/orgs/{org}/repos/{repo}'
const REPO_OPS = [`GET ${REPO}`, `PATCH ${REPO}`, `DELETE ${REPO}`]

describe('literal paths join no declared template', () => {
  test('GET /orgs/acme/repos/core (200) joins nothing; its templates stay unprobed', () => {
    const { ledger, send, rows } = ledgerOf(REPO_OPS)
    send('GET', '/orgs/acme/repos/core', 200)
    send('PATCH', '/orgs/acme/repos/core', 200)
    assert.deepEqual(rows(), [])
    assert.deepEqual(ledger.coverage().unprobedRoutes, REPO_OPS)
  })
})

describe('a template match never retires', () => {
  test('undeclared /users/search leaves every /users/{id} template unprobed', () => {
    const { ledger, send } = ledgerOf(['GET /users/{id}', 'DELETE /users/{id}'])
    send('GET', '/users/search', 200)
    send('DELETE', '/users/search', 204)
    assert.deepEqual(ledger.coverage().unprobedRoutes, ['GET /users/{id}', 'DELETE /users/{id}'])
  })
})

describe('no join is guessed', () => {
  test('a declared literal route is never a slug; an all-placeholder template matches nothing', () => {
    const { send, rows } = ledgerOf([
      'GET /users/search',
      'DELETE /users/{id}',
      'DELETE /{owner}/{name}',
    ])
    send('GET', '/users/search', 200)
    send('GET', '/pages/about', 200)
    assert.deepEqual(rows(), [])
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
