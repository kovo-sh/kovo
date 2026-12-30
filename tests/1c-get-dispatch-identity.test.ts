/**
 * A `GET` to a front controller (`/`, `/index.php`) is keyed by the action its query names, as a `POST` is; a page script,
 * a REST path and id-shaped values are keyed as before.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { dispatchQueryOf } from '../src/server/core/http/request-dispatch-identity.ts'
import {
  canonicalLeadOperationKey,
  parseCanonicalOperationKey,
} from '../src/server/core/url/lead-operation-key.ts'
import { operationMatchesLeadRoute } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { dispatchIdentityOf } from '../src/server/verify/coding-prove/prove-request-targets.ts'

const A = 'http://app-a.test'
const read = (method: string, path: string) => dispatchQueryOf(method, new URL(path, A))
const key = (op: string) => parseCanonicalOperationKey(op)

describe('GET front-controller dispatch', () => {
  it('distinct actions get distinct keys, whatever their object id, page or parameter order', () => {
    const view = 'GET /index.php?action=view&module=notes'
    const edit = 'GET /index.php?action=edit&module=notes'
    assert.equal(key('GET /index.php?module=notes&action=view&id=7'), view)
    assert.equal(key('get /index.php?id=9&action=view&module=notes&page=2'), view)
    assert.equal(key('GET /index.php?module=notes&action=edit&id=7'), edit)
    assert.equal(key('GET /?route=notes/list'), 'GET /?route=notes/list')
    assert.equal(key('GET /admin/index.php?do=export'), 'GET /admin/index.php?do=export')
  })

  it('a request joins the surface row of its own action only', () => {
    const ledger = new RunSurfaceLedger()
    const keyOf = (path: string) => {
      const named = ledger.identityOf({ origin: A, method: 'GET', path })
      assert.ok(named.kind === 'identified')
      return named.identity.operation.key
    }
    assert.equal(keyOf('/index.php?action=view&id=1'), keyOf('/index.php?id=2&action=view'))
    assert.notEqual(keyOf('/index.php?action=view&id=1'), keyOf('/index.php?action=edit&id=1'))
  })

  it('a confirmed action settles a lead on it or on the bare URL, never its sibling', () => {
    const operation = { origin: A, operationKey: 'GET /index.php?action=view&id=7' }
    const settles = (route: string) => operationMatchesLeadRoute({ origin: A, route }, operation)
    assert.equal(settles('GET /index.php?action=view'), true)
    assert.equal(settles('GET /index.php'), true)
    assert.equal(settles('GET /index.php?action=edit'), false)
  })

  it('a prove exchange keys as the hop tap does; a pair the host substituted is dropped', () => {
    const sent = (raw: string) =>
      dispatchIdentityOf({
        origin: A,
        method: 'GET',
        pathAndQuery: '/index.php?action=view',
        rawRequestUrl: raw,
        requestHeaders: {},
        requestBody: undefined,
      })
    assert.deepEqual(sent('/index.php?action=view'), { method: 'GET', dispatch: '?action=view' })
    assert.deepEqual(sent('/index.php?action={{h}}'), { method: 'GET', dispatch: '' })
  })
})

describe('bracketed form keys', () => {
  it('name distinct handlers of a script, and the key reads back unchanged', () => {
    for (const op of ['GET /index.php?task[]=export', 'POST /api.cgi?user[role]=edit']) {
      assert.equal(key(op), op)
      assert.equal(key(`${op}&id=7`), op)
      const [method, path] = op.split(' ') as [string, string]
      assert.equal(canonicalLeadOperationKey(method, path), op)
    }
    assert.equal(read('POST', '/api.cgi?user%5Brole%5D=edit'), '?user[role]=edit')
    assert.notEqual(key('POST /api.cgi?op[a]=run'), key('POST /api.cgi?op[b]=run'))
  })

  it('a key holding an id, an opaque token or no name at all names no handler', () => {
    for (const q of ['row[42]=open', 'row[aB3dE5gH7jK9mN2p]=open', '[]=open', 'a b[c]=open'])
      assert.equal(read('POST', `/index.php?${q}`), '', q)
  })
})

describe('what the GET reading leaves alone', () => {
  it('a POST still dispatches on any script entry', () => {
    assert.equal(read('POST', '/index.php?action=remove&id=7'), '?action=remove')
    assert.equal(read('post', '/list.php?b=y&a=x'), '?a=x&b=y')
    assert.equal(read('POST', '/?do=save'), '?do=save')
    assert.equal(read('POST', '/items/7?action=remove'), '')
  })

  it('REST paths, page scripts and assets never key a GET by its query', () => {
    for (const path of [
      '/items?action=view',
      '/items/7?sort=name&tab=open',
      '/index?action=view',
      '/list.php?sort=name',
      '/assets/app.js?v=latest',
    ])
      assert.equal(read('GET', path), '', path)
  })

  it('pagination, ids, opaque tokens and credentials never enter a GET key', () => {
    for (const query of [
      'page=2&limit=50',
      'id=77',
      'id=550e8400-e29b-41d4-a716-446655440000',
      'csrf=aB3dE5gH7jK9mN2p',
      'action=',
      'action={cmd}',
      'action',
    ])
      assert.equal(read('GET', `/index.php?${query}`), '', query)
  })

  it('other methods carry no dispatch query; a persisted lead key reads it as the prover key does', () => {
    for (const method of ['HEAD', 'OPTIONS', 'PUT', 'DELETE'])
      assert.equal(read(method, '/index.php?action=view'), '', method)
    const view = '/index.php?action=view'
    assert.equal(canonicalLeadOperationKey('GET', `${view}&id=7`), `GET ${view}`)
    assert.equal(canonicalLeadOperationKey('GET', '/reports?action=view'), 'GET /reports')
  })
})
