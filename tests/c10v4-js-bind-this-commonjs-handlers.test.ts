/**
 * Bound (`.bind(this)`) and CommonJS class handlers (hermetic, <5s):
 *   - `collectRoutes` keys `router.post(path, ctl.update.bind(this))` by its callee member (`#update`), never `#this`;
 *     plain identifier / inline handlers keep their existing keys.
 *   - `findHandlerAt` resolves the methods of a class exported through `module.exports = new X()` / `exports.x = X` /
 *     `export default new X()` as handlers, registers bound terminals and bound middleware by their callee, and scans the
 *     methods of an exported class as router factories (`init() { this.router.get(...) }`).
 *   - ES-module exports and plain function handlers are unchanged; an unexported class stays no handler.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import ts from 'typescript-v6'
import { verifyCamGuardAnchor } from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'
import { boundCallee, findHandlerAt } from '../src/server/discovery/audit/cam-guard-ts-handlers.ts'
import {
  collectRoutes,
  type RouteEntry,
} from '../src/server/discovery/audit/policy-surface-cohorts.ts'

const parse = (lines: readonly string[], name = 'src/x.js'): ts.SourceFile =>
  ts.createSourceFile(name, lines.join('\n'), ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
const lineOf = (lines: readonly string[], tag: string): number =>
  lines.findIndex(l => l.includes(tag)) + 1

const routeKeys = (lines: readonly string[]): string[] => {
  const into = new Map<string, RouteEntry<string>[]>()
  collectRoutes(
    { rel: 'server/routes.js', ext: '.js', text: lines.join('\n') },
    () => [],
    s => s,
    into,
  )
  return [...into.keys()].sort()
}

describe('collectRoutes: bound handler keys', () => {
  it('keys a bound member handler by its callee member, never the bound receiver', () => {
    const keys = routeKeys([
      "router.post('/api/items/:id', itemController.update.bind(this))",
      "router.get('/api/items', mw.bind(this), itemController.findAll.bind(this));",
      "router.delete('/api/items/:id', removeItem.bind(ctx))",
    ])
    assert.deepEqual(keys, ['#findall', '#removeitem', '#update'])
    assert.ok(!keys.includes('#this') && !keys.includes('#ctx'))
  })
  it('keeps plain identifier, member and inline handler keys unchanged', () => {
    assert.deepEqual(
      routeKeys([
        "router.post('/api/a', auth, updateUser)",
        "router.get('/api/b', ctl.list)",
        "router.get('/api/c', (req, res) => {",
        '})',
      ]),
      ['#list', '#res', '#updateuser'],
    )
  })
})

describe('boundCallee', () => {
  it('unwraps nested binds and leaves other expressions intact', () => {
    const exprOf = (src: string): ts.Expression => {
      const st = parse([src]).statements[0]!
      assert.ok(ts.isExpressionStatement(st))
      return st.expression
    }
    assert.equal(boundCallee(exprOf('a.b.bind(this).bind(x)')).getText(), 'a.b')
    assert.equal(boundCallee(exprOf('requireRole("x")')).getText(), 'requireRole("x")')
  })
})

const CONTROLLER = [
  'class ItemController {',
  '  constructor() {}',
  '  async update(req, res) {',
  '    const item = req.body // @method-body',
  '    res.json(item)',
  '  }',
  '}',
  'module.exports = new ItemController()',
]

describe('findHandlerAt: CommonJS class handlers', () => {
  it('resolves a method of a `module.exports = new X()` class', () => {
    const h = findHandlerAt(parse(CONTROLLER), lineOf(CONTROLLER, '@method-body'))
    assert.equal(h?.symbol, 'ItemController.update')
  })
  it('resolves `exports.x = X`, `module.exports = { X }` and `export default new X()` classes', () => {
    for (const tail of [
      'exports.items = ItemController',
      'module.exports = { ItemController }',
      'module.exports.items = new ItemController()',
      'export default new ItemController()',
    ]) {
      const lines = [...CONTROLLER.slice(0, -1), tail]
      assert.equal(
        findHandlerAt(parse(lines), lineOf(lines, '@method-body'))?.symbol,
        'ItemController.update',
        tail,
      )
    }
  })
  it('an unexported class stays no handler', () => {
    const lines = [...CONTROLLER.slice(0, -1), 'module.foo = new ItemController()']
    assert.equal(findHandlerAt(parse(lines), lineOf(lines, '@method-body')), null)
  })
  it('ES-module class exports are unchanged', () => {
    const lines = ['export ' + CONTROLLER[0]!, ...CONTROLLER.slice(1, -1)]
    assert.equal(
      findHandlerAt(parse(lines), lineOf(lines, '@method-body'))?.symbol,
      'ItemController.update',
    )
  })
})

describe('findHandlerAt: bound registrations', () => {
  const ROUTER = [
    "const itemController = require('./ItemController')",
    'function requireAdmin(req, res, next) { next() }',
    'class ApiRouter {',
    '  constructor() { this.router = express.Router() }',
    '  init() {',
    "    this.router.post('/api/items/:id', requireAdmin.bind(this), itemController.update.bind(this)) // @bound",
    "    this.cache.get('k', fallback.bind(this)) // @not-a-route",
    '  }',
    '}',
    "router.get('/api/plain', listItems) // @plain",
    'module.exports = ApiRouter',
  ]
  const sf = parse(ROUTER)
  it('registers a bound terminal and bound middleware by their callees inside an exported class method', () => {
    const h = findHandlerAt(sf, lineOf(ROUTER, '@bound'))
    assert.equal(h?.symbol, 'this.router.post /api/items/:id')
    assert.equal(h?.terminal?.getText(sf), 'itemController.update')
    assert.deepEqual(
      h?.gates.map(g => g.getText(sf)),
      ['requireAdmin'],
    )
    assert.deepEqual([...(h?.routeParams ?? [])], ['id'])
    assert.deepEqual(h?.route, { method: 'POST', path: '/api/items/:id' })
  })
  it('a non-route bound call in a method stays the enclosing method', () => {
    assert.equal(findHandlerAt(sf, lineOf(ROUTER, '@not-a-route'))?.symbol, 'ApiRouter.init')
  })
  it('a plain identifier registration is unchanged', () => {
    const h = findHandlerAt(sf, lineOf(ROUTER, '@plain'))
    assert.equal(h?.symbol, 'router.get /api/plain')
    assert.equal(h?.terminal?.getText(sf), 'listItems')
  })
})

describe('verifyCamGuardAnchor: bound middleware in a CommonJS router class', () => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-c10v4-bind-'))
  after(() => rmSync(root, { recursive: true, force: true }))
  const FILE = [
    "const itemController = require('./ItemController')",
    'function requireAdmin(req, res, next) {',
    "  if (req.user.role !== 'admin') return res.status(403).end()",
    '  next()',
    '}',
    'class ApiRouter {',
    '  init(router) {',
    "    router.post('/api/items/:id', requireAdmin.bind(this), itemController.update.bind(this)) // @guarded",
    '  }',
    '}',
    'module.exports = ApiRouter',
    '',
  ]
  const rel = 'server/ApiRouter.js'
  mkdirSync(dirname(join(root, rel)), { recursive: true })
  writeFileSync(join(root, rel), FILE.join('\n'))
  it('the bound middleware guards the bound registration', () => {
    const res = verifyCamGuardAnchor(root, {
      anchor: `${rel}:${lineOf(FILE, '@guarded')}`,
      operationKey: 'POST /api/items/:id',
    })
    assert.equal(res.verified, true, JSON.stringify(res))
    if (res.verified) assert.equal(res.requiredRole, 'admin')
  })
})
