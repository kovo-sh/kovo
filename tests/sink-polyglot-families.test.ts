/**
 * Pure polyglot sink-family helpers: Velocity / XML `templateSites` ignores comments, call arguments and plain XML
 * documents, and `staticEarlyBypass` decides only prefix-sound path tests for page-only middleware early returns.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import ts from 'typescript'
import { staticEarlyBypass } from '../src/server/discovery/audit/middleware-path-bypass.ts'
import { templateSites } from '../src/server/discovery/audit/sink-template-family.ts'

describe('sink compiler: polyglot dynamic SQL + expression evaluation', () => {
  it('templateSites ignores comments, call arguments and plain XML documents', () => {
    const doc = `{{velocity}}
## $request.x in a comment
#if ($request.mode == 'a')
$response.sendRedirect($request.target)
#end
{{/velocity}}`
    assert.deepEqual(templateSites('Main/Page.xml', doc), [])
    assert.deepEqual(templateSites('pom.xml', '<project>$request.x</project>'), [])
  })
})

describe('sink compiler: missing_authentication through statically bypassed page-only middleware', () => {
  it('decides only prefix-sound tests: end anchors, lookaheads and branches returning a response fail closed', () => {
    const fnOf = (src: string): ts.FunctionLikeDeclaration => {
      const sf = ts.createSourceFile('m.ts', src, ts.ScriptTarget.Latest, true)
      let fn: ts.FunctionLikeDeclaration | undefined
      const visit = (n: ts.Node): void => {
        if (!fn && ts.isArrowFunction(n)) fn = n
        else ts.forEachChild(n, visit)
      }
      visit(sf)
      return fn!
    }
    const none = (): undefined => undefined
    const decide = (body: string, path: string): boolean =>
      staticEarlyBypass(fnOf(`const m = async (c, next) => {\n${body}\n}`), path, none)
    assert.equal(
      decide(
        "if (c.req.path.startsWith('/x') || c.req.path.startsWith('/api/')) return next()",
        '/api/a',
      ),
      true,
    )
    assert.equal(
      decide('const p = c.req.path\nif (/^\\/api\\//.test(p)) { return await next() }', '/api/:id'),
      true,
    )
    assert.equal(decide('if (/^\\/api\\/a$/.test(c.req.path)) return next()', '/api/a'), false)
    assert.equal(decide('if (/^\\/api\\/(?!a)/.test(c.req.path)) return next()', '/api/b'), false)
    assert.equal(decide('if (/^\\/api\\/a/.test(c.req.path)) return next()', '/api/:id'), false)
    assert.equal(
      decide("if (/^\\/api\\//.test(c.req.path)) return c.text('no', 404)", '/api/a'),
      false,
    )
    assert.equal(decide("if (/^\\/api\\//.test(c.req.header('x'))) return next()", '/api/a'), false)
    assert.equal(
      decide('const RE = /x/\nif (RE.test(c.req.path)) return next()', '/x'),
      false,
      'local consts shadow; only module consts resolve',
    )
    assert.equal(decide('if (RE.test(c.req.path)) return next()', '/x'), false, 'unresolved const')
  })
})
