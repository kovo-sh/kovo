/**
 * Pure polyglot sink-family helpers: template documents pass through as raw file + include facts (no template grammar
 * compiled), the shared `sqlQueryCall` table drives polyglot query detection, summary clips are counted, and
 * `staticEarlyBypass` decides only prefix-sound path tests for page-only middleware early returns.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import ts from 'typescript'
import { staticEarlyBypass } from '../src/server/discovery/audit/middleware-path-bypass.ts'
import { sqlQueryCall } from '../src/server/discovery/audit/sink-family-sql-polyglot.ts'
import { compileSinkHypotheses } from '../src/server/discovery/audit/sink-hypothesis-compiler.ts'
import type { RouteGuardIRRecord } from '../src/server/discovery/route-ir/types.ts'

const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})
function repo(files: Readonly<Record<string, string>>): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-poly-sinks-'))
  roots.push(root)
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  return root
}
const rec = (sourceFile: string, line: number, pathTemplate: string): RouteGuardIRRecord => ({
  opKey: `http:POST ${pathTemplate}`,
  protocol: 'http',
  framework: 'rails',
  method: 'POST',
  pathTemplate,
  sourceFile,
  line,
  mountChain: [],
  guardChain: [],
  paramSlots: [],
  handler: { file: sourceFile, line },
  provenance: 'proven',
  confidence: 1,
})

describe('sink compiler: template documents are raw facts, polyglot sinks use the shared tables', () => {
  it('lists template files with unresolved include lines and compiles no template hypotheses', () => {
    const root = repo({
      'views/page.vm': '#set ($x = $request.q)\n#parse("lib/macros.vm")\n#evaluate($x)\n',
      'views/lib/macros.vm': '#macro (show $v)$v#end\n',
      'views/list.ftl': '<#include "header.ftl">\n${q}\n',
      'pom.xml': '<project>$request.x</project>\n',
    })
    const report = compileSinkHypotheses({ repoDir: root, routeIr: [] })
    assert.deepEqual(report.templateDocuments, [
      { file: 'views/lib/macros.vm', includes: [] },
      { file: 'views/list.ftl', includes: [{ line: 1, text: '<#include "header.ftl">' }] },
      { file: 'views/page.vm', includes: [{ line: 2, text: '#parse("lib/macros.vm")' }] },
    ])
    assert.equal(report.hypotheses.length, 0)
    assert.equal(report.templateWalkTruncated, false)
  })

  it('sqlQueryCall shares one name table across stacks and never treats a bare eval-style call as SQL', () => {
    assert.deepEqual(sqlQueryCall('db.Query("SELECT " + col)', 'go'), {
      name: 'Query',
      arg: '"SELECT " + col',
    })
    assert.equal(sqlQueryCall('$db->whereRaw("a = $x")', 'php')?.name, 'whereRaw')
    assert.equal(sqlQueryCall('User.where "name = \'#{n}\'"', 'ruby')?.name, 'where')
    assert.equal(sqlQueryCall('cur.execute(f"SELECT {q}")', 'python')?.name, 'execute')
    assert.equal(sqlQueryCall('exec(f"x = {q}")', 'python'), undefined)
    assert.equal(sqlQueryCall('items.where "x"', 'java'), undefined)
  })

  it('counts a clipped hypothesis summary and binds an interpolated Ruby query', () => {
    const name = `/${'n'.repeat(300)}`
    const file = 'app/controllers/things_controller.rb'
    const root = repo({
      [file]: [
        'class ThingsController',
        '  def create',
        '    Thing.where("name = \'#{params[:q]}\'")',
        '  end',
        'end',
        '',
      ].join('\n'),
    })
    const report = compileSinkHypotheses({ repoDir: root, routeIr: [rec(file, 2, name)] })
    const sql = report.hypotheses.filter(h => h.kind === 'dynamic_sql_query')
    assert.deepEqual(
      sql.map(h => h.line),
      [3],
    )
    assert.ok(report.summariesClipped >= 1)
    assert.equal(report.truncated, true)
    const short = compileSinkHypotheses({ repoDir: root, routeIr: [rec(file, 2, '/things')] })
    assert.equal(short.summariesClipped, 0)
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
