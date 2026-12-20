/**
 * Guard role operands fold in later writes (hermetic, <5s): a role operand is read from its declaration only when the
 * name is never written afterwards. A reassigned local / module constant, a guard parameter the body overwrites, a
 * compound write, a destructured binding, or a subject reassigned to the compared constant credits no role (0 FP),
 * so no guard premise carries the declaration-time `requiredRole`. Clean
 * twins (the same gates without the write) still resolve the exact role.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import ts from 'typescript-v6'
import { localBindings, soleValue } from '../src/server/discovery/audit/cam-guard-local-bindings.ts'
import { roleAnalyzer } from '../src/server/discovery/audit/cam-guard-role-operands.ts'

/** Roles the first `if` of `function handler` in `src` requires (entity-bypassable: none). */
function handlerRoles(src: readonly string[]): readonly string[] {
  const sf = ts.createSourceFile('app.ts', src.join('\n'), ts.ScriptTarget.Latest, true)
  const ra = roleAnalyzer(sf, new Set(), { importedGuard: () => undefined })
  const fn = sf.statements.find(
    (s): s is ts.FunctionDeclaration => ts.isFunctionDeclaration(s) && s.name?.text === 'handler',
  )!
  let found: ts.IfStatement | undefined
  const walk = (n: ts.Node): void => {
    if (!found && ts.isIfStatement(n)) found = n
    else ts.forEachChild(n, walk)
  }
  walk(fn.body!)
  const req = ra.branchRequirement(found!, ra.rootScope(fn.body!))
  return req && !req.entity ? [...req.roles].sort() : []
}
const handler = (pre: readonly string[], cond: string): string[] => [
  'function handler(req: any, res: any) {',
  ...pre.map(l => `  ${l}`),
  `  if (${cond}) return res.sendStatus(403)`,
  '  return res.json({ ok: true })',
  '}',
]

describe('cam guard role operands: reassignment-aware provenance', () => {
  it('a local role constant reassigned before the comparison credits no role', () => {
    for (const write of ["R = 'user'", "R += ''", "[R] = ['user']", "({ R } = { R: 'user' })"])
      assert.deepEqual(
        handlerRoles(handler(["let R = 'admin'", write], 'req.user.role !== R')),
        [],
        write,
      )
    assert.deepEqual(handlerRoles(handler(["const R = 'admin'"], 'req.user.role !== R')), ['admin'])
  })

  it('a module constant written anywhere in the file is no role constant', () => {
    const vulnerable = [
      "let ROLE = 'admin'",
      "export function configure() { ROLE = 'user' }",
      ...handler([], 'req.user.role !== ROLE'),
    ]
    assert.deepEqual(handlerRoles(vulnerable), [])
    assert.deepEqual(
      handlerRoles(["const ROLE = 'admin'", ...handler([], 'req.user.role !== ROLE')]),
      ['admin'],
    )
  })

  it('a guard parameter the predicate body overwrites no longer holds the call-site role', () => {
    const pred = (body: readonly string[]): string[] => [
      'function hasRole(u: any, r: string) {',
      ...body.map(l => `  ${l}`),
      '  return u.role === r',
      '}',
    ]
    const vulnerable = [...pred(["r = 'user'"]), ...handler([], "!hasRole(req.user, 'admin')")]
    assert.deepEqual(handlerRoles(vulnerable), [])
    const twin = [...pred([]), ...handler([], "!hasRole(req.user, 'admin')")]
    assert.deepEqual(handlerRoles(twin), ['admin'])
  })

  it('a destructured declaration never resolves to its whole initializer', () => {
    const src = handler(["const [R] = ['admin', 'user']"], 'req.user.role !== R')
    assert.deepEqual(handlerRoles(src), [])
  })

  it('a principal subject reassigned to the compared constant demands no role', () => {
    const vulnerable = handler(['let role = req.user.role', "role = 'admin'"], "role !== 'admin'")
    assert.deepEqual(handlerRoles(vulnerable), [])
    const twin = handler(['const role = req.user.role'], "role !== 'admin'")
    assert.deepEqual(handlerRoles(twin), ['admin'])
  })

  it('a subject with a constant default the body also writes demands no role', () => {
    const fn = (params: string, pre: readonly string[]): string[] => [
      `function handler(${params}) {`,
      ...pre.map(l => `  ${l}`),
      "  if (role !== 'admin') return res.sendStatus(403)",
      '  return res.json({ ok: true })',
      '}',
    ]
    const write = 'req.user && (role = req.user.role)'
    assert.deepEqual(handlerRoles(fn("req: any, res: any, role = 'admin'", [write])), [])
    for (const pre of ["({ role = 'admin' } = req.user)", "[role = 'admin'] = req.user.roles"])
      assert.deepEqual(handlerRoles(fn('req: any, res: any', ['let role', pre])), [], pre)
    assert.deepEqual(handlerRoles(fn('req: any, res: any', ['let role = req.user.role'])), [
      'admin',
    ])
    assert.deepEqual(
      handlerRoles(fn('req: any, res: any', ['let role', '({ role } = req.user)'])),
      ['admin'],
    )
  })

  it('a guard parameter subject with a constant default demands no role, whatever the argument', () => {
    const pred = (param: string): string[] => [
      `function isAdmin(u: any, ${param}) {`,
      "  return role === 'admin'",
      '}',
    ]
    const call = '!isAdmin(req.user, req.user.role)'
    assert.deepEqual(handlerRoles([...pred("role = 'admin'"), ...handler([], call)]), [])
    assert.deepEqual(handlerRoles([...pred('role: string'), ...handler([], call)]), ['admin'])
  })

  it('binding provenance: a single initializer is sole; writes, loops and bare declarations are opaque', () => {
    const sf = ts.createSourceFile(
      'b.ts',
      [
        "const a = 'x'",
        "let b = 'x'; b = 'y'",
        'let c; c = 1',
        'for (const d of xs) {}',
        'e++',
      ].join('\n'),
      ts.ScriptTarget.Latest,
      true,
    )
    const b = localBindings(sf)
    const text = (n: string) => soleValue(b.get(n)!)?.getText(sf)
    assert.equal(text('a'), "'x'")
    for (const n of ['b', 'c', 'd', 'e']) assert.equal(text(n), undefined, n)
    assert.deepEqual(
      b.get('b')!.values.map(v => v.getText(sf)),
      ["'x'", "'y'"],
    )
    assert.deepEqual(
      b.get('d')!.values.map(v => v.getText(sf)),
      ['xs'],
    )
  })
})
