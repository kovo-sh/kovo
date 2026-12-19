/**
 * Guard role operands fold in later writes (hermetic, <5s): a role operand is read from its declaration only when the
 * name is never written afterwards. A reassigned local / module constant, a guard parameter the body overwrites, a
 * compound write, a destructured binding, or a subject reassigned to the compared constant credits no role (0 FP),
 * so `verifyCamGuardAnchor` never emits a `whitebox_guard` premise with the declaration-time `requiredRole`. Clean
 * twins (the same gates without the write) still resolve the exact role.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import ts from 'typescript-v6'
import { verifyCamGuardAnchor } from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'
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

describe('guard anchor: reassigned role operands emit no premise', () => {
  const roots: string[] = []
  after(() => {
    for (const r of roots) rmSync(r, { recursive: true, force: true })
  })
  const FILE = 'src/routes/roles.ts'
  const LINES = [
    "let ROLE = 'admin'",
    "export function configure() { ROLE = 'user' }",
    "const FIXED = 'admin'",
    'export async function reassigned(req: any) {',
    "  let need = 'admin'",
    "  need = 'user'",
    "  if (req.user.role !== need) throw new Error('forbidden') // @reassigned-local",
    '  return 1',
    '}',
    'export async function moduleWritten(req: any) {',
    "  if (req.user.role !== ROLE) throw new Error('forbidden') // @module-written",
    '  return 1',
    '}',
    'export async function fixed(req: any) {',
    "  if (req.user.role !== FIXED) throw new Error('forbidden') // @fixed",
    '  return 1',
    '}',
  ]
  const root = mkdtempSync(join(tmpdir(), 'kovo-guard-reassigned-'))
  roots.push(root)
  mkdirSync(dirname(join(root, FILE)), { recursive: true })
  writeFileSync(join(root, FILE), `${LINES.join('\n')}\n`)
  const verify = (marker: string) =>
    verifyCamGuardAnchor(root, {
      anchor: `${FILE}:${LINES.findIndex(l => l.endsWith(`// ${marker}`)) + 1}`,
      operationKey: 'POST /api/x',
      scope: 'sibling',
    })

  it('a reassigned local or module role operand is never a verified whitebox guard', () => {
    for (const marker of ['@reassigned-local', '@module-written']) {
      const v = verify(marker)
      assert.equal(v.verified, false, `${marker}: ${JSON.stringify(v)}`)
    }
  })

  it('clean twin: an unwritten module constant still verifies its exact role', () => {
    const v = verify('@fixed')
    assert.equal(v.verified && v.requiredRole, 'admin', JSON.stringify(v))
  })
})
