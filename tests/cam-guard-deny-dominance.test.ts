/**
 * Deny-exit DOMINANCE of a guard branch (hermetic, <5s): a branch denies only when every path through it reaches a deny
 * exit with no pass-through (`return true`, `return next()`, `next()`) or loop jump anywhere in it. An owner-or-admin
 * guard (`if (role !== 'admin') { if (owner) return true; throw ... }`) is therefore never verified as admin-only, and a
 * pass-through inside the deny branch of a resolved middleware check bypasses that check. Clean twins (a plain deny, a
 * nested deny chain, a pass-through in the allowed arm, a pass-through after the check) stay verified.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'
import ts from 'typescript-v6'
import { verifyCamGuardAnchor } from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'
import { passThroughBypasses } from '../src/server/discovery/audit/cam-guard-control-flow.ts'
import { alwaysDenies } from '../src/server/discovery/audit/cam-guard-deny-dominance.ts'

const DENY = 'return res.status(403).end()'
const MIDDLEWARE: Readonly<Record<string, readonly string[]>> = {
  ownerNext: [
    "if (req.user.role !== 'admin') {",
    '  if (req.post.authorId === req.user.id) return next()',
    `  ${DENY}`,
    '}',
    'next()',
  ],
  ownerCall: [
    "if (req.user.role !== 'admin') {",
    '  if (req.post.authorId === req.user.id) { next(); return }',
    "  throw new Error('forbidden')",
    '}',
    'next()',
  ],
  denyThenNext: ["if (req.user.role !== 'admin') {", '  res.status(403).end()', '  next()', '}'],
  plainDeny: [`if (req.user.role !== 'admin') ${DENY}`, 'next()'],
  allowedArm: ["if (req.user.role === 'admin') { return next() }", `else { ${DENY} }`],
  nestedDeny: [
    "if (req.user.role !== 'admin') {",
    '  if (!req.user) return res.status(401).end()',
    "  throw new Error('forbidden')",
    '}',
    'next()',
  ],
}

const FILES: Readonly<Record<string, readonly string[]>> = {
  'src/routes/guards.ts': [
    'const h = (req: any, res: any) => res.status(204).end()',
    ...Object.entries(MIDDLEWARE).flatMap(([name, body]) => [
      `function ${name}(req: any, res: any, next: () => void) {`,
      ...body.map(l => `  ${l}`),
      '}',
    ]),
    ...Object.keys(MIDDLEWARE).flatMap(name => [
      `export function ${name}Routes(router: any) {`,
      `  router.use(${name})`,
      `  router.post('/api/${name}', h) // @${name}`,
      '}',
    ]),
    '',
  ],
  'src/routes/handlers.ts': [
    'class ForbiddenException extends Error {}',
    'export async function ownerOrAdmin(req: any) {',
    '  const user = req.user, post = req.post',
    "  if (user.role !== 'admin') { // @owner-or-admin",
    '    if (post.authorId === user.id) return true',
    '    throw new ForbiddenException()',
    '  }',
    '  return 1',
    '}',
    'export async function adminOnly(req: any) {',
    '  const user = req.user',
    "  if (user.role !== 'admin') { // @admin-only",
    '    throw new ForbiddenException()',
    '  }',
    '  return 1',
    '}',
    '',
  ],
}

const roots: string[] = []
after(() => {
  for (const root of roots) rmSync(root, { recursive: true, force: true })
})

function repo(): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-guard-deny-dominance-'))
  roots.push(root)
  for (const [rel, lines] of Object.entries(FILES)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), `${lines.join('\n')}\n`)
  }
  return root
}

function anchorOf(marker: string): string {
  for (const [rel, lines] of Object.entries(FILES)) {
    const i = lines.findIndex(l => l.endsWith(`// ${marker}`))
    if (i >= 0) return `${rel}:${i + 1}`
  }
  throw new Error(`marker ${marker}`)
}

const firstIf = (src: string): ts.IfStatement => {
  const sf = ts.createSourceFile('d.ts', src, ts.ScriptTarget.Latest, true)
  let found: ts.IfStatement | undefined
  const walk = (n: ts.Node): void => {
    if (!found && ts.isIfStatement(n)) found = n
    else ts.forEachChild(n, walk)
  }
  walk(sf)
  return found!
}

describe('guard deny-exit dominance', () => {
  const root = repo()
  const handler = (marker: string) =>
    verifyCamGuardAnchor(root, {
      anchor: anchorOf(marker),
      operationKey: 'POST /api/x',
      scope: 'sibling',
    })
  const route = (name: string) =>
    verifyCamGuardAnchor(root, { anchor: anchorOf(`@${name}`), operationKey: `POST /api/${name}` })

  it('an owner-or-admin handler check never verifies as an admin-only requirement', () => {
    assert.deepEqual(handler('@owner-or-admin'), { verified: false, reason: 'no_role_guard_ast' })
  })

  it('clean twin: a plain deny branch still verifies admin-only', () => {
    const v = handler('@admin-only')
    assert.equal(v.verified && v.requiredRole, 'admin', JSON.stringify(v))
  })

  it('a pass-through inside a deny branch voids a resolved middleware guard', () => {
    for (const name of ['ownerNext', 'ownerCall', 'denyThenNext']) {
      const v = route(name)
      assert.equal(v.verified, false, `${name}: ${JSON.stringify(v)}`)
    }
  })

  it('clean twins: plain, allowed-arm and nested-deny middleware checks still verify', () => {
    for (const name of ['plainDeny', 'allowedArm', 'nestedDeny']) {
      const v = route(name)
      assert.equal(v.verified && v.requiredRole, 'admin', `${name}: ${JSON.stringify(v)}`)
    }
  })

  it('alwaysDenies needs a dominating deny exit and fails closed on jumps and unlowered regions', () => {
    const deny = (body: string) =>
      alwaysDenies(firstIf(`function g(next: any) { if (c) ${body} }`).thenStatement)
    assert.equal(deny('{ if (o) return true; throw e }'), false)
    assert.equal(deny('{ if (o) { next() } throw e }'), false)
    assert.equal(deny('{ while (x) { if (o) break } throw e }'), false)
    assert.equal(deny('{ switch (o) { case 1: return next() } throw e }'), false)
    assert.equal(deny('{ try { if (o) return true } catch {} throw e }'), false)
    assert.equal(deny('{ res.status(403).end(); next() }'), false)
    assert.equal(deny('{ log(); throw e }'), true)
    assert.equal(deny('{ if (o) return false; throw e }'), true)
    assert.equal(deny('{ if (o) { throw a } else { throw b } }'), true)
    assert.equal(deny('{ items.forEach(i => { return true }); throw e }'), true)
  })

  it('a pass-through inside the deny arm of a check is a bypass; one in the allowed arm is gated', () => {
    const src = [
      'function g(req: any, next: any) {',
      "  if (req.role !== 'admin') { if (req.own) return next(); throw e }",
      "  if (req.role === 'admin') { next() } else { throw e }",
      '}',
    ].join('\n')
    const sf = ts.createSourceFile('p.ts', src, ts.ScriptTarget.Latest, true)
    const fn = sf.statements[0] as ts.FunctionDeclaration
    const [ownerCheck, armCheck] = fn.body!.statements as unknown as ts.IfStatement[]
    const bypassed = passThroughBypasses(fn)
    assert.equal(bypassed(ownerCheck!), true)
    // The owner check's own pass-through precedes the second check in the same chain: it bypasses that one too.
    assert.equal(bypassed(armCheck!), true)
    const solo = ts.createSourceFile(
      'q.ts',
      "function g(req: any, next: any) { if (req.role === 'admin') { next() } else { throw e } }",
      ts.ScriptTarget.Latest,
      true,
    )
    const only = (solo.statements[0] as ts.FunctionDeclaration).body!.statements[0]!
    assert.equal(passThroughBypasses(solo)(only), false)
  })
})
