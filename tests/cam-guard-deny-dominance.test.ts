/**
 * Deny-exit DOMINANCE of a guard branch (hermetic, <5s): a branch denies only when every path through it reaches a deny
 * exit with no pass-through (`return true`, `return next()`, `next()`) or loop jump anywhere in it. An owner-or-admin
 * guard (`if (role !== 'admin') { if (owner) return true; throw ... }`) is therefore never verified as admin-only, and a
 * pass-through inside the deny branch of a resolved middleware check bypasses that check. Clean twins (a plain deny, a
 * nested deny chain, a pass-through in the allowed arm, a pass-through after the check) stay verified.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import ts from 'typescript-v6'
import { passThroughBypasses } from '../src/server/discovery/audit/cam-guard-control-flow.ts'
import { alwaysDenies } from '../src/server/discovery/audit/cam-guard-deny-dominance.ts'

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
