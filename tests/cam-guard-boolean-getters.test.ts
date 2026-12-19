/**
 * Guard role operands, boolean accessor getters (hermetic, <5s): a plain property read in a deny branch
 * (`if (!req.user.isAdminOrUp) return res.sendStatus(403)`) admits through the same-file `get` accessor of that name,
 * only when every candidate getter agrees on a role restriction on every positive return path. Duplicate disagreeing
 * getters, cyclic getters, getters naming no role and entity-tainted receivers confer no role (0 FP).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import ts from 'typescript-v6'
import {
  roleAnalyzer,
  type Requirement,
} from '../src/server/discovery/audit/cam-guard-role-operands.ts'

const HANDLER = [
  'function handler(req, res) {',
  '  if (!req.user.isAdminOrUp) return res.sendStatus(403)',
  '  return res.json({ ok: true })',
  '}',
]

/** Requirement of the first `if` inside `function handler` of `src`. */
function handlerRequirement(src: readonly string[]): Requirement | null {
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
  return ra.branchRequirement(found!, ra.rootScope(fn.body!))
}

const NONE: Requirement = { roles: [], entity: false, deniesRole: false }

describe('cam guard boolean getters', () => {
  it('a unique role getter resolves the exact role restriction set', () => {
    const req = handlerRequirement([
      'class User {',
      "  get isAdminOrUp() { return this.type === 'admin' || this.type === 'root' }",
      '}',
      ...HANDLER,
    ])
    assert.deepEqual(
      { ...req!, roles: [...req!.roles].sort() },
      {
        roles: ['admin', 'root'],
        entity: false,
        deniesRole: false,
      },
    )
  })

  it('an object-literal getter resolves the same way', () => {
    const req = handlerRequirement([
      "const user = { type: 'x', get isAdminOrUp() { return this.type === 'root' } }",
      ...HANDLER,
    ])
    assert.deepEqual(req, { roles: ['root'], entity: false, deniesRole: false })
  })

  it('duplicate disagreeing getters across two classes fail closed', () => {
    const req = handlerRequirement([
      "class User { get isAdminOrUp() { return this.type === 'admin' || this.type === 'root' } }",
      "class Member { get isAdminOrUp() { return this.level === 'owner' } }",
      ...HANDLER,
    ])
    assert.deepEqual(req, NONE)
  })

  it('a cyclic getter terminates with no requirement', () => {
    const req = handlerRequirement([
      'class User { get isAdminOrUp() { return this.isAdminOrUp } }',
      ...HANDLER,
    ])
    assert.deepEqual(req, NONE)
  })

  it('a getter returning a non-role boolean confers no role', () => {
    const req = handlerRequirement([
      'class User { get isAdminOrUp() { return this.isActive } }',
      'class Flags { get isActive() { return this.enabled } }',
      ...HANDLER,
    ])
    assert.deepEqual(req, NONE)
  })

  it('a getter with an unconditional `return true` path confers no role', () => {
    const req = handlerRequirement([
      "class User { get isAdminOrUp() { if (this.legacy) return true; return this.type === 'admin' } }",
      ...HANDLER,
    ])
    assert.deepEqual(req, NONE)
  })

  it('an entity-tainted receiver stays entity-bypassable', () => {
    const req = handlerRequirement([
      "class Doc { get isAdminOrUp() { return this.type === 'admin' } }",
      'function handler(req, res) {',
      '  const doc = db.find(req.params.id)',
      '  if (!doc.isAdminOrUp) return res.sendStatus(403)',
      '}',
    ])
    assert.equal(req?.entity, true)
  })

  it('no getter of that name: a bare property read confers nothing', () => {
    assert.deepEqual(handlerRequirement(HANDLER), NONE)
  })
})
