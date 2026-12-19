/**
 * `KovoScanRuntime` carries no dead port members: rendered browsing is the prove host's `kovo.browser` (never an
 * engine-level `rt.browser`), code search runs in the worker workspace (never an optional host `repo.search?`), and a
 * run-level turn refusal is the typed `SwarmTurnRefusedError` (never an `err.name` string match).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import ts from 'typescript-v6'
import { isRunRefusal, SwarmTurnRefusedError } from '../src/server/core/budgets/turn-gate.ts'

const PORT_FILE = 'src/server/core/ports/kovo-scan-runtime.ts'

function runtimeInterface(): ts.InterfaceDeclaration {
  const src = ts.createSourceFile(
    PORT_FILE,
    readFileSync(PORT_FILE, 'utf8'),
    ts.ScriptTarget.Latest,
    true,
  )
  const decl = src.statements.find(
    (s): s is ts.InterfaceDeclaration =>
      ts.isInterfaceDeclaration(s) && s.name.text === 'KovoScanRuntime',
  )
  assert.ok(decl, 'KovoScanRuntime interface exists')
  return decl
}

function memberNames(members: ts.NodeArray<ts.TypeElement>): string[] {
  return members.flatMap(m => (m.name && ts.isIdentifier(m.name) ? [m.name.text] : []))
}

describe('KovoScanRuntime dead-member guard', () => {
  test('the port declares no browser member and no repo search method', () => {
    const decl = runtimeInterface()
    assert.equal(memberNames(decl.members).includes('browser'), false)
    const repo = decl.members.find(m => m.name && ts.isIdentifier(m.name) && m.name.text === 'repo')
    assert.ok(repo && ts.isPropertySignature(repo) && repo.type, 'repo member exists')
    const literals: ts.TypeLiteralNode[] = []
    const visit = (n: ts.Node): void => {
      if (ts.isTypeLiteralNode(n)) literals.push(n)
      n.forEachChild(visit)
    }
    visit(repo.type)
    assert.ok(literals.length > 0)
    for (const lit of literals) assert.equal(memberNames(lit.members).includes('search'), false)
  })

  test('the port module no longer re-exports LlmBudgetExceededError', async () => {
    const port: Record<string, unknown> =
      await import('../src/server/core/ports/kovo-scan-runtime.ts')
    assert.equal(Object.hasOwn(port, 'LlmBudgetExceededError'), false)
  })

  test('isRunRefusal is typed: a renamed plain Error never classifies as a refusal', () => {
    assert.equal(isRunRefusal(new SwarmTurnRefusedError('refused')), true)
    const named = (name: string): Error => Object.assign(new Error('spent'), { name })
    assert.equal(isRunRefusal(named('LlmBudgetExceededError')), false)
    assert.equal(isRunRefusal(named('SwarmTurnRefusedError')), false)
  })
})
