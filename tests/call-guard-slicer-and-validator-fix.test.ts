/**
 * Entry caller-taint seeding by AST provenance (never identifier vocabulary).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import ts from 'typescript-v6'
import { callerParamNames } from '../src/server/discovery/audit/privilege-tier-lattice.ts'

describe('entry caller taint seeding (structural, zero parameter-name vocabulary)', () => {
  const params = (src: string): string[][] => {
    const sf = ts.createSourceFile('e.ts', src, ts.ScriptTarget.Latest, true)
    const fn = sf.statements[0] as ts.FunctionDeclaration
    return fn.parameters.map(callerParamNames)
  }
  it('a destructured input container is caller data; its sibling bindings are framework context', () => {
    assert.deepEqual(params('function h({ ctx, input }) {}'), [['input']])
    assert.deepEqual(params('function h({ next, body: b, ctx }) {}'), [['b']])
  })
  it('positional / container-free parameters are caller data whatever they are named (R2)', () => {
    assert.deepEqual(params('function h(session, ctx, res) {}'), [['session'], ['ctx'], ['res']])
    assert.deepEqual(params('function h({ ctx, session }) {}'), [['ctx', 'session']])
  })
})
