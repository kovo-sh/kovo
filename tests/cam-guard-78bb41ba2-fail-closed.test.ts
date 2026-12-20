/**
 * Guard-anchor role crediting fails CLOSED (hermetic, <5s):
 *   - A disjunctive alternative that names no role (a constant / non-role comparison, an unresolved predicate) admits
 *     without the role, so the role is never credited; a subject that can itself BE the compared constant
 *     (`?? 'x'` / ternary / destructuring default) or is a `typeof` tag is no principal role value.
 *   - A resolved guard definition credits no deny-dominating check that a pass-through of the same function
 *     (`return next()`, `next()`, `return true`) bypasses: an earlier one, a sibling `else` arm, or a trailing one past
 *     a check nested under a condition. Clean twins (plain / multi-role / membership / predicate gates, a pass-through
 *     after the checks, per-callback builder scopes, a try-block pass-through) stay verified.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import ts from 'typescript-v6'
import { passThroughBypasses } from '../src/server/discovery/audit/cam-guard-control-flow.ts'

describe('guard-anchor role crediting fails closed', () => {
  it('pass-through scope is per function: one builder callback never bypasses a sibling callback', () => {
    const src = [
      'const p = t.procedure',
      '  .use(({ ctx, next }) => { if (!ctx.user) throw new E(401); return next() })',
      "  .use(({ ctx, next }) => { if (ctx.user.role !== 'admin') throw new E(403); return next() })",
    ].join('\n')
    const sf = ts.createSourceFile('b.ts', src, ts.ScriptTarget.Latest, true)
    const ifs: ts.IfStatement[] = []
    const walk = (n: ts.Node): void => {
      if (ts.isIfStatement(n)) ifs.push(n)
      ts.forEachChild(n, walk)
    }
    walk(sf)
    const bypassed = passThroughBypasses(sf)
    assert.deepEqual(
      ifs.map(n => bypassed(n)),
      [false, false],
    )
  })
})
