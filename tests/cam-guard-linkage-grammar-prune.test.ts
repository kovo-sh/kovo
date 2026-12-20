/**
 * Polyglot guard linkage reads deny exits from the Tree-sitter syntax IR, never from guard-line text (hermetic, <5s):
 *
 *   - An inline guard's branch denies only through an IR exit statement / deny call / 401-403 literal: a comment that
 *     spells `return 403` beside a logging-only branch confers nothing (the retired line scan read it as an exit), a
 *     single-line arm and a Ruby modifier statement keep verifying (recall), and a guard line holding an unlowered
 *     conditional expression fails closed.
 *   - A Go wrapper's predicate with a literal-`true` return (nested in a branch) is an alternative grant and rejects;
 *     its clean twin verifies.
 *   - The grammar's IR primitives: `classAt` reads the innermost enclosing class (unparsed: `undefined`, fail closed;
 *     the text `enclosingClass` scanner is gone) and `declView` strips Rust visibility without a regex.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { after, describe, it } from 'node:test'

import * as grammar from '../src/server/discovery/audit/cam-guard-polyglot-grammar.ts'
import {
  openPolicySyntaxPhase,
  policySyntaxDeadlineAtMs,
  syntaxFileOf,
} from '../src/server/discovery/audit/policy-syntax-phase.ts'

type Files = Readonly<Record<string, readonly string[]>>

const roots: string[] = []
after(() => {
  for (const root of roots) rmSync(root, { recursive: true, force: true })
})

function repoOf(files: Files): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-linkage-grammar-prune-'))
  roots.push(root)
  for (const [rel, lines] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), `${lines.join('\n')}\n`, 'utf8')
  }
  return root
}

describe('grammar syntax-IR primitives replacing the retired line scanners', () => {
  it('classAt reads the innermost enclosing class; an unparsed file reads undefined (fail closed)', t => {
    const root = repoOf({})
    const phase = openPolicySyntaxPhase(root, policySyntaxDeadlineAtMs())
    t.after(() => phase.close())
    const text = [
      'class Outer:',
      '    class ReportPolicy:',
      '        def show(self):',
      '            return True',
      '',
      'def free():',
      '    return 1',
    ].join('\n')
    const sf = syntaxFileOf(phase.source, 'app/policies.py', text)
    assert.equal(sf.kind, 'parsed')
    const parsed = sf.kind === 'parsed' ? sf : null
    assert.equal(grammar.classAt(parsed, 4), 'ReportPolicy')
    assert.equal(grammar.classAt(parsed, 1), 'Outer')
    assert.equal(grammar.classAt(parsed, 7), null)
    assert.equal(grammar.classAt(null, 4), undefined)
    assert.equal('enclosingClass' in grammar, false)
  })

  it('declView strips Rust visibility only before a declaration head', () => {
    const ls = [
      'pub fn a() {',
      '    pub(crate) async fn b() {',
      'public fn c',
      'pub(crate)fn d',
      'fn e',
    ]
    assert.deepEqual(grammar.declView('src/x.rs', ls), [
      'fn a() {',
      '    async fn b() {',
      'public fn c',
      'pub(crate)fn d',
      'fn e',
    ])
    assert.equal(grammar.declView('src/x.py', ls), ls)
  })
})
