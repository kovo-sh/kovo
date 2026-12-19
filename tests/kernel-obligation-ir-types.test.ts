/**
 * C78-W0 K2 compile-time negative contract for the proof-obligation IR tokens.
 *
 * `tests/fixtures/obligation-ir-negative.ts` pins (with `@ts-expect-error`) that raw booleans and forged objects never
 * satisfy `Before` / `Same` / `Whole` / `Quiet` / `ReadbackPair`, that swapped arms are a different statement, and that
 * a delta consumer cannot be handed a `ReadbackPair` without its `Same` leg or without a `Whole` body. This suite
 * compiles the fixture in-process twice: as written it must be diagnostic-free (no directive is unused, TS2578), and
 * with every directive stripped each directive's target line must report its own error (no directive is vacuous).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const FIXTURE = join(ROOT, 'tests/fixtures/obligation-ir-negative.ts')
const DIRECTIVE = '// @ts-expect-error '
const SOURCE = readFileSync(FIXTURE, 'utf8')

interface Located {
  readonly line: number
  readonly code: number
  readonly text: string
}

/** Compiles the fixture (optionally with substituted text) against the real kernel sources; returns its diagnostics. */
function compileFixture(text: string): Located[] {
  const options: ts.CompilerOptions = {
    strict: true,
    noEmit: true,
    skipLibCheck: true,
    target: ts.ScriptTarget.ES2022,
    module: ts.ModuleKind.ESNext,
    moduleResolution: ts.ModuleResolutionKind.Bundler,
    allowImportingTsExtensions: true,
    verbatimModuleSyntax: true,
    types: [],
  }
  const host = ts.createCompilerHost(options, true)
  const getSourceFile = host.getSourceFile.bind(host)
  host.getSourceFile = (fileName, languageVersion, onError, shouldCreate) =>
    resolve(fileName) === FIXTURE
      ? ts.createSourceFile(fileName, text, languageVersion, true)
      : getSourceFile(fileName, languageVersion, onError, shouldCreate)
  const program = ts.createProgram([FIXTURE], options, host)
  return ts.getPreEmitDiagnostics(program).map(d => ({
    line:
      d.file && resolve(d.file.fileName) === FIXTURE
        ? d.file.getLineAndCharacterOfPosition(d.start ?? 0).line
        : -1,
    code: d.code,
    text: ts.flattenDiagnosticMessageText(d.messageText, ' '),
  }))
}

/** 0-based line indices of every directive in the fixture. */
const directiveLines = SOURCE.split('\n').flatMap((l, i) => (l.startsWith(DIRECTIVE) ? [i] : []))

describe('obligation IR compile-time negatives', () => {
  it('pins at least 10 directives spanning every token kind, arm swaps and ReadbackPair omissions', () => {
    assert.ok(directiveLines.length >= 10, `only ${directiveLines.length} directives`)
    const lines = SOURCE.split('\n')
    const targets = directiveLines.map(i => lines[i + 1] ?? '').join('\n')
    for (const token of [
      'Before<',
      'Same<',
      'Whole<',
      'Quiet<',
      'ReadbackPair<',
      'consumeDelta(',
    ]) {
      assert.ok(targets.includes(token), `no negative targets ${token}`)
    }
  })

  it('compiles clean as written: every directive is used and no other line errors', () => {
    assert.deepEqual(compileFixture(SOURCE), [])
  })

  it('reports an error on each directive target once every directive is stripped', () => {
    const stripped = SOURCE.split('\n')
      .map(l => (l.startsWith(DIRECTIVE) ? '// stripped' : l))
      .join('\n')
    const diagnostics = compileFixture(stripped)
    assert.ok(
      diagnostics.every(d => d.line >= 0),
      `diagnostic outside the fixture: ${JSON.stringify(diagnostics.filter(d => d.line < 0))}`,
    )
    const erroring = new Set(diagnostics.map(d => d.line))
    const vacuous = directiveLines.filter(i => !erroring.has(i + 1))
    assert.deepEqual(vacuous, [], 'stripped directive targets that no longer error')
    const stray = [...erroring].filter(l => !directiveLines.includes(l - 1))
    assert.deepEqual(
      stray,
      [],
      'errors on lines no directive covers (positive controls must stay clean)',
    )
  })
})
