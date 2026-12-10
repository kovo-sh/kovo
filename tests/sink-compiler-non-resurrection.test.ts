/**
 * Static non-resurrection guard for the retired `SinkHypothesisCompiler` (hermetic, <5s, filesystem reads only).
 *
 * The compiler, its call-graph / polyglot / helper-hop modules, the helpers only it imported and its scan budget
 * module are deleted; the agent navigates source with universal primitives instead. This pins that none of the files
 * come back and that none of the retired module wordlists, FK-stem table, call-depth ceiling, or sink-scan budget
 * resolver reappear under `src/`.
 */
import assert from 'node:assert/strict'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join, relative } from 'node:path'
import { describe, it } from 'node:test'

const ROOT = process.cwd()

const DELETED_FILES = [
  'src/server/discovery/audit/sink-hypothesis-compiler.ts',
  'src/server/discovery/audit/sink-entry-index.ts',
  'src/server/discovery/audit/sink-entry-records.ts',
  'src/server/discovery/audit/sink-auth-family.ts',
  'src/server/discovery/audit/sink-authz-families.ts',
  'src/server/discovery/audit/sink-high-impact-families.ts',
  'src/server/discovery/audit/sink-polyglot-families.ts',
  'src/server/discovery/audit/sink-polyglot-scope.ts',
  'src/server/discovery/audit/sink-family-sql-polyglot.ts',
  'src/server/discovery/audit/sink-go-helper-hops.ts',
  'src/server/discovery/audit/sink-go-request-reads.ts',
  'src/server/discovery/audit/sink-python-helper-hops.ts',
  'src/server/discovery/audit/sink-callgraph-binder.ts',
  'src/server/core/budgets/run-safety-budgets-sink-scan.ts',
  // Helpers only the compiler imported.
  'src/server/discovery/audit/dotted-module-path.ts',
  'src/server/discovery/audit/guard-predicate-ast.ts',
  'src/server/discovery/audit/middleware-passthrough.ts',
  'src/server/discovery/audit/middleware-path-bypass.ts',
] as const

const RETIRED_SYMBOL =
  /\b(VALIDATOR_MODULES|PLUMBING_MODULES|RATE_LIMIT_MODULES|UPLOAD_MODULES|CSRF_MODULES|SECONDARY_FK_STEMS|MAX_SINK_CALL_DEPTH|resolveCodeAuditorSinkScanBudgets)\b/

function sourceFiles(dir: string): string[] {
  const out: string[] = []
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name)
    if (entry.isDirectory()) out.push(...sourceFiles(full))
    else if (/\.(?:[cm]?[jt]sx?)$/.test(entry.name)) out.push(full)
  }
  return out
}

describe('sink-hypothesis compiler stays deleted', () => {
  it('none of the compiler modules, their orphaned helpers, or the sink-scan budget module exist on disk', () => {
    assert.deepEqual(
      DELETED_FILES.filter(rel => existsSync(join(ROOT, rel))),
      [],
    )
  })

  it('no retired wordlist, FK-stem table, call-depth ceiling, or sink-scan resolver appears under src/', () => {
    const hits: string[] = []
    for (const file of sourceFiles(join(ROOT, 'src'))) {
      const lines = readFileSync(file, 'utf8').split('\n')
      lines.forEach((line, i) => {
        const m = RETIRED_SYMBOL.exec(line)
        if (m) hits.push(`${relative(ROOT, file)}:${i + 1} ${m[1]}`)
      })
    }
    assert.deepEqual(hits, [])
  })

  it('the guard pattern still matches each retired symbol (no vacuous pass)', () => {
    for (const name of [
      'VALIDATOR_MODULES',
      'PLUMBING_MODULES',
      'RATE_LIMIT_MODULES',
      'UPLOAD_MODULES',
      'CSRF_MODULES',
      'SECONDARY_FK_STEMS',
      'MAX_SINK_CALL_DEPTH',
      'resolveCodeAuditorSinkScanBudgets',
    ])
      assert.match(`const ${name} = 1`, RETIRED_SYMBOL)
    assert.ok(sourceFiles(join(ROOT, 'src')).length > 100, 'src/ walk found real source files')
  })
})
