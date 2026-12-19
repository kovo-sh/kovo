/**
 * One authoritative backlog drainer (G6): only the operator CLI (`scripts/coord-backlog.mts claim`) and the
 * authoritative drainer (`scripts/lib/coord-backlog-drainer.mts`: brief lint, dispatcher admission, subsystem
 * locks, live-DAG leases, kernel detection, tick lock and `releaseUnstartedClaims` on a pre-spawn rejection) may
 * claim coord-backlog rows. A second claimant (the retired `coord-factory-drainer.mts`) skipped those guards and
 * leaked its claim when kovo-dispatch rejected the job before spawning. Parser-only AST walk over `scripts/**`.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPTS = join(REPO, 'scripts')
const BACKLOG_LIB = join(SCRIPTS, 'lib', 'coord-backlog.mts')
const CLAIM_BINDING = 'claimItems'
const CLAIMANT_MODULES = ['scripts/coord-backlog.mts', 'scripts/lib/coord-backlog-drainer.mts']

function scriptFiles(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap(e => {
    const p = join(dir, e.name)
    if (e.isDirectory()) return e.name === 'node_modules' ? [] : scriptFiles(p)
    return /\.(?:mts|ts|mjs|js)$/.test(e.name) ? [p] : []
  })
}

/** True when `file` imports or re-exports the backlog claim binding from scripts/lib/coord-backlog.mts. */
function bindsClaim(file: string): boolean {
  const sf = ts.createSourceFile(file, readFileSync(file, 'utf8'), ts.ScriptTarget.Latest, false)
  const fromBacklog = (spec: ts.Expression | undefined): boolean =>
    spec !== undefined &&
    ts.isStringLiteral(spec) &&
    spec.text.startsWith('.') &&
    resolve(dirname(file), spec.text) === BACKLOG_LIB
  const named = (n: ts.NamedImportBindings | ts.NamedExportBindings | undefined): boolean =>
    n !== undefined &&
    (ts.isNamespaceImport(n) ||
      ts.isNamespaceExport(n) ||
      n.elements.some(e => (e.propertyName ?? e.name).text === CLAIM_BINDING))
  return sf.statements.some(s => {
    if (ts.isImportDeclaration(s))
      return fromBacklog(s.moduleSpecifier) && named(s.importClause?.namedBindings)
    if (ts.isExportDeclaration(s))
      return (
        fromBacklog(s.moduleSpecifier) && (s.exportClause === undefined || named(s.exportClause))
      )
    return false
  })
}

test('only the operator CLI and the authoritative drainer claim coord-backlog rows', () => {
  const claimants = scriptFiles(SCRIPTS)
    .filter(bindsClaim)
    .map(f => relative(REPO, f).split('\\').join('/'))
    .sort()
  assert.deepEqual(
    claimants,
    CLAIMANT_MODULES,
    'a new backlog claimant must extend scripts/lib/coord-backlog-drainer.mts, not add a second drainer',
  )
})
