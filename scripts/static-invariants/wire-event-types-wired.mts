/**
 * pmr-d02b8d200b07, migrated from `tests/wire-event-types-wired.test.ts`: the C91-W1 wire-event IR module once
 * declared a hollow 9-variant `WireEvent` union beside the live sealed union in `host-wire-event-log.ts`. Every export
 * of the module must have a production importer in `src/` or `worker/` (and it must not star re-export), so a hollow
 * second IR cannot land there again.
 */
import { posix } from 'node:path'
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const IR_FILE = 'src/server/kernel/ir/wire-event-types.ts'
const PRODUCTION = /\.(?:m|c)?tsx?$/

function exportedNames(sf: ts.SourceFile): string[] {
  const names: string[] = []
  const exported = (n: ts.Node): boolean =>
    ts.canHaveModifiers(n) &&
    (ts.getModifiers(n) ?? []).some(m => m.kind === ts.SyntaxKind.ExportKeyword)
  for (const st of sf.statements) {
    if (ts.isExportDeclaration(st)) {
      if (st.exportClause && ts.isNamedExports(st.exportClause))
        for (const el of st.exportClause.elements) names.push(el.name.text)
      else names.push('*')
    } else if (
      (ts.isTypeAliasDeclaration(st) ||
        ts.isInterfaceDeclaration(st) ||
        ts.isFunctionDeclaration(st) ||
        ts.isClassDeclaration(st) ||
        ts.isEnumDeclaration(st)) &&
      exported(st) &&
      st.name
    ) {
      names.push(st.name.text)
    } else if (ts.isVariableStatement(st) && exported(st)) {
      for (const d of st.declarationList.declarations)
        if (ts.isIdentifier(d.name)) names.push(d.name.text)
    }
  }
  return names
}

/** Names imported (or re-exported) from `target` by production files other than `target` itself. */
function productionImportsOf(ctx: RepoInvariantContext, target: string): Set<string> {
  const stem = posix.basename(target).replace(/\.ts$/, '')
  const seen = new Set<string>()
  for (const root of ['src', 'worker']) {
    for (const file of ctx.files(root)) {
      if (file === target || !PRODUCTION.test(file) || file.endsWith('.d.ts')) continue
      if (!ctx.read(file).includes(stem)) continue
      for (const st of ctx.sourceFile(file).statements) {
        const spec =
          (ts.isImportDeclaration(st) || ts.isExportDeclaration(st)) &&
          st.moduleSpecifier &&
          ts.isStringLiteral(st.moduleSpecifier)
            ? st.moduleSpecifier.text
            : null
        if (spec === null || !spec.startsWith('.')) continue
        if (posix.join(posix.dirname(file), spec).replace(/\.js$/, '.ts') !== target) continue
        if (ts.isImportDeclaration(st)) {
          const bindings = st.importClause?.namedBindings
          if (bindings && ts.isNamedImports(bindings))
            for (const el of bindings.elements) seen.add((el.propertyName ?? el.name).text)
          else if (bindings) seen.add('*')
        } else if (
          ts.isExportDeclaration(st) &&
          st.exportClause &&
          ts.isNamedExports(st.exportClause)
        ) {
          for (const el of st.exportClause.elements) seen.add((el.propertyName ?? el.name).text)
        } else {
          seen.add('*')
        }
      }
    }
  }
  return seen
}

export const invariant: RepoInvariant = {
  id: 'wire-event-types-wired',
  description: 'every wire-event IR export has a production importer (no hollow IR union)',
  check(ctx) {
    const exports = exportedNames(ctx.sourceFile(IR_FILE))
    if (exports.length === 0) return [`${IR_FILE} exports nothing`]
    if (exports.includes('*')) return [`${IR_FILE} must not star re-export`]
    const imported = productionImportsOf(ctx, IR_FILE)
    if (imported.has('*')) return []
    return exports
      .filter(n => !imported.has(n))
      .sort()
      .map(n => `${IR_FILE} export ${n} has no production importer`)
  },
  fixtures: {
    clean: {
      [IR_FILE]: 'export type WireEvent = { kind: string }\nexport const WIRE_KINDS = []\n',
      'src/server/host-wire-event-log.ts':
        "import { type WireEvent, WIRE_KINDS } from './kernel/ir/wire-event-types.ts'\n",
      'worker/bridge.ts': 'export {}\n',
    },
    violating: {
      [IR_FILE]: 'export type WireEvent = { kind: string }\nexport type HostTick = number\n',
      'src/server/host-wire-event-log.ts':
        "import type { WireEvent } from './kernel/ir/wire-event-types.ts'\n",
      'worker/bridge.ts': 'export {}\n',
    },
  },
}
