/**
 * NO-CLI-EVAL-CROSS-IMPORTS: an eval command line is run, never imported. No module under `scripts/`, `src/` or `worker/`
 * imports (statically, dynamically or for its types) a `scripts/eval-*.mts` / `scripts/replay-*.mts` file that is a CLI
 * entry point: one that starts with a shebang or reads `import.meta.main`. What two of them share lives in
 * `scripts/lib/`. A test may still import the entry point it tests.
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'
import { runtimeEdges } from '../lib/runtime-import-closure.mts'

const EVAL_FILE_RE = /^(?:eval|replay)-.+\.mts$/
const IMPORTER_ROOTS = ['scripts', 'src', 'worker'] as const
const CODE_RE = /\.[cm]?[jt]sx?$/

function readsImportMetaMain(sf: ts.SourceFile): boolean {
  const visit = (n: ts.Node): boolean =>
    (ts.isPropertyAccessExpression(n) &&
      n.name.text === 'main' &&
      ts.isMetaProperty(n.expression)) ||
    ts.forEachChild(n, visit) === true
  return visit(sf)
}

/** The eval CLI entry points, auto-discovered. */
const entryPoints = (ctx: RepoInvariantContext): string[] =>
  ctx
    .list('scripts')
    .filter(name => EVAL_FILE_RE.test(name))
    .map(name => `scripts/${name}`)
    .filter(rel => ctx.read(rel).startsWith('#!') || readsImportMetaMain(ctx.sourceFile(rel)))

function crossImports(
  ctx: RepoInvariantContext,
  rel: string,
  entries: ReadonlySet<string>,
): string[] {
  const edges = [
    ...ctx.imports(rel).map(e => ({ target: e.resolved, line: e.line })),
    ...runtimeEdges(ctx, rel).flatMap(e => (e.kind === 'module' ? [e] : [])),
  ]
  const found = edges.flatMap(({ target, line }) =>
    target !== null && target !== rel && entries.has(target)
      ? [`${rel}:${line}: imports eval CLI ${target}: move what they share to scripts/lib/`]
      : [],
  )
  return [...new Set(found)]
}

const CLI = '#!/usr/bin/env node\nexport const run = (): number => 0\n'
const MAIN = 'export const run = (): number => 0\nif (import.meta.main) process.exitCode = run()\n'

export const invariant: RepoInvariant = {
  id: 'no-cli-eval-cross-imports',
  description:
    'no scripts/, src/ or worker/ module imports a scripts/eval-*.mts or scripts/replay-*.mts CLI entry point: shared logic lives in scripts/lib/',
  check(ctx) {
    const entries = entryPoints(ctx)
    const wanted = new Set(entries)
    // An importer names its target's file, so only the files that do are parsed.
    const names = entries.map(rel => rel.slice(rel.lastIndexOf('/') + 1, -'.mts'.length))
    return IMPORTER_ROOTS.filter(dir => ctx.exists(dir))
      .flatMap(dir => ctx.files(dir))
      .filter(rel => CODE_RE.test(rel) && names.some(name => ctx.read(rel).includes(name)))
      .flatMap(rel => crossImports(ctx, rel, wanted))
  },
  fixtures: {
    clean: {
      'scripts/eval-alpha.mts': `${CLI}import './lib/shared.mts'\nexport const usage = 'see replay-beta.mts'\n`,
      'scripts/replay-beta.mts': MAIN,
      'scripts/replay-plain.mts': 'export const shared = 1\n',
      'scripts/lib/shared.mts': "export { shared } from '../replay-plain.mts'\n",
    },
    violating: {
      'scripts/eval-alpha.mts': `${CLI}export const beta = () => import('./replay-beta.mts')\n`,
      'scripts/replay-beta.mts': `${MAIN}export type { run as Run } from './eval-alpha.mts'\n`,
      'scripts/lib/shared.mts':
        "export const alpha = () => import(new URL('../eval-alpha.mts', import.meta.url).href)\n",
    },
  },
}
