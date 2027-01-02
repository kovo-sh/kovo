/**
 * Bundle-safe runtime assets: no `src/server/**` module builds a path with `new URL(..., import.meta.url)`. Vite moves
 * server modules into `build/server/**`, where a module-relative hop points at files that do not exist, so worker
 * threads, child processes and docs fail only in the production bundle. `resolveAppAsset` (`runtime/app-paths.ts`)
 * resolves app-root-relative paths and is the one exempt module.
 */
import ts from 'typescript-v6'
import type { RepoInvariant } from '../check-repo-invariants.mts'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'

const ROOT = 'src/server'
const HELPER = `${ROOT}/runtime/app-paths.ts`
const SOURCE = /\.(?:ts|tsx|mts)$/

/** `URL`, or a qualified `globalThis.URL`. */
const namesUrl = (callee: ts.Expression): boolean => {
  const c = unwrapExpression(callee)
  return ts.isIdentifier(c)
    ? c.text === 'URL'
    : ts.isPropertyAccessExpression(c) && c.name.text === 'URL'
}

const isImportMetaUrl = (arg: ts.Expression | undefined): boolean => {
  if (arg === undefined) return false
  const a = unwrapExpression(arg)
  return (
    ts.isPropertyAccessExpression(a) &&
    a.name.text === 'url' &&
    ts.isMetaProperty(a.expression) &&
    a.expression.keywordToken === ts.SyntaxKind.ImportKeyword
  )
}

export const invariant: RepoInvariant = {
  id: 'no-module-relative-app-assets',
  description:
    'src/server resolves on-disk assets through resolveAppAsset, never new URL(..., import.meta.url)',
  check(ctx) {
    const out: string[] = []
    for (const rel of ctx.files(ROOT)) {
      if (!SOURCE.test(rel) || rel === HELPER || !ctx.read(rel).includes('import.meta')) continue
      const sf = ctx.sourceFile(rel)
      const visit = (node: ts.Node): void => {
        if (
          ts.isNewExpression(node) &&
          namesUrl(node.expression) &&
          isImportMetaUrl(node.arguments?.[1])
        ) {
          const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
          out.push(
            `${rel}:${line}: new URL(..., import.meta.url) breaks in build/server; ` +
              "use resolveAppAsset('<app-root-relative path>', import.meta.url) (runtime/app-paths.ts)",
          )
        }
        ts.forEachChild(node, visit)
      }
      visit(sf)
    }
    return out
  },
  fixtures: {
    clean: {
      [HELPER]: "export const here = new URL('.', import.meta.url)\n",
      [`${ROOT}/discovery/pool.ts`]:
        "import { resolveAppAsset } from '../runtime/app-paths.ts'\n" +
        "// never new URL('./entry.ts', import.meta.url)\n" +
        "export const entry = resolveAppAsset('src/server/discovery/entry.ts', import.meta.url)\n" +
        "export const link = (base: string) => new URL('/a', base)\n",
    },
    violating: {
      [`${ROOT}/discovery/pool.ts`]:
        "export const entry = new URL('./entry.ts', import.meta.url)\n",
      [`${ROOT}/app/skill.ts`]:
        "export const skill = new globalThis.URL(\n  '../../docs/a.md',\n  (import.meta.url as string),\n)\n",
    },
  },
}
