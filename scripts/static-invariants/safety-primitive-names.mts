/**
 * The watched safety primitives have ONE body, in `src/server/safety-primitives.ts` (R3-10 safety-primitive dedup,
 * formerly half of `check-clones.ts`): no other `src/server/**` file defines a function, method or function-valued
 * binding/property with one of these names (a divergent copy is a silent circumvention of the audited primitive).
 */
import ts from 'typescript-v6'
import type { RepoInvariant } from '../check-repo-invariants.mts'

const AUTHORITY = 'src/server/safety-primitives.ts'
const NAMES: ReadonlySet<string> = new Set([
  'isSensitiveRepoEntry',
  'isSensitiveRepoRelativePath',
  'constantTimeStringEqual',
])

/** The declared name of a function-like node with a body (own name, or the binding / property it initializes). */
function definedName(n: ts.Node): string | null {
  if (!ts.isFunctionLike(n) || !('body' in n) || !n.body) return null
  const named = 'name' in n && n.name && ts.isIdentifier(n.name) ? n.name : null
  const p = n.parent
  const host =
    ts.isVariableDeclaration(p) || ts.isPropertyAssignment(p) || ts.isPropertyDeclaration(p)
      ? p.name
      : null
  const id = named ?? (host && (ts.isIdentifier(host) || ts.isStringLiteral(host)) ? host : null)
  return id ? id.text : null
}

export const invariant: RepoInvariant = {
  id: 'safety-primitive-names',
  description: `isSensitiveRepoEntry / isSensitiveRepoRelativePath / constantTimeStringEqual are defined only in ${AUTHORITY}`,
  check(ctx) {
    const out: string[] = []
    for (const rel of ctx.files('src/server')) {
      if (!/\.m?tsx?$/.test(rel) || ctx.canonical(rel) === AUTHORITY) continue
      if (![...NAMES].some(name => ctx.read(rel).includes(name))) continue
      const sf = ctx.sourceFile(rel)
      const visit = (n: ts.Node): void => {
        const name = definedName(n)
        if (name !== null && NAMES.has(name)) {
          const line = sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
          out.push(`${rel}:${line} redefines safety primitive ${name}; import it from ${AUTHORITY}`)
        }
        ts.forEachChild(n, visit)
      }
      visit(sf)
    }
    return out
  },
  fixtures: {
    clean: {
      [AUTHORITY]:
        'export function constantTimeStringEqual(a: string, b: string): boolean {\n  return a === b\n}\n',
      'src/server/a.ts':
        "import { constantTimeStringEqual } from './safety-primitives.ts'\n" +
        'export interface Port { readonly constantTimeStringEqual: (a: string, b: string) => boolean }\n' +
        'export const port = { constantTimeStringEqual }\n',
    },
    violating: {
      [AUTHORITY]:
        'export function constantTimeStringEqual(a: string, b: string): boolean {\n  return a === b\n}\n',
      'src/server/b.ts':
        'export const isSensitiveRepoRelativePath = (p: string): boolean => p.startsWith(".env")\n',
    },
  },
}
