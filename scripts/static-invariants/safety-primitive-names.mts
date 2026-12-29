/**
 * Each watched safety primitive has ONE body, in its authority module (R3-10 safety-primitive dedup, formerly half of
 * `check-clones.ts`): no other `src/server/**` file defines a function, method or function-valued binding/property with
 * one of these names (a divergent copy is a silent circumvention of the audited primitive).
 */
import ts from 'typescript-v6'
import type { RepoInvariant } from '../check-repo-invariants.mts'

const AUTHORITY = 'src/server/safety-primitives.ts'
const SECRET_PATH_AUTHORITY = 'src/server/core/fs/secret-workspace-path.ts'
/** Primitive name -> the one module that defines it. */
const AUTHORITY_OF: ReadonlyMap<string, string> = new Map([
  ['constantTimeStringEqual', AUTHORITY],
  ['isSecretWorkspacePath', SECRET_PATH_AUTHORITY],
  ['isSecretWorkspaceDir', SECRET_PATH_AUTHORITY],
  ['workspacePathCustodyOf', SECRET_PATH_AUTHORITY],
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
  description:
    'each watched safety primitive (secret-path custody, constant-time compare) is defined only in its authority',
  check(ctx) {
    const out: string[] = []
    for (const rel of ctx.files('src/server')) {
      if (!/\.m?tsx?$/.test(rel)) continue
      const self = ctx.canonical(rel)
      if (![...AUTHORITY_OF.keys()].some(name => ctx.read(rel).includes(name))) continue
      const sf = ctx.sourceFile(rel)
      const visit = (n: ts.Node): void => {
        const name = definedName(n)
        const authority = name === null ? undefined : AUTHORITY_OF.get(name)
        if (authority !== undefined && authority !== self) {
          const line = sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
          out.push(`${rel}:${line} redefines safety primitive ${name}; import it from ${authority}`)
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
        'export const isSecretWorkspacePath = (p: string): boolean => p.startsWith(".env")\n',
    },
  },
}
