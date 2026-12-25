/**
 * NO-UNTYPED-PROVE-STAGED-SLOT-MAP: under `src/server/verify/coding-prove`, a settlement slot map (a variable,
 * parameter or property named `staged` or `slots`) is never typed as one flat string-keyed string map
 * (`Record<string, string>`, `{ [slot: string]: string }`, or either inside `Readonly` / `Partial`). In a flat map a
 * control entry can take the `probe` key; `ProveSlotMap` (`prove-explicit-binding-keys.ts`) keeps the control arms in
 * a nameless list beside the `single` slots. Zero allowlist.
 *
 * Limit (syntactic): a flat map under another name, or behind a type alias, is not resolved.
 */
import ts from 'typescript-v6'
import type { RepoInvariant } from '../check-repo-invariants.mts'

const SCOPE = 'src/server/verify/coding-prove'
const SLOT_MAP_NAMES: ReadonlySet<string> = new Set(['staged', 'slots'])
const WRAPPERS: ReadonlySet<string> = new Set(['Readonly', 'Partial'])

const isString = (t: ts.TypeNode | undefined): boolean => t?.kind === ts.SyntaxKind.StringKeyword

function isFlatStringMap(t: ts.TypeNode): boolean {
  if (ts.isParenthesizedTypeNode(t)) return isFlatStringMap(t.type)
  if (ts.isTypeLiteralNode(t))
    return t.members.some(
      m => ts.isIndexSignatureDeclaration(m) && isString(m.parameters[0]?.type) && isString(m.type),
    )
  if (!ts.isTypeReferenceNode(t) || !ts.isIdentifier(t.typeName)) return false
  const [first, second] = t.typeArguments ?? []
  if (WRAPPERS.has(t.typeName.text)) return first !== undefined && isFlatStringMap(first)
  return t.typeName.text === 'Record' && isString(first) && isString(second)
}

function flatSlotMapLines(sf: ts.SourceFile): number[] {
  const lines: number[] = []
  const visit = (n: ts.Node): void => {
    if (
      (ts.isVariableDeclaration(n) ||
        ts.isParameter(n) ||
        ts.isPropertySignature(n) ||
        ts.isPropertyDeclaration(n)) &&
      ts.isIdentifier(n.name) &&
      SLOT_MAP_NAMES.has(n.name.text) &&
      n.type !== undefined &&
      isFlatStringMap(n.type)
    )
      lines.push(sf.getLineAndCharacterOfPosition(n.name.getStart(sf)).line + 1)
    n.forEachChild(visit)
  }
  visit(sf)
  return lines
}

const FIXTURE = `${SCOPE}/prove-diff.ts`

export const invariant: RepoInvariant = {
  id: 'no-untyped-prove-staged-slot-map',
  description:
    'prove settlement slots are a ProveSlotMap { single, controls }, never a flat string map',
  check(ctx) {
    const out: string[] = []
    for (const rel of ctx.files(SCOPE)) {
      if (!rel.endsWith('.ts')) continue
      const text = ctx.read(rel)
      if (!text.includes('staged') && !text.includes('slots')) continue
      for (const line of flatSlotMapLines(ctx.sourceFile(rel)))
        out.push(
          `${rel}:${line} types settlement slots as a flat string map (a control entry can overwrite \`probe\`): ` +
            'use `ProveSlotMap` (prove-explicit-binding-keys.ts)',
        )
    }
    return out
  },
  fixtures: {
    clean: {
      [FIXTURE]:
        "import type { ProveSlotMap } from './prove-explicit-binding-keys.ts'\n" +
        'let staged: ProveSlotMap = { single: {}, controls: [] }\n' +
        'const headers: Record<string, string> = {}\n' +
        'interface Deps { readonly bind: (slots: ProveSlotMap) => void }\n',
    },
    violating: {
      [FIXTURE]:
        'let staged: Record<string, string> = {}\n' +
        'interface Deps { readonly bind: (slots: Readonly<Record<string, string>>) => void }\n',
    },
  },
}
