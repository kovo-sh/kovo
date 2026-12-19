/**
 * v8 seam 2 documented seal kinds, static half of `tests/v8-seam2-docs-mock-exec.test.ts` (the WAL store
 * concurrency stays a runtime test there): every `sealCapability` kind `agent-prompts.ts` documents (call literals and
 * sealing prose) is a member of the `DerivedSecretKind` union in `derived-custody.ts` (both read at their move-ledger
 * canonical paths).
 */
import ts from 'typescript-v6'
import type { RepoInvariant } from '../check-repo-invariants.mts'

const DERIVED_CUSTODY = 'src/server/derived-custody.ts'
const AGENT_PROMPTS = 'src/server/agent-prompts.ts'

function unionMembers(sf: ts.SourceFile, alias: string): Set<string> {
  const values = new Set<string>()
  const visit = (node: ts.Node): void => {
    if (
      ts.isTypeAliasDeclaration(node) &&
      node.name.text === alias &&
      ts.isUnionTypeNode(node.type)
    )
      for (const item of node.type.types)
        if (ts.isLiteralTypeNode(item) && ts.isStringLiteral(item.literal))
          values.add(item.literal.text)
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return values
}

function documentedSealKinds(text: string): string[] {
  const kinds = new Set<string>()
  for (const m of text.matchAll(
    /seal(?:Capability|_capability)\s*\(\{[^}]*\bkind\s*:\s*['"]([a-z0-9_]+)['"]/g,
  ))
    kinds.add(m[1]!)
  // Also catch explicit prose rules documenting `kind: "bearer_token"` / `kind:"bearer_token"` for sealing.
  for (const m of text.matchAll(
    /(?:seal(?:ed|ing)?|minted[^.\n;]{0,40}token)[^.\n;]{0,60}\bkind\s*:\s*['"]([a-z0-9_]+)['"]/gi,
  ))
    kinds.add(m[1]!)
  return [...kinds].sort()
}

const CUSTODY_OK = "export type DerivedSecretKind = 'bearer_token' | 'session_cookie'\n"

export const invariant: RepoInvariant = {
  id: 'v8-seam2-docs-mock-exec',
  description: 'every sealCapability kind agent-prompts.ts documents is a DerivedSecretKind member',
  check(ctx) {
    const custody = ctx.canonical(DERIVED_CUSTODY)
    const valid = unionMembers(ctx.sourceFile(custody), 'DerivedSecretKind')
    if (valid.size === 0) return [`${custody}: DerivedSecretKind union not found`]
    const prompts = ctx.canonical(AGENT_PROMPTS)
    return documentedSealKinds(ctx.read(prompts))
      .filter(k => !valid.has(k))
      .map(k => `${prompts} documents sealCapability kind "${k}" missing from DerivedSecretKind`)
  },
  fixtures: {
    clean: {
      [DERIVED_CUSTODY]: CUSTODY_OK,
      [AGENT_PROMPTS]: "export const p = `sealCapability({ kind: 'bearer_token' })`\n",
    },
    violating: {
      [DERIVED_CUSTODY]: CUSTODY_OK,
      [AGENT_PROMPTS]: 'export const p = `seal the minted token with kind: "api_key"`\n',
    },
  },
}
