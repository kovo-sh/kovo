/**
 * Every forwarded egress hop has a judge. `LoopbackProxyPolicy.admitForward` is a required member (an optional one let a
 * proxy skip admission silently), and no `coding-prove` module opens a browser page `unguarded`: a proof round's pages
 * carry the round's live principal-write seal (`prove-live-page-write-seal.ts`).
 */
import ts from 'typescript-v6'
import type { RepoInvariant } from '../check-repo-invariants.mts'

const GATEWAY = 'src/server/boundary/egress/gateway.ts'
const PROVE_DIR = 'src/server/verify/coding-prove'
const UNGUARDED = 'UNGUARDED_REQUESTS'

const admitsUndefined = (type: ts.TypeNode | undefined): boolean =>
  type === undefined ||
  type.kind === ts.SyntaxKind.UndefinedKeyword ||
  (ts.isParenthesizedTypeNode(type) && admitsUndefined(type.type)) ||
  (ts.isUnionTypeNode(type) && type.types.some(admitsUndefined))

/** Why the gateway's policy does not require `admitForward` (`null`: it does). */
function policyViolation(sf: ts.SourceFile): string | null {
  const policy = sf.statements.find(
    (s): s is ts.InterfaceDeclaration =>
      ts.isInterfaceDeclaration(s) && s.name.text === 'LoopbackProxyPolicy',
  )
  if (policy === undefined) return 'interface LoopbackProxyPolicy is missing'
  const member = policy.members.find(
    (m): m is ts.PropertySignature =>
      ts.isPropertySignature(m) && ts.isIdentifier(m.name) && m.name.text === 'admitForward',
  )
  if (member === undefined) return 'LoopbackProxyPolicy.admitForward is missing'
  return member.questionToken !== undefined || admitsUndefined(member.type)
    ? 'LoopbackProxyPolicy.admitForward must be required: a proxy without it forwards unjudged hops'
    : null
}

/** An `unguarded` page guard: the shared constant by any import path or alias, or its literal. */
function isUnguarded(node: ts.Node): boolean {
  if (ts.isIdentifier(node)) return node.text === UNGUARDED
  return (
    ts.isPropertyAssignment(node) &&
    node.name.getText() === 'kind' &&
    ts.isStringLiteralLike(node.initializer) &&
    node.initializer.text === 'unguarded'
  )
}

const GATEWAY_CLEAN =
  'export interface LoopbackProxyPolicy {\n  admitForward: (hop: Hop) => Promise<void>\n}\n'
const PAGE_CLEAN =
  '// never UNGUARDED_REQUESTS\nexport const open = (port, seal) => port.openLivePage({ requestGuard: seal.requestGuard })\n'

export const invariant: RepoInvariant = {
  id: 'egress-admit-forward-required',
  description:
    'LoopbackProxyPolicy requires admitForward, and no coding-prove module opens an unguarded page',
  check(ctx) {
    const out: string[] = []
    const policy = policyViolation(ctx.sourceFile(GATEWAY))
    if (policy !== null) out.push(`${GATEWAY}: ${policy}`)
    for (const file of ctx.files(PROVE_DIR)) {
      if (!file.endsWith('.ts') || !/unguarded/i.test(ctx.read(file))) continue
      const sf = ctx.sourceFile(file)
      const visit = (node: ts.Node): void => {
        if (isUnguarded(node))
          out.push(
            `${file}:${sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1}: unguarded page requests; ` +
              "open the page with the round's write seal (openLivePageWriteSeal)",
          )
        ts.forEachChild(node, visit)
      }
      visit(sf)
    }
    return out
  },
  fixtures: {
    clean: { [GATEWAY]: GATEWAY_CLEAN, [`${PROVE_DIR}/page.ts`]: PAGE_CLEAN },
    violating: {
      [GATEWAY]: GATEWAY_CLEAN.replace('admitForward:', 'admitForward?:'),
      [`${PROVE_DIR}/page.ts`]: PAGE_CLEAN,
      [`${PROVE_DIR}/planted.ts`]:
        "import { UNGUARDED_REQUESTS as G } from '../guard.ts'\nexport const open = port => port.openLivePage({ requestGuard: G })\n",
    },
  },
}
