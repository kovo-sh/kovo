/**
 * NO-DIRECT-CODEC-IMPORTS: the per-transport codecs (`src/server/protocol/codecs/*`) are internal to the protocol layer.
 * Production code under `src/server/` outside `src/server/protocol/` reads the wire through the facades:
 * `operation-ir.ts` / `operation-calls.ts` (decoded operations and replies), `multipart-envelope.ts` and
 * `wire-payload.ts`. Every module edge counts: `import`, `import type`, `export .. from`, `import()` and
 * `import('..').T`. Tests are out of scope.
 *
 * Limit (syntactic): a computed `import(expr)` specifier is not resolved.
 */
import { posix } from 'node:path'
import ts from 'typescript-v6'
import type { RepoInvariant } from '../check-repo-invariants.mts'

const SCOPE = 'src/server'
const PROTOCOL = `${SCOPE}/protocol/`
const CODECS = `${PROTOCOL}codecs/`

/**
 * Kernel callers that still import a codec, moved by the kernel-reviewed `cprot-w3a-kernel-callers`. Named one by one so
 * a new kernel bypass fails at once; `cprot-w3c-shim-delete` deletes the set. Never add to it.
 */
const PENDING_KERNEL_CALLERS: ReadonlySet<string> = new Set([
  `${SCOPE}/kernel/causal/adapters/observational-quotient-adapter.ts`,
  `${SCOPE}/kernel/causal/adapters/rbac-role-order-sealer.ts`,
  `${SCOPE}/kernel/causal/form-request-body.ts`,
  `${SCOPE}/kernel/fact-graph/builder.ts`,
  `${SCOPE}/kernel/fact-graph/jsonrpc-batch-veto-scope.ts`,
  `${SCOPE}/kernel/oracles/intra-tenant-rbac-twin.ts`,
  `${SCOPE}/kernel/support/object-address-planes.ts`,
])

/** The module specifier `n` names, for every syntax that creates a module edge; else `null`. */
function specifierOf(n: ts.Node): ts.StringLiteralLike | null {
  const spec =
    ts.isImportDeclaration(n) || ts.isExportDeclaration(n)
      ? n.moduleSpecifier
      : ts.isCallExpression(n) && n.expression.kind === ts.SyntaxKind.ImportKeyword
        ? n.arguments[0]
        : ts.isImportTypeNode(n) && ts.isLiteralTypeNode(n.argument)
          ? n.argument.literal
          : undefined
  return spec !== undefined && ts.isStringLiteralLike(spec) ? spec : null
}

function codecEdges(sf: ts.SourceFile, rel: string): { line: number; target: string }[] {
  const out: { line: number; target: string }[] = []
  const visit = (n: ts.Node): void => {
    const spec = specifierOf(n)
    if (spec?.text.startsWith('.')) {
      const target = posix.join(posix.dirname(rel), spec.text)
      if (target.startsWith(CODECS))
        out.push({ line: sf.getLineAndCharacterOfPosition(spec.getStart(sf)).line + 1, target })
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

const CALLER = `${SCOPE}/verify/coding-prove/replay.ts`

export const invariant: RepoInvariant = {
  id: 'no-direct-codec-imports',
  description:
    'only src/server/protocol/** imports protocol/codecs/*; every other server module reads the protocol facades',
  check(ctx) {
    const out: string[] = []
    for (const rel of ctx.files(SCOPE)) {
      if (!/\.tsx?$/.test(rel) || rel.endsWith('.test.ts')) continue
      if (rel.startsWith(PROTOCOL) || PENDING_KERNEL_CALLERS.has(rel)) continue
      if (!ctx.read(rel).includes('codecs/')) continue
      for (const { line, target } of codecEdges(ctx.sourceFile(rel), rel))
        out.push(
          `${rel}:${line} imports ${target}: read it through protocol/operation-ir.ts, operation-calls.ts, ` +
            'multipart-envelope.ts or wire-payload.ts',
        )
    }
    return out
  },
  fixtures: {
    clean: {
      [CALLER]:
        "import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'\n" +
        "import type { MultipartPart } from '../../protocol/multipart-envelope.ts'\n" +
        "// a comment may name '../../protocol/codecs/rest.ts'\n" +
        "import { decode } from '../codecs/other.ts'\n",
      [`${PROTOCOL}operation-ir.ts`]: "export { decodeRestRequest } from './codecs/rest.ts'\n",
    },
    violating: {
      [CALLER]:
        "import { decodeRestRequest } from '../../protocol/codecs/rest.ts'\n" +
        "import type { MultipartPart } from '../../protocol/codecs/multipart-envelope.ts'\n" +
        "export { decodeWsRequest } from '../../protocol/codecs/ws.ts'\n" +
        "export const lazy = () => import('../../protocol/codecs/trpc.ts')\n" +
        "export type Slot = import('../../protocol/codecs/graphql.ts').GraphqlSlotInfo\n",
    },
  },
}
