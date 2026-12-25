/**
 * NO-LEGACY-SDK-DIALECT-IN-DOCS: the scan model reads ONE `kovo.*` dialect. Text the product renders for it (prompt
 * lines, `kovo.d.ts`, topic docs, oracle examples, usage and refusal hints) never teaches a retired spelling:
 *
 *   | dialect            | retired spelling                                | write instead                                  |
 *   | ------------------ | ----------------------------------------------- | ---------------------------------------------- |
 *   | `mint-namespace`   | `kovo.mint.canary({ ... })`, `kovo.mint.*`      | `kovo.mint('victimCanary', { ... })`           |
 *   | `follow-redirects` | `{ followRedirects: true }`                     | Fetch `redirect: 'manual' | 'error' | 'follow'` |
 *   | `http-method-arg`  | `kovo.http(user, 'POST', url, opts)`            | `kovo.http(user, url, { method: 'POST' })`     |
 *   | `http-path-alias`  | `kovo.http(user, { path: '/x' })`               | `kovo.http(user, '/x')`                        |
 *
 * Only string and template literals are read (the bytes a renderer can emit), with `+` chains and `${}` holes folded; a
 * literal that is exactly `followRedirects` is an option key the runtime reads, not a doc. Comments and code are free.
 *
 * Limit (syntactic): a call split over separate array elements or variables is not joined back together.
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'

/** Every module here may render text the scan model reads. */
const SCOPES = ['src/server/engine/coding-swarm', 'src/server/verify/coding-prove'] as const

/** What an interpolation or a non-literal `+` operand folds to: an identifier, so `kovo.mint.${m}` still reads as a call. */
const HOLE = '$_'

const DIALECTS = {
  'mint-namespace': {
    pattern: /\bkovo\.mint\.(?=[A-Za-z*$<])/g,
    fix: "use the keyed kovo.mint(kind, opts), e.g. kovo.mint('victimCanary', { format: 'slug' })",
  },
  'follow-redirects': {
    pattern: /\bfollowRedirects\b/g,
    fix: "use the Fetch option redirect: 'manual' | 'error' | 'follow'",
  },
  'http-method-arg': {
    pattern:
      /\bkovo\.http\(\s*[^,(){}]+,\s*(?:METHOD|(['"`])(?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)\1)\s*,/g,
    fix: "use kovo.http(user, url, { method: 'POST' })",
  },
  'http-path-alias': {
    pattern: /\bkovo\.http\([^(){}]*\{(?:[^{}]*[\s,(])?path\??\s*[:,})]/g,
    fix: 'pass the url once: kovo.http(user, url, init)',
  },
} as const
type LegacyDialect = keyof typeof DIALECTS
const DIALECT_NAMES = Object.keys(DIALECTS) as LegacyDialect[]

/** Every retired spelling in one rendered text (one entry per occurrence). */
export function legacyDialectsIn(text: string): LegacyDialect[] {
  return DIALECT_NAMES.flatMap(d => [...text.matchAll(DIALECTS[d].pattern)].map(() => d))
}

/** The rendered text of a string / template / `+` chain (`null`: not a literal), queueing its interpolated parts. */
function literalText(wrapped: ts.Node, inner: ts.Node[]): string | null {
  const node = ts.isExpression(wrapped) ? unwrapExpression(wrapped) : wrapped
  if (ts.isStringLiteralLike(node)) return node.text
  if (ts.isTemplateExpression(node)) {
    inner.push(...node.templateSpans.map(s => s.expression))
    return node.head.text + node.templateSpans.map(s => HOLE + s.literal.text).join('')
  }
  if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken) {
    const parts = [node.left, node.right].map(side => {
      const text = literalText(side, inner)
      if (text === null) inner.push(side)
      return text
    })
    return parts.every(p => p === null) ? null : parts.map(p => p ?? HOLE).join('')
  }
  return null
}

interface DocHit {
  readonly dialect: LegacyDialect
  readonly line: number
}

function docHits(sf: ts.SourceFile): DocHit[] {
  const hits: DocHit[] = []
  const visit = (node: ts.Node): void => {
    const inner: ts.Node[] = []
    const text = literalText(node, inner)
    if (text === null) return void node.forEachChild(visit)
    if (text !== 'followRedirects') {
      const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
      hits.push(...legacyDialectsIn(text).map(dialect => ({ dialect, line })))
    }
    inner.forEach(visit)
  }
  visit(sf)
  return hits
}

const mayHit = (text: string): boolean => text.includes('kovo') || text.includes('followRedirects')

function check(ctx: RepoInvariantContext): string[] {
  const out: string[] = []
  for (const rel of SCOPES.flatMap(scope => ctx.files(scope))) {
    if (!rel.endsWith('.ts') || !mayHit(ctx.read(rel))) continue
    const hits = docHits(ctx.sourceFile(rel))
    for (const dialect of DIALECT_NAMES) {
      const lines = hits.filter(h => h.dialect === dialect).map(h => h.line)
      if (lines.length === 0) continue
      out.push(
        `${rel}: ${lines.length} rendered \`${dialect}\` spelling(s) ` +
          `(literals at lines ${[...new Set(lines)].join(', ')}): ${DIALECTS[dialect].fix}`,
      )
    }
  }
  return out
}

const CLEAN = {
  [`${SCOPES[0]}/prompt.ts`]:
    '// kovo.mint.canary() in a comment renders nothing\nexport const LINE = "kovo.mint(\'victimCanary\')"\n',
  [`${SCOPES[1]}/runtime.ts`]:
    "export const follows = (init: object) => Object.hasOwn(init, 'followRedirects')\n" +
    "export const USAGE = \"kovo.http(user, '/x', { redirect: 'manual', json: { path: '/y' } })\"\n",
}

export const invariant: RepoInvariant = {
  id: 'no-legacy-sdk-dialect-in-docs',
  description:
    'text rendered for the scan model teaches one kovo.* dialect: Fetch RequestInit and keyed kovo.mint',
  check,
  fixtures: {
    clean: CLEAN,
    violating: {
      ...CLEAN,
      [`${SCOPES[1]}/fresh-doc.ts`]: `export const EXAMPLE = ${JSON.stringify("kovo.mint.canary({ kind: 'owner' })")}\n`,
    },
  },
}
