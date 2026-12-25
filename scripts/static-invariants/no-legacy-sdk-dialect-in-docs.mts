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
 * `PINNED` is the census of the text that predates the rule: per file and dialect, the most hits it may still hold. It
 * is shrink-only: a pin with no hit left is a violation, so the SDK cutover that migrates a file drops its pin too.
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

/** Shrink-only census: file under `coding-prove` -> dialect -> the most hits its rendered text may still hold. */
const PINNED: Readonly<Record<string, Partial<Record<LegacyDialect, number>>>> = {
  'kovo-sdk-dts.ts': { 'mint-namespace': 3 },
  'oracle-spec-authz-rows.ts': { 'mint-namespace': 3 },
  'prove-actor-surface.ts': { 'follow-redirects': 2 },
  'prove-auth-jar-transition.ts': { 'follow-redirects': 2 },
  'prove-chain-plane-capture.ts': { 'mint-namespace': 1 },
  'prove-host-dispatch.ts': { 'follow-redirects': 1 },
  'prove-membership-decoy-mint.ts': { 'mint-namespace': 4 },
  'prove-mint-namespace.ts': { 'mint-namespace': 18 },
  'prove-oob-custody.ts': { 'mint-namespace': 2 },
  'prove-oob-declared-reply.ts': { 'mint-namespace': 4 },
  'prove-sandbox-api.ts': { 'follow-redirects': 1, 'http-method-arg': 1, 'http-path-alias': 1 },
  'prove-sdk-docs.ts': { 'mint-namespace': 9 },
  'sdk-support-declarations.ts': { 'follow-redirects': 1 },
  'sdk-surface-spec.ts': { 'mint-namespace': 5, 'follow-redirects': 1 },
  'sdk-web-platform-spec.ts': { 'follow-redirects': 1 },
}
const PIN_ROOT = 'src/server/verify/coding-prove'
const PINS = new Map(Object.entries(PINNED).map(([file, pins]) => [`${PIN_ROOT}/${file}`, pins]))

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
  const live = new Set<string>()
  for (const rel of SCOPES.flatMap(scope => ctx.files(scope))) {
    if (!rel.endsWith('.ts') || !mayHit(ctx.read(rel))) continue
    const hits = docHits(ctx.sourceFile(rel))
    for (const dialect of DIALECT_NAMES) {
      const lines = hits.filter(h => h.dialect === dialect).map(h => h.line)
      if (lines.length === 0) continue
      live.add(`${rel} ${dialect}`)
      const pinned = PINS.get(rel)?.[dialect] ?? 0
      if (lines.length > pinned)
        out.push(
          `${rel}: ${lines.length} rendered \`${dialect}\` spelling(s), ${pinned} pinned ` +
            `(literals at lines ${[...new Set(lines)].join(', ')}): ${DIALECTS[dialect].fix}`,
        )
    }
  }
  for (const [rel, pins] of PINS)
    for (const dialect of Object.keys(pins))
      if (!live.has(`${rel} ${dialect}`))
        out.push(
          `stale pin: ${rel} renders no \`${dialect}\` text: drop it from PINNED (shrink-only)`,
        )
  return out
}

const SAMPLE: Readonly<Record<LegacyDialect, string>> = {
  'mint-namespace': "kovo.mint.canary({ kind: 'owner' })",
  'follow-redirects': "owner.fetch('/x', { followRedirects: true })",
  'http-method-arg': "kovo.http(owner, 'POST', '/x', {})",
  'http-path-alias': "kovo.http(owner, { path: '/x' })",
}

/** Every pinned file still holding one hit per pinned dialect. */
const pinnedTree = (): Record<string, string> =>
  Object.fromEntries(
    [...PINS].map(([rel, pins]) => [
      rel,
      DIALECT_NAMES.filter(d => pins[d] !== undefined)
        .map((d, i) => `export const DOC_${i} = ${JSON.stringify(SAMPLE[d])}\n`)
        .join(''),
    ]),
  )

const CLEAN = {
  ...pinnedTree(),
  [`${SCOPES[0]}/prompt.ts`]:
    '// kovo.mint.canary() in a comment renders nothing\nexport const LINE = "kovo.mint(\'victimCanary\')"\n',
  [`${SCOPES[1]}/runtime.ts`]:
    "export const follows = (init: object) => Object.hasOwn(init, 'followRedirects')\n" +
    "export const USAGE = \"kovo.http(user, '/x', { redirect: 'manual', json: { path: '/y' } })\"\n",
}

export const invariant: RepoInvariant = {
  id: 'no-legacy-sdk-dialect-in-docs',
  description:
    'text rendered for the scan model teaches one kovo.* dialect: Fetch RequestInit and keyed kovo.mint (pins shrink-only)',
  check,
  fixtures: {
    clean: CLEAN,
    violating: {
      ...CLEAN,
      [`${SCOPES[1]}/fresh-doc.ts`]: `export const EXAMPLE = ${JSON.stringify(SAMPLE['mint-namespace'])}\n`,
    },
  },
}
