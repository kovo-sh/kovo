/**
 * Gate unit cache single path (GATE-CACHE S3, design §5): verdict reuse across gates has ONE path, the per-unit gate
 * unit cache (`scripts/lib/gate-unit-cache*.mts`). The whole-gate predecessors it replaced stay deleted:
 *   - the tree cache (`gate-tree-cache`, its `refs/notes/gate-cache` PASS notes);
 *   - pre-enqueue tree attestation receipts and their retention (`pre-enqueue-tree-attestation`,
 *     `pre-enqueue-receipt-retention`, the `pre-enqueue-tree-cache.jsonl` receipt file);
 *   - delta and multi-delta reuse (`pre-enqueue-tree-delta`, `pre-enqueue-multi-delta`);
 *   - merge-gate PASS receipts (`merge-gate-pass-receipt`).
 * A violation is a module of a retired name anywhere under scripts/ or tests/, an import / re-export / dynamic import /
 * require of one, a shell line naming one, or a string literal naming a retired PASS store (a consult or a write of it).
 * AST over JS / TS sources, line text over shell scripts; this rule's own module is the only place the names may live.
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const SELF = 'scripts/static-invariants/gate-unit-cache-single-path.mts'
const ROOTS = ['scripts', 'tests'] as const
/** Retired module basenames (any extension). */
const RETIRED: readonly string[] = [
  'gate-tree-cache',
  'pre-enqueue-tree-attestation',
  'pre-enqueue-tree-delta',
  'pre-enqueue-multi-delta',
  'pre-enqueue-receipt-retention',
  'merge-gate-pass-receipt',
]
/** Retired PASS stores: the tree cache's notes ref and the attestation receipt file. */
const RETIRED_STORES: readonly string[] = ['refs/notes/gate-cache', 'pre-enqueue-tree-cache.jsonl']
const SOURCE_EXT = /\.(?:[cm]?[jt]s|tsx|jsx)$/
const SHELL_EXT = /\.(?:sh|bash)$/

/** `a/b/name.ext` -> `name` (the last dot segment dropped). */
const stem = (path: string): string => {
  const base = path.slice(path.lastIndexOf('/') + 1)
  const dot = base.lastIndexOf('.')
  return dot > 0 ? base.slice(0, dot) : base
}
const retiredSpecifier = (spec: string): string | null =>
  RETIRED.includes(stem(spec)) && /^\.{1,2}\/|\//.test(spec) ? stem(spec) : null
const retiredStore = (text: string): string | null =>
  RETIRED_STORES.find(s => text.includes(s)) ?? null
const mentionsAny = (text: string): boolean =>
  RETIRED.some(r => text.includes(r)) || retiredStore(text) !== null

/** Module specifier of an import / export declaration, `import()` or `require()` call; null otherwise. */
function specifierOf(n: ts.Node): ts.StringLiteralLike | null {
  if ((ts.isImportDeclaration(n) || ts.isExportDeclaration(n)) && n.moduleSpecifier)
    return ts.isStringLiteralLike(n.moduleSpecifier) ? n.moduleSpecifier : null
  if (!ts.isCallExpression(n)) return null
  const dynamic = n.expression.kind === ts.SyntaxKind.ImportKeyword
  const req = ts.isIdentifier(n.expression) && n.expression.text === 'require'
  const arg = n.arguments[0]
  return (dynamic || req) && arg && ts.isStringLiteralLike(arg) ? arg : null
}

function sourceViolations(ctx: RepoInvariantContext, rel: string): string[] {
  const sf = ctx.sourceFile(rel)
  const out: string[] = []
  const at = (n: ts.Node) => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
  const visit = (n: ts.Node): void => {
    const spec = specifierOf(n)
    const retired = spec ? retiredSpecifier(spec.text) : null
    if (spec && retired)
      out.push(`${rel}:${at(spec)}: imports the retired gate cache module ${retired}`)
    else if (ts.isStringLiteralLike(n)) {
      const store = retiredStore(n.text)
      if (store) out.push(`${rel}:${at(n)}: names the retired gate PASS store ${store}`)
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

function shellViolations(text: string, rel: string): string[] {
  const out: string[] = []
  text.split('\n').forEach((line, i) => {
    const hit = RETIRED.find(r => line.includes(`${r}.`)) ?? retiredStore(line)
    if (hit) out.push(`${rel}:${i + 1}: names the retired gate cache path ${hit}`)
  })
  return out
}

const CLEAN = {
  'scripts/lib/merge-batch-default-gate.mts': [
    "import { markScopedGatePass } from './post-merge-full-sweep-mark.mts'",
    "import { gateToolchain } from './gate-toolchain.mts'",
    'export const gate = () => [markScopedGatePass, gateToolchain]',
    '',
  ].join('\n'),
  'scripts/lib/gate-unit-cache.mts': "export const GATE_UNIT_CACHE_ENV = 'KOVO_GATE_UNIT_CACHE'\n",
  'scripts/worker-gate.sh': 'node scripts/lib/gate-unit-cache.mts\n',
}

const VIOLATING = {
  'scripts/lib/merge-batch-default-gate.mts': [
    "import { lookupGateCache } from './gate-tree-cache.mts'",
    "const delta = await import('./pre-enqueue-multi-delta.mts')",
    "export const ref = 'refs/notes/gate-cache'",
    'export const gate = () => [lookupGateCache, delta]',
    '',
  ].join('\n'),
  'scripts/lib/merge-gate-pass-receipt.mts': 'export const receipt = 1\n',
  'scripts/worker-gate.sh':
    'node scripts/lib/pre-enqueue-tree-attestation.mts required-gate-tests\n',
}

export const invariant: RepoInvariant = {
  id: 'gate-unit-cache-single-path',
  description:
    'gate verdict reuse has one path (the gate unit cache): the retired tree cache, attestation receipts, delta / ' +
    'multi-delta reuse and merge-gate PASS receipts never come back (no module, import or PASS store reference)',
  check(ctx) {
    const out: string[] = []
    for (const root of ROOTS) {
      if (!ctx.exists(root)) continue
      for (const rel of ctx.files(root)) {
        if (rel === SELF) continue
        if (RETIRED.includes(stem(rel)) && (SOURCE_EXT.test(rel) || SHELL_EXT.test(rel)))
          out.push(`${rel}: the retired gate cache module ${stem(rel)} is back`)
        const source = SOURCE_EXT.test(rel)
        if (!source && !SHELL_EXT.test(rel)) continue
        const text = ctx.read(rel)
        if (!mentionsAny(text)) continue
        out.push(...(source ? sourceViolations(ctx, rel) : shellViolations(text, rel)))
      }
    }
    return out
  },
  fixtures: { clean: CLEAN, violating: VIOLATING },
}
