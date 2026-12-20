/**
 * STATIC-CHECK-FINDINGS-CACHE: a per-file static check scans through the content-addressed findings cache
 * (`scripts/lib/static-check-file-cache.mts`, handed to in-process checks as `StaticCheckContext.findings`), so a
 * file whose bytes and rule code are unchanged is served from the store instead of re-parsed on every tree.
 *
 * A `scripts/check-*` script that calls `createSourceFile` itself is a per-file scan; it must also call the cache's
 * `.findings(scanId, rel, text, scan)` (four arguments). Type-checker checks (`getTypeChecker`) are out of scope: their
 * facts are cross-file by construction. Checks that predate the rule are pinned in FINDINGS_CACHE_DEBT, a shrink-only
 * allowance (entry ceiling: `scripts/check-zero-contention-registries.ts`): a pinned check that no longer violates
 * (migrated, typed or deleted) must leave the list in the same diff.
 */
import ts from 'typescript-v6'
import type {
  FixtureFiles,
  RepoInvariant,
  RepoInvariantContext,
} from '../check-repo-invariants.mts'

/** Shrink-only: per-file checks not yet routed through the findings cache (each slice migrates some). */
const FINDINGS_CACHE_DEBT: readonly string[] = [
  'scripts/check-adt-primitive-debt.mts',
  'scripts/check-architecture-ratchets.ts',
  'scripts/check-boundaries-fast.ts',
  'scripts/check-brand-casts.ts',
  'scripts/check-budget-single-source.ts',
  'scripts/check-empty-catch.ts',
  'scripts/check-exhaustive.ts',
  'scripts/check-experiments.ts',
  'scripts/check-handle-teardown.ts',
  'scripts/check-host-order-window.ts',
  'scripts/check-kernel-identity-primitives.ts',
  'scripts/check-kernel-obligation-ir.ts',
  'scripts/check-kernel-purity.ts',
  'scripts/check-live-custody.mts',
  'scripts/check-no-private-ts-unwrap.mts',
  'scripts/check-no-prose-regex.ts',
  'scripts/check-oxfmt-changed.mjs',
  'scripts/check-plain-object-wire-keys.mts',
  'scripts/check-pool-lease-held.mts',
  'scripts/check-port-optionality.mts',
  'scripts/check-principal-topology.ts',
  'scripts/check-prod-deps.ts',
  'scripts/check-readback-reader-binding.mts',
  'scripts/check-repo-invariants.mts',
  'scripts/check-seam-reachability.ts',
  'scripts/check-security-optional.ts',
  'scripts/check-state-dir-reads.mts',
  'scripts/check-status-literals.ts',
  'scripts/check-test-live-state.mts',
  'scripts/check-tp-scenarios.ts',
  'scripts/check-unified-custody-and-address.mts',
  'scripts/check-zero-contention-registries.ts',
]

const CHECK_SCRIPT = /^check-.+\.(?:ts|mts|mjs)$/
const PARSE = 'createSourceFile'
const TYPED = 'getTypeChecker'

const memberName = (e: ts.Expression): string | null =>
  ts.isIdentifier(e) ? e.text : ts.isPropertyAccessExpression(e) ? e.name.text : null

/** `parses`: calls `createSourceFile`; `cached`: calls `<x>.findings(scanId, rel, text, scan)`; `typed`: a checker. */
function usage(sf: ts.SourceFile): { parses: boolean; cached: boolean; typed: boolean } {
  const out = { parses: false, cached: false, typed: false }
  const visit = (n: ts.Node): void => {
    if (ts.isCallExpression(n)) {
      const name = memberName(n.expression)
      if (name === PARSE) out.parses = true
      if (
        name === 'findings' &&
        ts.isPropertyAccessExpression(n.expression) &&
        n.arguments.length === 4
      )
        out.cached = true
    }
    if (ts.isPropertyAccessExpression(n) && n.name.text === TYPED) out.typed = true
    n.forEachChild(visit)
  }
  visit(sf)
  return out
}

function check(ctx: RepoInvariantContext): string[] {
  const uncached = new Set<string>()
  for (const name of ctx.list('scripts')) {
    if (!CHECK_SCRIPT.test(name)) continue
    const rel = `scripts/${name}`
    if (!ctx.read(rel).includes(PARSE)) continue
    const u = usage(ctx.sourceFile(rel))
    if (u.parses && !u.cached && !u.typed) uncached.add(rel)
  }
  const debt = new Set(FINDINGS_CACHE_DEBT)
  return [
    ...[...uncached]
      .filter(rel => !debt.has(rel))
      .map(
        rel =>
          `uncached-per-file-scan: ${rel} parses files with ${PARSE} but never calls the findings cache: route the ` +
          'pure per-file scan through `ctx.findings(import.meta.url).findings(scanId, rel, text, scan)` ' +
          '(scripts/lib/static-check-file-cache.mts) and keep cross-file aggregation outside it',
      ),
    ...FINDINGS_CACHE_DEBT.filter(rel => !uncached.has(rel)).map(
      rel =>
        `stale-debt: ${rel} no longer holds an uncached per-file scan: drop it from FINDINGS_CACHE_DEBT ` +
        '(shrink-only) in the same diff',
    ),
  ]
}

const UNCACHED = "import ts from 'typescript-v6'\nts.createSourceFile('a.ts', '', 99)\n"
const CACHED =
  "import ts from 'typescript-v6'\nconst scan = (rel: string, text: string) => ts.createSourceFile(rel, text, 99)\n" +
  "export const main = (ctx: any) => ctx.findings(import.meta.url).findings('scan', 'a.ts', '', scan)\n"
const TYPED_CHECK = `${UNCACHED}export const checker = (p: ts.Program) => p.getTypeChecker()\n`

const CLEAN: FixtureFiles = {
  ...Object.fromEntries(FINDINGS_CACHE_DEBT.map(rel => [rel, UNCACHED])),
  'scripts/check-cached-scan.ts': CACHED,
  'scripts/check-typed-scan.ts': TYPED_CHECK,
  'scripts/lib/parse-helper.ts': UNCACHED,
}

export const invariant: RepoInvariant = {
  id: 'static-check-findings-cache',
  description:
    'a scripts/check-* per-file scan (createSourceFile) routes through the per-file findings cache; ' +
    'FINDINGS_CACHE_DEBT is shrink-only',
  check,
  fixtures: {
    clean: CLEAN,
    violating: {
      ...CLEAN,
      'scripts/check-new-scan.ts': UNCACHED,
      [FINDINGS_CACHE_DEBT[0]!]: CACHED,
    },
  },
}
