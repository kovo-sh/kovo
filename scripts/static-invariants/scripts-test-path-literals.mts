/**
 * Gate tooling derives which suites to run (the import graph, `@kernel` tags, auto-discovered pins); it never names a
 * test file by a hardcoded `tests/<name>.test.ts` string. Such a literal is a hand-edited selector registry: a rename
 * or split silently drops the suite from its lane, and every new suite serializes on the list (G8).
 * Shrink-only baseline: per-file counts of string-literal test paths under `scripts/` (comments excluded) may only go
 * down (`scripts/test-path-literals-baseline.json`); a file absent from it may hold none.
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const BASELINE = 'scripts/test-path-literals-baseline.json'
const TEST_PATH_RE = /\btests\/[\w./-]*\.test\.ts\b/g
const CODE_EXT_RE = /\.(?:[cm]?ts|[cm]?js)$/

const countIn = (text: string): number => text.match(TEST_PATH_RE)?.length ?? 0

/** String / template literal test paths of a code file (comments and identifiers never count). */
function codeLiterals(sf: ts.SourceFile): number {
  let n = 0
  const visit = (node: ts.Node): void => {
    if (ts.isStringLiteralLike(node) || ts.isTemplateLiteralToken(node)) n += countIn(node.text)
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return n
}

/** Shell test paths outside `#` comment lines. */
const shellLiterals = (text: string): number =>
  text
    .split('\n')
    .filter(line => !line.trimStart().startsWith('#'))
    .reduce((n, line) => n + countIn(line), 0)

function baseline(ctx: RepoInvariantContext): Readonly<Record<string, number>> {
  if (!ctx.exists(BASELINE)) return {}
  const parsed = JSON.parse(ctx.read(BASELINE)) as { files?: unknown }
  if (typeof parsed.files !== 'object' || parsed.files === null)
    throw new Error(`${BASELINE}: "files" must be an object of per-file counts`)
  return parsed.files as Record<string, number>
}

// Fixture literals are assembled so this module never counts its own fixtures.
const FIXTURE_TEST = ['tests', 'fixture-guard.test.ts'].join('/')

export const invariant: RepoInvariant = {
  id: 'scripts-test-path-literals',
  description:
    'scripts/** never grows hardcoded tests/*.test.ts path literals (derive suites from the graph instead)',
  check(ctx) {
    const allowed = baseline(ctx)
    const out: string[] = []
    for (const f of ctx.files('scripts')) {
      const n = CODE_EXT_RE.test(f)
        ? codeLiterals(ctx.sourceFile(f))
        : f.endsWith('.sh')
          ? shellLiterals(ctx.read(f))
          : 0
      const max = allowed[f] ?? 0
      if (n > max)
        out.push(
          `${f}: ${n} hardcoded tests/*.test.ts path literal(s) (baseline ${max}); derive the suite set from the ` +
            'import graph, @kernel tags, or auto-discovered pins instead of naming it',
        )
    }
    return out
  },
  fixtures: {
    clean: {
      [BASELINE]: JSON.stringify({ version: 1, files: { 'scripts/legacy.mts': 1 } }),
      'scripts/legacy.mts': `export const PIN = '${FIXTURE_TEST}'\n`,
      'scripts/derived.mts': `// runs ${FIXTURE_TEST} via the graph\nexport const n = 1\n`,
      'scripts/gate.sh': `# guarded by ${FIXTURE_TEST}\necho ok\n`,
    },
    violating: {
      [BASELINE]: JSON.stringify({ version: 1, files: { 'scripts/legacy.mts': 1 } }),
      'scripts/legacy.mts': `export const PINS = ['${FIXTURE_TEST}', 'tests/x/${FIXTURE_TEST.slice(6)}']\n`,
      'scripts/gate.sh': `node --test ${FIXTURE_TEST}\n`,
    },
  },
}
