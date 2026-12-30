/**
 * A Docker test gives every network and every detached container it creates the owner labels of `tests/helpers/`
 * (`owner-labels.ts`, or `lab-run-labels.ts` for a container of a lab run). A test that is stopped midway runs no clean-up,
 * and the sweep of the Docker lane (`scripts/lib/docker-owner-sweep.mts`) goes by these labels only: an engine has address
 * space for about 30 networks, so each unlabelled one that is left brings the next failure closer.
 *
 * Judged are the tests that can reach a real engine (they read `KOVO_REQUIRE_DOCKER_TESTS` or carry
 * `@landing-docker-images`) and the helpers they import: elsewhere an argv only feeds a stand-in. In those, an argument list
 * (a call's or an array's, with the arrays spread into it) that holds `'network', 'create'`, or `'run'` and then `'-d'` or
 * `'--detach'`, must name a helper's labels: the import itself, a local that is made from it, or a member an imported test
 * helper returns them as. A list pieced together from several variables is out of its sight, and so is a Compose file.
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const TESTS = 'tests'
const HELPERS = `${TESTS}/helpers`
const LABEL_HELPERS: ReadonlySet<string> = new Set([
  `${HELPERS}/owner-labels.ts`,
  `${HELPERS}/lab-run-labels.ts`,
])
const REAL_ENGINE = ['KOVO_REQUIRE_DOCKER_TESTS', '\n * @landing-docker-images ']
const isTest = (file: string): boolean =>
  !file.slice(TESTS.length + 1).includes('/') && /\.test\.m?[jt]s$/.test(file)

const spreadOf = (node: ts.Expression): ts.Expression =>
  ts.isSpreadElement(node) ? node.expression : node

/** The words of an argument list in order, null for what is no literal; arrays spread into it are read in place. */
function wordsOf(list: readonly ts.Expression[]): (string | null)[] {
  return list.flatMap(item => {
    const inner = spreadOf(item)
    if (inner !== item && ts.isArrayLiteralExpression(inner)) return wordsOf(inner.elements)
    return [ts.isStringLiteralLike(item) ? item.text : null]
  })
}

function creates(words: readonly (string | null)[]): 'network' | 'detached container' | null {
  if (words.some((word, at) => word === 'network' && words[at + 1] === 'create')) return 'network'
  const run = words.indexOf('run')
  const detached = run >= 0 && words.slice(run).some(word => word === '-d' || word === '--detach')
  return detached ? 'detached container' : null
}

/** Whether `node` reads one of `names`, or a member of one of `members`. */
function reads(node: ts.Node, names: ReadonlySet<string>, members: ReadonlySet<string>): boolean {
  if (ts.isPropertyAccessExpression(node))
    return members.has(node.name.text) || reads(node.expression, names, members)
  if (ts.isIdentifier(node)) return names.has(node.text)
  return ts.forEachChild(node, child => reads(child, names, members) || undefined) ?? false
}

/** The names in `sf` that hold a helper's labels: its imports of them, and every local initialised from one. */
function labelNames(ctx: RepoInvariantContext, file: string, sf: ts.SourceFile): Set<string> {
  const from = new Set(
    ctx
      .imports(file)
      .filter(edge => edge.resolved !== null && LABEL_HELPERS.has(edge.resolved))
      .map(edge => edge.specifier),
  )
  const names = new Set<string>()
  for (const at of sf.statements)
    if (
      ts.isImportDeclaration(at) &&
      ts.isStringLiteral(at.moduleSpecifier) &&
      from.has(at.moduleSpecifier.text) &&
      at.importClause?.namedBindings !== undefined &&
      ts.isNamedImports(at.importClause.namedBindings)
    )
      for (const { name } of at.importClause.namedBindings.elements) names.add(name.text)
  if (names.size === 0) return names
  const visit = (node: ts.Node): void => {
    // Only a list of arguments or the helper's own call: a function that merely uses the labels holds none.
    if (
      ts.isVariableDeclaration(node) &&
      ts.isIdentifier(node.name) &&
      node.initializer !== undefined &&
      (ts.isArrayLiteralExpression(node.initializer) || ts.isCallExpression(node.initializer)) &&
      reads(node.initializer, names, new Set())
    )
      names.add(node.name.text)
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return names
}

export const invariant: RepoInvariant = {
  id: 'docker-tests-own-what-they-create',
  description:
    'a Docker test creates networks and detached containers with the owner labels of its helper',
  check(ctx) {
    const tests = ctx
      .files(TESTS)
      .filter(file => isTest(file) && REAL_ENGINE.some(mark => ctx.read(file).includes(mark)))
    const helpersOf = (file: string): string[] =>
      ctx
        .imports(file)
        .flatMap(({ resolved }) => (resolved?.startsWith(`${HELPERS}/`) === true ? [resolved] : []))
    const judged = new Set(tests)
    for (const file of judged) for (const helper of helpersOf(file)) judged.add(helper)
    const names = new Map(
      [...judged].map(file => [file, labelNames(ctx, file, ctx.sourceFile(file))] as const),
    )
    /** The members under which a helper returns labels it holds (`{ labels }`). */
    const returned = (file: string): string[] => {
      const members: string[] = []
      const held = names.get(file)
      if (held === undefined || held.size === 0) return members
      const visit = (node: ts.Node): void => {
        if (ts.isShorthandPropertyAssignment(node) && held.has(node.name.text))
          members.push(node.name.text)
        ts.forEachChild(node, visit)
      }
      visit(ctx.sourceFile(file))
      return members
    }
    const out: string[] = []
    for (const file of judged) {
      const sf = ctx.sourceFile(file)
      const held = names.get(file) ?? new Set<string>()
      const members = new Set(helpersOf(file).flatMap(returned))
      const visit = (node: ts.Node): void => {
        const list = ts.isArrayLiteralExpression(node)
          ? node.elements
          : ts.isCallExpression(node)
            ? node.arguments
            : null
        const made = list === null ? null : creates(wordsOf(list))
        if (made !== null && list !== null) {
          if (!list.some(item => reads(item, held, members)))
            out.push(
              `${file}:${sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1}: a ${made} without owner ` +
                `labels; add \`...strangerOwned\` or \`...kovoOwned\` (${HELPERS}/owner-labels.ts)`,
            )
          return
        }
        ts.forEachChild(node, visit)
      }
      visit(sf)
    }
    return out
  },
  fixtures: {
    clean: {
      [`${HELPERS}/owner-labels.ts`]: 'export const strangerOwned: readonly string[] = []\n',
      [`${HELPERS}/lab-run-labels.ts`]:
        'export const labRunLabels = (id: string): string[] => [id]\n',
      [`${HELPERS}/engine.ts`]: [
        "import { labRunLabels } from './lab-run-labels.ts'",
        'export function engine(id: string) {',
        '  const labels = labRunLabels(id)',
        "  return { labels, up: ['run', '-d', ...labels, 'image'] }",
        '}',
        '',
      ].join('\n'),
      [`${TESTS}/real.test.ts`]: [
        "import { engine } from './helpers/engine.ts'",
        "import { strangerOwned } from './helpers/owner-labels.ts'",
        'declare function docker(...args: string[]): void',
        'if (process.env.KOVO_REQUIRE_DOCKER_TESTS) {',
        "  const own = [...strangerOwned, '--name', 'a']",
        "  docker('network', 'create', '--internal', ...strangerOwned, 'net')",
        "  docker(...['run', '--detach', ...own], ...['image'])",
        "  docker('network', 'create', ...engine('a').labels, 'net')",
        "  docker('run', '--rm', 'image')",
        '}',
        '',
      ].join('\n'),
      // No real engine: the argv feeds a stand-in.
      [`${TESTS}/stand-in.test.ts`]: "export const argv = ['network', 'create', 'net']\n",
    },
    violating: {
      [`${HELPERS}/owner-labels.ts`]: 'export const strangerOwned: readonly string[] = []\n',
      [`${TESTS}/real.test.ts`]: [
        '/**',
        ' * @landing-docker-images image',
        ' */',
        "import { strangerOwned } from './helpers/owner-labels.ts'",
        'declare function docker(...args: string[]): void',
        "docker('volume', 'create', ...strangerOwned, 'data')",
        "docker('network', 'create', 'net')",
        "docker(...['run', '--rm'], ...['--detach', 'image'])",
        '',
      ].join('\n'),
    },
  },
}
