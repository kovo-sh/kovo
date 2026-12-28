/**
 * A `kovo …` command the CLI prints is pasted into the user's shell, and its values may come from the tested app. So it is
 * built from an argument list by `packages/cli/src/user-command.mjs`, which quotes every one. Flagged elsewhere in the CLI
 * (AST; comments ignored): a value placed right after the words of a `kovo` command, in a template, with `+`, or in a
 * joined array that starts with one. A command whose words are themselves behind a variable is out of its reach.
 */
import ts from 'typescript-v6'
import type { RepoInvariant } from '../check-repo-invariants.mts'

const ROOT = 'packages/cli/src'
const HOME = `${ROOT}/user-command.mjs`
/** Text that ends inside a command: `kovo`, words and flags only, then the place of the next argument. */
const OPEN_COMMAND = /(?:^|[\s`'"(])kovo(?: [\w./<>'"=|-]+)* (?:--[a-z-]+=)?['"]?$/
/** `kovo <version>` names the program. */
const NOT_ARGUMENTS: ReadonlySet<string> = new Set(['CLI_VERSION'])

/** The literal text an expression ends with, or null. */
function endingText(node: ts.Expression): string | null {
  if (ts.isStringLiteralLike(node)) return node.text
  if (ts.isTemplateExpression(node)) return node.templateSpans.at(-1)!.literal.text
  if (ts.isBinaryExpression(node)) return endingText(node.right)
  return null
}

/** Whether an expression starts with literal text, so nothing is placed where it is joined. */
const startsWithText = (node: ts.Expression): boolean =>
  ts.isStringLiteralLike(node) || (ts.isTemplateExpression(node) && node.head.text !== '')

function rawValues(source: ts.SourceFile): ts.Node[] {
  const found: ts.Node[] = []
  const opens = (text: string | null): boolean => text !== null && OPEN_COMMAND.test(text)
  const visit = (node: ts.Node): void => {
    if (ts.isTemplateExpression(node)) {
      let before = node.head.text
      for (const span of node.templateSpans) {
        if (opens(before) && !NOT_ARGUMENTS.has(span.expression.getText(source)))
          found.push(span.expression)
        before = span.literal.text
      }
    } else if (
      ts.isBinaryExpression(node) &&
      node.operatorToken.kind === ts.SyntaxKind.PlusToken &&
      !startsWithText(node.right) &&
      opens(endingText(node.left))
    )
      found.push(node.right)
    else if (
      ts.isPropertyAccessExpression(node) &&
      node.name.text === 'join' &&
      ts.isArrayLiteralExpression(node.expression)
    ) {
      const [first] = node.expression.elements
      if (first !== undefined && ts.isStringLiteralLike(first) && /^kovo(?: |$)/.test(first.text))
        found.push(node.expression)
    }
    ts.forEachChild(node, visit)
  }
  visit(source)
  return found
}

export const invariant: RepoInvariant = {
  id: 'printed-commands-from-argument-lists',
  description: 'the CLI builds every printed kovo command with kovoCommand([...])',
  check(ctx) {
    return ctx
      .files(ROOT)
      .filter(rel => rel.endsWith('.mjs') && rel !== HOME && ctx.read(rel).includes('kovo '))
      .flatMap(rel => {
        const source = ctx.sourceFile(rel)
        return rawValues(source).map(node => {
          const line = source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1
          return `${rel}:${line} joins \`${node.getText(source)}\` into a kovo command: use kovoCommand([...])`
        })
      })
  },
  fixtures: {
    clean: {
      [`${ROOT}/a.mjs`]:
        "export const a = id => ({ command: kovoCommand(['runs', 'stop', id]) })\n" +
        "export const b = why => `kovo doctor: checks failed: ${why}` + 'Run `kovo up`.' + why\n",
    },
    violating: {
      [`${ROOT}/a.mjs`]:
        'export const a = path => `Run \\`kovo persona test --verify-path ${path}\\``\n',
      [`${ROOT}/b.mjs`]: "export const b = id => 'kovo runs stop ' + id\n",
      [`${ROOT}/c.mjs`]: "export const c = id => ['kovo runs stop', id].join(' ')\n",
    },
  },
}
