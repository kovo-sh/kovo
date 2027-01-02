/**
 * A `kovo …` command the CLI prints is pasted into the user's shell, and its values may come from the tested app. So it is
 * built from an argument list by `packages/cli/src/user-command.mjs`, which quotes every one. Flagged elsewhere in the CLI
 * (AST; comments ignored): a value placed right after the words of a `kovo` command, in a template, with `+`, or in a
 * joined array that starts with one. The words may stand in a top-level constant (`LAB_BOOT`) of the file or of a module it
 * imports from directly; a command whose words are behind any other variable is out of its reach.
 */
import { posix } from 'node:path'
import ts from 'typescript-v6'
import type { RepoInvariant } from '../check-repo-invariants.mts'

const ROOT = 'packages/cli/src'
const HOME = `${ROOT}/user-command.mjs`
/** Text that ends inside a command: `kovo`, words and flags only, then the place of the next argument. */
const OPEN_COMMAND = /(?:^|[\s`'"(])kovo(?: [\w./<>'"=|-]+)* (?:--[a-z-]+=)?['"]?$/
/** `kovo <version>` names the program. */
const NOT_ARGUMENTS: ReadonlySet<string> = new Set(['CLI_VERSION'])

/** The command constants a file can name (`LAB_BOOT`), by the name they have there. */
type Commands = ReadonlyMap<string, string>

/** The text of a literal, or of a constant that holds a command; null for any other expression. */
function fixedText(node: ts.Expression, commands: Commands): string | null {
  if (ts.isStringLiteralLike(node)) return node.text
  return ts.isIdentifier(node) ? (commands.get(node.text) ?? null) : null
}

/** The fixed text an expression ends with, or null. */
function endingText(node: ts.Expression, commands: Commands): string | null {
  if (ts.isTemplateExpression(node))
    return node.templateSpans.reduce(
      (before, span) =>
        (fixedText(span.expression, commands) === null
          ? ''
          : before + fixedText(span.expression, commands)) + span.literal.text,
      node.head.text,
    )
  if (ts.isBinaryExpression(node)) {
    const right = fixedText(node.right, commands)
    return right === null
      ? endingText(node.right, commands)
      : (endingText(node.left, commands) ?? '') + right
  }
  return fixedText(node, commands)
}

/** The top-level `const NAME = 'kovo …'` of a file. */
function ownCommands(source: ts.SourceFile): Map<string, string> {
  const found = new Map<string, string>()
  for (const statement of source.statements) {
    if (!ts.isVariableStatement(statement)) continue
    for (const { name, initializer } of statement.declarationList.declarations)
      if (
        ts.isIdentifier(name) &&
        initializer !== undefined &&
        ts.isStringLiteralLike(initializer) &&
        /^kovo /.test(initializer.text)
      )
        found.set(name.text, initializer.text)
  }
  return found
}

/** A file's own command constants and those it imports from a sibling module. */
function commandsIn(
  rel: string,
  source: ts.SourceFile,
  own: ReadonlyMap<string, Commands>,
): Commands {
  const commands = new Map(own.get(rel))
  for (const statement of source.statements) {
    if (!ts.isImportDeclaration(statement) || !ts.isStringLiteral(statement.moduleSpecifier))
      continue
    const from = own.get(posix.join(posix.dirname(rel), statement.moduleSpecifier.text))
    const named = statement.importClause?.namedBindings
    if (from === undefined || named === undefined || !ts.isNamedImports(named)) continue
    for (const { name, propertyName } of named.elements) {
      const text = from.get((propertyName ?? name).text)
      if (text !== undefined) commands.set(name.text, text)
    }
  }
  return commands
}

/** Whether an expression starts with literal text, so nothing is placed where it is joined. */
const startsWithText = (node: ts.Expression): boolean =>
  ts.isStringLiteralLike(node) || (ts.isTemplateExpression(node) && node.head.text !== '')

function rawValues(source: ts.SourceFile, commands: Commands): ts.Node[] {
  const found: ts.Node[] = []
  const opens = (text: string | null): boolean => text !== null && OPEN_COMMAND.test(text)
  const visit = (node: ts.Node): void => {
    if (ts.isTemplateExpression(node)) {
      let before = node.head.text
      for (const span of node.templateSpans) {
        if (opens(before) && !NOT_ARGUMENTS.has(span.expression.getText(source)))
          found.push(span.expression)
        const fixed = fixedText(span.expression, commands)
        before = (fixed === null ? '' : before + fixed) + span.literal.text
      }
    } else if (
      ts.isBinaryExpression(node) &&
      node.operatorToken.kind === ts.SyntaxKind.PlusToken &&
      !startsWithText(node.right) &&
      opens(endingText(node.left, commands))
    )
      found.push(node.right)
    else if (
      ts.isPropertyAccessExpression(node) &&
      node.name.text === 'join' &&
      ts.isArrayLiteralExpression(node.expression)
    ) {
      const [first] = node.expression.elements
      if (first !== undefined && /^kovo(?: |$)/.test(fixedText(first, commands) ?? ''))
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
    const files = ctx.files(ROOT).filter(rel => rel.endsWith('.mjs') && rel !== HOME)
    const own = new Map(
      files
        .filter(rel => ctx.read(rel).includes('kovo '))
        .map(rel => [rel, ownCommands(ctx.sourceFile(rel))] as const),
    )
    const names = [...new Set([...own.values()].flatMap(commands => [...commands.keys()]))]
    return files
      .filter(rel => own.has(rel) || names.some(name => ctx.read(rel).includes(name)))
      .flatMap(rel => {
        const source = ctx.sourceFile(rel)
        return rawValues(source, commandsIn(rel, source, own)).map(node => {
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
      [`${ROOT}/b.mjs`]:
        "export const LAB_BOOT = 'kovo lab boot --json'\n" +
        'export const b = `Run \\`${LAB_BOOT}\\` again: ${why}`\n',
    },
    violating: {
      [`${ROOT}/a.mjs`]:
        'export const a = path => `Run \\`kovo persona test --verify-path ${path}\\``\n',
      [`${ROOT}/b.mjs`]: "export const b = id => 'kovo runs stop ' + id\n",
      [`${ROOT}/c.mjs`]: "export const c = id => ['kovo runs stop', id].join(' ')\n",
      [`${ROOT}/d.mjs`]:
        "export const LAB_BOOT = 'kovo lab boot --json'\nexport const d = s => LAB_BOOT + ' --service ' + s\n",
      [`${ROOT}/e.mjs`]:
        "import { LAB_BOOT as BOOT } from './d.mjs'\nexport const e = s => `${BOOT} --service ${s}`\n",
    },
  },
}
