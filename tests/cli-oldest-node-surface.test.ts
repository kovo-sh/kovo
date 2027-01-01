/**
 * What runs with the user's own Node.js uses nothing that is newer than the oldest one `packages/cli/package.json` `engines`
 * accepts: `URL.parse` (Node 22.1) once ended `kovo persona test` with "is not a function" on Node 20.
 *
 * Which files those are follows from who loads them: `bin/` and `src/` of the CLI, the program inside `install/install.sh`, and
 * each file they import. The rest of `packages/cli/assets` is only read as text and run in Kovo's containers, on their Node.
 *
 * When something came is read from its declaration: `@types/node` marks Node's own API with `@since`. It has no such mark on the web
 * globals, and TypeScript's libraries have none on the language's own; those are listed here. A value of type `any` has no declaration,
 * so a new method called on one goes unseen, as
 * do new options (few have a mark) and new syntax inside a regular expression.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { basename, dirname, join, relative, resolve, sep } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const CLI = join(ROOT, 'packages/cli')
const INSTALLER = join(ROOT, 'install/install.sh')

type Version = readonly [number, number, number]
const versionOf = (text: string): Version => {
  const found = /(\d+)\.(\d+)\.(\d+)/.exec(text)
  assert.ok(found, `no version in ${JSON.stringify(text)}`)
  return [Number(found[1]), Number(found[2]), Number(found[3])]
}
const isNewer = (a: Version, b: Version): boolean => (a[0] - b[0] || a[1] - b[1] || a[2] - b[2]) > 0

/** Without a `@since` of their own: the first release that has each without a flag. */
const SINCE: ReadonlyMap<string, string> = new Map([
  ['Symbol.dispose', '20.0.0'],
  ['Symbol.asyncDispose', '20.0.0'],
  ['SymbolConstructor.dispose', '20.0.0'],
  ['SymbolConstructor.asyncDispose', '20.0.0'],
  ['navigator', '21.0.0'],
  ['Navigator', '21.0.0'],
  ['WebSocket', '22.0.0'],
  ['URL.parse', '22.1.0'],
  ['BodyMixin.bytes', '22.3.0'],
  ['CloseEvent', '23.0.0'],
  ['URLPattern', '23.8.0'],
  ['ErrorEvent', '25.0.0'],
  ['Storage', '25.0.0'],
  ['localStorage', '25.0.0'],
  ['sessionStorage', '25.0.0'],
])

/** The language's own, by the TypeScript library that declares it. Node 20 has everything up to ES2023. */
const LIBRARY_SINCE: ReadonlyMap<string, string> = new Map([
  ['es2024.regexp', '20.0.0'],
  ['es2024.sharedmemory', '20.0.0'],
  ['es2024.string', '20.0.0'],
  ['es2024.collection', '21.0.0'],
  ['es2024.object', '21.0.0'],
  ['es2024.arraybuffer', '22.0.0'],
  ['es2024.promise', '22.0.0'],
  ['es2025.collection', '22.0.0'],
  ['es2025.iterator', '22.0.0'],
  ['esnext.array', '22.0.0'],
  ['es2025.intl', '23.0.0'],
  ['es2025.float16', '24.0.0'],
  ['es2025.promise', '24.0.0'],
  ['es2025.regexp', '24.0.0'],
  ['esnext.disposable', '24.0.0'],
  ['esnext.error', '24.0.0'],
])

const USING_SINCE = '24.0.0'

/** The first release that has what `declaration` declares; null when the declaration does not say. */
function sinceOf(own: string, declaration: ts.Declaration): string | null {
  const container = ts.findAncestor(
    declaration.parent,
    (n): n is ts.InterfaceDeclaration | ts.VariableDeclaration | ts.ClassDeclaration =>
      ts.isInterfaceDeclaration(n) || ts.isVariableDeclaration(n) || ts.isClassDeclaration(n),
  )
  const name = container?.name ? `${container.name.getText()}.${own}` : own
  const listed = SINCE.get(name)
  if (listed !== undefined) return listed
  const library = /^lib\.(es(?:5|20\d\d|next)(?:\.\w+)*)\.d\.ts$/.exec(
    basename(declaration.getSourceFile().fileName),
  )?.[1]
  if (library !== undefined)
    return !library.startsWith('esnext') && Number(/\d+/.exec(library)) <= 2023
      ? '20.0.0'
      : (LIBRARY_SINCE.get(library) ?? `999.0.0: ${library} is not in LIBRARY_SINCE`)
  // One mark can name the release of each line that has it: the lowest decides.
  const marks = ts
    .getJSDocTags(ts.isVariableDeclaration(declaration) ? declaration.parent.parent : declaration)
    .filter(tag => tag.tagName.text === 'since')
    .flatMap(tag => ts.getTextOfJSDocComment(tag.comment)?.match(/\d+\.\d+\.\d+/g) ?? [])
  return marks.reduce<string | null>(
    (low, mark) => (low === null || isNewer(versionOf(low), versionOf(mark)) ? mark : low),
    null,
  )
}

/** The name of everything that a library file of `program` declares as newer than `oldest`: only these need the slow look at types. */
function newerNames(program: ts.Program, oldest: Version): ReadonlySet<string> {
  const names = new Set<string>()
  program.getTypeChecker() // Gives each node its parent.
  const visit = (node: ts.Node): void => {
    const name = ts.getNameOfDeclaration(node as ts.Declaration)
    if (name && (ts.isIdentifier(name) || ts.isStringLiteral(name))) {
      const since = sinceOf(name.text, node as ts.Declaration)
      if (since !== null && isNewer(versionOf(since), oldest)) names.add(name.text)
    }
    ts.forEachChild(node, visit)
  }
  for (const file of program.getSourceFiles()) if (file.isDeclarationFile) visit(file)
  return names
}

/** What the file asks for with `typeof` before it uses it, so it also runs without: `typeof http.setGlobalProxyFromEnv`. */
function askedFor(source: ts.SourceFile, checker: ts.TypeChecker): ReadonlySet<ts.Symbol> {
  const asked = new Set<ts.Symbol>()
  const visit = (node: ts.Node): void => {
    const symbol = ts.isTypeOfExpression(node) && checker.getSymbolAtLocation(node.expression)
    if (symbol) asked.add(symbol)
    ts.forEachChild(node, visit)
  }
  visit(source)
  return asked
}

/** What one file of `program` uses that came after `oldest`, as `line: name (Node version)`. */
function newerUses(
  program: ts.Program,
  file: string,
  oldest: Version,
  names: ReadonlySet<string>,
): string[] {
  const checker = program.getTypeChecker()
  const source = program.getSourceFile(file)
  assert.ok(source, `${file} is not in the program`)
  const found = new Set<string>()
  const add = (node: ts.Node, name: string, since: string) => {
    const { line } = source.getLineAndCharacterOfPosition(node.getStart(source))
    found.add(`${line + 1}: ${name} (Node ${since})`)
  }
  const targetOf = (symbol: ts.Symbol) =>
    symbol.flags & ts.SymbolFlags.Alias ? checker.getAliasedSymbol(symbol) : symbol
  const asked = askedFor(source, checker)
  const check = (node: ts.Node, symbol: ts.Symbol | undefined) => {
    if (symbol === undefined) return
    const target = targetOf(symbol)
    // Only the first of several overloads has the mark; one that says an older release means the name is there.
    const sinces = (target.declarations ?? []).flatMap(d => sinceOf(target.name, d) ?? [])
    const [since] = sinces
    if (since === undefined || !sinces.every(s => isNewer(versionOf(s), oldest))) return
    if (!asked.has(target)) add(node, node.getText(source), since)
  }
  const visit = (node: ts.Node): void => {
    // `await using` has the bits of `const` and `using`.
    if (ts.isVariableDeclarationList(node) && (node.flags & ts.NodeFlags.Using) !== 0)
      if (isNewer(versionOf(USING_SINCE), oldest)) add(node, 'using', USING_SINCE)
    if (ts.isBindingElement(node) && ts.isObjectBindingPattern(node.parent)) {
      const key = node.propertyName ?? node.name
      if (ts.isIdentifier(key) && names.has(key.text))
        check(key, checker.getTypeAtLocation(node.parent).getProperty(key.text))
    }
    if (ts.isShorthandPropertyAssignment(node) && names.has(node.name.text))
      check(node.name, checker.getShorthandAssignmentValueSymbol(node))
    else if (ts.isIdentifier(node) && names.has(node.text))
      check(node, checker.getSymbolAtLocation(node))
    ts.forEachChild(node, visit)
  }
  visit(source)
  return [...found]
}

/** Every `.mjs` file that `entries` load, themselves included. A type import in a comment loads nothing. */
function loadedFrom(entries: readonly string[]): string[] {
  const loaded = new Set<string>()
  const add = (file: string): void => {
    if (loaded.has(file)) return
    loaded.add(file)
    for (const { fileName } of ts.preProcessFile(readFileSync(file, 'utf8'), true, true)
      .importedFiles)
      if (fileName.startsWith('.')) add(resolve(dirname(file), fileName))
  }
  entries.forEach(add)
  return [...loaded]
}

/** The program for Node.js inside the installer; `tests/cli-installer.test.ts` pins the copy of `install.ps1` equal to it. */
function installerProgram(): string {
  const program = /<<'PICK_JS'\n([\s\S]*?)\nPICK_JS\n/.exec(readFileSync(INSTALLER, 'utf8'))?.[1]
  assert.ok(program, 'install.sh has no PICK_JS program')
  return program
}

const NEW_USES = `import { DatabaseSync } from 'node:sqlite'
import { globSync } from 'node:fs'
import * as util from 'node:util'
export const at = URL.parse('http://a')
export const { parse } = URL
export const grouped = Object.groupBy([1], String)
export const both = new Set([1]).union(new Set([2]))
export const found = new Map([[1, 2]]).keys().map(String)
export const later = Promise.withResolvers()
export const socket = new WebSocket('ws://a')
export const open = () => { using db = new DatabaseSync('a'); return db }
export const files = globSync('*')
export const calls = util.getCallSites()
export const safe = RegExp.escape('a')
export const raw = async () => (await fetch('http://a')).bytes()
`
const OLD_USES = `import http from 'node:http'
import { readFileSync } from 'node:fs'
export const at = URL.canParse('http://a') ? new URL('http://a') : null
export const here = [import.meta.dirname, readFileSync('a', { encoding: 'utf8' })]
export const last = [3, 1].toSorted().findLast(n => n > 1)
export const signal = AbortSignal.any([AbortSignal.timeout(1)])
export const maybe = typeof http.setGlobalProxyFromEnv === 'function' ? http.setGlobalProxyFromEnv({}) : null
export const gone = { [Symbol.dispose]() {} }
const own = { parse: String, union: String }
export const said = own.parse(own.union(1)) + 'a'.isWellFormed()
`

test("what runs with the user's own Node.js uses nothing newer than the oldest one the CLI accepts", async t => {
  const { engines } = JSON.parse(readFileSync(join(CLI, 'package.json'), 'utf8'))
  assert.match(engines.node, /^>=\d+\.\d+\.\d+$/)
  const oldest = versionOf(engines.node)
  const entries = ['bin', 'src'].flatMap(folder =>
    readdirSync(join(CLI, folder), { recursive: true, encoding: 'utf8' })
      .filter(name => name.endsWith('.mjs'))
      .map(name => join(CLI, folder, name)),
  )
  const files = loadedFrom(entries)
  const inMemory = new Map([
    [join(ROOT, 'install/pick-commit.mjs'), installerProgram()],
    [join(CLI, 'src/new-uses.mjs'), NEW_USES],
    [join(CLI, 'src/old-uses.mjs'), OLD_USES],
  ])
  const [installer, newUses, oldUses] = [...inMemory.keys()] as [string, string, string]
  const options: ts.CompilerOptions = {
    ...{ allowJs: true, noEmit: true, skipLibCheck: true, strict: true, types: ['node'] },
    target: ts.ScriptTarget.ESNext,
    lib: ['lib.esnext.d.ts'],
    module: ts.ModuleKind.ESNext,
    moduleResolution: ts.ModuleResolutionKind.Bundler,
  }
  const host = ts.createCompilerHost(options)
  const { getSourceFile, fileExists } = host
  host.getCurrentDirectory = () => ROOT
  host.fileExists = file => inMemory.has(file) || fileExists(file)
  host.getSourceFile = (file, ...rest) => {
    const text = inMemory.get(file)
    return text === undefined
      ? getSourceFile(file, ...rest)
      : ts.createSourceFile(file, text, ts.ScriptTarget.ESNext, true)
  }
  // The types of the server, which comments name, would bring all of `src/` in.
  host.resolveModuleNameLiterals = (names, from, _redirect, opts) =>
    names.map(({ text }) => {
      const found = ts.resolveModuleName(text, from, opts, host)
      const at = found.resolvedModule?.resolvedFileName
      return at?.startsWith(join(ROOT, 'src') + sep) ? { resolvedModule: undefined } : found
    })
  const program = ts.createProgram([...files, ...inMemory.keys()], options, host)
  const names = newerNames(program, oldest)
  const uses = (file: string) => newerUses(program, file, oldest, names)

  await t.test('the check sees what is newer, and only that', () => {
    const seen = uses(newUses).map(use => use.replace(/ \(.*/, ''))
    assert.deepEqual(seen, [
      ...[
        '1: DatabaseSync',
        '2: globSync',
        '4: parse',
        '5: parse',
        '6: groupBy',
        '7: union',
        '8: map',
        '9: withResolvers',
      ],
      ...[
        '10: WebSocket',
        '11: using',
        '11: DatabaseSync',
        '12: globSync',
        '13: getCallSites',
        '14: escape',
        '15: bytes',
      ],
    ])
    assert.deepEqual(uses(oldUses), [])
  })

  await t.test('the command line and the installer', () => {
    const found = [...files, installer].flatMap(file =>
      uses(file).map(use => `${relative(ROOT, file)}:${use}`),
    )
    assert.deepEqual(
      found,
      [],
      `newer than Node ${oldest.join('.')}, which packages/cli/package.json accepts`,
    )
  })
})
