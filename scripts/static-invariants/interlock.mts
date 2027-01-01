/**
 * INTERLOCK: what `src/server/interlock/` promises and neither the type check nor SQLite can hold.
 *
 *   1. One writing connection. `own` guards its columns on the store's connection only, so only the store may open Kovo's
 *      database for writing. Any other open passes `readOnly: true`, or its path says in the code which other file it is.
 *   2. A machine only decides. A file that builds one reads no clock, random value, environment, file or network itself, and
 *      keeps no variable of its own.
 *   3. Nobody drops the answer of `send`: it may be a refusal.
 *   4. Nobody casts to a state or an event: only its maker checks the data.
 *
 * Syntax only, one file at a time; part 4 also follows a direct import from the file of the machine. Not seen: an owner used
 * from another file, and what a helper of ours does when a machine calls it.
 */
import { isBuiltin } from 'node:module'
import { posix } from 'node:path'
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'
import { ambientSourceOf } from './dst-scope-no-ambient.mts'

const ROOTS = ['src', 'packages/cli/src']
const MACHINE = 'src/server/interlock/machine.ts'
const MEMORY = 'src/server/interlock/memory.ts'
const OWNER = 'src/server/interlock/owner.ts'
/** The names this rule watches, by the file that declares them. */
const LIBRARY: Readonly<Record<string, readonly string[]>> = {
  [MACHINE]: ['machine', 'liveMachine', 'AnyOf'],
  [MEMORY]: ['keep'],
  [OWNER]: ['own'],
}

const STORE_FILE = 'kovo.sqlite'
const OPENER = 'openSqliteDatabase'
/** The three places that open Kovo's database for writing. `settle` runs under the process lock, so no store is open then. */
const STORE_OPENS: Readonly<Record<string, string>> = {
  'src/server/storage/store-session.ts': OPENER,
  'src/server/store.ts': 'Store',
  'src/server/storage/store-before-migration.ts': 'settle',
}

type Report = (node: ts.Node, message: string) => void

const walk = (root: ts.Node, see: (node: ts.Node) => void): void => {
  const visit = (node: ts.Node): void => {
    see(node)
    ts.forEachChild(node, visit)
  }
  visit(root)
}
const isNamedStatement = (
  s: ts.Statement,
): s is ts.FunctionDeclaration | ts.ClassDeclaration | ts.TypeAliasDeclaration =>
  ts.isFunctionDeclaration(s) || ts.isClassDeclaration(s) || ts.isTypeAliasDeclaration(s)
const namesOf = (s: ts.Statement): readonly string[] => {
  if (ts.isVariableStatement(s)) return s.declarationList.declarations.map(d => d.name.getText())
  return isNamedStatement(s) && s.name ? [s.name.text] : []
}

/** What a file imports by name from `isFrom`: the local name and the name it has there. */
function importedFrom(
  sf: ts.SourceFile,
  isFrom: (specifier: string) => boolean,
): ReadonlyMap<string, string> {
  const out = new Map<string, string>()
  for (const s of sf.statements) {
    if (!ts.isImportDeclaration(s) || !ts.isStringLiteral(s.moduleSpecifier)) continue
    const named = s.importClause?.namedBindings
    if (!named || !ts.isNamedImports(named) || !isFrom(s.moduleSpecifier.text)) continue
    for (const e of named.elements) out.set(e.name.text, (e.propertyName ?? e.name).text)
  }
  return out
}
const targetOf = (rel: string, specifier: string): string =>
  posix.join(posix.dirname(rel), specifier)
const localNames = (names: ReadonlyMap<string, string>, wanted: readonly string[]): Set<string> =>
  new Set([...names].flatMap(([local, name]) => (wanted.includes(name) ? [local] : [])))

// 1. One writing connection

/** The value of the `const` that `use` names, from the nearest block that declares it. */
function constantOf(use: ts.Identifier): ts.Expression | undefined {
  for (let at: ts.Node = use.parent; at; at = at.parent) {
    if (ts.isFunctionLike(at) && at.parameters.some(p => p.name.getText() === use.text)) return
    if (!ts.isBlock(at) && !ts.isSourceFile(at)) continue
    for (const s of at.statements) {
      if (!ts.isVariableStatement(s) || !(s.declarationList.flags & ts.NodeFlags.Const)) continue
      const found = s.declarationList.declarations.find(d => d.name.getText() === use.text)
      if (found) return found.initializer
    }
  }
  return undefined
}
/** Whether the code itself shows that `path` ends in the name of another file than Kovo's database. */
function namesOtherFile(path: ts.Expression | undefined): boolean {
  if (path === undefined) return false
  const e = unwrapExpression(path)
  if (ts.isConditionalExpression(e))
    return namesOtherFile(e.whenTrue) && namesOtherFile(e.whenFalse)
  if (ts.isStringLiteralLike(e)) return !['', STORE_FILE].includes(posix.basename(e.text))
  if (ts.isTemplateExpression(e)) {
    const end = e.templateSpans.at(-1)!.literal.text
    // `${name}.sqlite` can still be Kovo's database.
    return !STORE_FILE.endsWith(end) && posix.basename(end) !== STORE_FILE
  }
  if (ts.isCallExpression(e))
    return (
      /(^|\.)(join|resolve)$/.test(e.expression.getText()) && namesOtherFile(e.arguments.at(-1))
    )
  return ts.isIdentifier(e) && namesOtherFile(constantOf(e))
}
const isReadOnly = (options: ts.Expression | undefined): boolean =>
  options !== undefined &&
  ts.isObjectLiteralExpression(options) &&
  options.properties.some(
    p =>
      ts.isPropertyAssignment(p) &&
      p.name.getText() === 'readOnly' &&
      p.initializer.kind === ts.SyntaxKind.TrueKeyword,
  )
const declaredIn = (node: ts.Node): readonly string[] => {
  let at = node
  while (!ts.isSourceFile(at.parent)) at = at.parent
  return namesOf(at as ts.Statement)
}

/** Reports every open that may be a second writer, and answers whether the store's own open is here. */
function checkOpens(rel: string, sf: ts.SourceFile, report: Report): boolean {
  const names = importedFrom(sf, () => true)
  const openers = new Set(['DatabaseSync', OPENER])
  for (const name of localNames(names, [...openers])) openers.add(name)
  let isStoreOpen = false
  walk(sf, node => {
    if (!ts.isNewExpression(node) && !ts.isCallExpression(node)) return
    const callee = unwrapExpression(node.expression)
    const name = ts.isPropertyAccessExpression(callee) ? callee.name : callee
    if (!ts.isIdentifier(name) || !openers.has(name.text)) return
    const [path, options] = node.arguments ?? []
    if (isReadOnly(options) || namesOtherFile(path)) return
    const owner = STORE_OPENS[rel]
    if (owner !== undefined && declaredIn(node).includes(owner)) isStoreOpen = true
    else
      report(
        node,
        `opens a database for writing that may be Kovo's own. Nothing guards the states on a second connection: use the ` +
          "store's `client`, or open it with `{ readOnly: true }`. If it is another file, name it in this function: " +
          "`join(directory, 'process-lock.sqlite')`",
      )
  })
  return isStoreOpen
}

// 2. A machine only decides

const OUTSIDE: ReadonlySet<string> = new Set([
  ...['process', 'crypto', 'fetch', 'WebSocket', 'EventSource', 'setImmediate'],
])
/** Modules of Node that only compute. */
const COMPUTES = /^(node:)?(assert|path|url|util)(\/|$)/
const isOutsideModule = (specifier: ts.Node | undefined): specifier is ts.StringLiteral =>
  specifier !== undefined &&
  ts.isStringLiteral(specifier) &&
  isBuiltin(specifier.text) &&
  !COMPUTES.test(specifier.text)
const isTypeOnly = ({ importClause: clause }: ts.ImportDeclaration): boolean => {
  if (clause === undefined) return false
  const named = clause.namedBindings
  if (clause.isTypeOnly) return true
  return (
    !clause.name && !!named && ts.isNamedImports(named) && named.elements.every(e => e.isTypeOnly)
  )
}

/** What of the world outside `node` reads, or null. `own`: the names the file declares itself. */
function outsideOf(node: ts.Node, own: ReadonlySet<string>): string | null {
  if (ts.isImportDeclaration(node))
    return isOutsideModule(node.moduleSpecifier) && !isTypeOnly(node)
      ? node.moduleSpecifier.text
      : null
  if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword)
    return isOutsideModule(node.arguments[0]) ? node.arguments[0].text : null
  if (ts.isPropertyAccessExpression(node)) {
    const text = node.getText()
    if (text === 'Math.random') return text
    if (node.expression.getText() === 'globalThis' && OUTSIDE.has(node.name.text)) return text
  }
  if (ts.isIdentifier(node)) {
    const isKey = Reflect.get(node.parent, 'name') === node // `tools.fetch`, `{ fetch: … }`
    if (isKey || own.has(node.text)) return null
    if (OUTSIDE.has(node.text)) return node.text
  }
  return ambientSourceOf(node)
}
function checkMachine(sf: ts.SourceFile, report: Report): void {
  for (const s of sf.statements)
    if (
      ts.isVariableStatement(s) &&
      !(s.declarationList.flags & (ts.NodeFlags.Const | ts.NodeFlags.Using))
    )
      report(
        s,
        `keeps the variable \`${namesOf(s).join(', ')}\` beside its machine. What changes belongs in a state, as data of that ` +
          'state; what does not is a `const`',
      )
  const own = new Set<string>()
  walk(sf, node => {
    if (
      (ts.isVariableDeclaration(node) || ts.isParameter(node) || ts.isBindingElement(node)) &&
      ts.isIdentifier(node.name)
    )
      own.add(node.name.text)
  })
  const visit = (node: ts.Node): void => {
    if (ts.isTypeNode(node)) return
    const outside = outsideOf(node, own)
    if (outside === null) return void ts.forEachChild(node, visit)
    report(
      node,
      `reads ${outside} in the file of a machine, which only decides. Put the value in the event ` +
        '(`On.Died({ at: clock.now() })` where it is sent), or let the work of the state get it from its `tools`',
    )
  }
  visit(sf)
}

// 3. Nobody drops the answer of `send`

const callsOne = (e: ts.Expression | undefined, makers: ReadonlySet<string>): boolean => {
  const call = e && unwrapExpression(e)
  return (
    !!call &&
    ts.isCallExpression(call) &&
    ts.isIdentifier(call.expression) &&
    makers.has(call.expression.text)
  )
}
const PASSES_ON: ReadonlySet<ts.SyntaxKind> = new Set([
  ts.SyntaxKind.AmpersandAmpersandToken,
  ts.SyntaxKind.BarBarToken,
  ts.SyntaxKind.QuestionQuestionToken,
])
const nameOf = (e: ts.Expression): string | undefined => {
  const at = unwrapExpression(e)
  if (ts.isIdentifier(at)) return at.text
  return ts.isPropertyAccessExpression(at) ? at.name.text : undefined
}
/** Whether nobody can read the value of `node`. */
function isDropped(node: ts.Node): boolean {
  const { parent } = node
  if (ts.isExpressionStatement(parent) || ts.isVoidExpression(parent)) return true
  const isPassedOn =
    ts.isParenthesizedExpression(parent) ||
    (ts.isConditionalExpression(parent) && parent.condition !== node) ||
    (ts.isBinaryExpression(parent) &&
      parent.right === node &&
      PASSES_ON.has(parent.operatorToken.kind))
  return isPassedOn && isDropped(parent)
}
function checkSends(sf: ts.SourceFile, makers: Set<string>, report: Report): void {
  const holders = new Set<string>()
  walk(sf, node => {
    if (ts.isVariableDeclaration(node) || ts.isPropertyDeclaration(node)) {
      const value = node.initializer && unwrapExpression(node.initializer)
      // `const ownReviews = store => own(…)` makes an owner too.
      if (value && ts.isArrowFunction(value) && !ts.isBlock(value.body)) {
        if (callsOne(value.body, makers)) makers.add(node.name.getText())
      } else if (callsOne(value, makers)) holders.add(node.name.getText())
    } else if (
      ts.isBinaryExpression(node) &&
      node.operatorToken.kind === ts.SyntaxKind.EqualsToken &&
      callsOne(node.right, makers)
    )
      holders.add(nameOf(node.left) ?? '')
  })
  walk(sf, node => {
    if (!ts.isCallExpression(node) || !ts.isPropertyAccessExpression(node.expression)) return
    const { expression: owner, name } = node.expression
    if (name.text !== 'send' || !holders.has(nameOf(owner) ?? '') || !isDropped(node)) return
    report(
      node,
      `drops the answer of \`${owner.getText()}.send\`, which may be a refusal. Return it, read it with \`isErr\`, or, when a ` +
        'refusal would be a bug, throw it: `unwrapOrThrow(owner.send(id, event), no => new Error(no))`',
    )
  })
}

// 4. Nobody casts to a state or an event

/** Whether `type` is one of `known`, a part of one (`Extract`), or a choice with one in it. */
function isMade(type: ts.TypeNode, known: ReadonlySet<string>): boolean {
  if (ts.isParenthesizedTypeNode(type)) return isMade(type.type, known)
  if (ts.isUnionTypeNode(type) || ts.isIntersectionTypeNode(type))
    return type.types.some(t => isMade(t, known))
  if (!ts.isTypeReferenceNode(type) || !ts.isIdentifier(type.typeName)) return false
  const { text } = type.typeName
  if (known.has(text)) return true
  const [whole] = type.typeArguments ?? []
  return (text === 'Extract' || text === 'Exclude') && !!whole && isMade(whole, known)
}
/** `imported` and every type the file makes of them. */
function madeTypes(sf: ts.SourceFile, imported: Iterable<string>): ReadonlySet<string> {
  const known = new Set(imported)
  const aliases = sf.statements.filter(ts.isTypeAliasDeclaration)
  for (let size = -1; size !== known.size;) {
    size = known.size
    for (const { name, type } of aliases) if (isMade(type, known)) known.add(name.text)
  }
  return known
}
function checkCasts(sf: ts.SourceFile, known: ReadonlySet<string>, report: Report): void {
  if (known.size === 0) return
  walk(sf, node => {
    if (!ts.isAsExpression(node) && !ts.isTypeAssertionExpression(node)) return
    const value = unwrapExpression(node.expression)
    const isEmpty = value.kind === ts.SyntaxKind.NullKeyword || value.getText() === 'undefined'
    if (isEmpty || !isMade(node.type, known)) return
    report(
      node,
      `makes a \`${node.type.getText()}\` with a cast, so nothing has checked its data. Call its maker (\`Run.Paused({ phase })\`), ` +
        "read a stored one with the machine's `read`, or check `kind` to narrow it",
    )
  })
}

function check(ctx: RepoInvariantContext): string[] {
  const out: string[] = []
  const expect = (rel: string, names: readonly string[]): void => {
    const declared = new Set(ctx.sourceFile(rel).statements.flatMap(namesOf))
    for (const name of names)
      if (!declared.has(name))
        out.push(
          `${rel}: no longer declares ${name}; update scripts/static-invariants/interlock.mts`,
        )
  }
  for (const [rel, names] of Object.entries(LIBRARY)) expect(rel, names)

  const files = ROOTS.flatMap(root => (ctx.exists(root) ? ctx.files(root) : [])).filter(
    rel => /\.[cm]?[jt]sx?$/.test(rel) && !(rel in LIBRARY),
  )
  const reporter =
    (rel: string, sf: ts.SourceFile): Report =>
    (node, message) => {
      const { line } = sf.getLineAndCharacterOfPosition(node.getStart(sf))
      out.push(`${rel}:${line + 1}: ${message}`)
    }

  const storeOpens = new Set<string>()
  /** The state and event types of every file that builds a machine. */
  const made = new Map<string, ReadonlySet<string>>()
  for (const rel of files) {
    const text = ctx.read(rel)
    if (text.includes('DatabaseSync(') || text.includes(OPENER) || /DatabaseSync as /.test(text)) {
      const sf = ctx.sourceFile(rel)
      if (checkOpens(rel, sf, reporter(rel, sf))) storeOpens.add(rel)
    }
    if (!text.includes('interlock/')) continue
    const sf = ctx.sourceFile(rel)
    const report = reporter(rel, sf)
    const from = (file: string) => importedFrom(sf, s => targetOf(rel, s) === file)
    const library = from(MACHINE)
    if (localNames(library, ['machine', 'liveMachine']).size > 0) {
      made.set(rel, madeTypes(sf, localNames(library, ['AnyOf'])))
      checkMachine(sf, report)
    }
    const makers = localNames(new Map([...from(MEMORY), ...from(OWNER)]), ['keep', 'own'])
    if (makers.size > 0) checkSends(sf, makers, report)
  }
  const sources = ['interlock/', ...[...made.keys()].map(rel => posix.basename(rel))]
  for (const rel of files) {
    const text = ctx.read(rel)
    if (!sources.some(source => text.includes(source))) continue
    const sf = ctx.sourceFile(rel)
    const imported = [MACHINE, ...made.keys()].flatMap(file => {
      const types = made.get(file) ?? new Set(['AnyOf'])
      return [
        ...localNames(
          importedFrom(sf, s => targetOf(rel, s) === file),
          [...types],
        ),
      ]
    })
    checkCasts(sf, madeTypes(sf, imported), reporter(rel, sf))
  }
  for (const [rel, name] of Object.entries(STORE_OPENS))
    if (!storeOpens.has(rel))
      out.push(
        `${rel}: ${name} no longer opens the store; update scripts/static-invariants/interlock.mts`,
      )
  return out
}

const LIBRARY_FILES = {
  [MACHINE]:
    'export const machine = (all, on, rules) => rules\nexport const liveMachine = machine\n' +
    'export type AnyOf<M> = M[keyof M]\n',
  [MEMORY]: 'export function keep(m, host) {}\n',
  [OWNER]: 'export function own(m, host) {}\n',
}
const STORE_FILES = {
  'src/server/storage/store-session.ts':
    "import { DatabaseSync } from 'node:sqlite'\n" +
    `export function ${OPENER}(path, options) { return new DatabaseSync(path, { timeout: 5 }) }\n`,
  'src/server/store.ts':
    `import { ${OPENER} } from './storage/store-session.ts'\n` +
    `export class Store { client = ${OPENER}(join(this.dir, 'kovo.sqlite')) }\n`,
  'src/server/storage/store-before-migration.ts':
    `import { ${OPENER} } from './store-session.ts'\n` +
    `function settle(path) { ${OPENER}(path).close() }\n`,
}
const DOOR = `import { type AnyOf, events, jobOf, liveMachine, states } from './interlock/machine.ts'
import type { Server } from 'node:http'
export const Door = states({ Shut: {}, Open: { at: number } })
export type Door = AnyOf<typeof Door>
export const On = events({ Push: { at: number } })
`
/** The nearest correct code of every part. */
const CLEAN = {
  ...{ ...LIBRARY_FILES, ...STORE_FILES },
  'src/server/files.ts': `import { DatabaseSync } from 'node:sqlite'
export const read = path => new DatabaseSync(path, { readOnly: true })
export const lock = directory => new DatabaseSync(join(directory, 'process-lock.sqlite'))
export function graph(path) {
  const fresh = \`\${path}.\${process.pid}.tmp\`
  return new DatabaseSync(fresh)
}
`,
  'src/server/door.ts': `${DOOR}const opening = jobOf()({
  run: async (id, s, tools, stop) => ok(await tools.fetch(id, tools.now(), stop)),
  done: (s, at) => Door.Open({ at }),
})
export const door = liveMachine(Door, On, { Shut: { work: opening, on: { Push: (_, e) => Door.Open(e) } } })
`,
  'src/server/doors.ts': `import { keep } from './interlock/memory.ts'
import { type Door, door, On } from './door.ts'
export class Doors {
  #doors = keep(door, { tools: { now: () => Date.now(), fetch } })
  #send(id, event) {
    const sent = this.#doors.send(id, event)
    if (isErr(sent)) throw new Error(sent.error)
  }
  push(id) { this.#send(id, On.Push({ at: Date.now() })) }
  kindOf(id) { return this.#doors.read(id).kind as Door['kind'] }
}
`,
}

export const invariant: RepoInvariant = {
  id: 'interlock',
  description:
    "only the store writes Kovo's database, a machine only decides, and nobody drops the answer of `send` or casts to a state",
  check,
  fixtures: {
    clean: CLEAN,
    violating: {
      ...CLEAN,
      'src/server/files.ts': `import { DatabaseSync as Db } from 'node:sqlite'
export const open = path => new Db(path) // refused
export const second = dir => new Db(join(dir, 'kovo.sqlite')) // refused
export const named = (dir, name) => new Db(\`\${dir}/\${name}.sqlite\`) // refused
export const unsure = (path, readOnly) => new Db(path, { readOnly }) // refused
`,
      'src/server/relay.ts': `import { ${OPENER} } from './storage/store-session.ts'
export const relay = path => ${OPENER}(path, { foreignKeys: true }) // refused
`,
      'src/server/door.ts': `import { readFileSync } from 'node:fs' // refused
${DOOR}let pushes = 0 // refused
const byChance = () => Math.random() > 0.5 // refused
export const door = liveMachine(Door, On, {
  Shut: { on: { Push: () => Door.Open({ at: Date.now() }) } }, // refused
  Open: { on: { Push: () => (process.env.LOCKED ? ignore : Door.Shut()) } }, // refused
  Ajar: { work: { go: () => fetch('http://door.test') } }, // refused
})
`,
      'src/server/doors.ts': `import { keep } from './interlock/memory.ts'
import { own } from './interlock/owner.ts'
import { type Door as State, door, On } from './door.ts'
const ownDoors = store => own(door, { store })
export class Doors {
  #doors = keep(door, { together: id => void this.#doors.send(id, On.Push({ at: 1 })) }) // refused
  constructor(store) { this.stored = ownDoors(store) }
  push(id) {
    this.#doors.send(id, On.Push({ at: 1 })) // refused
    if (id) this.stored.send(id, On.Push({ at: 1 })) // refused
    id && this.stored.send(id, On.Push({ at: 1 })) // refused
  }
  load = row => ({ kind: row.status }) as unknown as State // refused
  open = row => row as Extract<State, { kind: 'Open' }> | undefined // refused
}
`,
    },
  },
}
