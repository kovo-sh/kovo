/**
 * ONE-STATE-PER-WAITING-OBJECT: a change may not add a second loose state flag to code that waits.
 *
 * Code that waits is re-entered while its state is half changed. With separate flags every combination is possible,
 * also the ones nobody thought of; a union with one `phase` holds only the states that exist.
 *
 *   - Object: a class, or a function with a block body, that contains an `await`, a `.then(..)`, a timer or an event
 *     listener. Its slots are a class's own fields, a function's own top-level variables, and the fields of the mutable
 *     records either of them holds (record types are read from the same file).
 *   - State flag: a mutable slot that is tested in a condition and is boolean and written after its declaration, or can be
 *     `null` / `undefined` and is written in two or more places, or is given two or more different string literals.
 *   - Violation: a waiting object with two or more state flags, at least one of them new against `ctx.base()`.
 *   - Not new: each flag of the changed files is paired with one flag of the base, first in the same object, then by name
 *     anywhere in the tree (a moved, renamed or split object), then with a flag its own object lost (a renamed flag).
 *
 * `src/server/**` except the confirmation kernel, which never waits. Syntax only: a flag typed through an import, one held
 * as a number or a map, and a module-level variable are not seen. Without a readable base the rule cannot judge and fails.
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'
import type { BaseTree } from '../lib/gate-base-tree.mts'
import { KERNEL_DIRS } from '../lib/gate-unit-cache-tree.mts'
import { isTransparentExpressionWrapper, unwrapExpression } from '../lib/ts-unwrap-expression.mts'

const K = ts.SyntaxKind
const SCOPE = 'src/server'
const EXAMPLE = 'src/server/runtime/lab/lab-db-tap-sidecar.ts'
const TIMERS: ReadonlySet<string> = new Set(['setTimeout', 'setInterval', 'setImmediate'])
const LISTENERS: ReadonlySet<string> = new Set([
  ...['on', 'once', 'addListener', 'prependListener', 'addEventListener'],
])

const isJudged = (rel: string): boolean =>
  rel.startsWith(`${SCOPE}/`) &&
  /\.[cm]?tsx?$/.test(rel) &&
  !/\.test\.[cm]?tsx?$/.test(rel) &&
  !KERNEL_DIRS.some(d => rel.startsWith(d))

/** One variable or field, with every fact the flag test needs. */
interface Slot {
  /** As written in its object: `ended`, `this.closed`, `state.closed`. */
  readonly name: string
  readonly line: number
  readonly boolean: boolean
  readonly nullable: boolean
  readonly values: ts.Expression[]
  writes: number
  tested: boolean
}
/** What a name means inside an object: its own slot when it is mutable, and the fields of the record it holds. */
interface Binding {
  readonly slot: Slot | null
  readonly fields: ReadonlyMap<string, Binding>
}
type Names = ReadonlyMap<string, Binding>

interface Flag {
  readonly name: string
  readonly line: number
}
interface StateObject {
  readonly path: string
  readonly name: string
  readonly line: number
  readonly waits: boolean
  readonly flags: readonly Flag[]
}

const hasModifier = (n: ts.Node, kind: ts.SyntaxKind): boolean =>
  ts.canHaveModifiers(n) && (ts.getModifiers(n) ?? []).some(m => m.kind === kind)

const memberName = (n: ts.PropertyName | ts.Expression | undefined): string | null =>
  n === undefined
    ? null
    : ts.isIdentifier(n) || ts.isPrivateIdentifier(n) || ts.isStringLiteralLike(n)
      ? n.text
      : null

const COMPARISONS: ReadonlySet<ts.SyntaxKind> = new Set([
  ...[K.EqualsEqualsToken, K.EqualsEqualsEqualsToken, K.ExclamationEqualsToken],
  ...[K.ExclamationEqualsEqualsToken, K.LessThanToken, K.LessThanEqualsToken],
  ...[K.GreaterThanToken, K.GreaterThanEqualsToken, K.InKeyword, K.InstanceOfKeyword],
])
const isAnd = (k: ts.SyntaxKind) => k === K.AmpersandAmpersandToken || k === K.BarBarToken
const isAssignment = (n: ts.Node): n is ts.BinaryExpression =>
  ts.isBinaryExpression(n) &&
  n.operatorToken.kind >= K.FirstAssignment &&
  n.operatorToken.kind <= K.LastAssignment
const isNot = (n: ts.Node): n is ts.PrefixUnaryExpression =>
  ts.isPrefixUnaryExpression(n) && n.operator === K.ExclamationToken

/** The values an expression can yield, seen through wrappers and `c ? a : b`. */
function outcomes(e: ts.Expression): readonly ts.Expression[] {
  const x = unwrapExpression(e)
  return ts.isConditionalExpression(x) ? [...outcomes(x.whenTrue), ...outcomes(x.whenFalse)] : [x]
}
const yieldsBoolean = (e: ts.Expression): boolean =>
  e.kind === K.TrueKeyword ||
  e.kind === K.FalseKeyword ||
  isNot(e) ||
  (ts.isBinaryExpression(e) && COMPARISONS.has(e.operatorToken.kind))
const yieldsNothing = (e: ts.Expression): boolean =>
  e.kind === K.NullKeyword ||
  ts.isVoidExpression(e) ||
  (ts.isIdentifier(e) && e.text === 'undefined')

/** The interfaces and type aliases a file declares, by name. */
type LocalTypes = ReadonlyMap<string, ts.InterfaceDeclaration | ts.TypeAliasDeclaration>

/** The parts of a type, through unions, parentheses and the aliases of its own file. */
function typeParts(
  type: ts.TypeNode | undefined,
  types: LocalTypes,
  seen: readonly string[] = [],
): ts.Node[] {
  if (type === undefined) return []
  if (ts.isParenthesizedTypeNode(type)) return typeParts(type.type, types, seen)
  if (ts.isUnionTypeNode(type)) return type.types.flatMap(t => typeParts(t, types, seen))
  if (ts.isTypeReferenceNode(type) && ts.isIdentifier(type.typeName)) {
    const name = type.typeName.text
    const decl = seen.includes(name) ? undefined : types.get(name)
    if (decl !== undefined && ts.isInterfaceDeclaration(decl)) return [decl]
    if (decl !== undefined) return typeParts(decl.type, types, [...seen, name])
  }
  return [ts.isLiteralTypeNode(type) ? type.literal : type]
}
const isNothingType = (n: ts.Node) => n.kind === K.NullKeyword || n.kind === K.UndefinedKeyword
const isBooleanType = (n: ts.Node) =>
  [K.BooleanKeyword, K.TrueKeyword, K.FalseKeyword].includes(n.kind)

/** Builds the slots of one object and collects them in declaration order. */
class SlotTable {
  readonly slots: Slot[] = []
  readonly #sf: ts.SourceFile
  readonly #types: LocalTypes

  constructor(sf: ts.SourceFile, types: LocalTypes) {
    this.#sf = sf
    this.#types = types
  }

  bind(o: {
    readonly name: string
    readonly at: ts.Node
    readonly mutable: boolean
    readonly type: ts.TypeNode | undefined
    readonly init: ts.Expression | undefined
    /** Holds `undefined` until its first write: an optional member, or a `let` without type and value. */
    readonly absent: boolean
    /** Record declarations this one sits in (a record type may contain itself). */
    readonly within?: readonly ts.Node[]
  }): Binding {
    const parts = typeParts(o.type, this.#types)
    const slot: Slot | null = o.mutable
      ? {
          name: o.name,
          line: lineOf(this.#sf, o.at),
          boolean: parts.some(isBooleanType),
          nullable: o.absent || parts.some(isNothingType),
          values: o.init === undefined ? [] : [...outcomes(o.init)],
          ...{ writes: 0, tested: false },
        }
      : null
    if (slot !== null) this.slots.push(slot)
    return { slot, fields: this.#fields(o.name, parts, o.init, o.within ?? []) }
  }

  /** The fields of the record a slot holds: of its one record type when this file declares it, else of its literal. */
  #fields(
    owner: string,
    parts: readonly ts.Node[],
    init: ts.Expression | undefined,
    within: readonly ts.Node[],
  ): Names {
    const out = new Map<string, Binding>()
    const literal = init === undefined ? undefined : unwrapExpression(init)
    const values = new Map<string, ts.Expression>()
    if (literal !== undefined && ts.isObjectLiteralExpression(literal))
      for (const p of literal.properties) {
        const name = memberName(p.name)
        if (name !== null && ts.isPropertyAssignment(p)) values.set(name, p.initializer)
        if (name !== null && ts.isShorthandPropertyAssignment(p)) values.set(name, p.name)
      }
    const [record, ...others] = parts.filter(p => !isNothingType(p))
    if (
      record !== undefined &&
      (ts.isInterfaceDeclaration(record) || ts.isTypeLiteralNode(record))
    ) {
      if (others.length > 0 || within.includes(record)) return out
      for (const m of record.members) {
        const name = memberName(m.name)
        if (name === null || !ts.isPropertySignature(m)) continue
        const mutable = !hasModifier(m, K.ReadonlyKeyword)
        const absent = m.questionToken !== undefined
        out.set(
          name,
          this.bind({
            ...{ name: `${owner}.${name}`, at: m, mutable, type: m.type, absent },
            ...{ init: values.get(name), within: [...within, record] },
          }),
        )
      }
      return out
    }
    // `as const` makes the literal's fields readonly.
    if (init !== undefined && isConstAssertion(init)) return out
    for (const [name, value] of values)
      out.set(
        name,
        this.bind({
          ...{ name: `${owner}.${name}`, at: value, mutable: true, type: undefined },
          ...{ init: value, absent: false, within },
        }),
      )
    return out
  }
}
const isConstAssertion = (e: ts.Expression): boolean =>
  ts.isAsExpression(e) && ts.isConstTypeReference(e.type)

const lineOf = (sf: ts.SourceFile, n: ts.Node): number =>
  sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1

function isFlag(s: Slot): boolean {
  if (!s.tested || s.writes === 0) return false
  if (s.boolean || s.values.some(yieldsBoolean)) return true
  if (s.writes >= 2 && (s.nullable || s.values.some(yieldsNothing))) return true
  return new Set(s.values.flatMap(v => (ts.isStringLiteralLike(v) ? [v.text] : []))).size >= 2
}

/** Whether `n`'s value decides a branch: the condition of a statement, `c ? a : b`, `c && x`, or a returned test. */
function decides(n: ts.Node): boolean {
  let child = n
  let p = n.parent
  let compared = false
  for (; ; child = p, p = p.parent) {
    if (isTransparentExpressionWrapper(p) || ts.isTypeOfExpression(p)) continue
    if (isNot(p)) compared = true
    else if (ts.isBinaryExpression(p) && isAnd(p.operatorToken.kind)) {
      if (p.left === child) return true
    } else if (ts.isBinaryExpression(p) && COMPARISONS.has(p.operatorToken.kind)) compared = true
    else if (ts.isBinaryExpression(p) && p.operatorToken.kind === K.QuestionQuestionToken) continue
    else if (!(ts.isPropertyAccessExpression(p) && p.questionDotToken !== undefined)) break
  }
  if (
    ts.isIfStatement(p) ||
    ts.isWhileStatement(p) ||
    ts.isDoStatement(p) ||
    ts.isSwitchStatement(p)
  )
    return p.expression === child
  if (ts.isForStatement(p) || ts.isConditionalExpression(p)) return p.condition === child
  return compared && (ts.isReturnStatement(p) || (ts.isArrowFunction(p) && p.body === child))
}

function bindingNames(n: ts.BindingName): string[] {
  if (ts.isIdentifier(n)) return [n.text]
  return n.elements.flatMap(e => (ts.isOmittedExpression(e) ? [] : bindingNames(e.name)))
}
const declared = (l: ts.VariableDeclarationList) =>
  l.declarations.flatMap(d => bindingNames(d.name))

/** The names `n` declares for the code inside it, which hide the same names outside. */
function hiddenBy(n: ts.Node): string[] {
  if (ts.isFunctionLike(n)) return n.parameters.flatMap(p => bindingNames(p.name))
  if (ts.isBlock(n) || ts.isCaseClause(n) || ts.isDefaultClause(n))
    return n.statements.flatMap(s =>
      ts.isVariableStatement(s)
        ? declared(s.declarationList)
        : (ts.isFunctionDeclaration(s) || ts.isClassDeclaration(s)) && s.name !== undefined
          ? [s.name.text]
          : [],
    )
  if (ts.isForStatement(n) || ts.isForOfStatement(n) || ts.isForInStatement(n))
    return n.initializer !== undefined && ts.isVariableDeclarationList(n.initializer)
      ? declared(n.initializer)
      : []
  if (ts.isCatchClause(n) && n.variableDeclaration !== undefined)
    return bindingNames(n.variableDeclaration.name)
  return []
}

/** The names in force at one node: variables, what `this` holds, and the constructor writes that only initialise. */
interface View {
  readonly names: Names
  readonly self: Names | null
  readonly initialises: ReadonlySet<Slot>
}

function lookup(e: ts.Expression, view: View): Binding | null {
  const x = unwrapExpression(e)
  if (ts.isIdentifier(x)) return view.names.get(x.text) ?? null
  const key = ts.isPropertyAccessExpression(x)
    ? x.name.text
    : ts.isElementAccessExpression(x)
      ? memberName(x.argumentExpression)
      : null
  if (key === null) return null
  const owner = unwrapExpression(
    (x as ts.PropertyAccessExpression | ts.ElementAccessExpression).expression,
  )
  const fields = owner.kind === K.ThisKeyword ? view.self : lookup(owner, view)?.fields
  return fields?.get(key) ?? null
}

/** Record a write to every slot `target` names (`x = ..`, `[x] = ..`, `({ a: x } = ..)`). */
function write(target: ts.Expression, value: ts.Expression | null, view: View): void {
  const t = unwrapExpression(target)
  if (ts.isArrayLiteralExpression(t)) for (const e of t.elements) write(e, null, view)
  else if (ts.isObjectLiteralExpression(t))
    for (const p of t.properties) {
      if (ts.isPropertyAssignment(p)) write(p.initializer, null, view)
      else if (ts.isShorthandPropertyAssignment(p)) write(p.name, null, view)
    }
  else if (isAssignment(t)) write(t.left, null, view)
  else {
    const slot = lookup(t, view)?.slot ?? null
    if (slot === null) return
    if (value !== null) slot.values.push(...outcomes(value))
    if (!view.initialises.has(slot)) slot.writes += 1
  }
}

const NO_SLOTS: ReadonlySet<Slot> = new Set()

function walk(n: ts.Node, outer: View): void {
  let view = outer
  if (ts.isFunctionLike(n)) {
    // Only an arrow function keeps the `this` around it; a class hands its own `this` to its members.
    const self = ts.isArrowFunction(n) ? view.self : null
    view = { names: view.names, self, initialises: NO_SLOTS }
  } else if (ts.isClassLike(n)) view = { names: view.names, self: null, initialises: NO_SLOTS }
  const hidden = view.names.size === 0 ? [] : hiddenBy(n).filter(name => view.names.has(name))
  if (hidden.length > 0)
    view = { ...view, names: new Map([...view.names].filter(([name]) => !hidden.includes(name))) }
  visit(n, view)
}

function visit(n: ts.Node, view: View): void {
  if (isAssignment(n)) write(n.left, n.right, view)
  else if (
    (ts.isForOfStatement(n) || ts.isForInStatement(n)) &&
    !ts.isVariableDeclarationList(n.initializer)
  )
    write(n.initializer, null, view)
  else if (ts.isDeleteExpression(n)) write(n.expression, null, view)
  else if (
    ts.isPropertyAccessExpression(n) ||
    ts.isElementAccessExpression(n) ||
    (ts.isIdentifier(n) && !(ts.isPropertyAccessExpression(n.parent) && n.parent.name === n))
  ) {
    const slot = lookup(n, view)?.slot ?? null
    if (slot !== null && !slot.tested) slot.tested = decides(n)
  }
  ts.forEachChild(n, c => walk(c, view))
}

const NO_NAMES: Names = new Map()

function functionSlots(body: ts.Block, table: SlotTable): void {
  const names = new Map<string, Binding>()
  for (const s of body.statements) {
    if (!ts.isVariableStatement(s)) continue
    const kind = s.declarationList.flags & ts.NodeFlags.BlockScoped
    const mutable = kind === ts.NodeFlags.Let || kind === ts.NodeFlags.None
    for (const d of s.declarationList.declarations)
      if (ts.isIdentifier(d.name)) {
        const absent = d.type === undefined && d.initializer === undefined
        const { type, initializer: init } = d
        names.set(
          d.name.text,
          table.bind({ name: d.name.text, at: d, mutable, type, init, absent }),
        )
      } else
        for (const name of bindingNames(d.name)) names.set(name, plainSlot(name, d, mutable, table))
  }
  // The body's own names are the slots, so its block hides nothing here.
  ts.forEachChild(body, c => walk(c, { names, self: null, initialises: NO_SLOTS }))
}
const plainSlot = (name: string, at: ts.Node, mutable: boolean, table: SlotTable): Binding =>
  table.bind({ name, at, mutable, type: undefined, init: undefined, absent: false })

function classSlots(cls: ts.ClassLikeDeclaration, table: SlotTable): void {
  const self = new Map<string, Binding>()
  const unset = new Set<Slot>()
  const add = (m: ts.PropertyDeclaration | ts.ParameterDeclaration, isParameter: boolean): void => {
    const name = memberName(m.name as ts.PropertyName)
    if (name === null) return
    const mutable = !hasModifier(m, K.ReadonlyKeyword)
    const absent =
      m.questionToken !== undefined || (m.type === undefined && m.initializer === undefined)
    const binding = table.bind({
      ...{ name: `this.${name}`, at: m, mutable, type: m.type },
      ...{ init: m.initializer, absent },
    })
    self.set(name, binding)
    if (!isParameter && m.initializer === undefined && binding.slot !== null)
      unset.add(binding.slot)
  }
  for (const m of cls.members) {
    if (ts.isPropertyDeclaration(m) && !hasModifier(m, K.StaticKeyword)) add(m, false)
    if (ts.isConstructorDeclaration(m))
      for (const p of m.parameters) if (ts.isParameterPropertyDeclaration(p, m)) add(p, true)
  }
  for (const m of cls.members) {
    if (hasModifier(m, K.StaticKeyword)) continue
    // A field without a value gets its first one in the constructor.
    const initialises = ts.isConstructorDeclaration(m) ? unset : NO_SLOTS
    ts.forEachChild(m, c => walk(c, { names: NO_NAMES, self, initialises }))
  }
}

function waitsAt(n: ts.Node): boolean {
  if (ts.isAwaitExpression(n)) return true
  if (ts.isForOfStatement(n)) return n.awaitModifier !== undefined
  if (ts.isVariableDeclarationList(n))
    return (n.flags & ts.NodeFlags.BlockScoped) === ts.NodeFlags.AwaitUsing
  if (!ts.isCallExpression(n)) return false
  const f = unwrapExpression(n.expression)
  if (ts.isIdentifier(f)) return TIMERS.has(f.text)
  if (!ts.isPropertyAccessExpression(f)) return false
  return f.name.text === 'then' || TIMERS.has(f.name.text) || LISTENERS.has(f.name.text)
}

/** A readable name for a class or function: its own, else that of what holds it. */
function nameOf(n: ts.Node): string {
  if (ts.isConstructorDeclaration(n)) return `${nameOf(n.parent)}.constructor`
  const own =
    ts.isFunctionLike(n) || ts.isClassLike(n) ? memberName(n.name as ts.PropertyName) : null
  if (own !== null) return ts.isClassLike(n.parent) ? `${nameOf(n.parent)}.${own}` : own
  let p = n.parent
  while (isTransparentExpressionWrapper(p)) p = p.parent
  if (ts.isVariableDeclaration(p) || ts.isPropertyDeclaration(p) || ts.isPropertyAssignment(p))
    return memberName(p.name as ts.PropertyName) ?? 'anonymous'
  if (ts.isCallExpression(p) || ts.isNewExpression(p)) {
    const callee = unwrapExpression(p.expression)
    const to = ts.isPropertyAccessExpression(callee) ? callee.name.text : memberName(callee)
    return `callback of ${to ?? 'a call'}`
  }
  return 'anonymous'
}

/** Every class and block-bodied function of a file that has state flags. */
function stateObjects(path: string, sf: ts.SourceFile): StateObject[] {
  const types = new Map<string, ts.InterfaceDeclaration | ts.TypeAliasDeclaration>()
  const found: ts.Node[] = []
  const waiting = new Set<ts.Node>()
  const collect = (n: ts.Node): void => {
    if (ts.isInterfaceDeclaration(n) || ts.isTypeAliasDeclaration(n)) types.set(n.name.text, n)
    if (ts.isClassLike(n) || blockBody(n) !== null) found.push(n)
    if (waitsAt(n)) for (let p = n; p !== undefined && !waiting.has(p); p = p.parent) waiting.add(p)
    ts.forEachChild(n, collect)
  }
  collect(sf)
  return found.flatMap(n => {
    const table = new SlotTable(sf, types)
    const body = blockBody(n)
    if (body !== null) functionSlots(body, table)
    else classSlots(n as ts.ClassLikeDeclaration, table)
    const flags = table.slots.filter(isFlag).map(({ name, line }) => ({ name, line }))
    if (flags.length === 0) return []
    return [{ path, name: nameOf(n), line: lineOf(sf, n), waits: waiting.has(n), flags }]
  })
}
function blockBody(n: ts.Node): ts.Block | null {
  if (!ts.isFunctionLike(n) || !('body' in n) || n.body === undefined) return null
  const body = n.body as ts.ConciseBody
  return ts.isBlock(body) ? body : null
}

const objectKey = (o: StateObject): string => `${o.path}\0${o.name}`
/** `closed` of `this.closed`: a variable that becomes a field keeps its name. */
const lastName = (f: Flag): string => f.name.slice(f.name.lastIndexOf('.') + 1)

/** The flags of `now` that pair with no flag of `was`. Each base flag pairs once; earlier objects of `now` go first. */
function newFlags(now: readonly StateObject[], was: readonly StateObject[]): ReadonlySet<Flag> {
  const flagsOf = (os: readonly StateObject[]) =>
    os.flatMap(o => o.flags.map(flag => ({ flag, object: objectKey(o), name: lastName(flag) })))
  type Entry = ReturnType<typeof flagsOf>[number]
  let fresh = flagsOf(now)
  let spare = flagsOf(was)
  const pairings: ((e: Entry) => string)[] = [
    e => `${e.object}\0${e.name}`,
    e => e.name,
    e => e.object,
  ]
  for (const keyOf of pairings) {
    const pool = Map.groupBy(spare, keyOf)
    fresh = fresh.filter(e => pool.get(keyOf(e))?.shift() === undefined)
    spare = [...pool.values()].flat()
  }
  return new Set(fresh.map(e => e.flag))
}

function violationsOf(ctx: RepoInvariantContext, base: BaseTree): readonly string[] {
  const changed = ctx
    .files(SCOPE)
    .filter(rel => isJudged(rel) && (!base.paths.has(rel) || base.old.has(rel)))
  const judged = changed.flatMap(rel => stateObjects(rel, ctx.sourceFile(rel)))
  const suspects = (others: readonly StateObject[], was: readonly StateObject[]) => {
    const fresh = newFlags([...judged, ...others], was)
    return judged.flatMap(o => {
      const isNew = o.waits && o.flags.length >= 2 && o.flags.some(f => fresh.has(f))
      return isNew ? [report(o, fresh)] : []
    })
  }
  const parse = (rel: string, text: string) =>
    stateObjects(rel, ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true))
  const [inside, outside] = [true, false].map(want =>
    [...base.old].filter(([rel]) => /\.[cm]?tsx?$/.test(rel) && isJudged(rel) === want),
  ) as [[string, string][], [string, string][]]
  const was = inside.flatMap(([rel, text]) => parse(rel, text))
  const found = suspects([], was)
  if (found.length === 0) return found
  // Only then is it worth parsing the rest of the tree: the code may have moved in from the kernel, a script or a test.
  const others = outside.flatMap(([rel]) =>
    ctx.exists(rel) ? stateObjects(rel, ctx.sourceFile(rel)) : [],
  )
  return suspects(others, [...was, ...outside.flatMap(([rel, text]) => parse(rel, text))])
}

function report(o: StateObject, fresh: ReadonlySet<Flag>): string {
  const flags = o.flags.map(f => `${f.name} (line ${f.line}${fresh.has(f) ? ', new' : ''})`)
  return (
    `${o.path}:${o.line} \`${o.name}\` waits and keeps ${flags.length} loose state flags: ${flags.join(', ')}. ` +
    'Every combination of them is possible. Either hold one `phase` union in which each phase has only the data that ' +
    `exists in it (example: \`handle\` in ${EXAMPLE}), or let a scope own the resource (\`RunScope\`, \`await using\`)`
  )
}

const FILE = `${SCOPE}/app/feed.ts`
const feed = (declarations: string, onEnd: string) =>
  `export function open(socket: Feed, use: (c: Chunk) => void): void {\n${declarations}\n` +
  `  socket.on('data', c => {\n    if (!ended) use(c)\n  })\n  socket.on('end', () => {\n    ${onEnd}\n  })\n}\n`
const ONE_FLAG = feed('  let ended = false', 'ended = true')

export const invariant: RepoInvariant = {
  id: 'one-state-per-waiting-object',
  description:
    'a class or function that waits (await, .then, timer, listener) gets no second loose state flag: use one phase union ' +
    'or a scope that owns the resource',
  check(ctx) {
    const loaded = ctx.base()
    if (loaded.kind === 'no_base')
      return [`could not judge which state flags are new: ${loaded.reason}`]
    return violationsOf(ctx, loaded.base)
  },
  fixtures: {
    base: { [FILE]: ONE_FLAG },
    clean: { [FILE]: ONE_FLAG.replaceAll('ended', 'finished') },
    violating: {
      [FILE]: feed(
        '  let ended = false\n  let failed = false',
        'if (!failed) ended = true\n    failed = true',
      ),
    },
  },
}
