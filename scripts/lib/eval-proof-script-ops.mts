/**
 * Which HTTP operations a model-authored `kovo-run` script sends, read from its syntax tree alone: the prover-loop replay
 * (`eval-prover-loop-replay.mts`) never runs model code, yet has to tell a repeat of one operation from a move to another.
 *
 * Every `.fetch(path, { method })` / `.goto(path)` call is read through the script's own constants, templates, string
 * concatenation, helper functions (arguments bound per call) and `kovo.setup` results. A part the source does not fix (an
 * id read off a response) reads as one `:id` segment. A call whose path or method cannot be read at all is counted in
 * `unread`, never guessed.
 */
import ts from 'typescript-v6'

/** One request as the script spells it: `path` is rooted, without its query; an unfixed part reads `:id`. */
export interface ScriptOperation {
  readonly method: string
  readonly path: string
}

export interface ScriptOperations {
  /** The requests inside the script's `kovo.probe(...)` calls, in source order (`[]`: none, or none readable). */
  readonly probe: readonly ScriptOperation[]
  /** Every readable request of the script, `probe`'s included. */
  readonly all: readonly ScriptOperation[]
  /** Request calls whose path or method the source does not fix. */
  readonly unread: number
  /** Whether the script mints a canary (`kovo.mint(...)`). */
  readonly mints: boolean
}

const HOLE = ':id'
/** Resolves rooted paths and drops the origin of absolute ones; never requested. */
const BASE = 'https://script.test'

type Callable = ts.ArrowFunction | ts.FunctionExpression | ts.FunctionDeclaration
/** An expression and the scope its names are read in. */
interface Bound {
  readonly node: ts.Expression | ts.FunctionDeclaration
  readonly env: Env
}
type Env = ReadonlyMap<string, Bound>

function bare(node: ts.Expression): ts.Expression {
  return ts.isParenthesizedExpression(node) ||
    ts.isAsExpression(node) ||
    ts.isNonNullExpression(node)
    ? bare(node.expression)
    : node
}

const isCallable = (node: ts.Node): node is Callable =>
  ts.isArrowFunction(node) || ts.isFunctionExpression(node) || ts.isFunctionDeclaration(node)

/** `'probe'` for the callee `kovo.probe` (`null`: no member of `kovo`). */
const kovoMember = (callee: ts.Expression): string | null =>
  ts.isPropertyAccessExpression(callee) &&
  ts.isIdentifier(callee.expression) &&
  callee.expression.text === 'kovo'
    ? callee.name.text
    : null

// ---- Names and values --------------------------------------------------------------------------------------------

const memberOf = ({ node, env }: Bound, member: string): Bound =>
  ts.isFunctionDeclaration(node)
    ? { node, env }
    : { node: ts.factory.createPropertyAccessExpression(node, member), env }

/** The names a binding declares, each with what it stands for when the whole binding takes `value`. */
function namesOf(name: ts.BindingName, value: Bound): (readonly [string, Bound])[] {
  if (ts.isIdentifier(name)) return [[name.text, value]]
  if (!ts.isObjectBindingPattern(name)) return []
  return name.elements.flatMap(e => {
    if (!ts.isIdentifier(e.name) || e.dotDotDotToken) return []
    const from = e.propertyName && ts.isIdentifier(e.propertyName) ? e.propertyName : e.name
    return [[e.name.text, memberOf(value, from.text)] as const]
  })
}

/** Every constant and function of the script by name (the first declaration of a name wins). */
function declarationsOf(root: ts.Node): Env {
  const env = new Map<string, Bound>()
  const declare = (name: string, bound: Bound): void => {
    if (!env.has(name)) env.set(name, bound)
  }
  const visit = (node: ts.Node): void => {
    if (ts.isVariableDeclaration(node) && node.initializer)
      for (const [name, bound] of namesOf(node.name, { node: node.initializer, env }))
        declare(name, bound)
    else if (ts.isFunctionDeclaration(node) && node.name) declare(node.name.text, { node, env })
    ts.forEachChild(node, visit)
  }
  visit(root)
  return env
}

/** `fn`'s scope for one call: each parameter bound to its argument, and to nothing where the call gives none. */
function callScope(fn: Callable, scope: Env, args: readonly Bound[]): Env {
  const inner = new Map(scope)
  const unfixed: Bound = { node: ts.factory.createNull(), env: scope }
  fn.parameters.forEach((p, i) => {
    const arg = args[i] ?? (p.initializer ? { node: p.initializer, env: scope } : unfixed)
    for (const [name, bound] of namesOf(p.name, arg)) inner.set(name, bound)
  })
  return inner
}

/** What a function returns: its expression body, or its last own `return` (`null`: nothing). */
function returnedBy(fn: Callable): ts.Expression | null {
  if (fn.body === undefined) return null
  if (!ts.isBlock(fn.body)) return fn.body
  const returned: ts.Expression[] = []
  const visit = (node: ts.Node): void => {
    if (isCallable(node)) return
    if (ts.isReturnStatement(node) && node.expression) returned.push(node.expression)
    ts.forEachChild(node, visit)
  }
  ts.forEachChild(fn.body, visit)
  return returned.at(-1) ?? null
}

/**
 * What an expression stands for, followed through names, `await`, members of object literals, and what the script's own
 * functions and `kovo.setup` callbacks return. It stops at the first expression the source does not fix.
 * `open`: the expressions being followed, so a recursive helper ends.
 */
function boundOf(node: ts.Expression, env: Env, open: ReadonlySet<ts.Node> = new Set()): Bound {
  const at = bare(node)
  const stop: Bound = { node: at, env }
  if (open.has(at)) return stop
  const inside = new Set([...open, at])
  const follow = (to: Bound): Bound =>
    ts.isFunctionDeclaration(to.node) ? to : boundOf(to.node, to.env, inside)
  if (ts.isIdentifier(at)) {
    const bound = env.get(at.text)
    return bound === undefined ? stop : follow(bound)
  }
  if (ts.isAwaitExpression(at)) return follow({ node: at.expression, env })
  if (ts.isPropertyAccessExpression(at)) {
    const of = follow({ node: at.expression, env })
    if (!ts.isObjectLiteralExpression(of.node)) return stop
    for (const p of of.node.properties) {
      if (p.name === undefined || !ts.isIdentifier(p.name) || p.name.text !== at.name.text) continue
      if (ts.isPropertyAssignment(p)) return follow({ node: p.initializer, env: of.env })
      if (ts.isShorthandPropertyAssignment(p)) return follow({ node: p.name, env: of.env })
    }
    return stop
  }
  if (!ts.isCallExpression(at)) return stop
  const callee = bare(at.expression)
  const isSetup = kovoMember(callee) === 'setup'
  const called = isSetup ? at.arguments[0] : callee
  if (called === undefined || (!isSetup && ts.isPropertyAccessExpression(callee))) return stop
  const fn = follow({ node: called, env })
  const returned = isCallable(fn.node) ? returnedBy(fn.node) : null
  if (!isCallable(fn.node) || returned === null) return stop
  const args = isSetup ? [] : at.arguments.map(a => ({ node: a, env }))
  return follow({ node: returned, env: callScope(fn.node, fn.env, args) })
}

// ---- Requests ----------------------------------------------------------------------------------------------------

/** The text an expression spells, each part the source does not fix as {@link HOLE}. */
function textOf(node: ts.Expression, env: Env): string {
  const { node: at, env: scope } = boundOf(node, env)
  if (ts.isStringLiteralLike(at) || ts.isNumericLiteral(at)) return at.text
  if (ts.isTemplateExpression(at))
    return (
      at.head.text +
      at.templateSpans.map(s => textOf(s.expression, scope) + s.literal.text).join('')
    )
  if (ts.isBinaryExpression(at) && at.operatorToken.kind === ts.SyntaxKind.PlusToken)
    return textOf(at.left, scope) + textOf(at.right, scope)
  return HOLE
}

/** The request method of a `fetch` init argument; `null` when it is there but not fixed by the source. */
function methodOf(init: ts.Expression | undefined, env: Env): string | null {
  if (init === undefined) return 'GET'
  const { node, env: scope } = boundOf(init, env)
  if (!ts.isObjectLiteralExpression(node)) return null
  for (const p of node.properties) {
    if (ts.isSpreadAssignment(p)) return null
    if (p.name === undefined || !ts.isIdentifier(p.name) || p.name.text !== 'method') continue
    const value = ts.isPropertyAssignment(p) ? p.initializer : p.name
    const method = textOf(value, scope)
    return method.includes(HOLE) ? null : method.toUpperCase()
  }
  return 'GET'
}

/** The rooted path a request names (`null`: the source does not fix where it starts). */
function pathOf(node: ts.Expression | undefined, env: Env): string | null {
  const text = node === undefined ? HOLE : textOf(node, env)
  if (!text.startsWith('/') && !text.startsWith('http')) return null
  const pathname = URL.parse(text, BASE)?.pathname
  if (pathname === undefined) return null
  try {
    return decodeURIComponent(pathname)
  } catch {
    return pathname // a malformed escape is part of the path as sent
  }
}

/** The requests of one script (the body of an async function, as the round realm compiles it). */
export function scriptOperationsOf(script: string): ScriptOperations {
  const source = ts.createSourceFile(
    '/script.ts',
    `(async () => {\n${script}\n})`,
    ts.ScriptTarget.Latest,
    false,
    ts.ScriptKind.TS,
  )
  const probe: ScriptOperation[] = []
  const all: ScriptOperation[] = []
  let unread = 0
  let mints = false
  /** The latest `kovo.setup` call: the host hands its value to each later block's callback. */
  let setup: Bound | null = null

  const record = (call: ts.CallExpression, name: string, env: Env, inProbe: boolean): void => {
    const path = pathOf(call.arguments[0], env)
    const method = name === 'goto' ? 'GET' : methodOf(call.arguments[1], env)
    if (path === null || method === null) {
      unread += 1
      return
    }
    all.push({ method, path })
    if (inProbe) probe.push({ method, path })
  }

  /** `running`: the functions being read, so a recursive helper is read once. */
  const visit = (
    node: ts.Node,
    env: Env,
    inProbe: boolean,
    running: ReadonlySet<ts.Node>,
  ): void => {
    // A named function sends its requests where it is called, not where it is declared.
    if (ts.isFunctionDeclaration(node)) return
    if (ts.isVariableDeclaration(node) && node.initializer && isCallable(bare(node.initializer)))
      return
    if (!ts.isCallExpression(node)) {
      ts.forEachChild(node, child => visit(child, env, inProbe, running))
      return
    }
    const callee = bare(node.expression)
    const block = kovoMember(callee)
    mints ||= block === 'mint'
    const probing = inProbe || block === 'probe'
    const enter = (fn: Callable, scope: Env, args: readonly Bound[]): void => {
      if (running.has(fn) || fn.body === undefined) return
      visit(fn.body, callScope(fn, scope, args), probing, new Set([...running, fn]))
    }
    if (ts.isPropertyAccessExpression(callee)) {
      visit(callee.expression, env, inProbe, running)
      const name = callee.name.text
      if (name === 'fetch' || name === 'goto') record(node, name, env, inProbe)
    } else {
      const fn = boundOf(callee, env)
      const args = node.arguments.map(a => ({ node: a, env }))
      if (isCallable(fn.node)) enter(fn.node, fn.env, args)
    }
    for (const arg of node.arguments) {
      const at = bare(arg)
      const fn = ts.isIdentifier(at) || isCallable(at) ? boundOf(at, env) : null
      if (fn !== null && isCallable(fn.node))
        enter(fn.node, fn.env, block !== null && setup !== null ? [setup] : [])
      else visit(arg, env, probing, running)
    }
    if (block === 'setup') setup = { node, env }
  }
  const body = source.statements[0]
  if (body !== undefined) visit(body, declarationsOf(source), false, new Set())
  return { probe, all, unread, mints }
}

// ---- Operation keys ----------------------------------------------------------------------------------------------

/** `METHOD /template` read back into its parts (`{id}` and `:id` placeholders alike). */
export function operationOf(key: string): ScriptOperation | null {
  const [method, path, ...rest] = key.trim().split(/\s+/)
  return method && path?.startsWith('/') && rest.length === 0
    ? { method: method.toUpperCase(), path: path.split('?')[0] ?? path }
    : null
}

const isPlaceholder = (segment: string): boolean =>
  segment.startsWith(':') || segment.startsWith('{')

/** Whether `sent` is a request on the operation `key` (a placeholder segment stands for any one segment). */
export function isOnOperation(sent: ScriptOperation, key: string): boolean {
  const op = operationOf(key)
  if (op === null || op.method !== sent.method) return false
  const [want, got] = [op.path.split('/'), sent.path.split('/')]
  return (
    want.length === got.length &&
    want.every((s, i) => s === got[i] || (isPlaceholder(s) && got[i] !== ''))
  )
}
