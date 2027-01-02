#!/usr/bin/env node
/**
 * Merge-lock holders never wait on a child (12-18 train freeze: merge-batch held `kovo-dispatch-merge.lock` while
 * awaiting a flaky fix dispatcher's start marker, back-pressure parked that dispatcher, every other cycle LOCK_BUSY).
 *
 * Fails when a function reachable from a locked section calls a child-start wait. Call-site scanning over one
 * TypeScript program (symbols resolved by the checker, never by name):
 *
 *   locked section  the innermost function enclosing a call to a lock acquire (`LOCK_ACQUIRES`: the merge lock and
 *                   the merge-train queue flock), plus every callback such a section invokes through a parameter:
 *                   a section calling its own parameter `p` makes its function a lock wrapper at `p`'s index, so the
 *                   argument at that index of every call site of the wrapper is a locked section too
 *                   (`withMergeLock(dir, run)` -> `run`; `withQueue(file, mutate)` -> each `mutate`).
 *                   Injected acquires count too: an acquire stored in a property (`{ acquireQueueLock }`,
 *                   `acquireLock: () => io.acquireQueueLock(p, 0)`), a binding default (`acquire = acquireQueueLock`)
 *                   or returned by a forwarder (`waitForFlock`, or inside a returned acquire-result object such as
 *                   `acquireConsumerFlock`'s `{ kind: 'acquired', lock }`) makes a call through it an acquire (fixed point).
 *                   Zero locked sections fails closed (MERGE_LOCK_NO_ROOTS): the guard would check nothing.
 *   reachable       every function, method, arrow or function-valued property any reachable body references
 *                   (nested functions included: over-approximate, fail closed).
 *   child wait      a function with a parameter typed `ChildProcess` (imported from `node:child_process`, TS or
 *                   JSDoc) or, untyped (`.mjs`), handed a `node:child_process` spawn result at a call site, that
 *                   returns a Promise: it settles on the child's events, so whoever awaits it waits on a process a
 *                   scheduler outside the lock can delay (post-merge-p0-dispatch.mts `awaitStart`).
 *
 * The one rule for a locked section: spawn detached, ledger the attempt, release; the next sweep (outside the lock)
 * verifies the start from the attempt's start-marker log (flaky-test-dispatch.mts `settleFlakyStarts`).
 *
 * Usage: node scripts/check-merge-lock-no-child-wait.mts [--cwd <repo>] [--json]
 * Exit:  0 pass, 1 a locked section reaches a child wait (or a lock acquire is missing: fail closed), 2 usage error.
 */
import { existsSync, readFileSync, readdirSync } from 'node:fs'
import { dirname, join, relative, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import ts from 'typescript-v6'

import { unwrapExpression } from './lib/ts-unwrap-expression.mts'

/** Lock acquires whose callers' bodies run under the lock (the primitives themselves, not their wrappers). */
const LOCK_ACQUIRES = [
  { file: 'scripts/lib/kovo-dispatch-merge-lock.mjs', name: 'acquireMergeLock' },
  { file: 'scripts/lib/merge-train-queue-store.mts', name: 'acquireQueueLock' },
] as const

const CHILD_PROCESS_MODULES = new Set(['node:child_process', 'child_process'])
const SOURCE_RE = /\.(?:mjs|mts|ts)$/
const OPTIONS: ts.CompilerOptions = {
  allowJs: true,
  checkJs: false,
  noEmit: true,
  noLib: true,
  types: [],
  module: ts.ModuleKind.ESNext,
  moduleResolution: ts.ModuleResolutionKind.Bundler,
  allowImportingTsExtensions: true,
  target: ts.ScriptTarget.Latest,
}

type Callable =
  | ts.FunctionDeclaration
  | ts.MethodDeclaration
  | ts.ArrowFunction
  | ts.FunctionExpression
  | ts.GetAccessorDeclaration
interface Violation {
  readonly path: readonly string[]
}

function scriptSources(dir: string, out: string[] = []): string[] {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    if (e.name === 'node_modules' || e.name.startsWith('.')) continue
    const p = join(dir, e.name)
    if (e.isDirectory()) scriptSources(p, out)
    else if (SOURCE_RE.test(e.name)) out.push(p)
  }
  return out
}

function isCallable(n: ts.Node): n is Callable {
  return (
    ts.isFunctionDeclaration(n) ||
    ts.isMethodDeclaration(n) ||
    ts.isArrowFunction(n) ||
    ts.isFunctionExpression(n) ||
    ts.isGetAccessorDeclaration(n)
  )
}

function enclosingCallable(n: ts.Node): Callable | undefined {
  for (let p = n.parent; p; p = p.parent) if (isCallable(p)) return p
  return undefined
}

/** The callable a declaration names (a function-valued variable / property is its initializer). */
function callableOf(decl: ts.Declaration): Callable | undefined {
  if (isCallable(decl)) return decl
  const init =
    ts.isVariableDeclaration(decl) || ts.isPropertyAssignment(decl) ? decl.initializer : undefined
  return init && isCallable(init) ? init : undefined
}

/** A `ChildProcess` type node: `ChildProcess` imported from node:child_process, or `import('node:child_process').ChildProcess`. */
function namesChildProcess(t: ts.TypeNode | undefined, sf: ts.SourceFile): boolean {
  if (!t) return false
  if (ts.isImportTypeNode(t))
    return (
      ts.isLiteralTypeNode(t.argument) &&
      ts.isStringLiteral(t.argument.literal) &&
      CHILD_PROCESS_MODULES.has(t.argument.literal.text) &&
      t.qualifier !== undefined &&
      ts.isIdentifier(t.qualifier) &&
      t.qualifier.text === 'ChildProcess'
    )
  if (!ts.isTypeReferenceNode(t) || !ts.isIdentifier(t.typeName)) return false
  const local = t.typeName.text
  return sf.statements.some(
    s =>
      ts.isImportDeclaration(s) &&
      ts.isStringLiteral(s.moduleSpecifier) &&
      CHILD_PROCESS_MODULES.has(s.moduleSpecifier.text) &&
      s.importClause?.namedBindings !== undefined &&
      ts.isNamedImports(s.importClause.namedBindings) &&
      s.importClause.namedBindings.elements.some(
        e => e.name.text === local && (e.propertyName ?? e.name).text === 'ChildProcess',
      ),
  )
}

/** The expressions `fn` returns: its expression body, or every `return` of its own body (nested callables excluded). */
function returnedExpressions(fn: Callable): ts.Expression[] {
  const body = fn.body
  if (!body) return []
  if (!ts.isBlock(body)) return [body]
  const out: ts.Expression[] = []
  const visit = (n: ts.Node): void => {
    if (isCallable(n)) return
    if (ts.isReturnStatement(n) && n.expression) out.push(n.expression)
    ts.forEachChild(n, visit)
  }
  ts.forEachChild(body, visit)
  return out
}

/** Peels transparent wrappers and `await`. */
function peel(expr: ts.Expression): ts.Expression {
  let e = unwrapExpression(expr)
  while (ts.isAwaitExpression(e)) e = unwrapExpression(e.expression)
  return e
}

/**
 * Returns a Promise: `async`, a `Promise<…>` return annotation (TS or JSDoc `@returns`), or a returned
 * `new Promise(…)` (an untyped `.mjs` wait).
 */
function returnsPromise(fn: Callable): boolean {
  if (ts.getModifiers(fn)?.some(m => m.kind === ts.SyntaxKind.AsyncKeyword)) return true
  const ret = fn.type ?? ts.getJSDocReturnType(fn)
  if (
    ret &&
    ts.isTypeReferenceNode(ret) &&
    ts.isIdentifier(ret.typeName) &&
    ret.typeName.text === 'Promise'
  )
    return true
  return returnedExpressions(fn).some(r => {
    const e = unwrapExpression(r)
    return ts.isNewExpression(e) && ts.isIdentifier(e.expression) && e.expression.text === 'Promise'
  })
}

/**
 * The identifiers a call's callee may resolve to at runtime: transparent wrappers peeled, a member access read as its
 * member name, and both arms of a logical (`||` / `&&` / `??`) or conditional callee. So a DI call
 * `(deps.acquireLock || acquireQueueLock)(…)` is indexed under `acquireLock` and `acquireQueueLock`.
 */
function calleeIdentifiers(expr: ts.Expression): ts.Identifier[] {
  const e = unwrapExpression(expr)
  if (ts.isIdentifier(e)) return [e]
  if (ts.isPropertyAccessExpression(e)) return ts.isIdentifier(e.name) ? [e.name] : []
  if (ts.isConditionalExpression(e))
    return [...calleeIdentifiers(e.whenTrue), ...calleeIdentifiers(e.whenFalse)]
  if (ts.isBinaryExpression(e)) {
    const op = e.operatorToken.kind
    const logical =
      op === ts.SyntaxKind.BarBarToken ||
      op === ts.SyntaxKind.AmpersandAmpersandToken ||
      op === ts.SyntaxKind.QuestionQuestionToken
    if (logical) return [...calleeIdentifiers(e.left), ...calleeIdentifiers(e.right)]
  }
  return []
}

function checkMergeLockNoChildWait(root: string): {
  violations: Violation[]
  missing: string[]
  roots: number
  sections: string[]
} {
  // Every scripts/ source: a lock wrapper's callers can live in any module (merge-batch.mjs -> withBatchMergeLock).
  const rootNames = scriptSources(join(root, 'scripts'))
  // The walk stays inside scripts/ (the merge train's code): an import into src/ or node_modules is a leaf.
  const scriptsDir = `${resolve(root, 'scripts')}/`
  const host = ts.createCompilerHost(OPTIONS, true)
  host.resolveModuleNameLiterals = (literals, containing, _redirect, options) =>
    literals.map(lit => {
      const r = ts.resolveModuleName(lit.text, containing, options, host)
      const file = r.resolvedModule?.resolvedFileName
      const inScripts =
        !!file && resolve(file).startsWith(scriptsDir) && !file.includes('/node_modules/')
      return inScripts ? r : { resolvedModule: undefined }
    })
  const program = ts.createProgram(rootNames, OPTIONS, host)
  const checker = program.getTypeChecker()
  const ours = program
    .getSourceFiles()
    .filter(sf => !sf.isDeclarationFile && resolve(sf.fileName).startsWith(`${resolve(root)}/`))
  const label = (n: ts.Node): string => {
    const sf = n.getSourceFile()
    const line = sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1
    const named = (n as { name?: ts.Node }).name
    const parentName =
      ts.isVariableDeclaration(n.parent) || ts.isPropertyAssignment(n.parent)
        ? n.parent.name.getText(sf)
        : undefined
    const name = named ? named.getText(sf) : (parentName ?? '<anonymous>')
    return `${relative(root, sf.fileName)}:${line} ${name}`
  }
  const aliased = (sym: ts.Symbol | undefined): ts.Symbol | undefined => {
    if (!sym || (sym.flags & ts.SymbolFlags.Alias) === 0) return sym
    try {
      return checker.getAliasedSymbol(sym)
    } catch {
      return sym // unresolvable re-export: the alias itself (it declares no callable)
    }
  }
  /** `const { f } = (await import(sibling('./m.mjs'))) as T`: the binding's export of the imported module. */
  const dynamicImportExport = (decl: ts.Declaration): ts.Symbol | undefined => {
    if (!ts.isBindingElement(decl) || !ts.isVariableDeclaration(decl.parent.parent))
      return undefined
    const initializer = decl.parent.parent.initializer
    let init = initializer && unwrapExpression(initializer)
    while (init && ts.isAwaitExpression(init)) init = unwrapExpression(init.expression)
    if (!init || !ts.isCallExpression(init) || init.expression.kind !== ts.SyntaxKind.ImportKeyword)
      return undefined
    let spec: string | undefined
    const findLiteral = (n: ts.Node): void => {
      if (spec === undefined && ts.isStringLiteral(n)) spec = n.text
      else ts.forEachChild(n, findLiteral)
    }
    if (init.arguments[0]) findLiteral(init.arguments[0])
    if (spec === undefined || !spec.startsWith('.')) return undefined
    const target = program.getSourceFile(resolve(dirname(decl.getSourceFile().fileName), spec))
    const mod = target && checker.getSymbolAtLocation(target)
    const name = (decl.propertyName ?? decl.name).getText()
    return aliased(mod && checker.getExportsOfModule(mod).find(e => e.name === name))
  }
  /**
   * An export of a `.d.mts` / `.d.ts` typing a sibling `.mjs` / `.js` (`merge-train-queue.d.mts`): the
   * implementation's export of the same name, so a typed caller resolves to the body that runs.
   */
  const implementationOf = (sym: ts.Symbol | undefined): ts.Symbol | undefined => {
    const decl = sym?.declarations?.[0]
    const sf = decl?.getSourceFile()
    if (!sym || !sf?.isDeclarationFile) return sym
    const impl = program.getSourceFile(sf.fileName.replace(/\.d\.(m?)ts$/, '.$1js'))
    const mod = impl && checker.getSymbolAtLocation(impl)
    return aliased(mod && checker.getExportsOfModule(mod).find(e => e.name === sym.name)) ?? sym
  }
  const symbolOf = (node: ts.Node): ts.Symbol | undefined => {
    const sym = aliased(
      ts.isShorthandPropertyAssignment(node.parent) && node.parent.name === node
        ? checker.getShorthandAssignmentValueSymbol(node.parent)
        : checker.getSymbolAtLocation(node),
    )
    const decl = sym?.declarations?.[0]
    return implementationOf((decl && dynamicImportExport(decl)) ?? sym)
  }
  const callablesOf = (node: ts.Node): Callable[] =>
    (symbolOf(node)?.declarations ?? []).flatMap(d => {
      const c = callableOf(d)
      return c ? [c] : []
    })
  // Call sites by callee name (syntactic, one pass); a candidate counts only once the checker resolves it to `fn`.
  const callsNamed = new Map<string, ts.CallExpression[]>()
  const aliasNames = new Map<string, Set<string>>() // exported name -> local names it is imported / bound as
  const indexCalls = (n: ts.Node): void => {
    if (ts.isCallExpression(n))
      for (const callee of new Set(calleeIdentifiers(n.expression).map(c => c.text)))
        callsNamed.set(callee, [...(callsNamed.get(callee) ?? []), n])
    if (
      (ts.isImportSpecifier(n) || ts.isBindingElement(n)) &&
      n.propertyName &&
      ts.isIdentifier(n.name)
    ) {
      const from = n.propertyName.getText()
      aliasNames.set(from, (aliasNames.get(from) ?? new Set()).add(n.name.text))
    }
    ts.forEachChild(n, indexCalls)
  }
  for (const sf of ours) indexCalls(sf)
  const nameOf = (fn: Callable): string | undefined => {
    const own = (fn as { name?: ts.Node }).name
    if (own && ts.isIdentifier(own)) return own.text
    const p = fn.parent
    return (ts.isVariableDeclaration(p) || ts.isPropertyAssignment(p)) && ts.isIdentifier(p.name)
      ? p.name.text
      : undefined
  }
  const callsTo = (fn: Callable): ts.CallExpression[] => {
    const name = nameOf(fn)
    if (!name) return []
    const names = [name, ...(aliasNames.get(name) ?? [])]
    return names.flatMap(n =>
      (callsNamed.get(n) ?? []).filter(call =>
        calleeIdentifiers(call.expression).some(callee => callablesOf(callee).includes(fn)),
      ),
    )
  }

  const parent = new Map<Callable, Callable | null>()
  const queue: Callable[] = []
  const reach = (fn: Callable, from: Callable | null): void => {
    if (parent.has(fn)) return
    parent.set(fn, from)
    queue.push(fn)
  }
  const missing: string[] = []
  const primitives = new Set<Callable>()
  for (const a of LOCK_ACQUIRES) {
    const sf = program.getSourceFile(join(root, a.file))
    const decl = sf?.statements.find(
      (s): s is ts.FunctionDeclaration => ts.isFunctionDeclaration(s) && s.name?.text === a.name,
    )
    if (decl) primitives.add(decl)
    else missing.push(`${a.file}::${a.name}`)
  }
  // Injected acquires: a primitive flows into a property (`{ acquireQueueLock }`, `acquireLock: io.acquireLock`), a
  // binding default (`acquire = acquireQueueLock`) or a forwarder (`() => io.acquireQueueLock(p, 0)`, a function
  // returning an acquired lock such as `waitForFlock`). Grown to a fixed point; a call through any carrier is an acquire.
  const acquirers = new Set<Callable>(primitives) // callables whose call returns a held lock
  const carrierProps = new Set<string>() // property names an acquirer was stored under
  const carrierDecls = new Set<ts.Declaration>() // variables / parameters / bindings holding an acquirer
  const names = new Set<string>() // callee names worth resolving (cheap pre-filter over `callsNamed`)
  const addName = (n: string): void => {
    names.add(n)
    for (const a of aliasNames.get(n) ?? []) names.add(a)
  }
  for (const p of primitives) addName(nameOf(p)!)
  const isAcquireRef = (c: ts.Identifier): boolean =>
    (ts.isPropertyAccessExpression(c.parent) && c.parent.name === c && carrierProps.has(c.text)) ||
    callablesOf(c).some(f => acquirers.has(f)) ||
    (symbolOf(c)?.declarations ?? []).some(d => carrierDecls.has(d))
  const isAcquireCall = (call: ts.CallExpression): boolean =>
    calleeIdentifiers(call.expression).some(isAcquireRef)
  const flowsAcquirer = (expr: ts.Expression): boolean => {
    const e = unwrapExpression(expr)
    if (isCallable(e)) return acquirers.has(e)
    const ids = calleeIdentifiers(e)
    return ids.some(c => names.has(c.text)) && ids.some(isAcquireRef)
  }
  const yieldsLock = (expr: ts.Expression, seen = new Set<ts.Node>()): boolean => {
    const e = peel(expr)
    if (seen.has(e)) return false
    seen.add(e)
    if (ts.isCallExpression(e)) return isAcquireCall(e)
    if (ts.isConditionalExpression(e))
      return yieldsLock(e.whenTrue, seen) || yieldsLock(e.whenFalse, seen)
    if (ts.isBinaryExpression(e)) return yieldsLock(e.left, seen) || yieldsLock(e.right, seen)
    // An acquire result ADT (`{ kind: 'acquired', lock }`, merge-train-consumer-flock.mts) carries the held lock.
    if (ts.isObjectLiteralExpression(e))
      return e.properties.some(
        p =>
          (ts.isPropertyAssignment(p) && yieldsLock(p.initializer, seen)) ||
          (ts.isShorthandPropertyAssignment(p) && yieldsLock(p.name, seen)),
      )
    if (!ts.isIdentifier(e)) return false
    return (symbolOf(e)?.declarations ?? []).some(
      d => ts.isVariableDeclaration(d) && !!d.initializer && yieldsLock(d.initializer, seen),
    )
  }
  const sites: ts.Node[] = [] // every place a value is bound to a name
  const collectSites = (n: ts.Node): void => {
    if (
      ts.isPropertyAssignment(n) ||
      ts.isShorthandPropertyAssignment(n) ||
      ts.isVariableDeclaration(n) ||
      ts.isParameter(n) ||
      ts.isBindingElement(n)
    )
      sites.push(n)
    ts.forEachChild(n, collectSites)
  }
  for (const sf of ours) collectSites(sf)
  const acquireCalls = new Set<ts.CallExpression>()
  for (let grew = true; grew;) {
    grew = false
    for (const name of [...names])
      for (const call of callsNamed.get(name) ?? []) {
        if (acquireCalls.has(call) || !isAcquireCall(call)) continue
        acquireCalls.add(call)
        grew = true
        const fn = enclosingCallable(call)
        if (fn && !acquirers.has(fn) && returnedExpressions(fn).some(r => yieldsLock(r))) {
          acquirers.add(fn)
          const n = nameOf(fn)
          if (n) addName(n)
          if (n && (ts.isPropertyAssignment(fn.parent) || ts.isMethodDeclaration(fn)))
            carrierProps.add(n)
        }
      }
    for (const site of sites) {
      if (carrierDecls.has(site as ts.Declaration)) continue
      const named = (site as { name?: ts.Node }).name
      const text =
        named && (ts.isIdentifier(named) || ts.isStringLiteral(named)) ? named.text : undefined
      if (!text) continue
      let carries = false
      if (ts.isShorthandPropertyAssignment(site)) {
        carries = names.has(text) && callablesOf(site.name).some(f => acquirers.has(f))
      } else if (ts.isBindingElement(site) && !site.initializer) {
        // `const { acquireLock } = deps`: destructuring a carrier property
        const key =
          site.propertyName && ts.isIdentifier(site.propertyName) ? site.propertyName.text : text
        carries = ts.isObjectBindingPattern(site.parent) && carrierProps.has(key)
      } else {
        const init = (site as { initializer?: ts.Expression }).initializer
        carries = !!init && flowsAcquirer(init)
      }
      if (!carries) continue
      grew = true
      addName(text)
      carrierDecls.add(site as ts.Declaration) // settled: skipped on the next round
      if (ts.isPropertyAssignment(site) || ts.isShorthandPropertyAssignment(site))
        carrierProps.add(text)
    }
  }
  for (const call of acquireCalls) {
    const section = enclosingCallable(call)
    if (section && !primitives.has(section)) reach(section, null)
  }
  const sections = queue.map(label)
  /** A call to a `node:child_process` export (`spawn(…)`, `cp.fork(…)`): its result is a child process. */
  const childProcessImport = (id: ts.Identifier): boolean =>
    (checker.getSymbolAtLocation(id)?.declarations ?? []).some(d => {
      const decl = ts.isImportSpecifier(d)
        ? d.parent.parent.parent
        : ts.isNamespaceImport(d)
          ? d.parent.parent
          : undefined
      return (
        !!decl &&
        ts.isStringLiteral(decl.moduleSpecifier) &&
        CHILD_PROCESS_MODULES.has(decl.moduleSpecifier.text)
      )
    })
  const spawnsChild = (expr: ts.Expression, seen = new Set<ts.Node>()): boolean => {
    const e = peel(expr)
    if (seen.has(e)) return false
    seen.add(e)
    if (ts.isCallExpression(e)) {
      const callee = unwrapExpression(e.expression)
      if (ts.isIdentifier(callee)) return childProcessImport(callee)
      return (
        ts.isPropertyAccessExpression(callee) &&
        ts.isIdentifier(callee.expression) &&
        childProcessImport(callee.expression)
      )
    }
    if (ts.isConditionalExpression(e))
      return spawnsChild(e.whenTrue, seen) || spawnsChild(e.whenFalse, seen)
    if (!ts.isIdentifier(e)) return false
    return (checker.getSymbolAtLocation(e)?.declarations ?? []).some(
      d => ts.isVariableDeclaration(d) && !!d.initializer && spawnsChild(d.initializer, seen),
    )
  }
  /**
   * A wait on a child's events: a Promise-returning function taking a child process, typed `ChildProcess` (TS or
   * JSDoc) or, untyped (`.mjs`), handed a `node:child_process` spawn result at one of its call sites.
   */
  const isChildWait = (fn: Callable): boolean => {
    if (!returnsPromise(fn)) return false
    const sf = fn.getSourceFile()
    const typed = fn.parameters.some(
      p => namesChildProcess(p.type, sf) || namesChildProcess(ts.getJSDocType(p), sf),
    )
    if (typed) return true
    const untyped = fn.parameters.flatMap((p, i) => (p.type ? [] : [i]))
    if (!untyped.length) return false
    return callsTo(fn).some(call =>
      untyped.some(i => call.arguments[i] !== undefined && spawnsChild(call.arguments[i]!)),
    )
  }
  const wrapped = new Set<string>() // `<wrapper pos>:<param index>` already fanned out
  const violations: Violation[] = []
  const pathTo = (fn: Callable): string[] => {
    const out: string[] = []
    for (let c: Callable | null | undefined = fn; c; c = parent.get(c)) out.unshift(label(c))
    return out
  }
  while (queue.length) {
    const fn = queue.shift()!
    if (isChildWait(fn)) {
      violations.push({ path: pathTo(fn) })
      continue
    }
    const visit = (n: ts.Node): void => {
      // A locked body calling a parameter (directly or through a wrapped / logical callee): a lock wrapper there.
      for (const callee of ts.isCallExpression(n) ? calleeIdentifiers(n.expression) : []) {
        const decl = symbolOf(callee)?.declarations?.[0]
        if (decl && ts.isParameter(decl) && isCallable(decl.parent)) {
          const wrapper = decl.parent
          const index = wrapper.parameters.indexOf(decl)
          const key = `${wrapper.getSourceFile().fileName}:${wrapper.pos}:${index}`
          if (!wrapped.has(key)) {
            wrapped.add(key)
            for (const call of callsTo(wrapper)) {
              const arg = call.arguments[index]
              if (!arg) continue
              const sections = isCallable(arg) ? [arg] : callablesOf(arg)
              for (const s of sections) reach(s, wrapper)
            }
          }
        }
      }
      if (ts.isIdentifier(n)) for (const c of callablesOf(n)) if (c !== fn) reach(c, fn)
      ts.forEachChild(n, visit)
    }
    if (fn.body) ts.forEachChild(fn.body, visit)
    for (const p of fn.parameters) if (p.initializer) visit(p.initializer)
  }
  return { violations, missing, roots: sections.length, sections }
}

export function main(argv: readonly string[]): number {
  let values: { cwd?: string; json?: boolean }
  try {
    values = parseArgs({
      args: [...argv],
      options: { cwd: { type: 'string' }, json: { type: 'boolean' } },
    }).values
  } catch (err) {
    process.stderr.write(
      `usage: node scripts/check-merge-lock-no-child-wait.mts [--cwd <repo>] [--json]\n${String(err)}\n`,
    )
    return 2
  }
  const root = resolve(values.cwd ?? process.cwd())
  if (!existsSync(join(root, 'scripts'))) {
    process.stderr.write(`check-merge-lock-no-child-wait: no scripts/ under ${root}\n`)
    return 2
  }
  const r = checkMergeLockNoChildWait(root)
  const ok = !r.violations.length && !r.missing.length && r.roots > 0
  if (values.json) process.stdout.write(`${JSON.stringify({ ok, ...r })}\n`)
  else {
    for (const m of r.missing)
      process.stderr.write(
        `MERGE_LOCK_ACQUIRE_MISSING ${m}: the guard cannot find the locked sections\n`,
      )
    if (r.roots === 0 && !r.missing.length)
      process.stderr.write(
        'MERGE_LOCK_NO_ROOTS no call to a lock acquire (direct or injected) was found: the guard checks nothing\n',
      )
    for (const v of r.violations)
      process.stderr.write(
        `MERGE_LOCK_CHILD_WAIT ${v.path.join(' -> ')}\n  a locked section awaits a child's events; spawn detached, ` +
          'ledger the attempt and let the next sweep (outside the lock) verify its start marker\n',
      )
    if (ok)
      process.stdout.write(`check-merge-lock-no-child-wait: OK (${r.roots} locked sections)\n`)
  }
  return ok ? 0 : 1
}

if (import.meta.main) process.exitCode = main(process.argv.slice(2))
