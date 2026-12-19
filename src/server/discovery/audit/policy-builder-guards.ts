/**
 * Structural middleware-builder guards for the polyglot policy-model extractor (`policy-model-extractor.ts`).
 *
 * A tRPC procedure builder (`t.procedure.use(mw)`) or next-safe-action client (`createSafeActionClient().use(mw)`) is
 * a guard only when its OWN definition chains `.use(...)` / `.middleware(...)` and that chain carries an explicit role
 * guard expression: inline in the middleware body, in a referenced middleware / guard helper (`.use(mw)`), or inherited
 * from the builder it is chained on (`<base>.use(...)`). Identifier names never imply roles (a builder whose definition
 * has no role guard is not a role guard, however it is named), and a builder name defined more than once never
 * resolves (0-FP direction). Definitions, `.use()` references, receivers and factory calls are read from the
 * TypeScript AST (`typescript-v6`), so comments and string literals never define or reference a builder. Language
 * grammar only, zero target-app identifiers. Each definition window is bounded by {@link DISCOVERY_PARSE_CEILINGS}
 * `policyBuilderDefinitionLines`; a clipped window is counted (`truncatedDefinitions`) and marks the policy model
 * `truncated`.
 */
import ts from 'typescript-v6'
import { parseTsSource } from './ts-parse-memo.ts'
import { DISCOVERY_PARSE_CEILINGS } from '../../run-safety-budgets.ts'
import { maskDeadCode } from './dead-code-mask.ts'
import { deniesOnMatch, statementCallees } from './policy-callee-guards.ts'

/** Minimal source-file shape (structurally satisfied by `RepoSourceFile`). */
export interface BuilderSourceFile {
  readonly rel: string
  readonly ext: string
  readonly text: string
}
interface BuilderDef {
  readonly ownRoles: readonly string[]
  /** Role-parameterized factory: the deny-backed allow list is the factory's parameter (call-site args decide roles). */
  readonly paramGuarded: boolean
  readonly useRefs: readonly string[]
  readonly base?: string
  readonly chained: boolean
}

/** Script kind of a JS / TS module extension (`.ts`, `.mts`, `.cjs`, `.jsx`, `.tsx`, ...), else `undefined`. */
function scriptKindOf(ext: string): ts.ScriptKind | undefined {
  const bare = ext.length === 4 && (ext[1] === 'c' || ext[1] === 'm') ? `.${ext.slice(2)}` : ext
  if (bare === '.ts') return ts.ScriptKind.TS
  if (bare === '.tsx') return ts.ScriptKind.TSX
  if (bare === '.js') return ts.ScriptKind.JS
  return bare === '.jsx' ? ts.ScriptKind.JSX : undefined
}
/** Does `text` contain `<name>` followed (after whitespace) by `(`? Cheap gate before parsing a file. */
function mentionsCall(text: string, name: string): boolean {
  for (let at = text.indexOf(name); at >= 0; at = text.indexOf(name, at + 1)) {
    let k = at + name.length
    while (k < text.length && (text[k] === ' ' || text[k] === '\t' || text[k] === '\n')) k += 1
    if (text[k] === '(') return true
  }
  return false
}
/** Strip expression wrappers that never change which value a chain starts from (`await`, `x!`, `x as T`, `x satisfies T`). */
function unwrap(e: ts.Expression): ts.Expression {
  for (;;) {
    if (ts.isAwaitExpression(e) || ts.isNonNullExpression(e) || ts.isAsExpression(e))
      e = e.expression
    else if (ts.isSatisfiesExpression(e)) e = e.expression
    else return e
  }
}
/** Leftmost identifier of a call / member chain (`t` of `t.procedure.use(mw)`), else `undefined`. */
function chainBase(init: ts.Expression): string | undefined {
  let e = unwrap(init)
  while (
    ts.isCallExpression(e) ||
    ts.isPropertyAccessExpression(e) ||
    ts.isElementAccessExpression(e)
  )
    e = unwrap(e.expression)
  return ts.isIdentifier(e) ? e.text : undefined
}
/** `.use(...)` / `.middleware(...)` call (optional chaining included). */
function isMiddlewareCall(n: ts.Node): n is ts.CallExpression {
  return (
    ts.isCallExpression(n) &&
    ts.isPropertyAccessExpression(n.expression) &&
    (n.expression.name.text === 'use' || n.expression.name.text === 'middleware')
  )
}
/** `return next()` / `return await opts.next()`: the statement closing a middleware body. */
function isNextReturn(n: ts.Node): n is ts.ReturnStatement {
  if (!ts.isReturnStatement(n) || !n.expression) return false
  const e = unwrap(n.expression)
  if (!ts.isCallExpression(e)) return false
  const c = e.expression
  if (ts.isIdentifier(c)) return c.text === 'next'
  return ts.isPropertyAccessExpression(c) && ts.isIdentifier(c.expression) && c.name.text === 'next'
}
/** Identifier or plain member chain (`ctx.user.role`, `ctx.user?.role`). */
function isReadChain(e: ts.Expression): boolean {
  while (ts.isPropertyAccessExpression(e)) e = e.expression
  return ts.isIdentifier(e)
}
/** `!<list>.includes(<read chain>)`: the negated list identifier, else `undefined`. */
function negatedMembershipList(n: ts.Node): string | undefined {
  if (!ts.isPrefixUnaryExpression(n) || n.operator !== ts.SyntaxKind.ExclamationToken)
    return undefined
  const call = n.operand
  if (!ts.isCallExpression(call) || call.arguments.length !== 1 || !isReadChain(call.arguments[0]!))
    return undefined
  const c = call.expression
  return ts.isPropertyAccessExpression(c) &&
    c.name.text === 'includes' &&
    ts.isIdentifier(c.expression)
    ? c.expression.text
    : undefined
}

/** Every `const <name> = <initializer>` statement (first declarator, any nesting) of one parsed module. */
function variableDefinitions(
  sf: ts.SourceFile,
): { name: string; stmt: ts.VariableStatement; init: ts.Expression }[] {
  const out: { name: string; stmt: ts.VariableStatement; init: ts.Expression }[] = []
  const visit = (n: ts.Node): void => {
    if (ts.isVariableStatement(n)) {
      const d = n.declarationList.declarations[0]
      if (d && ts.isIdentifier(d.name) && d.initializer)
        out.push({ name: d.name.text, stmt: n, init: d.initializer })
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

/**
 * Privileged roles enforced by every structurally guarded builder / middleware definition, keyed by identifier.
 * `guardRolesAt(text, line, pre, post)` returns the privileged roles of the guard expressions on one live line (with the
 * extractor's 2-line lead-in / 4-line lookahead context); `helperRoles(name)` resolves an indexed guard helper function.
 */
export function collectBuilderGuardRoles(
  files: readonly BuilderSourceFile[],
  guardRolesAt: (text: string, line: number, pre: string, post: () => string) => readonly string[],
  helperRoles: (name: string) => readonly string[] | undefined,
  rankRoles: (roles: readonly string[]) => string[],
  callRoles: (file: string, name: string) => readonly string[] = () => [],
): {
  readonly roles: ReadonlyMap<string, readonly string[]>
  readonly truncatedDefinitions: number
  /** Role-parameterized factories (`roleProcedure(['ADMIN'])`): each call site's allow set decides its roles. */
  readonly factories: ReadonlySet<string>
} {
  const maxLines = DISCOVERY_PARSE_CEILINGS.policyBuilderDefinitionLines,
    defs = new Map<string, BuilderDef[]>()
  let truncatedDefinitions = 0
  for (const f of files) {
    const kind = scriptKindOf(f.ext)
    if (kind === undefined || !(mentionsCall(f.text, 'use') || mentionsCall(f.text, 'middleware')))
      continue
    const text = maskDeadCode(f.text, 'typescript'), // live code only: dead definitions / guards never count
      lines = text.split('\n'),
      sf = parseTsSource(f.rel, text, true, kind)
    const lineOf = (n: ts.Node): number => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line
    for (const { name, stmt, init } of variableDefinitions(sf)) {
      const i = lineOf(stmt),
        last = sf.getLineAndCharacterOfPosition(stmt.getEnd()).line,
        clipped = last - i >= maxLines,
        end = clipped ? i + maxLines - 1 : last
      if (clipped) truncatedDefinitions += 1
      // AST facts of the definition window only (a clipped definition reads its first `maxLines` lines)
      const inWindow: ts.Node[] = []
      const collect = (n: ts.Node): void => {
        if (lineOf(n) > end) return
        inWindow.push(n)
        ts.forEachChild(n, collect)
      }
      collect(init)
      const ownRoles: string[] = []
      for (let k = i; k <= end; k += 1) {
        ownRoles.push(
          ...guardRolesAt(
            lines[k] ?? '',
            k + 1,
            `${lines[k - 2] ?? ''}\n${lines[k - 1] ?? ''}\n`,
            () => lines.slice(k + 1, k + 5).join('\n'),
          ),
        )
      }
      // Inline middleware statements (`await helper(ctx)` beside the `return next()`) inherit the helper's resolved guard.
      const ret = inWindow.find(isNextReturn)
      if (ret && ts.isBlock(ret.parent))
        for (const s of ret.parent.statements) {
          const k = lineOf(s)
          if (k > i && k <= end)
            for (const c of statementCallees(lines[k] ?? '')) ownRoles.push(...callRoles(f.rel, c))
        }
      const uses = inWindow.filter(isMiddlewareCall)
      const useRefs = uses.flatMap(u => {
        const a = u.arguments[0]
        return a && ts.isIdentifier(a) ? [a.text] : []
      })
      const base = chainBase(init)
      const def: BuilderDef = {
        ownRoles,
        paramGuarded: paramGuardedFactory(init, inWindow, lines, lineOf, sf),
        useRefs,
        chained: uses.length > 0,
        ...(base ? { base } : {}),
      }
      defs.set(name, [...(defs.get(name) ?? []), def])
    }
  }
  const memo = new Map<string, readonly string[]>()
  const rolesOf = (name: string, seen: ReadonlySet<string>): readonly string[] => {
    const hit = memo.get(name)
    if (hit) return hit
    const all = defs.get(name)
    if (!all) return helperRoles(name) ?? []
    if (all.length !== 1 || seen.has(name)) return []
    const d = all[0]!,
      next = new Set([...seen, name])
    const inherited = d.chained
      ? [...d.useRefs, ...(d.base ? [d.base] : [])].flatMap(r => rolesOf(r, next))
      : []
    const roles = rankRoles([...d.ownRoles, ...inherited])
    memo.set(name, roles)
    return roles
  }
  const roles = new Map<string, readonly string[]>(),
    factories = new Set<string>()
  for (const [name, all] of defs) {
    if (all.length !== 1 || !all[0]!.chained) continue
    const r = rolesOf(name, new Set())
    if (r.length) roles.set(name, r)
    else if (all[0]!.paramGuarded) factories.add(name)
  }
  return { roles, truncatedDefinitions, factories }
}

/**
 * `const f = (allowed) => p.use(..)` whose body denies when a context read is NOT in the `allowed` parameter (deny-backed
 * parameter list). Only the first negated membership test of a line is read (its deny consequent follows it).
 */
function paramGuardedFactory(
  init: ts.Expression,
  inWindow: readonly ts.Node[],
  lines: readonly string[],
  lineOf: (n: ts.Node) => number,
  sf: ts.SourceFile,
): boolean {
  const fn = unwrap(init)
  if (!ts.isArrowFunction(fn) || fn.parameters.length !== 1) return false
  const p = fn.parameters[0]!.name
  if (!ts.isIdentifier(p)) return false
  const firstPerLine = new Map<number, { list: string; at: number }>()
  for (const n of inWindow) {
    const list = negatedMembershipList(n)
    if (list === undefined) continue
    const k = lineOf(n),
      at = sf.getLineAndCharacterOfPosition(n.getStart(sf)).character
    if ((firstPerLine.get(k)?.at ?? Infinity) > at) firstPerLine.set(k, { list, at })
  }
  for (const [k, { list, at }] of firstPerLine) {
    const l = lines[k] ?? ''
    if (
      list === p.text &&
      deniesOnMatch(l.slice(0, at), l.slice(at), lines.slice(k + 1, k + 5).join('\n'))
    )
      return true
  }
  return false
}

/** Minimal handler-unit shape (structurally satisfied by the extractor's `Unit`; `start` / `end` are 1-based lines). */
export interface BuilderUnitLike {
  readonly name: string
  readonly file: string
  readonly start: number
  readonly end: number
  readonly tokens: ReadonlySet<string>
}
/** One builder a unit is built on: the builder's enforced roles and the 1-based line of the `<builder>.` chain. */
export interface BuilderGuardHit {
  readonly ref: string
  readonly roles: readonly string[]
  readonly line: number
  readonly text: string
}

/** Where one builder identifier appears in a module: chain-receiver lines and one-line factory calls used as receivers. */
interface BuilderUses {
  readonly receiverLines: number[]
  readonly factoryCalls: { readonly line: number; readonly args: string }[]
}
/**
 * AST uses of `names` in one module (0-based lines, source order). A receiver is `ref.x` / `ref?.x` or a namespace-qualified
 * `ns.ref.x`; a factory call is a one-line `ref(..)` whose result is a chain receiver (`ref([..]).input(..)`).
 */
function builderUsesIn(
  rel: string,
  text: string,
  names: ReadonlySet<string>,
): Map<string, BuilderUses> {
  const out = new Map<string, BuilderUses>(),
    kind = rel.endsWith('x') ? ts.ScriptKind.TSX : ts.ScriptKind.TS,
    sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true, kind)
  const lineAt = (pos: number): number => sf.getLineAndCharacterOfPosition(pos).line
  const usesOf = (name: string): BuilderUses => {
    let u = out.get(name)
    if (!u) out.set(name, (u = { receiverLines: [], factoryCalls: [] }))
    return u
  }
  const isReceiver = (n: ts.Node): boolean =>
    ts.isPropertyAccessExpression(n.parent) && n.parent.expression === n
  const visit = (n: ts.Node): void => {
    if (ts.isIdentifier(n) && names.has(n.text)) {
      const p = n.parent,
        qualified = ts.isPropertyAccessExpression(p) && p.name === n && isReceiver(p)
      if (isReceiver(n) || qualified) usesOf(n.text).receiverLines.push(lineAt(n.getStart(sf)))
    }
    if (
      ts.isCallExpression(n) &&
      ts.isIdentifier(n.expression) &&
      names.has(n.expression.text) &&
      isReceiver(n)
    ) {
      const line = lineAt(n.getStart(sf)),
        chainName = (n.parent as ts.PropertyAccessExpression).name
      if (lineAt(n.getEnd()) === line && lineAt(chainName.getStart(sf)) === line)
        usesOf(n.expression.text).factoryCalls.push({
          line,
          args: text.slice(n.arguments.pos, n.arguments.end),
        })
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

/**
 * Units whose own body chains on a structurally guarded builder (`<builder>.input(..).mutation(..)`). `receivers` are
 * the guarded builders some other unit chains on: their own definition units are builders, not operations.
 */
export function builderGuardHits<U extends BuilderUnitLike>(
  units: readonly U[],
  fileText: ReadonlyMap<string, string>,
  roles: ReadonlyMap<string, readonly string[]>,
  factories: ReadonlySet<string> = new Set(),
  allowSet: (argsText: string) => readonly string[] = () => [],
): { readonly byUnit: Map<U, BuilderGuardHit[]>; readonly receivers: ReadonlySet<string> } {
  const out = new Map<U, BuilderGuardHit[]>(),
    receivers = new Set<string>()
  if (roles.size === 0 && factories.size === 0) return { byUnit: out, receivers }
  const names = new Set([...factories, ...roles.keys()]),
    files = new Map<string, { lines: readonly string[]; uses: Map<string, BuilderUses> }>()
  const fileOf = (rel: string): { lines: readonly string[]; uses: Map<string, BuilderUses> } => {
    let hit = files.get(rel)
    if (!hit) {
      const text = fileText.get(rel) ?? ''
      hit = { lines: text.split('\n'), uses: builderUsesIn(rel, text, names) }
      files.set(rel, hit)
    }
    return hit
  }
  const inUnit = (u: U, line: number): boolean => line >= u.start - 1 && line < u.end
  const push = (
    u: U,
    ref: string,
    r: readonly string[],
    line: number,
    lines: readonly string[],
  ): void => {
    out.set(u, [
      ...(out.get(u) ?? []),
      { ref, roles: r, line: line + 1, text: (lines[line] ?? '').trim() },
    ])
    receivers.add(ref)
  }
  for (const u of units) {
    for (const ref of factories) {
      if (ref === u.name || !u.tokens.has(ref)) continue
      const { lines, uses } = fileOf(u.file)
      for (const c of uses.get(ref)?.factoryCalls ?? []) {
        const r = inUnit(u, c.line) ? allowSet(c.args) : []
        if (!r.length) continue
        push(u, ref, r, c.line, lines)
        break
      }
    }
  }
  for (const u of units) {
    for (const [ref, r] of roles) {
      if (ref === u.name || !u.tokens.has(ref)) continue
      const { lines, uses } = fileOf(u.file),
        line = uses.get(ref)?.receiverLines.find(l => inUnit(u, l))
      if (line !== undefined) push(u, ref, r, line, lines)
    }
  }
  return { byUnit: out, receivers }
}
