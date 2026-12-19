/**
 * PHP ORM model facts read from the shared polyglot syntax IR (the session's one grammar parse per file): Eloquent model
 * classes (`belongsTo` relations, `$fillable`), Doctrine `#[ORM\Entity]` attribute classes, tenant global scopes,
 * `$guarded = []`, and `Model::unguard()` calls. Comments and string literals never carry structure in the IR, so a
 * commented-out or quoted class / property / call is never read as a model fact. Files that did not lower contribute
 * nothing (fail closed); the obligation pass counts them as unparsed.
 *
 * Also home of the shared ORM IR walkers (expressions, declarations, statements, member / call chains) every polyglot
 * ORM adapter (Ruby, Go, Java, Python, PHP) reads its lowered files through; vocabulary-free syntax access only.
 */
import { walkDecl, walkStmts, type CallExpr } from '../../syntax/flow.ts'
import type { Decl, Expr, ParsedSyntaxFile, Span, Stmt } from '../../syntax/polyglot-ir.ts'
import type { RepoSourceFile } from '../data-access-obligations.ts'

type TypeDecl = Extract<Decl, { kind: 'type' }>
type VariableDecl = Extract<Decl, { kind: 'variable' }>

/** One class whose structure names an ORM model: its relation / column field names as written. */
export interface PhpModelClass {
  readonly name: string
  readonly line: number
  readonly fields: readonly string[]
}

/** One mass-assignment protection fact: an empty `$guarded` property or a `X::unguard()` call. */
export interface PhpUnguardFact {
  readonly kind: 'empty_guarded' | 'unguard_call'
  /** Class declaring the empty `$guarded`, or the `unguard()` receiver class. */
  readonly model: string
  /** Source offset of the property declaration / call (line attribution). */
  readonly offset: number
}

/**
 * Global-scope structure of one class or trait declaration: does its own body call `addGlobalScope(...)`, and which
 * traits does it `use`. Resolved repo-wide by `phpGloballyScopedModels` (a trait scopes its users only through its IR).
 */
export interface PhpScopeDecl {
  readonly form: 'class' | 'trait'
  /** Lower-cased declared name (PHP class / trait names are case-insensitive). */
  readonly name: string
  readonly addsGlobalScope: boolean
  /** Lower-cased last segments of the traits used in the declaration body. */
  readonly traits: readonly string[]
}

export interface PhpSyntaxModelFacts {
  readonly models: readonly PhpModelClass[]
  readonly scopeDecls: readonly PhpScopeDecl[]
  readonly unguard: readonly PhpUnguardFact[]
}

const ELOQUENT_BASES: ReadonlySet<string> = new Set(['Model', 'Authenticatable', 'Pivot'])
const DOCTRINE_RELATIONS: ReadonlySet<string> = new Set(['ManyToOne', 'OneToOne', 'JoinColumn'])
const PROPERTY_MODIFIERS: ReadonlySet<string> = new Set(['private', 'protected', 'public'])

/** Last `\`-separated segment of a qualified PHP name (`\App\Models\Team` -> `Team`). */
export const phpLastSegment = (name: string): string => name.slice(name.lastIndexOf('\\') + 1)
const sourceOf = (f: RepoSourceFile, span: Span): string =>
  f.text.slice(span.startOffset, span.endOffset)

/** `snake_case` of a StudlyCaps / camelCase PHP name (`TeamMember` -> `team_member`). */
export function phpSnakeOf(name: string): string {
  let out = ''
  for (let i = 0; i < name.length; i += 1) {
    const ch = name[i]!,
      prev = name[i - 1]
    const upper = ch >= 'A' && ch <= 'Z'
    const boundary =
      upper && prev !== undefined && ((prev >= 'a' && prev <= 'z') || (prev >= '0' && prev <= '9'))
    out += `${boundary ? '_' : ''}${ch.toLowerCase()}`
  }
  return out
}

/** Class named by a `X::class` constant access (the IR keeps it opaque; its span is the source of truth). */
export function phpClassConstName(f: RepoSourceFile, e: Expr): string | undefined {
  if (e.kind !== 'opaque' || e.grammarType !== 'class_constant_access_expression') return undefined
  const text = sourceOf(f, e.span).trim()
  const cut = text.lastIndexOf('::')
  if (
    cut < 0 ||
    text
      .slice(cut + 2)
      .trim()
      .toLowerCase() !== 'class'
  )
    return undefined
  const name = phpLastSegment(text.slice(0, cut).trim())
  return name.length > 0 ? name : undefined
}

/** Empty array literal: `[]`, or an opaque `array()` creation with nothing but whitespace between its parens. */
function isEmptyArray(f: RepoSourceFile, e: Expr | null): boolean {
  if (e === null) return false
  if (e.kind === 'list') return e.items.length === 0
  if (e.kind === 'map') return e.entries.length === 0
  if (e.kind !== 'opaque' || e.grammarType !== 'array_creation_expression') return false
  const text = sourceOf(f, e.span),
    open = text.indexOf('('),
    close = text.lastIndexOf(')')
  return open >= 0 && close > open && text.slice(open + 1, close).trim() === ''
}

/** Every call expression under one declaration (nested closures included). */
function callsIn(d: Decl): CallExpr[] {
  const out: CallExpr[] = []
  walkDecl(d, {
    expr: e => {
      if (e.kind === 'call') out.push(e)
    },
    decl: () => undefined,
  })
  return out
}
/** Called method / function name (`a.b(..)` -> `b`, `f(..)` -> `f`), else `undefined`. */
export const ormIrCalleeName = (c: CallExpr): string | undefined =>
  c.callee.kind === 'member'
    ? c.callee.property
    : c.callee.kind === 'ident'
      ? c.callee.name
      : undefined

/** Trait names of a class-body `use A, B\C { ... };` (the IR keeps trait uses opaque; parsed from the node's own span). */
function traitNames(f: RepoSourceFile, d: Decl): string[] {
  if (d.kind !== 'opaque' || d.grammarType !== 'use_declaration') return []
  let text = sourceOf(f, d.span).trim()
  if (text.startsWith('use')) text = text.slice(3)
  const brace = text.indexOf('{')
  if (brace >= 0) text = text.slice(0, brace)
  return text
    .split(';')
    .join('')
    .split(',')
    .map(t => phpLastSegment(t.trim()))
    .filter(t => t.length > 0)
}

/** Every class / trait declaration in one lowered file (namespace blocks and statement-position declarations included). */
function typeDecls(sf: ParsedSyntaxFile): TypeDecl[] {
  const out: TypeDecl[] = []
  const visit = {
    expr: () => undefined,
    decl: (d: Decl) => {
      if (d.kind === 'type' && (d.form === 'class' || d.form === 'trait')) out.push(d)
    },
  }
  for (const d of sf.decls) walkDecl(d, visit)
  walkStmts(sf.topLevel, visit)
  return out
}

const isDoctrineEntity = (d: TypeDecl): boolean =>
  d.annotations.some(a => {
    const parts = a.name.split('\\')
    return parts.length > 1 && parts[parts.length - 1] === 'Entity'
  })

function eloquentFields(f: RepoSourceFile, d: TypeDecl): string[] {
  const fields: string[] = []
  for (const m of d.members) {
    if (m.kind === 'variable' && m.name === '$fillable' && m.value?.kind === 'list') {
      for (const item of m.value.items) if (item.kind === 'string') fields.push(item.value)
    }
    if (m.kind !== 'function') continue
    for (const c of callsIn(m)) {
      if (ormIrCalleeName(c) !== 'belongsTo') continue
      const related = c.args[0] ? phpClassConstName(f, c.args[0].value) : undefined
      const fk = c.args[1]?.value
      if (fk?.kind === 'string') fields.push(fk.value)
      else if (related) fields.push(`${phpSnakeOf(related)}_id`)
    }
  }
  return fields
}

function doctrineFields(d: TypeDecl): string[] {
  const props = d.members.filter(
    (m): m is VariableDecl =>
      m.kind === 'variable' && m.modifiers.some(x => PROPERTY_MODIFIERS.has(x)),
  )
  return props.map(p => {
    const name = phpSnakeOf(p.name.startsWith('$') ? p.name.slice(1) : p.name)
    return p.annotations.some(a => DOCTRINE_RELATIONS.has(phpLastSegment(a.name)))
      ? `${name}_id`
      : name
  })
}

/** Model classes + scope / mass-assignment facts of one lowered PHP file. */
export function phpSyntaxModelFacts(f: RepoSourceFile, sf: ParsedSyntaxFile): PhpSyntaxModelFacts {
  const models: PhpModelClass[] = [],
    scopeDecls: PhpScopeDecl[] = [],
    unguard: PhpUnguardFact[] = []
  for (const d of typeDecls(sf)) {
    const addsGlobalScope = d.members.some(
      m => m.kind === 'function' && callsIn(m).some(c => ormIrCalleeName(c) === 'addGlobalScope'),
    )
    const traits = d.members.flatMap(m => traitNames(f, m).map(t => t.toLowerCase()))
    if (d.form === 'trait') {
      scopeDecls.push({ form: 'trait', name: d.name.toLowerCase(), addsGlobalScope, traits })
      continue
    }
    const eloquent = d.bases.some(
      b => b.kind === 'ident' && ELOQUENT_BASES.has(phpLastSegment(b.name)),
    )
    if (eloquent)
      models.push({ name: d.name, line: d.nameSpan.startLine, fields: eloquentFields(f, d) })
    else if (isDoctrineEntity(d))
      models.push({ name: d.name, line: d.span.startLine, fields: doctrineFields(d) })
    if (d.bases.length === 0) continue
    scopeDecls.push({ form: 'class', name: d.name.toLowerCase(), addsGlobalScope, traits })
    for (const m of d.members) {
      if (m.kind === 'variable' && m.name === '$guarded' && isEmptyArray(f, m.value))
        unguard.push({ kind: 'empty_guarded', model: d.name, offset: m.span.startOffset })
    }
  }
  const unguardCalls: CallExpr[] = []
  const visit = {
    expr: (e: Expr) => {
      if (e.kind === 'call') unguardCalls.push(e)
    },
    decl: () => undefined,
  }
  for (const d of sf.decls) walkDecl(d, visit)
  walkStmts(sf.topLevel, visit)
  for (const c of unguardCalls) {
    if (
      c.callee.kind !== 'member' ||
      c.callee.property !== 'unguard' ||
      c.args.length > 0 ||
      c.callee.object.kind !== 'ident'
    )
      continue
    const receiver = phpLastSegment(c.callee.object.name),
      first = receiver[0]
    if (first !== undefined && first >= 'A' && first <= 'Z')
      unguard.push({ kind: 'unguard_call', model: receiver, offset: c.span.startOffset })
  }
  return { models, scopeDecls, unguard }
}

/**
 * Lower-cased model classes under a global query scope, resolved structurally across every lowered file: a class
 * calling `addGlobalScope(...)` itself, or using a trait whose IR declaration does (directly or through the traits it
 * uses). Trait names carry no meaning: a trait with no in-repo declaration that adds a global scope scopes nothing,
 * so its models' by-id lookups stay obligations (fail closed).
 */
export function phpGloballyScopedModels(perFile: Iterable<PhpSyntaxModelFacts>): Set<string> {
  const decls = [...perFile].flatMap(f => f.scopeDecls)
  const traits = decls.filter(d => d.form === 'trait')
  const scopingTraits = new Set(traits.filter(t => t.addsGlobalScope).map(t => t.name))
  for (let grew = true; grew;) {
    grew = false
    for (const t of traits) {
      if (scopingTraits.has(t.name) || !t.traits.some(u => scopingTraits.has(u))) continue
      scopingTraits.add(t.name)
      grew = true
    }
  }
  const scoped = new Set<string>()
  for (const d of decls) {
    if (d.form === 'class' && (d.addsGlobalScope || d.traits.some(u => scopingTraits.has(u))))
      scoped.add(d.name)
  }
  return scoped
}

// ---- shared ORM IR walkers (every polyglot ORM adapter reads its file IR through these) -----------------------------

type FunctionDecl = Extract<Decl, { kind: 'function' }>
type AnyTypeDecl = Extract<Decl, { kind: 'type' }>

/** One hop of a member / call chain: `.name` access (`call: null`) or `.name(...)` / `name(...)` call. */
export interface OrmIrHop {
  readonly name: string
  readonly call: CallExpr | null
  /** Offset of the hop's name token (its line is the access-site line). */
  readonly offset: number
}

/** A chain read from its root: `A.b.c(x).d(y)` -> root `A`, hops `b`, `c(x)`, `d(y)`; `f(x).g()` -> root `null`. */
export interface OrmIrChain {
  readonly root: Expr | null
  readonly hops: readonly OrmIrHop[]
}

/** Source text of one IR node's span. */
export const ormIrSourceOf = (f: RepoSourceFile, span: Span): string => sourceOf(f, span)

/** Every expression of one lowered file, pre-order (declarations first, then module-level statements). */
export function ormIrExprs(sf: ParsedSyntaxFile): Expr[] {
  const out: Expr[] = []
  const visit = { expr: (e: Expr) => void out.push(e), decl: () => undefined }
  for (const d of sf.decls) walkDecl(d, visit)
  walkStmts(sf.topLevel, visit)
  return out
}

/** Every declaration of one lowered file (nested types, members, and statement-position declarations included). */
function allDecls(sf: ParsedSyntaxFile): Decl[] {
  const out: Decl[] = []
  const visit = { expr: () => undefined, decl: (d: Decl) => void out.push(d) }
  for (const d of sf.decls) walkDecl(d, visit)
  walkStmts(sf.topLevel, visit)
  return out
}

export const ormIrTypeDecls = (sf: ParsedSyntaxFile): AnyTypeDecl[] =>
  allDecls(sf).filter((d): d is AnyTypeDecl => d.kind === 'type')
export const ormIrFunctions = (sf: ParsedSyntaxFile): FunctionDecl[] =>
  allDecls(sf).filter((d): d is FunctionDecl => d.kind === 'function')

/** Innermost function declaration whose span holds `offset`, else `undefined` (module-level code). */
export function ormIrFunctionAt(sf: ParsedSyntaxFile, offset: number): FunctionDecl | undefined {
  let best: FunctionDecl | undefined
  for (const fn of ormIrFunctions(sf)) {
    if (offset < fn.span.startOffset || offset >= fn.span.endOffset) continue
    if (!best || fn.span.startOffset >= best.span.startOffset) best = fn
  }
  return best
}

/** Every statement under `stmts` in source order (nested blocks; nested function bodies excluded). */
export function ormIrStatements(stmts: readonly Stmt[]): Stmt[] {
  const out: Stmt[] = []
  for (const s of stmts) {
    out.push(s)
    if (s.kind === 'if') out.push(...ormIrStatements(s.then), ...ormIrStatements(s.otherwise))
    else if (s.kind === 'loop') out.push(...ormIrStatements(s.body))
    else if (s.kind === 'try')
      out.push(
        ...ormIrStatements(s.body),
        ...s.handlers.flatMap(h => ormIrStatements(h)),
        ...ormIrStatements(s.finalizer),
      )
  }
  return out
}

/** `a.b.c` parts of an identifier / member-access path, else `undefined` (a call or literal in the path). */
export function ormIrPath(e: Expr): string[] | undefined {
  if (e.kind === 'ident') return [e.name]
  if (e.kind !== 'member') return undefined
  const head = ormIrPath(e.object)
  return head ? [...head, e.property] : undefined
}

/** Terminal name of a call receiver: `repo` for `repo`, `this.repo`, `self.repo` or `$this->repo`, else `undefined`. */
export const ormIrReceiverName = (e: Expr): string | undefined =>
  e.kind === 'ident' ? e.name : e.kind === 'member' ? e.property : undefined

const memberNameOffset = (e: Extract<Expr, { kind: 'member' }>): number =>
  e.span.endOffset - e.property.length

/** The member / call chain ending at `e`, read from its root. */
export function ormIrChain(e: Expr): OrmIrChain {
  const hops: OrmIrHop[] = []
  let cur: Expr = e
  for (;;) {
    if (cur.kind === 'call' && cur.callee.kind === 'member') {
      hops.unshift({ name: cur.callee.property, call: cur, offset: memberNameOffset(cur.callee) })
      cur = cur.callee.object
    } else if (cur.kind === 'call' && cur.callee.kind === 'ident') {
      hops.unshift({ name: cur.callee.name, call: cur, offset: cur.span.startOffset })
      return { root: null, hops }
    } else if (cur.kind === 'member') {
      hops.unshift({ name: cur.property, call: null, offset: memberNameOffset(cur) })
      cur = cur.object
    } else return { root: cur, hops }
  }
}

/** Maximal chains of one lowered file: each call / member chain once, from its outermost expression (pre-order). */
export function ormIrOutermostChains(sf: ParsedSyntaxFile): OrmIrChain[] {
  const seen = new Set<Expr>(),
    out: OrmIrChain[] = []
  for (const e of ormIrExprs(sf)) {
    if ((e.kind !== 'call' && e.kind !== 'member') || seen.has(e)) continue
    const chain = ormIrChain(e)
    for (let cur: Expr = e; ;) {
      seen.add(cur)
      if (cur.kind === 'call' && cur.callee.kind === 'member') {
        seen.add(cur.callee)
        cur = cur.callee.object
      } else if (cur.kind === 'member') cur = cur.object
      else break
    }
    out.push(chain)
  }
  return out
}

/** Literal name of a string / symbol / identifier expression (`"x"`, `:x`, `x`), else `undefined`. */
export function ormIrLiteralName(e: Expr | undefined): string | undefined {
  if (!e) return undefined
  if (e.kind === 'string') return e.value
  if (e.kind === 'symbol') return e.name
  return e.kind === 'ident' ? e.name : undefined
}

/** True for a type-like (capitalized) identifier. */
export const ormIrIsTypeName = (name: string): boolean => {
  const first = name[0]
  return first !== undefined && first >= 'A' && first <= 'Z'
}

/** Last `.`-separated segment of a dotted name (`a.b.C` -> `C`). */
export const ormIrLastDotted = (name: string): string => name.slice(name.lastIndexOf('.') + 1)
