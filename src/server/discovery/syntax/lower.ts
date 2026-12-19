/**
 * Generic polyglot lowerer (C61 Wave 1b): one `TreeCursor` pass snapshots a parsed tree into plain data (no grammar
 * handle survives it), then a pure lowering driven by the grammar spec (`./specs/*.ts`) maps it onto the frozen
 * `./polyglot-ir.ts` contract. Syntax roles only: no framework, library, or authorization vocabulary.
 *
 * Fail-closed: `ERROR` / `MISSING` nodes, any statement / expression whose subtree holds one, and every unmapped
 * grammar node lower to `Opaque` (error spans also land in `errorSpans`); containers (files, type bodies, blocks)
 * keep lowering healthy siblings. Offsets are UTF-16 code units, lines / columns 1-based, mapped back through the
 * PHP tag-less fragment shift when the parse source carries one.
 */
import type {
  Annotation,
  Arg,
  Decl,
  Expr,
  ImportFact,
  ImportedName,
  Opaque,
  Param,
  ParsedSyntaxFile,
  Span,
  Stmt,
  SyntaxCacheKey,
  SyntaxFile,
  SyntaxLang,
  TemplatePart,
  TypeForm,
} from './polyglot-ir.ts'
import { POLYGLOT_LOWER_BUDGETS } from '../../run-safety-budgets.ts'
import { literalBindings } from './flow.ts'
import {
  membersWithVisibility,
  typeBodyStmts,
  type TypeBodyReader,
  type VisibilitySpec,
} from './lower-type-body.ts'
import type { GO_SYNTAX_SPEC } from './specs/go.ts'
import {
  phpIncludePath,
  phpSourcePoint,
  PHP_SWITCH_DISPATCH,
  type PhpParseSource,
  type SwitchDispatch,
  type SwitchDispatchForm,
} from './specs/php.ts'
import { RUST_MATCH_DISPATCH } from './specs/rust.ts'

type KindCategory = keyof typeof GO_SYNTAX_SPEC.kinds
type FieldRole = keyof typeof GO_SYNTAX_SPEC.fields

/** Structural shape of one `./specs/*.ts` grammar spec (the fields the lowerer reads). */
export interface PolyglotSyntaxSpec {
  readonly lang: SyntaxLang
  readonly kinds: { readonly [K in KindCategory]: readonly string[] }
  readonly typeForm: { readonly [K in TypeForm]: readonly string[] }
  readonly fields: { readonly [K in FieldRole]: readonly string[] }
  readonly visibility: VisibilitySpec
}

/** The tree-sitter `TreeCursor` protocol the snapshot pass reads (the web-tree-sitter cursor satisfies it). */
export interface SyntaxCursor {
  readonly nodeType: string
  readonly nodeIsNamed: boolean
  readonly nodeIsMissing: boolean
  readonly currentFieldName: string | null
  readonly startIndex: number
  readonly endIndex: number
  readonly startPosition: { readonly row: number; readonly column: number }
  readonly endPosition: { readonly row: number; readonly column: number }
  gotoFirstChild(): boolean
  gotoNextSibling(): boolean
  gotoParent(): boolean
}

/** One lowering request: the spec, the cache identity, and the text the grammar parsed (non-PHP: `tagged`). */
export interface LowerSyntaxInput {
  readonly spec: PolyglotSyntaxSpec
  readonly rel: string
  readonly key: SyntaxCacheKey
  readonly parsed: PhpParseSource
}

/** Plain-data CST snapshot: grammar facts only, positions already mapped onto the caller's source. */
interface Cst {
  readonly type: string
  readonly named: boolean
  readonly broken: boolean
  readonly field: string | null
  readonly rawStart: number
  readonly rawEnd: number
  readonly span: Span
  readonly children: Cst[]
  /** True when this node or any descendant is an `ERROR` / `MISSING` node, or this node is a depth clip. */
  error: boolean
}

const ERROR_TYPE = 'ERROR'
/** Anonymous tokens that only group or separate: a node carrying only these is a structural wrapper. */
const GROUPING = new Set(['(', ')', ';', ',', '{', '}', '[', ']'])
const PAREN_ONLY = new Set(['(', ')', ';'])
const LIST_TOKENS = new Set(['[', ']', '(', ')', ','])
const ASSIGN_OP = /^(?:[^=!<>]*[^=!<>]=|=|:=)$/
const DECL_CATEGORIES = ['function', 'typeDeclaration', 'variable', 'constant'] as const
const SPREAD_TOKENS = new Set(['*', '**', '...', '&'])
const KEYWORD_TOKEN = /^[A-Za-z_]\w*$/

/** Language-defined lowering semantics the category spec cannot express; `null` = the language defines none yet. */
interface LangLowering {
  /** `switch`-category nodes that lower to an if-chain (others stay `Opaque`). */
  readonly switchDispatch: SwitchDispatch | null
  /** Static module path of a non-literal import operand (e.g. a concatenated include path), else `null`. */
  readonly importPath: ((operand: Expr) => string | null) | null
}

const NO_LANG_LOWERING: LangLowering = { switchDispatch: null, importPath: null }
const LANG_LOWERING: Readonly<Record<SyntaxLang, LangLowering>> = {
  go: NO_LANG_LOWERING,
  python: NO_LANG_LOWERING,
  ruby: NO_LANG_LOWERING,
  java: NO_LANG_LOWERING,
  php: { switchDispatch: PHP_SWITCH_DISPATCH, importPath: phpIncludePath },
  csharp: NO_LANG_LOWERING,
  rust: { switchDispatch: RUST_MATCH_DISPATCH, importPath: null },
}

/** A completed snapshot (with the subtrees clipped at `maxSyntaxDepth`), or the node budget it stopped at. */
type Snapshot =
  | { readonly kind: 'complete'; readonly root: Cst; readonly clippedSubtrees: number }
  | { readonly kind: 'node_budget'; readonly observed: number }

/**
 * Snapshot the cursor's current tree (iterative: the CST depth never touches the JS call stack). Stops at
 * `POLYGLOT_LOWER_BUDGETS.maxCstNodes`; a node at `maxSyntaxDepth` that has children is kept childless and `broken`
 * (it lowers to `Opaque`, never an error span) and the clip is counted.
 */
function snapshot(cursor: SyntaxCursor, parsed: PhpParseSource, errors: Span[]): Snapshot {
  const { maxCstNodes, maxSyntaxDepth } = POLYGLOT_LOWER_BUDGETS
  const record = (clip: boolean): Cst => {
    const start = phpSourcePoint(parsed, { index: cursor.startIndex, ...cursor.startPosition })
    const end = phpSourcePoint(parsed, { index: cursor.endIndex, ...cursor.endPosition })
    const syntaxError = cursor.nodeType === ERROR_TYPE || cursor.nodeIsMissing
    const span: Span = {
      startOffset: start.index,
      endOffset: end.index,
      startLine: start.row + 1,
      endLine: end.row + 1,
      startCol: start.column + 1,
      endCol: end.column + 1,
    }
    if (syntaxError) errors.push(span)
    return {
      type: cursor.nodeType,
      named: cursor.nodeIsNamed,
      broken: syntaxError || clip,
      field: cursor.currentFieldName,
      rawStart: cursor.startIndex,
      rawEnd: cursor.endIndex,
      span,
      children: [],
      error: syntaxError || clip,
    }
  }
  const hasChildren = (): boolean => cursor.gotoFirstChild() && cursor.gotoParent()
  const root = record(false)
  const stack: Cst[] = [root]
  let nodes = 1
  let clippedSubtrees = 0
  if (!cursor.gotoFirstChild()) return { kind: 'complete', root, clippedSubtrees }
  for (;;) {
    if (++nodes > maxCstNodes) return { kind: 'node_budget', observed: nodes }
    const clip = stack.length >= maxSyntaxDepth && hasChildren()
    const node = record(clip)
    stack[stack.length - 1]?.children.push(node)
    if (clip) clippedSubtrees++
    // A clip marks only itself: its ancestors keep lowering, so the shallow part of the tree survives.
    else if (node.error) for (const open of stack) open.error = true
    if (!clip && cursor.gotoFirstChild()) {
      stack.push(node)
      continue
    }
    while (!cursor.gotoNextSibling()) {
      cursor.gotoParent()
      const closed = stack.pop()
      if (closed === undefined || stack.length === 0)
        return { kind: 'complete', root, clippedSubtrees }
    }
  }
}

/** One lowered file plus the subtrees the snapshot clipped at `POLYGLOT_LOWER_BUDGETS.maxSyntaxDepth` (telemetry). */
export interface LoweredSyntax {
  readonly file: SyntaxFile
  readonly clippedSubtrees: number
}

/** Lower one parsed file; a JS stack overflow on pathological nesting surfaces as a `parse_fault`, never a throw. */
export function lowerSyntaxTree(cursor: SyntaxCursor, input: LowerSyntaxInput): LoweredSyntax {
  const errorSpans: Span[] = []
  const shot = snapshot(cursor, input.parsed, errorSpans)
  if (shot.kind === 'node_budget') {
    const file: SyntaxFile = {
      kind: 'unparsed',
      reason: 'budget_exceeded',
      rel: input.rel,
      lang: input.spec.lang,
      budgetId: 'POLYGLOT_LOWER_BUDGETS.maxCstNodes',
      limit: POLYGLOT_LOWER_BUDGETS.maxCstNodes,
      // The walk stops at the first node past the ceiling: `observed` is a lower bound on the file's CST size.
      observed: shot.observed,
    }
    return { file, clippedSubtrees: 0 }
  }
  const { root, clippedSubtrees } = shot
  try {
    const lowering = new Lowering(input.spec, input.parsed.text)
    return { file: deepFreeze(lowering.file(root, input, errorSpans)), clippedSubtrees }
  } catch (err) {
    if (!(err instanceof RangeError)) throw err
    const file: SyntaxFile = {
      kind: 'unparsed',
      reason: 'parse_fault',
      rel: input.rel,
      lang: input.spec.lang,
      key: input.key,
      message: `lowering exceeded the JS call stack: ${err.message}`,
    }
    return { file, clippedSubtrees }
  }
}

function deepFreeze<T>(value: T): T {
  const pending: unknown[] = [value]
  for (let next = pending.pop(); next !== undefined; next = pending.pop()) {
    if (typeof next !== 'object' || next === null || Object.isFrozen(next)) continue
    Object.freeze(next)
    for (const child of Object.values(next)) pending.push(child)
  }
  return value
}

class Lowering {
  private readonly spec: PolyglotSyntaxSpec
  private readonly source: string
  private readonly kindIndex: ReadonlyMap<string, ReadonlySet<KindCategory>>
  private readonly lang: LangLowering
  /** Imports met in statement / expression position (PHP `require`, a function-local `import`), by raw start. */
  private readonly nestedImports = new Map<number, ImportFact[]>()
  /** Type-body walk shared by `members` and `bodyStmts` (`./lower-type-body.ts`). */
  private readonly typeBody: TypeBodyReader<Cst> = {
    kids: n => this.kids(n),
    memberNode: n => this.declish(n) || n.broken,
    open: n => this.is(n, 'block') || this.container(n),
    stmt: n => this.stmt(n),
  }

  constructor(spec: PolyglotSyntaxSpec, source: string) {
    this.spec = spec
    this.source = source
    this.lang = LANG_LOWERING[spec.lang]
    const index = new Map<string, Set<KindCategory>>()
    for (const category of Object.keys(spec.kinds) as KindCategory[]) {
      for (const kind of spec.kinds[category])
        index.set(kind, (index.get(kind) ?? new Set()).add(category))
    }
    this.kindIndex = index
  }

  private is(n: Cst, category: KindCategory): boolean {
    return this.kindIndex.get(n.type)?.has(category) ?? false
  }
  private categorized(n: Cst): boolean {
    return this.kindIndex.has(n.type)
  }
  private text(n: Cst): string {
    return this.source.slice(n.rawStart, n.rawEnd)
  }
  private kids(n: Cst): Cst[] {
    return n.children.filter(c => c.named && !this.is(c, 'comment'))
  }
  private tokens(n: Cst): string[] {
    return n.children.filter(c => !c.named).map(c => this.text(c))
  }
  private field(n: Cst, role: FieldRole): Cst | null {
    const names = this.spec.fields[role]
    return n.children.find(c => c.field !== null && names.includes(c.field)) ?? null
  }
  private fields(n: Cst, role: FieldRole): Cst[] {
    const names = this.spec.fields[role]
    return n.children.filter(c => c.field !== null && names.includes(c.field))
  }
  private textOrNull(n: Cst | null): string | null {
    return n === null ? null : this.text(n)
  }
  private opaque(n: Cst): Opaque {
    return { kind: 'opaque', grammarType: n.type, span: n.span }
  }
  private declish(n: Cst): boolean {
    if (this.is(n, 'annotation') && this.field(n, 'decorated') !== null) return true
    return DECL_CATEGORIES.some(c => this.is(n, c))
  }
  /** Uncategorized node wrapping declarations under a keyword (`type ( ... )`, a declaration group). */
  private declWrapper(n: Cst, variables: boolean): boolean {
    const typed = (c: Cst): boolean =>
      variables || !(this.is(c, 'variable') || this.is(c, 'constant'))
    return !this.categorized(n) && this.kids(n).some(c => this.declish(c) && typed(c))
  }
  /** Uncategorized node whose anonymous tokens only group / separate (a list body, a declaration wrapper). */
  private container(n: Cst): boolean {
    return !this.categorized(n) && this.tokens(n).every(t => GROUPING.has(t))
  }
  private errorOutside(n: Cst, keep: Cst | null): boolean {
    return n.broken || n.children.some(c => c !== keep && c.error)
  }

  file(root: Cst, input: LowerSyntaxInput, errorSpans: readonly Span[]): ParsedSyntaxFile {
    const out = {
      namespace: null as string | null,
      imports: [] as ImportFact[],
      decls: [] as Decl[],
    }
    const topLevel: Stmt[] = []
    const visit = (n: Cst): void => {
      if (n.broken) out.decls.push(this.opaque(n))
      else if (this.is(n, 'import')) out.imports.push(...this.importFacts(n))
      else if (this.is(n, 'namespace') && this.is(n, 'typeDeclaration')) {
        out.namespace ??= this.textOrNull(this.field(n, 'name'))
        out.decls.push(...this.decl(n))
      } else if (this.is(n, 'namespace')) {
        const nameNode = this.field(n, 'name') ?? this.kids(n)[0] ?? null
        out.namespace ??= nameNode === null ? null : this.text(nameNode).replace(/\s+/g, '')
        const body = this.field(n, 'body')
        const inner = body === null ? [] : this.kids(body)
        for (const child of [...this.kids(n).filter(c => c !== nameNode && c !== body), ...inner])
          visit(child)
      } else if (this.declish(n) || this.declWrapper(n, true)) out.decls.push(...this.decl(n))
      else topLevel.push(...this.stmt(n))
    }
    for (const child of this.kids(root)) visit(child)
    const nested = [...this.nestedImports.values()].flat()
    const imports =
      nested.length === 0
        ? out.imports
        : [...out.imports, ...nested].sort((a, b) => a.span.startOffset - b.span.startOffset)
    return {
      kind: 'parsed',
      lang: this.spec.lang,
      rel: input.rel,
      key: input.key,
      namespace: out.namespace,
      imports,
      consts: literalBindings(out.decls, null),
      decls: out.decls,
      topLevel,
      errorSpans: [...errorSpans],
    }
  }

  // ---- imports --------------------------------------------------------------------------------------------------

  private importFacts(n: Cst): ImportFact[] {
    const nested = this.innerOf(n, c => this.is(c, 'import'))
    if (nested.length > 0) return nested.flatMap(c => this.importFacts(c))
    const aliasNode = this.field(n, 'importAlias')
    const aliasText = this.textOrNull(aliasNode)
    const wildcard =
      aliasText === '.' ||
      n.children.some(
        c =>
          c.type === 'wildcard_import' ||
          c.type === 'asterisk' ||
          (!c.named && this.text(c) === '*'),
      )
    const alias = aliasText === null || aliasText === '.' ? null : aliasText
    const nameNodes = n.children.filter(c => c.field === 'name' && c !== aliasNode)
    const names: ImportedName[] = nameNodes.map(c => {
      const inner = this.field(c, 'name')
      const innerAlias = this.field(c, 'importAlias')
      return { name: this.text(inner ?? c), alias: this.textOrNull(innerAlias) }
    })
    const sourceNode =
      this.field(n, 'importSource') ??
      this.kids(n).find(c => c !== aliasNode && !nameNodes.includes(c) && c.type !== 'asterisk') ??
      null
    if (sourceNode === null) {
      const span = n.span
      return names.map(nm => ({ source: nm.name, alias: nm.alias, names: [], wildcard, span }))
    }
    const lit = this.is(sourceNode, 'string') ? this.stringExpr(sourceNode) : null
    const folded =
      lit === null && this.lang.importPath !== null
        ? this.lang.importPath(this.expr(sourceNode))
        : null
    const source = lit?.kind === 'string' ? lit.value : (folded ?? this.text(sourceNode))
    const written = folded ?? source.replace(/\s+/g, '')
    return [{ source: written, alias, names, wildcard, span: n.span }]
  }

  /** Children matching `want`, looking through grouping-only wrappers (`import_spec_list`, `variable_declaration`). */
  private innerOf(n: Cst, want: (c: Cst) => boolean): Cst[] {
    return this.kids(n).flatMap(c =>
      want(c) ? [c] : this.container(c) ? this.innerOf(c, want) : [],
    )
  }

  // ---- declarations ---------------------------------------------------------------------------------------------

  private decl(n: Cst): Decl[] {
    if (n.broken) return [this.opaque(n)]
    if (this.is(n, 'annotation') && this.field(n, 'decorated') !== null) return this.decorated(n)
    if (this.is(n, 'function')) return [this.functionDecl(n)]
    if (this.is(n, 'typeDeclaration')) return [this.typeDecl(n)]
    if (this.is(n, 'variable') || this.is(n, 'constant')) return this.variableDecls(n)
    const inner = this.kids(n).filter(
      c => this.declish(c) || this.container(c) || this.is(c, 'block'),
    )
    const wrapper = !this.categorized(n) || this.is(n, 'namespace')
    if (!wrapper || inner.length === 0 || this.errorOutside(n, null)) return [this.opaque(n)]
    return inner.flatMap(c => this.memberDecls(c))
  }

  private decorated(n: Cst): Decl[] {
    const target = this.field(n, 'decorated')
    const anns = this.kids(n)
      .filter(c => c !== target && this.is(c, 'annotation'))
      .flatMap(c => this.annotation(c))
    if (target === null || this.errorOutside(n, target)) return [this.opaque(n)]
    return this.decl(target).map(d =>
      d.kind === 'opaque' ? d : { ...d, annotations: [...anns, ...d.annotations] },
    )
  }

  private functionDecl(n: Cst): Decl {
    const nameNode = this.field(n, 'name')
    const bodyNode = this.field(n, 'body') ?? this.kids(n).find(c => this.is(c, 'block')) ?? null
    if (nameNode === null || this.errorOutside(n, bodyNode)) return this.opaque(n)
    const receiverNode = this.field(n, 'receiver')
    const receiver =
      receiverNode === null
        ? null
        : (this.params(receiverNode)[0] ?? this.param(receiverNode, receiverNode, null, []))
    // Header calls between the signature and the body (C# `: base(...)`) run first: they lead the body.
    const leading = this.kids(n)
      .filter(c => c.field === null && this.is(c, 'call'))
      .filter(c => bodyNode === null || c.rawEnd <= bodyNode.rawStart)
      .flatMap(c => this.stmt(c))
    const body = bodyNode === null ? null : this.stmts(bodyNode)
    return {
      kind: 'function',
      name: this.text(nameNode),
      receiver,
      params: this.params(this.field(n, 'parameters')),
      annotations: this.annotationsOf(n),
      modifiers: this.modifiersOf(n),
      body: body === null && leading.length === 0 ? null : [...leading, ...(body ?? [])],
      nameSpan: nameNode.span,
      span: n.span,
    }
  }

  private typeDecl(n: Cst): Decl {
    const typeNode = this.field(n, 'type')
    // A declaration whose own kind fixes its form but spells no name (Rust `impl T`) is named by the type it declares.
    const nameNode = this.field(n, 'name') ?? (formOf(this.spec, n.type) === null ? null : typeNode)
    const form =
      formOf(this.spec, n.type) ?? (typeNode === null ? null : formOf(this.spec, typeNode.type))
    const bodyNode = this.field(n, 'body')
    if (nameNode === null || form === null || this.errorOutside(n, bodyNode)) return this.opaque(n)
    const baseNodes = [
      ...n.children.filter(c => c.named && this.is(c, 'base')),
      ...this.fields(n, 'superclass'),
    ]
    const bases = [...new Set(baseNodes)].flatMap(b =>
      this.kids(b)
        .flatMap(c => (this.categorized(c) ? [c] : this.kids(c)))
        .map(c => this.expr(c)),
    )
    const memberRoot =
      bodyNode ?? (typeNode !== null && formOf(this.spec, typeNode.type) !== null ? typeNode : null)
    const members =
      memberRoot === null ? [] : this.kids(memberRoot).flatMap(c => this.memberDecls(c))
    const bodyStmts = typeBodyStmts(memberRoot, this.typeBody)
    return {
      kind: 'type',
      form,
      name: this.text(nameNode),
      bases,
      annotations: this.annotationsOf(n),
      modifiers: this.modifiersOf(n),
      members: membersWithVisibility(this.spec.visibility, members, bodyStmts),
      bodyStmts,
      nameSpan: nameNode.span,
      span: n.span,
    }
  }

  /** Members of a type body: declarations, looking through blocks and grouping wrappers; anything else is `Opaque`. */
  private memberDecls(n: Cst): Decl[] {
    if (this.typeBody.memberNode(n)) return this.decl(n)
    return this.typeBody.open(n) ? this.kids(n).flatMap(c => this.memberDecls(c)) : [this.opaque(n)]
  }

  private variableDecls(n: Cst): Decl[] {
    const declarator = (c: Cst): boolean => this.is(c, 'variable') || this.is(c, 'constant')
    const declarators = this.innerOf(n, c => declarator(c) && !this.is(c, 'identifier'))
    const outerType = this.field(n, 'type') ?? this.innerOf(n, c => c.field === 'type')[0] ?? null
    const anns = this.annotationsOf(n)
    const mods = this.modifiersOf(n)
    if (declarators.length > 0) {
      if (this.errorOutside(n, null)) return [this.opaque(n)]
      return declarators.flatMap(d => this.oneVariable(d, outerType, anns, mods))
    }
    return this.oneVariable(n, null, anns, mods)
  }

  private oneVariable(n: Cst, outerType: Cst | null, anns: Annotation[], mods: string[]): Decl[] {
    if (n.error) return [this.opaque(n)]
    const target = this.field(n, 'target')
    let nameNodes = this.fields(n, 'name').filter(c => this.is(c, 'identifier'))
    if (nameNodes.length === 0 && target !== null && this.is(target, 'identifier'))
      nameNodes = [target]
    const firstIdent = this.kids(n).find(c => this.is(c, 'identifier'))
    if (nameNodes.length === 0 && target === null && firstIdent) nameNodes = [firstIdent]
    if (nameNodes.length === 0) return [this.opaque(n)]
    const valueNode = this.field(n, 'value')
    const value = valueNode === null ? null : this.expr(valueNode)
    const typeNode = this.field(n, 'type') ?? outerType
    const tag = this.field(n, 'tag')
    return nameNodes.map((nameNode, i) => ({
      kind: 'variable',
      name: this.text(nameNode),
      typeText: typeNode === null ? null : normalize(this.text(typeNode)),
      value: nameNodes.length === 1 ? value : spreadValue(value, i, nameNodes.length, n.span),
      annotations: [...anns, ...this.annotationsOf(n)],
      modifiers: [...mods, ...this.modifiersOf(n)],
      tagText: this.textOrNull(tag),
      nameSpan: nameNode.span,
      span: n.span,
    }))
  }

  private params(n: Cst | null): Param[] {
    if (n === null) return []
    if (this.is(n, 'identifier')) return [this.param(n, n, null, [])]
    return this.kids(n).flatMap(c => {
      if (this.is(c, 'identifier')) return [this.param(c, c, null, [])]
      const names = this.fields(c, 'name')
      const nameNodes = names.length > 0 ? names : [c]
      return nameNodes.map(nameNode =>
        this.param(c, nameNode, this.field(c, 'type'), this.annotationsOf(c)),
      )
    })
  }

  private param(n: Cst, nameNode: Cst, typeNode: Cst | null, annotations: Annotation[]): Param {
    const ident = nameNode === n ? (this.identifierIn(n) ?? n) : nameNode
    const defaultNode = this.field(n, 'value')
    return {
      name: this.text(ident),
      typeText: typeNode === null ? null : normalize(this.text(typeNode)),
      defaultValue: defaultNode === null ? null : this.expr(defaultNode),
      annotations,
      span: n.span,
    }
  }

  private identifierIn(n: Cst): Cst | null {
    if (this.is(n, 'identifier')) return n
    return this.kids(n).reduce<Cst | null>((hit, c) => hit ?? this.identifierIn(c), null)
  }

  private annotationsOf(n: Cst): Annotation[] {
    const direct = n.children.filter(c => c.named && this.is(c, 'annotation'))
    const viaModifiers = n.children
      .filter(c => c.named && this.is(c, 'modifier'))
      .flatMap(m => m.children.filter(c => c.named && this.is(c, 'annotation')))
    return [...direct, ...viaModifiers].flatMap(a => this.annotation(a))
  }

  private annotation(n: Cst): Annotation[] {
    const nested = this.kids(n).filter(c => this.is(c, 'annotation'))
    if (nested.length > 0) return nested.flatMap(c => this.annotation(c))
    const listNode = this.kids(n).find(c => this.is(c, 'argumentList')) ?? null
    const argsNode = this.field(n, 'annotationArguments') ?? listNode
    const head = this.field(n, 'annotationName') ?? this.kids(n).find(c => c !== argsNode) ?? null
    if (head === null) return []
    const call = argsNode === null && this.is(head, 'call') ? this.expr(head) : null
    if (call?.kind === 'call') {
      const name = this.text(this.field(head, 'callee') ?? head).replace(/\s+/g, '')
      return [{ name, args: call.args, span: n.span }]
    }
    const args = argsNode === null ? [] : this.argList(argsNode)
    return [{ name: this.text(head).replace(/\s+/g, ''), args, span: n.span }]
  }

  private modifiersOf(n: Cst): string[] {
    return n.children
      .filter(c => c.named && this.is(c, 'modifier'))
      .flatMap(m => (m.children.length === 0 ? [this.text(m)] : this.tokens(m)))
  }

  // ---- statements -----------------------------------------------------------------------------------------------

  private stmts(n: Cst | null): Stmt[] {
    if (n === null) return []
    if (!this.is(n, 'block')) return this.stmt(n)
    const kids = this.kids(n)
    if (kids.some(c => this.is(c, 'handler') || this.is(c, 'finalizer')))
      return [this.tryStmt(n, kids)]
    return kids.flatMap(c => this.stmt(c))
  }

  private stmt(n: Cst): Stmt[] {
    if (n.broken) return [this.opaque(n)]
    if (this.is(n, 'comment') || (n.named && n.children.length === 0 && !this.categorized(n)))
      return []
    const local = this.declish(n) && !this.is(n, 'variable') && !this.is(n, 'constant')
    if (local || this.declWrapper(n, false)) {
      return this.decl(n).map(decl =>
        decl.kind === 'opaque' ? decl : { kind: 'decl', decl, span: n.span },
      )
    }
    if (this.is(n, 'block')) return this.stmts(n)
    if (n.error) return [this.opaque(n)]
    const dispatch = this.dispatchOf(n)
    if (dispatch !== null)
      return this.dispatchStmts(n, dispatch, (expr, span) => exprStmt(expr, span))
    if (this.is(n, 'branch') && this.field(n, 'consequence') !== null) return this.ifStmt(n)
    if (this.is(n, 'loop')) return [this.loopStmt(n)]
    if (this.is(n, 'return')) return this.returnStmts(n)
    if (this.is(n, 'throw')) return [this.throwStmt(n)]
    if (this.is(n, 'exit')) return [{ kind: 'throw', value: this.firstExpr(n), span: n.span }]
    if (this.is(n, 'try')) return [this.tryStmt(n, this.kids(n))]
    if (this.is(n, 'variable') || this.is(n, 'constant')) return this.assignStmts(n)
    if (!this.categorized(n)) {
      const kids = this.kids(n)
      const toks = this.tokens(n)
      if (kids.length === 1 && toks.every(t => PAREN_ONLY.has(t))) return this.stmt(kids[0] ?? n)
      const op = toks.join(' ')
      if (kids.length === 2 && ASSIGN_OP.test(op)) {
        const [left, right] = kids as [Cst, Cst]
        const [targets, value] = [[this.expr(left)], this.expr(right)]
        return [{ kind: 'assign', targets, value, declares: op === ':=', span: n.span }]
      }
    }
    const e = this.expr(n)
    return [e.kind === 'opaque' ? e : { kind: 'expr', expr: e, span: n.span }]
  }

  private returnStmts(n: Cst): Stmt[] {
    const valueNode = this.kids(n)[0]
    const dispatch = valueNode === undefined ? null : this.dispatchOf(valueNode)
    if (valueNode !== undefined && dispatch !== null)
      return this.dispatchStmts(valueNode, dispatch, (value, span) => ({
        kind: 'return',
        value,
        span,
      }))
    return [{ kind: 'return', value: this.firstExpr(n), span: n.span }]
  }

  private firstExpr(n: Cst): Expr | null {
    const first = this.kids(n)[0]
    return first === undefined ? null : this.expr(first)
  }

  private assignStmts(n: Cst): Stmt[] {
    const target = this.field(n, 'target')
    const valueNode = this.field(n, 'value')
    if (target !== null && valueNode !== null && !this.is(target, 'variable')) {
      const op = n.children.find(
        c => !c.named && c.rawStart >= target.rawEnd && c.rawEnd <= valueNode.rawStart,
      )
      const declares = op !== undefined && this.text(op) === ':='
      const targets = target.type === valueNode.type ? [this.expr(target)] : this.listItems(target)
      const dispatch = this.dispatchOf(valueNode)
      if (dispatch !== null) {
        const assign = (value: Expr, span: Span): Stmt => ({
          kind: 'assign',
          targets,
          value,
          declares,
          span,
        })
        return this.dispatchStmts(valueNode, dispatch, assign)
      }
      return [{ kind: 'assign', targets, value: this.expr(valueNode), declares, span: n.span }]
    }
    return this.variableDecls(n).map((d): Stmt => {
      if (d.kind !== 'variable' || d.value === null)
        return d.kind === 'opaque' ? d : { kind: 'decl', decl: d, span: d.span }
      const ident: Expr = { kind: 'ident', name: d.name, span: d.nameSpan }
      return { kind: 'assign', targets: [ident], value: d.value, declares: true, span: d.span }
    })
  }

  private listItems(n: Cst): Expr[] {
    const e = this.expr(n)
    return e.kind === 'list' ? [...e.items] : [e]
  }

  private ifStmt(n: Cst): Stmt[] {
    const cond = this.field(n, 'condition')
    const mapped = [cond, ...this.fields(n, 'consequence'), ...this.fields(n, 'alternative')]
    const preface = this.kids(n).filter(c => c.field !== null && !mapped.includes(c))
    if (cond === null) return [this.opaque(n)]
    const raw = this.expr(cond)
    const negated = this.tokens(n).includes('unless')
    const test: Expr = negated ? { kind: 'unary', op: '!', operand: raw, span: cond.span } : raw
    const then = this.stmts(this.field(n, 'consequence'))
    const otherwise = this.alternatives(this.fields(n, 'alternative'))
    return [
      ...preface.flatMap(c => this.stmt(c)),
      { kind: 'if', test, then, otherwise, span: n.span },
    ]
  }

  private alternatives(list: readonly Cst[]): Stmt[] {
    const [first, ...rest] = list
    if (first === undefined) return []
    if (!this.is(first, 'alternative')) return [...this.stmts(first), ...this.alternatives(rest)]
    if (first.error) return [this.opaque(first)]
    const cond = this.field(first, 'condition')
    const body = this.field(first, 'consequence') ?? this.field(first, 'body')
    if (cond === null)
      return body === null ? this.kids(first).flatMap(c => this.stmt(c)) : this.stmts(body)
    const otherwise = this.alternatives([...this.fields(first, 'alternative'), ...rest])
    return [
      { kind: 'if', test: this.expr(cond), then: this.stmts(body), otherwise, span: first.span },
    ]
  }

  /** The dispatch form of a healthy `switch`-category node the language lowers to an if-chain, else `null`. */
  private dispatchOf(n: Cst): SwitchDispatchForm | null {
    const dispatch = this.lang.switchDispatch
    if (dispatch === null || n.error || !this.is(n, 'switch')) return null
    return dispatch.forms.find(f => f.grammarKind === n.type) ?? null
  }

  /**
   * Lowers a switch / match to an if-chain: each arm tests `subject <compare> label` (the labels of one arm and of
   * the empty arms falling into it joined by `||`), the default arm becomes the final `else` (a throw when unmatched
   * arms throw). `place` puts an expression arm's result in statement position (`$r = match`, `return match`). An
   * arm shape the chain cannot express without duplicating statements (code falling into the next arm, a default
   * reached by fallthrough, a label-less non-default arm) keeps the whole construct `Opaque`.
   */
  private dispatchStmts(
    n: Cst,
    form: SwitchDispatchForm,
    place: (result: Expr, span: Span) => Stmt,
  ): Stmt[] {
    const dispatch = this.lang.switchDispatch
    const subjectNode = this.field(n, 'subject')
    const body = this.field(n, 'body')
    if (dispatch === null || subjectNode === null || body === null) return [this.opaque(n)]
    const arms = this.kids(body)
    if (arms.some(a => !this.is(a, 'switchCase'))) return [this.opaque(n)]
    const subject = this.expr(subjectNode)
    const labeled: { readonly test: Expr; readonly then: Stmt[]; readonly span: Span }[] = []
    const defaults: Stmt[][] = []
    let pending: Expr[] = []
    for (const [i, arm] of arms.entries()) {
      const labelNodes = arm.children.filter(
        c => c.field !== null && dispatch.labelFields.includes(c.field),
      )
      const resultNode = arm.children.find(
        c => c.field !== null && dispatch.resultFields.includes(c.field),
      )
      const isDefault = dispatch.defaultArms.includes(arm.type)
      const labels = [
        ...pending,
        ...labelNodes.flatMap(c => (this.container(c) ? this.kids(c) : [c])).map(c => this.expr(c)),
      ]
      const stmtNodes = this.kids(arm).filter(c => c.field === null)
      const last = stmtNodes.at(-1)
      const broke = last !== undefined && dispatch.breakKinds.includes(last.type)
      const exits =
        last !== undefined && (['return', 'throw', 'exit'] as const).some(k => this.is(last, k))
      const empty = resultNode === undefined && stmtNodes.length === 0
      const lastArm = i === arms.length - 1
      if (isDefault ? labels.length > 0 : labels.length === 0) return [this.opaque(n)]
      if (form.fallthrough && empty && !lastArm) {
        if (isDefault) return [this.opaque(n)]
        pending = labels
        continue
      }
      if (form.fallthrough && !broke && !exits && !lastArm) return [this.opaque(n)]
      pending = []
      const then =
        resultNode !== undefined
          ? this.armResult(resultNode, place)
          : (broke ? stmtNodes.slice(0, -1) : stmtNodes).flatMap(c => this.stmt(c))
      if (isDefault) defaults.push(then)
      else
        labeled.push({ test: this.armTest(form, subject, labels, arm.span), then, span: arm.span })
    }
    const [fallback, ...extra] = defaults
    if (extra.length > 0) return [this.opaque(n)]
    const unmatched: Stmt[] = form.unmatchedThrows
      ? [{ kind: 'throw', value: null, span: n.span }]
      : []
    return labeled.reduceRight<Stmt[]>(
      (otherwise, arm, i) => [
        {
          kind: 'if',
          test: arm.test,
          then: arm.then,
          otherwise,
          span: i === 0 ? n.span : arm.span,
        },
      ],
      fallback ?? unmatched,
    )
  }

  private armResult(n: Cst, place: (result: Expr, span: Span) => Stmt): Stmt[] {
    if (this.is(n, 'throw') || this.is(n, 'exit') || this.is(n, 'return')) return this.stmt(n)
    if (this.is(n, 'block')) return this.stmts(n) // a block arm (Rust `P => { .. }`) runs its statements
    return [place(this.expr(n), n.span)]
  }

  private armTest(
    form: SwitchDispatchForm,
    subject: Expr,
    labels: readonly Expr[],
    span: Span,
  ): Expr {
    const compare = labels.map((label): Expr => ({
      kind: 'binary',
      op: form.compare,
      left: subject,
      right: label,
      span: label.span,
    }))
    const [first, ...rest] = compare
    if (first === undefined) return { kind: 'opaque', grammarType: 'unlabeled_arm', span }
    return rest.reduce((left, right) => ({ kind: 'binary', op: '||', left, right, span }), first)
  }

  private loopStmt(n: Cst): Stmt {
    const body = this.field(n, 'body') ?? this.kids(n).find(c => this.is(c, 'block')) ?? null
    const headNode = this.field(n, 'condition') ?? this.field(n, 'value')
    const head = headNode === null ? null : this.expr(headNode)
    return { kind: 'loop', head, body: this.stmts(body), span: n.span }
  }

  private throwStmt(n: Cst): Stmt {
    const value = this.firstExpr(n)
    if (!this.tokens(n).includes('assert') || value === null)
      return { kind: 'throw', value, span: n.span }
    const failed: Expr = { kind: 'unary', op: 'not', operand: value, span: value.span }
    const raise: Stmt = { kind: 'throw', value: null, span: n.span }
    return { kind: 'if', test: failed, then: [raise], otherwise: [], span: n.span }
  }

  private tryStmt(n: Cst, kids: readonly Cst[]): Stmt {
    const clauseBody = (c: Cst): Stmt[] => {
      if (c.error) return [this.opaque(c)]
      const body = this.field(c, 'body') ?? this.field(c, 'consequence')
      const block = body ?? c.children.find(k => this.is(k, 'block')) ?? null
      if (block !== null) return this.stmts(block)
      return this.kids(c).flatMap(k => (this.is(k, 'parameter') || k.field ? [] : this.stmt(k)))
    }
    const handlers = kids.filter(c => this.is(c, 'handler'))
    const finalizers = kids.filter(c => this.is(c, 'finalizer'))
    const bodyNode = this.field(n, 'body')
    const rest = kids.filter(c => !handlers.includes(c) && !finalizers.includes(c))
    // No clause beside a `body` field is dropped: leading items (`with` items, resources) lower before it, a trailing
    // clause (Python `try .. else:`, run on the body's normal completion) after it, so an exit there stays visible.
    const body =
      bodyNode === null
        ? rest.flatMap(c => this.stmt(c))
        : [
            ...rest
              .filter(c => c.rawEnd <= bodyNode.rawStart)
              .flatMap(c => (this.categorized(c) ? [c] : this.kids(c)).flatMap(k => this.stmt(k))),
            ...this.stmts(bodyNode),
            ...rest.filter(c => c.rawStart >= bodyNode.rawEnd).flatMap(clauseBody),
          ]
    return {
      kind: 'try',
      body,
      handlers: handlers.map(clauseBody),
      finalizer: finalizers.flatMap(clauseBody),
      span: n.span,
    }
  }

  // ---- expressions ----------------------------------------------------------------------------------------------

  private expr(n: Cst): Expr {
    if (n.error) return this.opaque(n)
    if (this.is(n, 'import')) {
      // An import in expression position (PHP `require`) still binds the file: record it, keep its place opaque.
      if (!this.nestedImports.has(n.rawStart))
        this.nestedImports.set(n.rawStart, this.importFacts(n))
      return this.opaque(n)
    }
    if (this.is(n, 'call')) {
      const hasArgs =
        this.fields(n, 'arguments').length > 0 || this.kids(n).some(c => this.is(c, 'argumentList'))
      if (hasArgs || !this.is(n, 'member')) return this.call(n)
    }
    if (this.is(n, 'construct')) return this.construct(n)
    if (this.is(n, 'closure')) return this.closure(n)
    if (this.is(n, 'member')) {
      const property = this.field(n, 'memberProperty')
      const object = this.field(n, 'memberObject')
      if (object !== null && property !== null) return this.member(object, property, n.span)
    }
    if (this.is(n, 'string')) return this.stringExpr(n)
    if (this.is(n, 'number')) return { kind: 'number', raw: this.text(n), span: n.span }
    if (this.is(n, 'bool'))
      return { kind: 'bool', value: this.text(n).toLowerCase() === 'true', span: n.span }
    if (this.is(n, 'null')) return { kind: 'null', span: n.span }
    if (this.is(n, 'identifier')) return { kind: 'ident', name: this.text(n), span: n.span }
    if (this.is(n, 'argumentList')) {
      const items = this.kids(n).map(c => this.expr(c))
      return items.length === 1 && items[0] !== undefined
        ? items[0]
        : { kind: 'list', items, span: n.span }
    }
    return this.categorized(n) ? this.opaque(n) : this.structural(n)
  }

  /** Uncategorized nodes lower by shape alone: grouping, unary / binary operators, indexing, or list literals. */
  private structural(n: Cst): Expr {
    const kids = this.kids(n)
    const toks = this.tokens(n)
    const ops = toks.filter(t => !PAREN_ONLY.has(t))
    const [a, b] = kids
    if (kids.length === 1 && a !== undefined) {
      if (ops.length === 0) return this.expr(a)
      if (!ops.some(t => GROUPING.has(t)))
        return { kind: 'unary', op: ops.join(' '), operand: this.expr(a), span: n.span }
    }
    if (kids.length === 2 && a !== undefined && b !== undefined) {
      if (toks.length === 2 && toks[0] === '[' && toks[1] === ']') {
        return { kind: 'index', object: this.expr(a), index: this.expr(b), span: n.span }
      }
      const between = n.children.filter(
        c => !c.named && c.rawStart >= a.rawEnd && c.rawEnd <= b.rawStart,
      )
      if (between.length > 0 && between.length === ops.length && !ops.some(t => GROUPING.has(t))) {
        const [left, right] = [this.expr(a), this.expr(b)]
        return { kind: 'binary', op: ops.join(' '), left, right, span: n.span }
      }
    }
    const listy = toks.length > 0 && toks.every(t => LIST_TOKENS.has(t))
    const bracketed = toks.join('') === '[]' && !n.children[0]?.named && !n.children.at(-1)?.named // `[x]`, never `(x)`
    if (listy && (kids.length !== 1 || toks.includes(',') || bracketed)) {
      return { kind: 'list', items: kids.map(c => this.expr(c)), span: n.span }
    }
    return this.opaque(n)
  }

  private call(n: Cst): Expr {
    const calleeNode = this.field(n, 'callee')
    const receiverNode = this.field(n, 'callReceiver')
    const keyword = calleeNode === null ? this.keywordCallee(n) : null
    if (calleeNode === null && keyword === null) return this.opaque(n)
    const callee =
      calleeNode === null
        ? (keyword ?? this.opaque(n))
        : receiverNode === null
          ? this.expr(calleeNode)
          : this.member(receiverNode, calleeNode, n.span)
    const argNodes = this.fields(n, 'arguments')
    const lists =
      argNodes.length > 0 ? argNodes : this.kids(n).filter(c => this.is(c, 'argumentList'))
    const args = lists.flatMap(l => (this.is(l, 'argumentList') ? this.argList(l) : [this.arg(l)]))
    return { kind: 'call', callee, args, span: n.span }
  }

  /** A call with no callee field names its callee by the keyword token right before its arguments (`base(...)`). */
  private keywordCallee(n: Cst): Expr | null {
    const at = n.children.findIndex(c => this.is(c, 'argumentList'))
    const token = at > 0 ? n.children[at - 1] : undefined
    if (token === undefined || token.named || !KEYWORD_TOKEN.test(this.text(token))) return null
    return { kind: 'ident', name: this.text(token), span: token.span }
  }

  private member(object: Cst, property: Cst, span: Span): Expr {
    return { kind: 'member', object: this.expr(object), property: this.text(property), span }
  }

  private argList(n: Cst): Arg[] {
    return this.kids(n).map(c => this.arg(c))
  }

  private arg(n: Cst): Arg {
    if (!this.categorized(n)) {
      const nameNode = this.field(n, 'name')
      const valueNode = this.field(n, 'value') ?? this.kids(n).find(c => c !== nameNode) ?? null
      if (nameNode !== null && valueNode !== null && nameNode !== valueNode) {
        const value = this.expr(valueNode)
        return { name: this.text(nameNode), spread: false, value, span: n.span }
      }
      const [only, ...more] = this.kids(n)
      if (only && more.length === 0 && this.tokens(n).some(t => SPREAD_TOKENS.has(t))) {
        return { name: null, spread: true, value: this.expr(only), span: n.span }
      }
    }
    return { name: null, spread: false, value: this.expr(n), span: n.span }
  }

  private construct(n: Cst): Expr {
    const typeNode =
      this.field(n, 'type') ?? this.kids(n).find(c => !this.is(c, 'argumentList')) ?? null
    if (typeNode === null) return this.opaque(n)
    const argNode =
      this.field(n, 'arguments') ?? this.kids(n).find(c => this.is(c, 'argumentList')) ?? null
    const args = argNode === null ? [] : this.argList(argNode)
    return { kind: 'new', typeText: normalize(this.text(typeNode)), args, span: n.span }
  }

  private closure(n: Cst): Expr {
    const bodyNode = this.field(n, 'body')
    if (bodyNode === null) return this.opaque(n)
    const body: Stmt[] = this.is(bodyNode, 'block')
      ? this.stmts(bodyNode)
      : [{ kind: 'return', value: this.expr(bodyNode), span: bodyNode.span }]
    return { kind: 'func', params: this.params(this.field(n, 'parameters')), body, span: n.span }
  }

  private stringExpr(n: Cst): Expr {
    const raw = this.text(n)
    if (raw.startsWith(':'))
      return { kind: 'symbol', name: stripQuotes(raw.slice(1)), span: n.span }
    const content = this.kids(n).filter(c => !/_(?:start|end|begin)$/.test(c.type))
    if (content.length === 0) return { kind: 'string', value: stripQuotes(raw), span: n.span }
    const parts: TemplatePart[] = content.map(c => {
      const inner = this.kids(c)[0]
      if (inner !== undefined) return { kind: 'expr', expr: this.expr(inner) }
      const text = this.text(c)
      return { kind: 'text', value: c.type === 'escape_sequence' ? cookEscape(text) : text }
    })
    if (parts.some(p => p.kind === 'expr')) return { kind: 'template', parts, span: n.span }
    const value = parts.map(p => (p.kind === 'text' ? p.value : '')).join('')
    return { kind: 'string', value, span: n.span }
  }
}

const exprStmt = (expr: Expr, span: Span): Stmt =>
  expr.kind === 'opaque' ? expr : { kind: 'expr', expr, span }

const formOf = (spec: PolyglotSyntaxSpec, kind: string): TypeForm | null =>
  (Object.keys(spec.typeForm) as TypeForm[]).find(form => spec.typeForm[form].includes(kind)) ??
  null
const normalize = (text: string): string => text.replace(/\s+/g, ' ').trim()
const stripQuotes = (text: string): string =>
  /^[A-Za-z@$]*("""|'''|["'`])([\s\S]*)\1$/.exec(text)?.[2] ?? text

/** Decodes one escape sequence as written; an escape the table does not know keeps its source text. */
function cookEscape(text: string): string {
  const body = text.slice(1)
  const simple = body.length === 1 ? 'ntr0\\"\''.indexOf(body) : -1
  if (simple >= 0) return '\n\t\r\0\\"\''.charAt(simple)
  const hex = /^(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|u\{([0-9a-fA-F]+)\})$/.exec(body)
  const code = hex === null ? NaN : Number.parseInt(hex[1] ?? hex[2] ?? hex[3] ?? '', 16)
  return Number.isNaN(code) || code > 0x10ffff ? text : String.fromCodePoint(code)
}

/** One name of a multi-name declaration takes the matching item of a same-length list value, else `Opaque`. */
function spreadValue(value: Expr | null, i: number, count: number, span: Span): Expr | null {
  if (value === null) return null
  if (value.kind === 'list' && value.items.length === count) return value.items[i] ?? null
  return { kind: 'opaque', grammarType: 'multi_value', span }
}
