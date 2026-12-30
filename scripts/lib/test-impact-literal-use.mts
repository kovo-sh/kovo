/**
 * Literal-use proof for the test-impact graph's `path` edges (consumer: `buildImportGraph`).
 *
 * A repo-path string literal makes its file a `path` referrer of the named file. Reach follows that edge from a
 * changed file (hop 0: the referrer may observe the named file's bytes or name) AND transitively (hop > 0: the
 * referrer may run the named file, or read it and walk its imports). `nameOnlyLiterals` proves, per literal, that its
 * VALUE is only ever compared: no value derived from it reaches a call argument, a spread, a template, a return, an
 * export, a property value, or any other expression the proof does not model. What the proof is worth per literal:
 *   - a file name that is compared keeps hop 0 and drops hop > 0 (`ImportGraph.nameOnly`);
 *   - a file or folder name that is only ever the KEY of a lookup table names an entry: no edge while the file exists
 *     (`ImportGraph.named` / `namedDirRefs`). A deleted one keeps hop 0: its entry is now stale;
 *   - a bare relative prefix (`'../'`, `'./'`) that is compared asks where a path points: it reads no folder
 *     (`namedDirRefs`). A compared folder that has a name (`f.startsWith('src/x/')`) keeps its folder edge.
 *
 * The graph proves a `tests/**` referrer's bare relative prefixes only (its other path literals are spawn / read
 * arguments: kept unparsed).
 *
 * Positive polarity: a literal is name-only iff EVERY use is one of these shapes, all else is unknown (keep the edge):
 *   - a type position (`type T = 'scripts/x.ts'`);
 *   - an operand of `===` / `!==` / `==` / `!=`, a `case` label, or the receiver of a pure String predicate
 *     (`startsWith` / `endsWith` / `includes` / `indexOf` / `lastIndexOf` / `localeCompare`, `.length`), or the text
 *     one searches for (`rel.startsWith('../')`, its first argument): proof for a bare prefix only, never for a file;
 *   - an element of an array literal, `new Set([...])`, or a `new Map([[key, value]])` KEY, whose collection is only
 *     queried (`includes` / `indexOf` / `lastIndexOf` / `has` / `get` / `size` / `length`), or iterated by `for-of` /
 *     `some` / `every` / `findIndex` / `forEach` with a plain identifier binding whose own uses are name-only;
 *   - a property-name KEY of an object literal only probed by `k in O`, `Object.hasOwn(O, k)`, or `O[k]`;
 *   - bound to a non-exported module `const` whose every reference (by name, shadowing over-approximated) is one of
 *     the above. An exported binding (or any `export { X }` / `export default X` reference) escapes: unknown.
 * Any `eval` identifier in the file makes every literal unknown.
 *
 * Boundary: a comparand merely EQUAL to the literal at runtime (`x === 'scripts/a.ts'`, `ROOTS.has(x)`) carries its
 * own flow; the files a computed path can read or run are the repo-guard scan's obligation
 * (`test-impact-repo-guards.mts`), for every file it can name, never an edge the literal carries.
 */
import ts from 'typescript-v6'

import { isTransparentExpressionWrapper } from './ts-unwrap-expression.mts'

type Coll = 'array' | 'set' | 'map-keys' | 'object-keys'

const EQUALITY = new Set([
  ts.SyntaxKind.EqualsEqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsEqualsToken,
  ts.SyntaxKind.EqualsEqualsToken,
  ts.SyntaxKind.ExclamationEqualsToken,
])
/** String.prototype methods returning a boolean / number: the receiver's value goes nowhere. */
const STRING_PREDICATES = new Set([
  'startsWith',
  'endsWith',
  'includes',
  'indexOf',
  'lastIndexOf',
  'localeCompare',
])
/** Collection queries whose result is a boolean / number / a Map VALUE (never an element or key). */
const QUERIES: Readonly<Record<Coll, ReadonlySet<string>>> = {
  array: new Set(['includes', 'indexOf', 'lastIndexOf']),
  set: new Set(['has']),
  'map-keys': new Set(['has', 'get']),
  'object-keys': new Set(),
}
/** Iterations binding each element to the callback's first parameter; the result is never an element. */
const ITERATIONS = new Set(['some', 'every', 'findIndex', 'forEach'])

const scriptKind = (file: string): ts.ScriptKind =>
  /\.tsx$/.test(file)
    ? ts.ScriptKind.TSX
    : /\.jsx$/.test(file)
      ? ts.ScriptKind.JSX
      : /\.[cm]?js$/.test(file)
        ? ts.ScriptKind.JS
        : ts.ScriptKind.TS

/** The outermost node `n` is the value of through parentheses and type-only wrappers. */
function valueOf(n: ts.Node): ts.Node {
  let x = n
  while (isTransparentExpressionWrapper(x.parent)) x = x.parent
  return x
}

/** Why a literal is name-only: it is compared, some use searches for it, or it is the key of a lookup table. */
type NameUse = 'compared' | 'searched' | 'key'

/**
 * The opening-quote offsets among `offsets` whose literal is name-only in `src`, and why (see the module doc). `src` is
 * the exact text the offsets index (the graph reads files as latin1; the parser only needs consistent offsets).
 */
function nameOnlyLiterals(
  file: string,
  src: string,
  offsets: ReadonlySet<number>,
): Map<number, NameUse> {
  const out = new Map<number, NameUse>()
  if (offsets.size === 0) return out
  const sf = ts.createSourceFile(file, src, ts.ScriptTarget.Latest, true, scriptKind(file))
  const literals = new Map<number, ts.Node>()
  const ids = new Map<string, ts.Identifier[]>()
  const walk = (n: ts.Node): void => {
    if (ts.isIdentifier(n)) {
      const list = ids.get(n.text)
      if (list) list.push(n)
      else ids.set(n.text, [n])
    } else if (ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n)) {
      const at = n.getStart(sf)
      if (offsets.has(at)) literals.set(at, n)
    }
    ts.forEachChild(n, walk)
  }
  walk(sf)
  if (ids.has('eval')) return out
  // A file declaring its own `Set` / `Map` / `Object` (import, class, binding) loses the built-in semantics below.
  const shadowed = new Set(
    ['Set', 'Map', 'Object'].filter(g => (ids.get(g) ?? []).some(id => isDeclarationName(id))),
  )
  const isCtor = (n: ts.Node, name: 'Set' | 'Map', arg: ts.Node): n is ts.NewExpression =>
    !shadowed.has(name) &&
    ts.isNewExpression(n) &&
    ts.isIdentifier(n.expression) &&
    n.expression.text === name &&
    n.arguments?.length === 1 &&
    n.arguments[0] === arg

  /** Identifiers naming `name` inside `scope` other than `decl` (property names excluded; shadowing included). */
  const refs = (name: string, decl: ts.Node, scope: ts.Node): ts.Identifier[] =>
    (ids.get(name) ?? []).filter(
      id =>
        id !== decl &&
        id.pos >= scope.pos &&
        id.end <= scope.end &&
        !(ts.isPropertyAccessExpression(id.parent) && id.parent.name === id) &&
        !(ts.isPropertyAssignment(id.parent) && id.parent.name === id),
    )

  /** A non-exported module `const` binding of `x` whose every reference satisfies `use`. */
  const binding = (x: ts.Node, use: (ref: ts.Node) => boolean): boolean => {
    const decl = x.parent
    if (!ts.isVariableDeclaration(decl) || decl.initializer !== x || !ts.isIdentifier(decl.name))
      return false
    const list = decl.parent
    const stmt = list.parent
    if (!(list.flags & ts.NodeFlags.Const) || !ts.isVariableStatement(stmt)) return false
    if (stmt.modifiers?.some(m => m.kind === ts.SyntaxKind.ExportKeyword)) return false
    return refs(decl.name.text, decl.name, sf).every(use)
  }

  /** A plain identifier bound to each element (callback parameter / `for-of` binding) used name-only. */
  const element = (name: ts.BindingName, scope: ts.Node): boolean =>
    ts.isIdentifier(name) && refs(name.text, name, scope).every(str)

  let searched = false
  /** A string value `n`: see the module doc's String rules. */
  function str(n: ts.Node): boolean {
    const x = valueOf(n)
    const p = x.parent
    if (ts.isBinaryExpression(p)) return EQUALITY.has(p.operatorToken.kind)
    if (ts.isCaseClause(p)) return p.expression === x
    if (ts.isPropertyAccessExpression(p) && p.expression === x) {
      const called = ts.isCallExpression(p.parent) && p.parent.expression === p
      return called ? STRING_PREDICATES.has(p.name.text) : p.name.text === 'length'
    }
    if (ts.isCallExpression(p) && p.arguments[0] === x) {
      searched = true
      return (
        ts.isPropertyAccessExpression(p.expression) && STRING_PREDICATES.has(p.expression.name.text)
      )
    }
    if (ts.isArrayLiteralExpression(p)) return member(p, x)
    return binding(x, str)
  }

  /** `x` is an element of the array literal `arr`: a Set member, a Map key, or an array element. */
  function member(arr: ts.ArrayLiteralExpression, x: ts.Node): boolean {
    const a = valueOf(arr)
    const p = a.parent
    if (ts.isArrayLiteralExpression(p)) {
      const ctor = valueOf(p).parent
      return (
        arr.elements.length === 2 &&
        arr.elements[0] === x &&
        isCtor(ctor, 'Map', valueOf(p)) &&
        coll(ctor, 'map-keys')
      )
    }
    if (isCtor(p, 'Set', a)) return coll(p, 'set')
    return coll(a, 'array')
  }

  /** A collection value `n` holding the literal as an element (`array` / `set`) or key (`map-keys` / `object-keys`). */
  function coll(n: ts.Node, kind: Coll): boolean {
    const x = valueOf(n)
    const p = x.parent
    if (ts.isPropertyAccessExpression(p) && p.expression === x) {
      const call = p.parent
      if (!(ts.isCallExpression(call) && call.expression === p))
        return p.name.text === (kind === 'array' ? 'length' : 'size') && kind !== 'object-keys'
      if (QUERIES[kind].has(p.name.text)) return true
      if (!ITERATIONS.has(p.name.text) || (kind !== 'array' && kind !== 'set')) return false
      // Arrow callbacks only (no own `arguments`); an array's 3rd / a Set's 3rd parameter is the collection itself,
      // a Set's 2nd repeats the element, an array's 2nd is the index.
      const cb = call.arguments[0]
      if (!cb || !ts.isArrowFunction(cb)) return false
      const ps = cb.parameters
      if (ps.length > 2 || ps.some(q => q.dotDotDotToken || q.initializer)) return false
      return (
        (ps[0] === undefined || element(ps[0].name, cb)) &&
        (ps[1] === undefined || kind === 'array' || element(ps[1].name, cb))
      )
    }
    if (ts.isForOfStatement(p) && p.expression === x && (kind === 'array' || kind === 'set')) {
      const init = p.initializer
      return (
        ts.isVariableDeclarationList(init) &&
        (init.flags & (ts.NodeFlags.Const | ts.NodeFlags.Let)) !== 0 &&
        init.declarations.length === 1 &&
        element(init.declarations[0]!.name, p)
      )
    }
    if (kind === 'object-keys') {
      if (ts.isElementAccessExpression(p) && p.expression === x) return true
      if (ts.isBinaryExpression(p) && p.operatorToken.kind === ts.SyntaxKind.InKeyword)
        return p.right === x
      if (ts.isCallExpression(p) && p.arguments[0] === x && isObjectHasOwn(p.expression))
        return !shadowed.has('Object')
    }
    return binding(x, ref => coll(ref, kind))
  }

  for (const [at, lit] of literals) {
    const p = lit.parent
    searched = false
    if (ts.isPropertyAssignment(p) && p.name === lit) {
      if (ts.isObjectLiteralExpression(p.parent) && coll(p.parent, 'object-keys'))
        out.set(at, 'key')
    } else if (ts.isLiteralTypeNode(p) || str(lit)) out.set(at, searched ? 'searched' : 'compared')
  }
  return out
}

/** `id` names a declaration (a binding, class, function, parameter, or import) rather than referencing one. */
function isDeclarationName(id: ts.Identifier): boolean {
  const p = id.parent
  return (
    (ts.isVariableDeclaration(p) ||
      ts.isClassDeclaration(p) ||
      ts.isFunctionDeclaration(p) ||
      ts.isParameter(p) ||
      ts.isBindingElement(p) ||
      ts.isImportSpecifier(p) ||
      ts.isImportClause(p) ||
      ts.isNamespaceImport(p) ||
      ts.isImportEqualsDeclaration(p) ||
      ts.isEnumDeclaration(p) ||
      ts.isModuleDeclaration(p)) &&
    p.name === id
  )
}

const isObjectHasOwn = (e: ts.Expression): boolean =>
  ts.isPropertyAccessExpression(e) &&
  ts.isIdentifier(e.expression) &&
  e.expression.text === 'Object' &&
  e.name.text === 'hasOwn'

/** `'./'`, `'../'`, `'../../'`: a direction, never the name of a folder. */
const BARE_RELATIVE_RE = /^(?:\.\.?\/)+$/

type PathKind = 'file' | 'dir'

/**
 * One file's `path` sites: target (a repo file or folder) → the literal offsets naming it, null once any site has none
 * (a repo-guard read or spawn, a `new URL(…, import.meta.url)`, a non-literal spec): such a target is never name-only.
 */
export class PathLiteralSites {
  readonly #sites = new Map<string, { readonly kind: PathKind; at: number[] | null }>()

  add(target: string, kind: PathKind, at: readonly number[]): void {
    const site = this.#sites.get(target)
    if (!site) this.#sites.set(target, { kind, at: at.length === 0 ? null : [...at] })
    else site.at = site.at === null || at.length === 0 ? null : [...site.at, ...at]
  }

  /** Every folder with a site. */
  dirs(): string[] {
    return [...this.#sites].filter(([, s]) => s.kind === 'dir').map(([t]) => t)
  }

  /**
   * The targets whose every literal is name-only (parses `src` only if one may be): `keys` are named as table keys or,
   * for a folder, by bare relative prefixes; `compared` are the other files. `fileMayBe` picks the files to prove.
   */
  nameOnly(
    file: string,
    src: string,
    fileMayBe: (target: string) => boolean,
  ): { readonly compared: Set<string>; readonly keys: Set<string> } {
    const out = { compared: new Set<string>(), keys: new Set<string>() }
    const end = (at: number): number => src.indexOf(src[at]!, at + 1)
    const bare = (at: number): boolean => BARE_RELATIVE_RE.test(src.slice(at + 1, end(at)))
    const keyShaped = (at: number): boolean => /^\s*:/.test(src.slice(end(at) + 1, end(at) + 9))
    const candidates = [...this.#sites].flatMap(([target, { kind, at }]) =>
      at !== null && (kind === 'file' ? fileMayBe(target) : at.every(o => bare(o) || keyShaped(o)))
        ? [{ target, kind, at }]
        : [],
    )
    if (candidates.length === 0) return out
    const proven = nameOnlyLiterals(file, src, new Set(candidates.flatMap(c => c.at)))
    for (const { target, kind, at } of candidates) {
      if (at.every(o => proven.get(o) === 'key' || (kind === 'dir' && proven.has(o) && bare(o))))
        out.keys.add(target)
      else if (kind === 'file' && at.every(o => proven.has(o) && proven.get(o) !== 'searched'))
        out.compared.add(target)
    }
    return out
  }
}
