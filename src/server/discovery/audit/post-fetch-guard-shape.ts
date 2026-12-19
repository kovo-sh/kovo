/**
 * Post-fetch / pre-bind authorization shape of the ORM obligation adapters (lexical, framework-neutral): a live tenant
 * comparison against a non-literal value, or a guard-position call binding an identity to the looked-up resource. Shape
 * only, never callee / permission vocabulary, so any framework's guard helper counts and no app's naming is privileged.
 */
import ts from 'typescript-v6'
import type { CallExpr } from '../syntax/flow.ts'
import type { Expr, ParsedSyntaxFile } from '../syntax/polyglot-ir.ts'
import { type DeadCodeSyntax, maskDeadCodeLines } from './dead-code-mask.ts'
import {
  ormIrExprs,
  ormIrFunctions,
  ormIrIsTypeName,
  ormIrStatements,
} from './orm-adapters/php-eloquent-syntax.ts'
import {
  balancedSlice,
  cachedJsDeclarations,
  fieldStem,
  identifierAt,
  identifiersIn,
  tenantStemsIn,
} from './data-access-obligations.ts'

const TRIVIAL_COMPARISON_LITERALS: ReadonlySet<string> = new Set([
  'null',
  'undefined',
  'none',
  'nil',
  'true',
  'false',
  'void 0',
  '[]',
  '{}',
])
const COMPARISON_OP_RE = /===|!==|==|!=/g
/** Statement-leading control keywords (language grammar of JS / Python / Ruby / PHP, not semantic vocabulary). */
const CONTROL_KEYWORDS: ReadonlySet<string> = new Set(
  'else if elif elsif unless while return throw raise assert and or'.split(' '),
)
/** Guard-position prefixes: control keywords minus `return` / `throw` / `raise` (a returned call is a response). */
const GUARD_KEYWORDS: ReadonlySet<string> = new Set(
  'else if elif elsif unless while assert and or not await'.split(' '),
)
/** Drop leading `keywords` (whole words) and, when `punct` is set, leading `!` / `(`; the rest is trimmed. */
function stripLeadingKeywords(text: string, keywords: ReadonlySet<string>, punct = false): string {
  let s = text.trim()
  for (;;) {
    const word = identifierAt(s, 0)
    if (word && keywords.has(word)) s = s.slice(word.length).trimStart()
    else if (punct && (s.startsWith('!') || s.startsWith('('))) s = s.slice(1).trimStart()
    else return s
  }
}
const TRAILING_CONTROL_KW_RE = /\b(?:and|or|then|return|throw|raise)\b/

function stripOuterParens(raw: string): string {
  let s = raw.trim()
  while (s.startsWith('(') && s.endsWith(')') && balancedSlice(s, 0).length === s.length - 2)
    s = s.slice(1, -1).trim()
  return s
}

function isTrivialComparisonOperand(raw: string): boolean {
  const s = stripOuterParens(raw)
    .replace(/^(?:!+\s*|not\s+)/i, '')
    .trim()
  if (!s) return true
  const lower = s.toLowerCase().replace(/\s+/g, ' ')
  if (TRIVIAL_COMPARISON_LITERALS.has(lower)) return true
  if (/^-?\d+(?:\.\d+)?$/.test(s)) return true
  const q = s[0]
  if ((q === '"' || q === "'" || q === '`') && s.length >= 2 && s[s.length - 1] === q) {
    let escaped = false
    for (let k = 1; k < s.length - 1; k += 1) {
      if (escaped) {
        escaped = false
        continue
      }
      if (s[k] === '\\') {
        escaped = true
        continue
      }
      if (s[k] === q) return false
    }
    return true
  }
  return false
}

function extractComparisonLeft(line: string, opIdx: number): string {
  let depth = 0,
    start = 0
  for (let k = opIdx - 1; k >= 0; k -= 1) {
    const ch = line[k]!
    if (ch === '"' || ch === "'" || ch === '`') {
      k -= 1
      while (k >= 0 && (line[k] !== ch || line[k - 1] === '\\')) k -= 1
      continue
    }
    if (ch === ')' || ch === ']') {
      depth += 1
      continue
    }
    if (ch === '(' || ch === '[') {
      if (depth === 0) {
        start = k + 1
        break
      }
      depth -= 1
      continue
    }
    if (depth === 0) {
      if (ch === ';' || ch === '{' || ch === '}' || ch === '?' || ch === ',') {
        start = k + 1
        break
      }
      if (ch === ':' && line[k - 1] !== ':' && line[k + 1] !== ':') {
        start = k + 1
        break
      }
      if ((ch === '&' && line[k - 1] === '&') || (ch === '|' && line[k - 1] === '|')) {
        start = k + 1
        break
      }
    }
  }
  return stripLeadingKeywords(line.slice(start, opIdx), CONTROL_KEYWORDS)
}

function extractComparisonRight(line: string, opEnd: number): string {
  let depth = 0,
    end = line.length
  for (let k = opEnd; k < line.length; k += 1) {
    const ch = line[k]!
    if (ch === '"' || ch === "'" || ch === '`') {
      k += 1
      while (k < line.length) {
        if (line[k] === '\\') {
          k += 2
          continue
        }
        if (line[k] === ch) break
        k += 1
      }
      continue
    }
    if (ch === '(' || ch === '[') {
      depth += 1
      continue
    }
    if (ch === ')' || ch === ']') {
      if (depth === 0) {
        end = k
        break
      }
      depth -= 1
      continue
    }
    if (depth === 0) {
      if (ch === ';' || ch === '{' || ch === '}' || ch === '?' || ch === ',') {
        end = k
        break
      }
      if (ch === ':' && line[k - 1] !== ':' && line[k + 1] !== ':') {
        end = k
        break
      }
      if ((ch === '&' && line[k + 1] === '&') || (ch === '|' && line[k + 1] === '|')) {
        end = k
        break
      }
    }
  }
  let rhs = line.slice(opEnd, end).trim()
  const kw = TRAILING_CONTROL_KW_RE.exec(rhs)
  if (kw) rhs = rhs.slice(0, kw.index).trim()
  return rhs
}

function splitTopLevelComma(text: string): [string, string] | null {
  let depth = 0,
    quote: string | undefined
  for (let k = 0; k < text.length; k += 1) {
    const ch = text[k]!
    if (quote) {
      if (ch === '\\') k += 1
      else if (ch === quote) quote = undefined
      continue
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      quote = ch
      continue
    }
    if (ch === '(' || ch === '[' || ch === '{') depth += 1
    else if (ch === ')' || ch === ']' || ch === '}') depth -= 1
    else if (depth === 0 && ch === ',') return [text.slice(0, k).trim(), text.slice(k + 1).trim()]
  }
  return null
}

function hasLiveTenantComparison(l: string): boolean {
  COMPARISON_OP_RE.lastIndex = 0
  for (let m = COMPARISON_OP_RE.exec(l); m !== null; m = COMPARISON_OP_RE.exec(l)) {
    const lhs = extractComparisonLeft(l, m.index),
      rhs = extractComparisonRight(l, m.index + m[0].length)
    if (
      !isTrivialComparisonOperand(lhs) &&
      !isTrivialComparisonOperand(rhs) &&
      (tenantStemsIn(lhs).length > 0 || tenantStemsIn(rhs).length > 0)
    )
      return true
  }
  for (let idx = l.indexOf('.equals('); idx >= 0; idx = l.indexOf('.equals(', idx + 8)) {
    const args = balancedSlice(l, idx + 7)
    if (!args) continue
    const pair = splitTopLevelComma(args)
    const [lhs, rhs] = pair ?? [extractComparisonLeft(l, idx), args.trim()]
    if (
      !isTrivialComparisonOperand(lhs) &&
      !isTrivialComparisonOperand(rhs) &&
      (tenantStemsIn(lhs).length > 0 || tenantStemsIn(rhs).length > 0)
    )
      return true
  }
  return false
}

/** Statement-leading callee chain (`assertOwner(`, `$this->authorize(`, `Gate::allows(`, `self.check(`). */
const CALLEE_RE = /^(\$?[A-Za-z_][\w$]*)(?:\s*(?:\.|->|::)\s*[A-Za-z_$][\w$]*)*\s*\(/

/**
 * A guard-position call binding an identity to a resource (shape only, no callee vocabulary): the statement leads with
 * the call (after `if` / `assert` / `await` / `!` / `not`) and it takes >= 2 reference arguments with distinct roots, one
 * rooted at a `target` name (the looked-up id / fetched row / FK) and one not (`assertOwner(row, user)`). A
 * method on the handler's own instance (`this` / `self` / `$this`) carries the identity as its receiver, so
 * `$this->authorize('view', $project)` binds it to `project`. Roots in `namespaces` (see `namespaceConstantRoots`) never
 * count, so `c.JSON(http.StatusOK, row)` is a response, not a guard binding `row` to `http`.
 */
function isBindingGuardCall(
  line: string,
  target: ReadonlySet<string>,
  namespaces: ReadonlySet<string>,
): boolean {
  const head = stripLeadingKeywords(line, GUARD_KEYWORDS, true)
  const callee = CALLEE_RE.exec(head)
  if (!callee) return false
  const recv = callee[1]!.replace(/^\$/, '')
  const roots: string[] =
    callee[0].length > callee[1]!.length + 1 && (recv === 'this' || recv === 'self') ? [recv] : []
  for (
    let rest = balancedSlice(head, callee[0].length - 1), pair = splitTopLevelComma(rest);
    rest;
    rest = pair?.[1] ?? '', pair = splitTopLevelComma(rest)
  ) {
    const root = identifierAt((pair?.[0] ?? rest).replace(/^[\s$@&*]+/, ''), 0)
    // A namespace-constant argument (`http.StatusOK`, `gin.H{...}`) is a response code / type, never an identity.
    if (
      root &&
      !TRIVIAL_COMPARISON_LITERALS.has(root.toLowerCase()) &&
      !roots.includes(root) &&
      !namespaces.has(root)
    )
      roots.push(root)
  }
  // `target` is required: an empty set binds nothing, so the call never counts (no unbound fallback).
  return roots.length >= 2 && roots.some(r => target.has(r)) && roots.some(r => !target.has(r))
}

// kovo-cap: physical:POST_FETCH_LEXICAL_WINDOW (lines scanned after the call when no AST / next-symbol bound exists)
const POST_FETCH_LEXICAL_WINDOW_LINES = 25

/** Live (dead-code-masked) lines of one scanned file, masked whole once per line array (never per lookup window). */
const LIVE_FILE_LINES = new WeakMap<
  readonly string[],
  { readonly syntax: DeadCodeSyntax; readonly live: readonly string[] }
>()
function liveFileLines(lines: readonly string[], syntax: DeadCodeSyntax): readonly string[] {
  const hit = LIVE_FILE_LINES.get(lines)
  if (hit?.syntax === syntax) return hit.live
  const live = maskDeadCodeLines(lines, syntax)
  LIVE_FILE_LINES.set(lines, { syntax, live })
  return live
}

/**
 * True when the enclosing symbol (strictly AFTER `callLine` up to `nextSymbolLine` or the JS/TS AST handler end, else
 * `callLine + POST_FETCH_LEXICAL_WINDOW_LINES`) compares a
 * tenant key against a non-literal expression or calls an access / permission check after the fetch (a post-fetch
 * authorization satisfies the obligation). Only LIVE code counts: checks inside constant-false branches or after an
 * unconditional `return` / `throw` are dead (`maskDeadCode` over the WHOLE file `lines` with the file's `syntax`: its
 * polyglot IR, or `'typescript'` for JS / TS source; a window slice would not parse and would read dead code as live).
 */
export function hasPostFetchTenantCheck(
  lines: readonly string[],
  syntax: DeadCodeSyntax,
  symbolLine: number,
  callLine: number,
  nextSymbolLine: number | undefined,
  boundNames: ReadonlySet<string>,
): boolean {
  // JS/TS: the AST handler span bounds the window (no fixed 25-line guess); other styles keep the lexical window.
  const declEnd =
    nextSymbolLine === undefined
      ? cachedJsDeclarations(lines)?.find(d => d.line === symbolLine)?.endLine
      : undefined
  const lexicalEnd = declEnd ?? callLine + POST_FETCH_LEXICAL_WINDOW_LINES
  const end = Math.min(lines.length, nextSymbolLine !== undefined ? nextSymbolLine - 1 : lexicalEnd)
  const start = Math.max(0, symbolLine - 1),
    live = liveFileLines(lines, syntax).slice(start, end)
  // Parameter-bound dominance: a check only counts when it consumes the looked-up id or the fetched row. An empty
  // set (the adapter bound no name) satisfies nothing: the obligation stays (fail closed, never an unbound fallback).
  const bound = new Set([...boundNames].map(stripSigil)),
    namespaces = namespaceConstantRoots(live.join('\n'))
  for (let i = start; i < end; i += 1) {
    if (i + 1 <= callLine) continue
    const l = live[i - start] ?? ''
    if (!identifiersIn(l).some(id => bound.has(stripSigil(id)))) continue
    if (hasLiveTenantComparison(l) || isBindingGuardCall(l, bound, namespaces)) return true
  }
  return false
}

/** `$row` / `@row` -> `row` (PHP / Ruby variable sigils are syntax; the IR and the line scanner disagree on keeping them). */
const stripSigil = (name: string): string => name.replace(/^[$@]+/, '')

const isAccessOperatorAt = (text: string, k: number): number =>
  text[k] === '.' && text[k + 1] !== '.'
    ? 1
    : text.startsWith('::', k) || text.startsWith('->', k)
      ? 2
      : text[k] === '\\'
        ? 1
        : 0

/**
 * Roots that, everywhere in `text`, occur only as the qualifier of a type-named member (`http.StatusOK`, `gin.H`,
 * `status.HTTP_404_NOT_FOUND`): package constants / types (grammar shape, no vocabulary). A root that is ever bound,
 * passed bare, or qualifies a value member (`user`, `req.user`, `current_user.org`) is a value and stays an identity.
 */
function namespaceConstantRoots(text: string): Set<string> {
  const constant = new Set<string>(),
    value = new Set<string>()
  for (let k = 0; k < text.length; k += 1) {
    const id = identifierAt(text, k)
    if (!id || isWordChar(text[k - 1])) continue
    let back = k - 1
    while (back >= 0 && (text[back] === ' ' || text[back] === '\t')) back -= 1
    const isMember =
      (text[back] === '.' && text[back - 1] !== '.') ||
      (back >= 1 && (text.startsWith('::', back - 1) || text.startsWith('->', back - 1)))
    const end = k + id.length
    k = end - 1
    if (isMember) continue
    let at = end
    while (text[at] === ' ' || text[at] === '\t') at += 1
    const op = isAccessOperatorAt(text, at)
    const member = op > 0 ? identifierAt(text, at + op) : ''
    if (member && ormIrIsTypeName(member)) constant.add(id)
    else value.add(id)
  }
  for (const v of value) constant.delete(v)
  return constant
}

/** Root value name of an IR argument / binding target (`&row` -> `row`, `params[:id]` -> `params`); calls bind none. */
function irValueRoot(e: Expr): string | undefined {
  if (e.kind === 'ident') return e.name
  if (e.kind === 'unary') return irValueRoot(e.operand)
  if (e.kind === 'member' || e.kind === 'index') return irValueRoot(e.object)
  return undefined
}

interface IrRowBinding {
  readonly start: number
  readonly end: number
  readonly names: readonly string[]
}
const IR_ROW_BINDINGS = new WeakMap<ParsedSyntaxFile, readonly IrRowBinding[]>()

/** Every `x = <expr>` / `var x = <expr>` of one lowered file: the value span and the names it binds (cached per parse). */
function irRowBindings(sf: ParsedSyntaxFile): readonly IrRowBinding[] {
  const cached = IR_ROW_BINDINGS.get(sf)
  if (cached) return cached
  const bodies = [
    sf.topLevel,
    ...ormIrFunctions(sf).map(fn => fn.body ?? []),
    ...ormIrExprs(sf).flatMap(e => (e.kind === 'func' ? [e.body] : [])),
  ]
  const out: IrRowBinding[] = []
  const add = (value: Expr | null, targets: readonly Expr[]): void => {
    if (!value || value.kind === 'func') return
    const names = targets.flatMap(t => irValueRoot(t) ?? [])
    if (names.length > 0)
      out.push({ start: value.span.startOffset, end: value.span.endOffset, names })
  }
  for (const d of sf.decls)
    if (d.kind === 'variable') add(d.value, [{ kind: 'ident', name: d.name, span: d.span }])
  for (const s of bodies.flatMap(b => ormIrStatements(b))) {
    if (s.kind === 'assign') add(s.value, s.targets)
    else if (s.kind === 'decl' && s.decl.kind === 'variable')
      add(s.decl.value, [{ kind: 'ident', name: s.decl.name, span: s.decl.span }])
  }
  IR_ROW_BINDINGS.set(sf, out)
  return out
}

/**
 * Bound names of one IR lookup (`hasPostFetchTenantCheck`'s `boundNames`): value roots of the lookup chain's arguments
 * (the looked-up id, a `&row` destination; type-named model arguments excluded) plus every name the enclosing
 * assignment binds to the lookup's result (`row = Model.find(id)`, `$row = Model::find($id)`).
 */
export function irLookupBoundNames(
  sf: ParsedSyntaxFile,
  calls: readonly CallExpr[],
): ReadonlySet<string> {
  const names = new Set<string>()
  for (const c of calls)
    for (const a of c.args) {
      const root = irValueRoot(a.value)
      if (root && !ormIrIsTypeName(root)) names.add(root)
    }
  for (const b of irRowBindings(sf))
    if (calls.some(c => b.start <= c.span.startOffset && c.span.endOffset <= b.end))
      for (const n of b.names) names.add(n)
  return names
}

const isWordChar = (c: string | undefined): boolean =>
  c !== undefined && (identifierAt(c, 0) !== '' || (c >= '0' && c <= '9'))

const parseWindow = (text: string): ts.SourceFile =>
  ts.createSourceFile('window.tsx', text, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX)

/**
 * JS row binding of the lookup whose callee chain spans `at`: `const row = [await] a.b.find(...)` -> `row` (AST; a
 * non-JS window yields no variable declaration, so only JS / TS rows bind).
 */
function rowBoundAt(sf: ts.SourceFile, at: number): string | undefined {
  let row: string | undefined
  const visit = (n: ts.Node): void => {
    if (at < n.getFullStart() || at >= n.getEnd() || row !== undefined) return
    if (ts.isVariableDeclaration(n) && ts.isIdentifier(n.name) && n.initializer) {
      let init = n.initializer
      while (ts.isAwaitExpression(init) || ts.isParenthesizedExpression(init))
        init = init.expression
      const callee = ts.isCallExpression(init) ? init.expression : undefined
      if (callee && callee.getStart(sf) <= at && at < callee.getEnd()) row = n.name.text
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return row
}

/** Did the enclosing symbol load / verify the referenced secondary object before binding it? */
export function verifiedSecondaryReference(
  windowText: string,
  stem: string,
  fkName: string,
): boolean {
  const lower = windowText.toLowerCase().split('_').join('')
  const fkLower = fkName.toLowerCase().split('_').join('')
  let parsed: ts.SourceFile | undefined
  // Case folds away the type-named member shape, so namespace constants are read from the original-case window.
  const namespaces = new Set([...namespaceConstantRoots(windowText)].map(r => r.toLowerCase()))
  // Parameter-bound: a lookup only verifies when it consumes the FK AND is tenant-scoped (or its row flows into a check).
  for (const probe of [
    `.${stem}.find`,
    `.${stem}s.find`,
    `${stem}.objects.get`,
    `${stem}.objects.filter`,
    `${stem}.find(`,
    `${stem}.findby`,
    `${stem}repository.findby`,
    `get${stem}`,
    `load${stem}`,
  ]) {
    for (let at = lower.indexOf(probe); at >= 0; at = lower.indexOf(probe, at + probe.length)) {
      // The call's `(` must directly follow the probed identifier (`.user.findFirst(`), never a later unrelated call.
      let open = at + probe.length - (probe.endsWith('(') ? 1 : 0)
      while (isWordChar(lower[open])) open += 1
      const args = lower[open] === '(' ? balancedSlice(lower, open) : ''
      if (!args.includes(fkLower) && !identifiersIn(args).some(id => fieldStem(id) === stem))
        continue
      if (tenantStemsIn(args).some(s => s !== stem)) return true
      const row = rowBoundAt((parsed ??= parseWindow(lower)), at)
      const rowChecked = (l: string): boolean =>
        identifiersIn(l).includes(row ?? '') &&
        (isBindingGuardCall(l, new Set([row!]), namespaces) || hasLiveTenantComparison(l))
      if (row && lower.slice(at).split('\n').slice(1).some(rowChecked)) return true
    }
  }
  const fkRoots = new Set([fkLower, fkName])
  return lower
    .split('\n')
    .some(line => line.includes(fkLower) && isBindingGuardCall(line, fkRoots, namespaces))
}
