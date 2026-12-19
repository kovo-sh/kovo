/**
 * Multi-line role-set call-argument guards for the polyglot policy-model extractor (`policy-model-extractor.ts`).
 *
 * Next.js App Router route handlers, `'use server'` Server Actions and tRPC `.use(...)` chains often hand the allowed
 * role set to an authorization helper as an object or positional argument that spans several lines:
 *
 *   await assertAccess({ userId, access: [{ type: 'org', roles: ['owner', 'manager'] }] })
 *   if (!isRoleIn(membership.role, ['owner', 'manager'])) return forbidden()
 *   .use(requireRoleIn({ allowedRoles: ['OWNER', 'ADMIN'] }))
 *
 * Every JS / TS file is read through the `typescript-v6` AST (one parse of the dead-code-masked text), so strings and
 * comments never decide a verdict. A guard is emitted ONLY when (0-FP direction):
 *   - the literal is an explicit role set whose every token is a privileged role (an allow set naming `member`,
 *     `viewer` or an unknown token does not restrict ordinary members);
 *   - it is a role-set key (`roles:`, or a qualified `allowedRoles:` / `minRole:`; a bare singular `role:` is a
 *     write payload) reached only through object / array literals, never through a `data:` / `where:` / write key;
 *     or a positional array argument of the call itself;
 *   - the call is the condition of a negated `if (!call(..))` whose consequent is an authorization deny (a validation
 *     error is input checking), or its result is discarded (`await call(..);`) / passed to `.use(..)` / returned
 *     (`return call(..)`, a concise arrow body `=> call(..)`) AND every same-named in-repo definition carries a live
 *     deny signal (the helper throws / rejects; an unresolved helper never counts). A definition with no deny exit of
 *     its own still denies when it discards / returns a call to a denying helper whose argument list forwards the very
 *     declared parameter (positional slot, or destructured property key) that receives the role-set literal at the
 *     guarded call site: at most `MAX_FORWARD_DEPTH` (2) levels of purely structural parameter forwarding (wrapper ->
 *     wrapper -> directly denying helper), where an inner wrapper counts only through the argument occupying one of ITS
 *     forwarded slots; bounded per level, so acyclic by construction. A boolean predicate has no deny exit, so returning
 *     it never guards; a conditional branch is never structural forwarding. Assigned and property values are data;
 *   - a role-keyed object inside an array has no sibling element without a role-set key (`access: [{ roles }, { team }]`
 *     is an OR of grant paths, so the roles alone restrict nobody).
 * Language grammar only, zero target-app identifiers; every walk is bounded by the parsed file.
 */
import ts from 'typescript-v6'
import { maskDeadCode } from './dead-code-mask.ts'
import { parseTsSource } from './ts-parse-memo.ts'
import { deniesOnMatch } from './policy-callee-guards.ts'
import { buildConstRoleMapIndex, type ConstRoleMapIndex } from './policy-const-role-maps.ts'
import { allowSetRoles } from './policy-role-sets.ts' // every token privileged, else no role
import { maskBlockComments } from './source-string-mask.ts'

/** Role / deny vocabulary of the extractor (injected so this module carries no word list of its own). */
export interface CallArgRoleTools {
  readonly rolesInArgs: (text: string) => string[]
  readonly privRoles: (roles: readonly string[]) => string[]
  /** True when a deny-exit statement carries authorization-deny grammar (`throw new ForbiddenError(..)`). */
  readonly deniesAuthz: (statement: string) => boolean
}
/** Structural shape of an extractor handler / helper unit (1-based inclusive line span). */
export interface CallArgUnitLike {
  readonly name: string
  readonly file: string
  readonly deco: number
  readonly start: number
  readonly end: number
}
export interface CallArgSourceFile {
  readonly rel: string
  readonly ext: string
  readonly text: string
}
export interface CallArgRoleGuard {
  readonly line: number
  readonly roles: readonly string[]
  readonly text: string
}

/** Role-set key names (baselined role vocabulary): `roles`, or a qualified `allowedRoles` / `minRole`. */
const ROLE_SET_KEY_RE = /^(?:roles|[a-z]\w*Roles?)$/
/** Write-payload / query keys a role-set literal never guards through. */
const PAYLOAD_KEY_RE = /^(?:data|values|create|update|set|where)$/
/** Bounded acyclic wrapper-forwarding depth (structural parameter forwarding; 2 = wrapper -> wrapper -> denying helper). */
const MAX_FORWARD_DEPTH = 2

type FnLike = ts.SignatureDeclaration & { readonly body?: ts.Node | undefined }
/** One parsed live (dead-code-masked) JS / TS file. */
interface Parsed {
  readonly src: string
  readonly lines: readonly string[]
  readonly sf: ts.SourceFile
  /** Function-like node by the offset of its parameter-list `(`. */
  readonly fnByParen: () => ReadonlyMap<number, FnLike>
}

const isWordCh = (c: string | undefined): boolean =>
  !!c && ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c === '_')
const isUpper = (c: string | undefined): boolean => !!c && c >= 'A' && c <= 'Z'
const isLower = (c: string | undefined): boolean => !!c && c >= 'a' && c <= 'z'
const allChars = (s: string, ok: (c: string) => boolean): boolean =>
  s.length > 0 && [...s].every(ok)
/** `ext` is a JS / TS source extension (`.ts`, `.tsx`, `.mjs`, `.cjs`, ...). */
function isScriptExt(ext: string): boolean {
  const core = ext.startsWith('.c') || ext.startsWith('.m') ? `.${ext.slice(2)}` : ext
  return ['.ts', '.tsx', '.js', '.jsx'].includes(core)
}
/** Upper-case constant identifier (`ADMIN_ROLES`, `Role`). */
const isConstName = (s: string): boolean =>
  isUpper(s[0]) && allChars(s.slice(1) || '_', c => isWordCh(c) || c === '$')
const nameText = (n: ts.Node | undefined): string | undefined =>
  n && (ts.isIdentifier(n) || ts.isPrivateIdentifier(n)) ? n.text : undefined
const keyOf = (p: ts.PropertyAssignment): string | undefined =>
  ts.isIdentifier(p.name) ? p.name.text : undefined

function parse(rel: string, text: string): Parsed {
  const src = maskDeadCode(text, 'typescript')
  const sf = parseTsSource(rel, src, true)
  let fns: Map<number, FnLike> | undefined
  const fnByParen = (): ReadonlyMap<number, FnLike> => {
    if (fns) return fns
    const out = new Map<number, FnLike>()
    const visit = (n: ts.Node): void => {
      if (ts.isFunctionLike(n) && 'body' in n && n.body) {
        const paren = ts.isArrowFunction(n)
          ? n
              .getChildren(sf)
              .find(c => c.kind === ts.SyntaxKind.OpenParenToken)
              ?.getStart(sf)
          : n.parameters.pos - 1
        if (paren !== undefined && src[paren] === '(') out.set(paren, n)
      }
      ts.forEachChild(n, visit)
    }
    visit(sf)
    return (fns = out)
  }
  return { src, lines: src.split('\n'), sf, fnByParen }
}
const lineOf = (p: Parsed, at: number): number => p.sf.getLineAndCharacterOfPosition(at).line + 1
const startOf = (p: Parsed, n: ts.Node): number => n.getStart(p.sf)

/** Member chain over identifiers / `this` only (`this.authz.check`); a call or index access breaks it. */
const pureChain = (e: ts.Expression): boolean =>
  ts.isIdentifier(e) ||
  e.kind === ts.SyntaxKind.ThisKeyword ||
  (ts.isPropertyAccessExpression(e) && ts.isIdentifier(e.name) && pureChain(e.expression))
/** Callee name of a call over a plain identifier or a pure member chain (`svc.check(..)` -> `check`), else undefined. */
function calleeName(c: ts.CallExpression): string | undefined {
  const e = c.expression
  if (ts.isIdentifier(e)) return e.text
  return ts.isPropertyAccessExpression(e) && ts.isIdentifier(e.name) && pureChain(e.expression)
    ? e.name.text
    : undefined
}
/** Leftmost identifier (or `this`) of a pure callee chain. */
function chainRoot(e: ts.Expression): string {
  while (ts.isPropertyAccessExpression(e)) e = e.expression
  return ts.isIdentifier(e) ? e.text : 'this'
}
const blockLike = (n: ts.Node): boolean =>
  ts.isBlock(n) || ts.isSourceFile(n) || ts.isModuleBlock(n) || ts.isCaseOrDefaultClause(n)
/** The call itself, or its `await` wrapper. */
const awaited = (c: ts.CallExpression): ts.Expression =>
  ts.isAwaitExpression(c.parent) ? c.parent : c
/** A call whose result is discarded as a whole statement (`await check(..)`). */
const discardedCall = (c: ts.CallExpression): boolean => {
  const n = awaited(c)
  return ts.isExpressionStatement(n.parent) && blockLike(n.parent.parent)
}
/** A returned call: `return [await] call(..)` or a concise arrow body `=> call(..)`. */
const returnedCall = (c: ts.CallExpression): boolean => {
  const n = awaited(c)
  return (
    (ts.isReturnStatement(n.parent) && n.parent.expression === n) ||
    (ts.isArrowFunction(n.parent) && n.parent.body === n)
  )
}
/** First argument of a `.use(..)` middleware call. */
const useArgument = (c: ts.CallExpression): boolean =>
  ts.isCallExpression(c.parent) &&
  c.parent.arguments[0] === c &&
  ts.isPropertyAccessExpression(c.parent.expression) &&
  nameText(c.parent.expression.name) === 'use'
/** An `if` in statement position (a block / file statement or an `else if`). */
const statementIf = (s: ts.IfStatement): boolean =>
  blockLike(s.parent) || (ts.isIfStatement(s.parent) && s.parent.elseStatement === s)
/** The `if` whose whole condition negates the call: `if (!call(..))`, `if (!await call(..))`, `if (!(await call(..)))`. */
function negatingIf(c: ts.CallExpression): ts.IfStatement | undefined {
  let n: ts.Node = awaited(c)
  if (ts.isParenthesizedExpression(n.parent)) n = n.parent
  const bang = n.parent
  if (!ts.isPrefixUnaryExpression(bang) || bang.operator !== ts.SyntaxKind.ExclamationToken)
    return undefined
  const s = bang.parent
  return ts.isIfStatement(s) && s.expression === bang && statementIf(s) ? s : undefined
}

/**
 * `[from, to)` with every string / template literal body (AST) and every comment blanked, whitespace runs collapsed: quoted
 * or commented text never shapes the condition handed to `deniesOnMatch`.
 */
function maskedSpan(p: Parsed, node: ts.Node, from: number, to: number): string {
  const chars = p.src.slice(from, to).split('')
  const visit = (n: ts.Node): void => {
    if (ts.isStringLiteralLike(n) || ts.isTemplateLiteralToken(n)) {
      for (let k = startOf(p, n) + 1; k < n.end - 1; k += 1)
        if (k >= from && k < to && chars[k - from] !== '\n') chars[k - from] = ' '
    }
    ts.forEachChild(n, visit)
  }
  visit(node)
  let out = ''
  for (const line of maskBlockComments(chars.join('')).split('\n')) {
    const cut = line.indexOf('//')
    for (const c of cut < 0 ? line : line.slice(0, cut)) {
      if (c.trim() !== '') out += c
      else if (!out.endsWith(' ')) out += ' '
    }
    if (!out.endsWith(' ')) out += ' '
  }
  return out.trimEnd()
}

/**
 * True when the negated `if (!call(..))` has a deny consequent carrying authorization-deny grammar
 * (`throw new ForbiddenError(..)`, a 403 response); a validation error is input checking, not a role gate.
 */
function negatedIfDenies(p: Parsed, s: ts.IfStatement, tools: CallArgRoleTools): boolean {
  const open = s.expression.pos - 1,
    close = s.thenStatement.pos - 1
  if (p.src[open] !== '(' || p.src[close] !== ')') return false
  const lineEnd = p.src.indexOf('\n', close),
    stop = lineEnd < 0 ? p.src.length : lineEnd
  const closeLine = lineOf(p, close)
  const cond = maskedSpan(p, s.expression, open, close + 1),
    tail = p.src.slice(close + 1, stop)
  const post = p.lines.slice(closeLine, closeLine + 3).join('\n')
  const lead = post.trimStart()
  const consequent =
    `${tail} ${lead.startsWith('{') || lead.startsWith('}') ? lead.slice(1).trimStart() : lead}`.trim()
  return deniesOnMatch('if ', `${cond}${tail}`, post) && tools.deniesAuthz(consequent)
}

/** 0-based lines holding a deny exit: `throw`, a promise `reject(..)`, or a 401 / 403 `status` (key or call). */
function denyExitLines(p: Parsed): ReadonlySet<number> {
  const out = new Set<number>()
  const add = (n: ts.Node): void => void out.add(lineOf(p, startOf(p, n)) - 1)
  const denyStatus = (name: ts.Node, v: ts.Node | undefined): boolean =>
    !!v &&
    ts.isNumericLiteral(v) &&
    (v.text === '401' || v.text === '403') &&
    lineOf(p, startOf(p, v)) === lineOf(p, startOf(p, name))
  const visit = (n: ts.Node): void => {
    if (ts.isThrowStatement(n)) add(n)
    else if (ts.isCallExpression(n)) {
      const callee = ts.isPropertyAccessExpression(n.expression) ? n.expression.name : n.expression
      const name = nameText(callee)
      if (name === 'reject' || (name === 'status' && denyStatus(callee, n.arguments[0])))
        add(callee)
    } else if (
      ts.isPropertyAssignment(n) &&
      keyOf(n) === 'status' &&
      denyStatus(n.name, n.initializer)
    )
      add(n.name)
    ts.forEachChild(n, visit)
  }
  visit(p.sf)
  return out
}

/**
 * Forwardable slots of parameter `prm` at position `i`: `#i` binds the whole positional parameter, `.key` one destructured
 * object property. Rest properties and nested patterns bind no slot; an array pattern is unresolvable (`undefined`).
 */
function paramSlots(
  prm: ts.ParameterDeclaration,
  i: number,
): Array<readonly [string, string]> | undefined {
  const n = prm.name
  if (ts.isIdentifier(n)) return [[`#${i}`, n.text]]
  if (!ts.isObjectBindingPattern(n)) return undefined
  const out: Array<readonly [string, string]> = []
  for (const el of n.elements) {
    if (el.dotDotDotToken || !ts.isIdentifier(el.name)) continue
    const key = el.propertyName ? nameText(el.propertyName) : el.name.text
    if (key !== undefined) out.push([`.${key}`, el.name.text])
  }
  return out
}

/**
 * Identifiers referenced as values under `nodes`: property names, object keys, declared bindings and type positions
 * excluded; a conditional branch (`c ? roles : []`) is never structural forwarding, so it contributes nothing.
 */
function valueIdents(nodes: readonly ts.Node[], into: Set<string>): Set<string> {
  const visit = (n: ts.Node): void => {
    if (ts.isTypeNode(n)) return
    if (ts.isConditionalExpression(n)) return visit(n.condition)
    if (ts.isIdentifier(n)) {
      const par = n.parent
      const named = 'name' in par && par.name === n && !ts.isShorthandPropertyAssignment(par)
      if (!named && !(ts.isBindingElement(par) && par.propertyName === n)) into.add(n.text)
      return
    }
    ts.forEachChild(n, visit)
  }
  for (const n of nodes) visit(n)
  return into
}

/**
 * Identifiers referenced as values inside the arguments of `c` that occupy a forwarded slot of `slots`: positional
 * argument `i` for `#i`, or property `k` of an object-literal argument for `.k` (shorthand `{ k }`).
 */
function slotArgIdents(c: ts.CallExpression, slots: ReadonlySet<string>): Set<string> {
  const refs = new Set<string>()
  for (const [i, arg] of c.arguments.entries()) {
    if (slots.has(`#${i}`)) valueIdents([arg], refs)
    else if (ts.isObjectLiteralExpression(arg)) {
      for (const prop of arg.properties) {
        const key =
          ts.isPropertyAssignment(prop) || ts.isShorthandPropertyAssignment(prop)
            ? nameText(prop.name)
            : undefined
        if (key === undefined || !slots.has(`.${key}`)) continue
        if (ts.isPropertyAssignment(prop)) valueIdents([prop.initializer], refs)
        else refs.add(key)
      }
    }
  }
  return refs
}

/**
 * Parameter slots unit `u` forwards into a discarded / returned call to a directly denying in-repo helper (`direct`: a
 * slot counts when its declared binding is referenced as a value anywhere in that call's argument list) or to a
 * delegating helper of a previous hop level (`via`: only through the argument occupying one of ITS forwarded slots,
 * `slotArgIdents`). Fail-closed: a unit whose first `(` is not its own function's parameter list, or whose parameter
 * list holds an unresolvable shape, forwards nothing.
 */
function forwardedSlots(
  p: Parsed,
  u: CallArgUnitLike,
  direct: ReadonlyMap<string, boolean>,
  via: ReadonlyMap<string, ReadonlySet<string>>,
): Set<string> {
  const out = new Set<string>()
  if (u.start < 1 || u.start > p.lines.length) return out
  const from = p.sf.getPositionOfLineAndCharacter(u.start - 1, 0)
  const fn = firstParenFn(p, from, u.end)
  if (!fn?.body) return out
  const bindings: Array<readonly [string, string]> = []
  for (const [i, prm] of fn.parameters.entries()) {
    const slots = paramSlots(prm, i)
    if (!slots) return out
    bindings.push(...slots)
  }
  const visit = (n: ts.Node): void => {
    ts.forEachChild(n, visit)
    if (!ts.isCallExpression(n) || lineOf(p, startOf(p, n)) > u.end) return
    const name = calleeName(n)
    if (name === undefined || name === u.name) return
    const viaSlots = direct.get(name) === true ? undefined : via.get(name)
    if (direct.get(name) !== true && !viaSlots?.size) return
    if (!discardedCall(n) && !returnedCall(n)) return
    const refs = viaSlots ? slotArgIdents(n, viaSlots) : valueIdents(n.arguments, new Set())
    for (const [slot, binding] of bindings) if (refs.has(binding)) out.add(slot)
  }
  visit(fn.body)
  return out
}

const scanner = ts.createScanner(ts.ScriptTarget.Latest, true)
/** The function whose parameter list opens at the first code `(` token from offset `from` (up to line `endLine`), if any. */
function firstParenFn(p: Parsed, from: number, endLine: number): FnLike | undefined {
  const stop =
    endLine < p.lines.length ? p.sf.getPositionOfLineAndCharacter(endLine, 0) : p.src.length
  let found: number | undefined
  scanner.setText(p.src, from, stop - from)
  try {
    for (let k = scanner.scan(); k !== ts.SyntaxKind.EndOfFileToken; k = scanner.scan()) {
      if (k !== ts.SyntaxKind.OpenParenToken) continue
      found = scanner.getTokenStart()
      break
    }
  } finally {
    scanner.setText(undefined)
  }
  return found === undefined ? undefined : p.fnByParen().get(found)
}

/** A role token of a positional allow-set array: `'owner'` / `"owner"` or a qualified enum member (`Role.Admin`). */
const quotedToken = (e: ts.Node): boolean =>
  ts.isStringLiteral(e) && allChars(e.text, c => isWordCh(c) || c === '-')
const qualifiedToken = (e: ts.Node): boolean => {
  if (!ts.isPropertyAccessExpression(e) || !allChars(e.name.text, isWordCh)) return false
  const x = e.expression
  return ts.isIdentifier(x) ? isUpper(x.text[0]) && allChars(x.text, isWordCh) : qualifiedToken(x)
}
const roleToken = (e: ts.Node): boolean => quotedToken(e) || qualifiedToken(e)
/** Allow-set text of a role-set key's value: the array body, a quoted token, or a qualified enum member. */
function roleSetValueText(p: Parsed, v: ts.Expression): string | undefined {
  if (ts.isArrayLiteralExpression(v)) {
    const body = p.src.slice(startOf(p, v) + 1, v.end - 1)
    return body.includes(']') ? undefined : body
  }
  return roleToken(v) ? v.getText(p.sf) : undefined
}
const isRoleSetKey = (p: ts.Node): p is ts.PropertyAssignment =>
  ts.isPropertyAssignment(p) && ROLE_SET_KEY_RE.test(keyOf(p) ?? '')
/** Some role-set key sits anywhere under `n`. */
const holdsRoleSetKey = (n: ts.Node): boolean =>
  isRoleSetKey(n) || (ts.forEachChild(n, holdsRoleSetKey) ?? false)

interface EnclosingCall {
  readonly call: ts.CallExpression
  readonly callee: string
  /** Object / array literals between the anchor and the call, innermost first (the last one is the call argument). */
  readonly path: readonly ts.Expression[]
}
/** Innermost call whose argument list holds `lit`, reached only through object / array literals (never a payload key). */
function enclosingCall(lit: ts.Expression, keyed: boolean): EnclosingCall | undefined {
  const path: ts.Expression[] = keyed ? [lit] : []
  for (let n: ts.Expression = lit; ;) {
    const par: ts.Node = n.parent
    if (ts.isCallExpression(par) && par.arguments.includes(n)) {
      const callee = calleeName(par)
      return callee === undefined ? undefined : { call: par, callee, path }
    }
    if (ts.isArrayLiteralExpression(par)) n = par
    else if (ts.isPropertyAssignment(par) && par.initializer === n) {
      if (PAYLOAD_KEY_RE.test(keyOf(par) ?? '') || !ts.isObjectLiteralExpression(par.parent))
        return undefined
      n = par.parent
    } else return undefined
    if (!keyed) return undefined
    path.push(n)
  }
}

interface Anchor {
  readonly at: number
  readonly roles: string[]
  readonly lit: ts.Expression
  readonly keyed: boolean
  readonly key?: string
}
/** Role-set anchors of one file: keyed role-set properties, then positional allow-set array arguments. */
function roleSetAnchors(p: Parsed, tools: CallArgRoleTools): Anchor[] {
  const keyed: Anchor[] = [],
    positional: Anchor[] = []
  const visit = (n: ts.Node): void => {
    if (isRoleSetKey(n) && ts.isObjectLiteralExpression(n.parent)) {
      const text = roleSetValueText(p, n.initializer)
      if (text !== undefined) {
        const roles = allowSetRoles(text, tools)
        keyed.push({ at: startOf(p, n), roles, lit: n.parent, keyed: true, key: keyOf(n)! })
      }
    } else if (
      ts.isArrayLiteralExpression(n) &&
      ts.isCallExpression(n.parent) &&
      n.parent.arguments.includes(n) &&
      n.elements.length > 0 &&
      n.elements.every(roleToken)
    ) {
      const body = p.src.slice(startOf(p, n.elements[0]!), n.elements.at(-1)!.end)
      positional.push({
        at: startOf(p, n),
        roles: allowSetRoles(body, tools),
        lit: n,
        keyed: false,
      })
    }
    ts.forEachChild(n, visit)
  }
  visit(p.sf)
  return [...keyed, ...positional]
}

/** Innermost unit of `owners` whose decorator-to-end span holds `line`. */
const ownerAt = <U extends CallArgUnitLike>(owners: readonly U[], line: number): U | undefined =>
  owners.filter(u => u.deco <= line && line <= u.end).sort((x, y) => y.deco - x.deco)[0]

/**
 * Role-set call-argument guards per unit. `units` resolve both the guarded unit (innermost span holding the anchor line)
 * and the callee deny evidence: every same-named unit has a live deny-exit statement with authorization-deny grammar
 * (a helper that only throws validation errors, never exits, or is not JS / TS, is not a guard).
 */
export function collectCallArgRoleGuards<U extends CallArgUnitLike>(
  files: readonly CallArgSourceFile[],
  units: readonly U[],
  tools: CallArgRoleTools,
): Map<U, CallArgRoleGuard[]> {
  const denies = new Map<string, boolean>(),
    byFile = new Map<string, U[]>(),
    out = new Map<U, CallArgRoleGuard[]>()
  const fileOf = new Map(files.map(f => [f.rel, f])),
    parsed = new Map<string, Parsed | null>(),
    exits = new Map<string, ReadonlySet<number>>()
  const parsedOf = (rel: string): Parsed | undefined => {
    let p = parsed.get(rel)
    if (p === undefined) {
      const f = fileOf.get(rel)
      parsed.set(rel, (p = f && isScriptExt(f.ext) ? parse(f.rel, f.text) : null))
    }
    return p ?? undefined
  }
  const denyExit = (u: U): boolean => {
    const p = parsedOf(u.file)
    if (!p) return false
    let lines = exits.get(u.file)
    if (!lines) exits.set(u.file, (lines = denyExitLines(p)))
    for (let k = u.start - 1; k < u.end && k < p.lines.length; k += 1) {
      if (lines.has(k) && tools.deniesAuthz(`${p.lines[k]} ${p.lines[k + 1] ?? ''}`)) return true
    }
    return false
  }
  for (const u of units) {
    denies.set(u.name, (denies.get(u.name) ?? true) && denyExit(u))
    const list = byFile.get(u.file)
    if (list) list.push(u)
    else byFile.set(u.file, [u])
  }
  // Bounded acyclic forwarding over the DIRECT deny map, MAX_FORWARD_DEPTH levels: a delegating definition (no deny exit
  // of its own) denies only through the parameter slots it forwards into a discarded / returned call to a directly
  // denying helper, or (level >= 2) into a forwarded slot of a helper resolved at an EARLIER level (snapshot per level,
  // so a level never feeds itself). Per level the slots of every same-named delegating definition intersect (a directly
  // denying definition admits every slot); a name already resolved with a non-empty slot set is never recomputed.
  const hop = new Map<string, ReadonlySet<string>>()
  for (let level = 1; level <= MAX_FORWARD_DEPTH; level += 1) {
    const next = new Map<string, ReadonlySet<string>>()
    for (const u of units) {
      if (denies.get(u.name) === true || hop.get(u.name)?.size || denyExit(u)) continue
      const p = parsedOf(u.file)
      const slots = p ? forwardedSlots(p, u, denies, hop) : new Set<string>(),
        prev = next.get(u.name)
      next.set(u.name, prev ? new Set([...prev].filter(x => slots.has(x))) : slots)
    }
    for (const [name, slots] of next) hop.set(name, slots)
  }
  /** The call-site role set reaches a forwarded slot of a delegating callee (positional or direct object key). */
  const viaHop = (a: Anchor, call: EnclosingCall): boolean => {
    const slots = hop.get(call.callee)
    if (!slots?.size) return false
    const arg = call.path.at(-1) ?? a.lit
    if (slots.has(`#${call.call.arguments.indexOf(arg)}`)) return true
    return call.path.length === 1 && slots.has(`.${a.key}`)
  }
  for (const f of files) {
    const owners = byFile.get(f.rel),
      p = owners && parsedOf(f.rel)
    if (!owners || !p) continue
    for (const a of roleSetAnchors(p, tools)) {
      if (a.roles.length === 0) continue
      const call = enclosingCall(a.lit, a.keyed)
      if (!call) continue
      const holder = call.path[0],
        arr = call.path[1]
      if (
        holder &&
        arr &&
        ts.isArrayLiteralExpression(arr) &&
        ts.isObjectLiteralExpression(holder)
      ) {
        if (!arr.elements.every(holdsRoleSetKey)) continue // OR of grant paths
      }
      const negIf = negatingIf(call.call)
      const guarded = negIf
        ? negatedIfDenies(p, negIf, tools)
        : (discardedCall(call.call) || useArgument(call.call) || returnedCall(call.call)) &&
          (denies.get(call.callee) === true || viaHop(a, call))
      if (!guarded) continue
      const line = lineOf(p, a.at),
        unit = ownerAt(owners, line)
      if (!unit) continue
      out.set(unit, [
        ...(out.get(unit) ?? []),
        { line, roles: a.roles, text: `${call.callee}(..)` },
      ])
    }
  }
  const maps = buildConstRoleMapIndex(files, tools)
  for (const f of files) {
    const owners = byFile.get(f.rel),
      p = owners && parsedOf(f.rel)
    if (owners && p) constRoleSetGuards(p, owners, maps, tools, out)
  }
  return out
}

/**
 * True when the object literal `obj` sits inside a query-filter object (`where: { .. }`, `where: buildX({ .. })`), reached
 * only through object / array literals; a write-payload key (`data:`) or any other call / context on the way out is not a
 * filter.
 */
function inWhereFilter(obj: ts.ObjectLiteralExpression): boolean {
  for (let n: ts.Node = obj; ;) {
    const par = n.parent
    if (ts.isArrayLiteralExpression(par)) n = par
    else if (ts.isPropertyAssignment(par) && par.initializer === n) {
      const key = keyOf(par) ?? ''
      if (key === 'where') return true
      if (PAYLOAD_KEY_RE.test(key) || !ts.isObjectLiteralExpression(par.parent)) return false
      n = par.parent
    } else if (ts.isCallExpression(par) && par.arguments.includes(n as ts.Expression)) {
      const at = par.parent
      return (
        calleeName(par) !== undefined &&
        ts.isPropertyAssignment(at) &&
        at.initializer === par &&
        keyOf(at) === 'where'
      )
    } else return false
  }
}

/** Names every function enclosing `n` binds as parameters (`(req, res) => {`, `function h({ ctx, input }) {`). */
function enclosingParamNames(n: ts.Node): Set<string> {
  const out = new Set<string>()
  for (let k: ts.Node | undefined = n.parent; k; k = k.parent) {
    if (!ts.isFunctionLike(k)) continue
    for (const [i, prm] of k.parameters.entries())
      for (const [, name] of paramSlots(prm, i) ?? []) out.add(name)
  }
  return out
}

/**
 * Object-literal argument of a discarded guard call (`await checkAccess({ .., roles: MAP['K'] })`): the call's result is
 * dropped, so it can only act by throwing — an assertion over the argument. By binding provenance only: a call rooted at
 * a parameter of an enclosing function (a request / response argument: `res.json({ .. })`) is never one, whatever the
 * parameter is named. Key, callee and parameter NAMES never decide.
 */
function discardedGuardArg(obj: ts.ObjectLiteralExpression): boolean {
  const call = obj.parent
  if (!ts.isCallExpression(call) || !call.arguments.includes(obj) || calleeName(call) === undefined)
    return false
  return !enclosingParamNames(call).has(chainRoot(call.expression)) && discardedCall(call)
}

/** `MAP` / `MAP['K']` / `MAP.K` over an upper-case constant (the lookup key, when any). */
function constRef(e: ts.Expression): { readonly name: string; readonly key?: string } | undefined {
  if (ts.isIdentifier(e)) return isConstName(e.text) ? { name: e.text } : undefined
  if (ts.isPropertyAccessExpression(e)) {
    const x = e.expression
    return ts.isIdentifier(x) && isConstName(x.text) && isConstName(e.name.text)
      ? { name: x.text, key: e.name.text }
      : undefined
  }
  if (!ts.isElementAccessExpression(e)) return undefined
  const x = e.expression,
    arg = e.argumentExpression
  return ts.isIdentifier(x) && isConstName(x.text) && ts.isStringLiteral(arg) && quotedToken(arg)
    ? { name: x.text, key: arg.text }
    : undefined
}
const refText = (r: { readonly name: string; readonly key?: string }): string =>
  `${r.name}${r.key !== undefined ? `[${r.key}]` : ''}`
/** Lower-case key (`[a-z][\w$]*`) of a property assignment. */
const lowerKey = (n: ts.PropertyAssignment): string | undefined => {
  const k = keyOf(n)
  return k !== undefined && isLower(k[0]) && allChars(k, c => isWordCh(c) || c === '$')
    ? k
    : undefined
}
/** The `{ in: X }` wrapper's inner key, already read through its outer key (`teamRole: { in: MAP.K }`). */
const wrappedIn = (n: ts.PropertyAssignment): boolean => {
  const obj = n.parent
  return (
    keyOf(n) === 'in' &&
    obj.properties[0] === n &&
    ts.isPropertyAssignment(obj.parent) &&
    obj.parent.initializer === obj &&
    lowerKey(obj.parent) !== undefined
  )
}

/**
 * Fail-closed constant role-set guards (`policy-const-role-maps.ts`): any key whose value is a constant-map lookup or a
 * constant array that resolves to an all-privileged role set (single repo-wide definition; any member-tier entry, spread or
 * ambiguous definition resolves to nothing), sitting inside a `where:` filter object (`inWhereFilter`) or in the object
 * argument of a discarded guard call (`discardedGuardArg`). Also a negated `if (!MAP['K'].includes(x))` /
 * `if (!SET.has(x))` with an authorization-deny consequent. Key, callee and tested-expression names never decide.
 */
function constRoleSetGuards<U extends CallArgUnitLike>(
  p: Parsed,
  owners: readonly U[],
  maps: ConstRoleMapIndex,
  tools: CallArgRoleTools,
  out: Map<U, CallArgRoleGuard[]>,
): void {
  const keyed: Array<readonly [number, readonly string[], string]> = [],
    tested: Array<readonly [number, readonly string[], string]> = []
  const visit = (n: ts.Node): void => {
    ts.forEachChild(n, visit)
    if (ts.isPropertyAssignment(n) && ts.isObjectLiteralExpression(n.parent) && !wrappedIn(n)) {
      const key = lowerKey(n)
      let v = n.initializer
      const first = ts.isObjectLiteralExpression(v) ? v.properties[0] : undefined
      if (first && ts.isPropertyAssignment(first) && keyOf(first) === 'in') v = first.initializer
      const ref = key === undefined ? undefined : constRef(v)
      const roles = ref ? (maps.lookup(ref.name, ref.key)?.roles ?? []) : []
      if (ref && roles.length > 0 && (inWhereFilter(n.parent) || discardedGuardArg(n.parent)))
        keyed.push([startOf(p, n), roles, `${key}: ${refText(ref)}`])
    } else if (ts.isIfStatement(n)) {
      const bang = n.expression
      if (!ts.isPrefixUnaryExpression(bang) || bang.operator !== ts.SyntaxKind.ExclamationToken)
        return
      const c = bang.operand
      if (!ts.isCallExpression(c) || c.arguments.length !== 1 || !pureChain(c.arguments[0]!)) return
      const m = ts.isPropertyAccessExpression(c.expression) ? c.expression : undefined
      const method = nameText(m?.name)
      const ref =
        m && (method === 'includes' || method === 'has') ? constRef(m.expression) : undefined
      const hit = ref && maps.lookup(ref.name, ref.key)
      if (ref && hit && negatedIfDenies(p, n, tools))
        tested.push([startOf(p, n), hit.roles, `${refText(ref)}.${method}(..)`])
    }
  }
  visit(p.sf)
  const byAt = (a: readonly [number, ...unknown[]], b: readonly [number, ...unknown[]]): number =>
    a[0] - b[0]
  for (const [at, roles, text] of [...keyed.sort(byAt), ...tested.sort(byAt)]) {
    const line = lineOf(p, at),
      unit = ownerAt(owners, line)
    if (unit) out.set(unit, [...(out.get(unit) ?? []), { line, roles, text }])
  }
}
