/**
 * Snippet-level structural PHP principal guard reader (`layer: discovery`) for the policy-model extractor's text guard
 * rules. A string / comment-masking statement walker over one PHP snippet finds principal guards: an `if` whose sole
 * condition negates one predicate read on a principal receiver (`!$cur->isAdministrator()`, `!$cur->editUsers()`,
 * `!$_SESSION['k']`, `!accessible('k')`) and whose consequent exits (`exit` / `die` / `throw` / `return` /
 * `http_response_code(401|403)`, or unconditional calls). Grammar only: no framework or method-name vocabulary.
 *
 *   - Entity binding: a predicate whose arguments are not all literals (`->canEdit($user)`) checks one object, never a
 *     role (`literalArgs: false`).
 *   - `try` bodies: a guard's deny joins how every `catch` of each enclosing `try` exits (`exit` / `die` / `throw` /
 *     non-`true` `return`, or unconditional calls): a thrown deny is only as final as the handler catching it.
 *
 * Dominance, request-parameter dispatch binding, principal tracing and callee resolution live in the IR-backed
 * guard-anchor verifier (`cam-guard-php-structural.ts`).
 *
 * Residual Heuristic (Debt): the extractor's `PHP_NEGATED_IF_RE` rule hands this reader one line-anchored text snippet,
 * so it still masks and walks PHP text instead of reading the run-scoped polyglot syntax IR. Retire this module once
 * the extractor reads PHP principal guards from the IR (ticket C61-W3-EXTRACTOR-PHP-GUARD-IR).
 */

/** How a guard's consequent exits: a native exit, or calls whose in-repo bodies must always exit. */
export type PhpGuardDeny =
  | { readonly kind: 'native' }
  | { readonly kind: 'calls'; readonly callees: readonly string[] }
  | { readonly kind: 'none' }

/** One structural principal guard of a PHP snippet. */
export interface PhpPrincipalGuard {
  /** 1-based first and last line of the `if (...)` header. */
  readonly line: number
  readonly headEnd: number
  readonly member: string
  /** False when the predicate reads a non-literal argument: an entity / object check, never a role. */
  readonly literalArgs: boolean
  readonly deny: PhpGuardDeny
}

type Span = readonly [number, number]
/** A `try` body's catch exits (`none`: some catch can fall through past the `try`). */
type TryExit = PhpGuardDeny
type Stmt =
  | { readonly kind: 'if'; readonly span: Span; readonly arms: readonly Arm[] }
  | { readonly kind: 'switch'; readonly span: Span; readonly cases: readonly (readonly Stmt[])[] }
  | { readonly kind: 'scope'; readonly span: Span; readonly body: readonly Stmt[] }
  | {
      readonly kind: 'compound'
      readonly span: Span
      readonly bodies: readonly (readonly Stmt[])[]
    }
  | {
      readonly kind: 'try'
      readonly span: Span
      readonly body: readonly Stmt[]
      readonly catches: readonly (readonly Stmt[])[]
      readonly finally: readonly Stmt[] | null
    }
  | { readonly kind: 'simple'; readonly span: Span }
interface Arm {
  readonly cond: Span | null
  readonly body: readonly Stmt[]
}
interface Masked {
  readonly code: string
  /** Opening-quote offset -> raw literal text. */
  readonly lits: ReadonlyMap<number, string>
}

const blank = (s: string): string => s.replace(/[^\n]/g, ' ')
const HEREDOC_HEAD_RE = /^<<<\s*['"]?(\w+)['"]?/
/** Offset just past a heredoc / nowdoc opened at `i`: the closing line led by its identifier, else the source end. */
function heredocEnd(src: string, i: number, id: string): number {
  for (let nl = src.indexOf('\n', i); nl >= 0; nl = src.indexOf('\n', nl + 1)) {
    const lead = skipBlank(src, nl + 1)
    if (src.startsWith(id, lead) && !/\w/.test(src[lead + id.length] ?? '')) return lead + id.length
  }
  return src.length
}
const lineEndOf = (s: string, i: number): number => {
  const nl = s.indexOf('\n', i)
  return nl < 0 ? s.length : nl
}
const skipBlank = (s: string, i: number): number => {
  while (s[i] === ' ' || s[i] === '\t') i += 1
  return i
}

/** `src` with comments, inline HTML and string / heredoc bodies blanked (offsets and newlines preserved). */
function maskPhp(src: string): Masked {
  const lits = new Map<number, string>()
  let out = ''
  let i = 0
  let php = !src.includes('<?') // a tag-less fragment is all code
  while (i < src.length) {
    if (!php) {
      const open = src.indexOf('<?', i)
      const stop =
        open < 0
          ? src.length
          : open + (src.startsWith('<?php', open) ? 5 : src.startsWith('<?=', open) ? 3 : 2)
      out += blank(src.slice(i, stop))
      i = stop
      php = true
      continue
    }
    const c = src[i]!
    const two = src.slice(i, i + 2)
    if (two === '?>') {
      out += '  '
      i += 2
      php = false
    } else if (two === '//' || (c === '#' && src[i + 1] !== '[')) {
      let e = i
      while (e < src.length && src[e] !== '\n' && !src.startsWith('?>', e)) e += 1
      out += blank(src.slice(i, e))
      i = e
    } else if (two === '/*') {
      const e = src.indexOf('*/', i + 2)
      const stop = e < 0 ? src.length : e + 2
      out += blank(src.slice(i, stop))
      i = stop
    } else if (c === "'" || c === '"') {
      let e = i + 1
      while (e < src.length && src[e] !== c) e += src[e] === '\\' ? 2 : 1
      lits.set(i, src.slice(i + 1, e))
      out += c + blank(src.slice(i + 1, e)) + (e < src.length ? c : '')
      i = e + 1
    } else if (src.startsWith('<<<', i)) {
      const id = HEREDOC_HEAD_RE.exec(src.slice(i, lineEndOf(src, i)))?.[1]
      const stop = id === undefined ? i + 3 : heredocEnd(src, i, id)
      out += blank(src.slice(i, stop))
      i = stop
    } else {
      out += c
      i += 1
    }
  }
  return { code: out, lits }
}

const PAIRS: Readonly<Record<string, string>> = { '(': ')', '[': ']', '{': '}' }

/** Offset of the bracket closing the one at `open` (masked code), else -1. */
function closeOf(code: string, open: number): number {
  const stack: string[] = []
  for (let i = open; i < code.length; i += 1) {
    const c = code[i]!
    if (PAIRS[c]) stack.push(PAIRS[c]!)
    else if (c === ')' || c === ']' || c === '}') {
      if (stack.pop() !== c) return -1
      if (stack.length === 0) return i
    }
  }
  return -1
}

const skipWs = (code: string, i: number): number => {
  while (i < code.length && /\s/.test(code[i]!)) i += 1
  return i
}
/** `re` (a sticky `/y` literal) matched exactly at offset `i`. */
const sticky = (re: RegExp, code: string, i: number): RegExpExecArray | null => {
  re.lastIndex = i
  return re.exec(code)
}

/** End offset (exclusive) of a simple statement starting at `i`: its `;` at bracket depth 0, or `to`. */
function simpleEnd(code: string, i: number, to: number): number {
  for (let k = i; k < to; k += 1) {
    const c = code[k]!
    if (c === ';') return k + 1
    if (PAIRS[c]) {
      const e = closeOf(code, k)
      if (e < 0 || e >= to) return to
      k = e
    } else if (c === '}') return k
  }
  return to
}

const IF_Y = /if\b/y
const SWITCH_Y = /switch\s*\(/y
const ELSE_IF_Y = /else\s*if\b|elseif\b/y
const ELSE_Y = /else\b/y
const CASE_Y = /case\b|default\b/y
/** A declaration head after any modifier words (`public static function`, `final class`). */
const DECL_Y = /(?:(?!return\b)[a-z]+\s+)*(function|class|interface|trait|enum)\b/y
const COMPOUND_Y = /(?:for|foreach|while)\s*\(/y
const DO_Y = /do\b/y
const TRY_Y = /try\b/y
const CATCH_Y = /catch\s*\(/y
const FINALLY_Y = /finally\b/y
const ALT_SYNTAX_END_RE = /\bend(?:if|switch|foreach|for|while)\s*;/g

/** Statement parser over one masked source. */
function parserOf(m: Masked): (from: number, to: number) => Stmt[] {
  const { code } = m
  /** `(span)` header + body at `i` (`if (c) body`, `while (c) body`): [cond span, body, next offset]. */
  const headedBody = (i: number, to: number): [Span, readonly Stmt[], number] | null => {
    const open = code.indexOf('(', i)
    const close = open < 0 ? -1 : closeOf(code, open)
    if (close < 0 || close >= to) return null
    const [body, next] = bodyAt(close + 1, to)
    return [[open + 1, close], body, next]
  }
  /** A `{ block }` or single statement body at `i`: [statements, next offset]. */
  const bodyAt = (i: number, to: number): [readonly Stmt[], number] => {
    const at = skipWs(code, i)
    if (code[at] === '{') {
      const e = closeOf(code, at)
      if (e < 0 || e >= to) return [[], to]
      return [statements(at + 1, e), e + 1]
    }
    if (code[at] === ':') {
      // Alternative syntax (`if (c): ... endif;`): opaque, its statements unparsed (dominance fails closed).
      ALT_SYNTAX_END_RE.lastIndex = at
      const end = ALT_SYNTAX_END_RE.exec(code)
      const e = end && end.index < to ? end.index + end[0].length : to
      return [[{ kind: 'compound', span: [at, e], bodies: [] }], e]
    }
    const one = statementAt(at, to)
    return one ? [[one], one.span[1]] : [[], to]
  }
  const ifAt = (i: number, to: number): Stmt | null => {
    const first = headedBody(i, to)
    if (!first) return null
    const arms: Arm[] = [{ cond: first[0], body: first[1] }]
    let next = first[2]
    for (;;) {
      const at = skipWs(code, next)
      const elif = sticky(ELSE_IF_Y, code, at)
      if (elif) {
        const h = headedBody(at + elif[0].length, to)
        if (!h) break
        arms.push({ cond: h[0], body: h[1] })
        next = h[2]
        continue
      }
      if (sticky(ELSE_Y, code, at)) {
        const [body, e] = bodyAt(at + 4, to)
        arms.push({ cond: null, body })
        next = e
      }
      break
    }
    return { kind: 'if', span: [i, next], arms }
  }
  const switchAt = (i: number, to: number): Stmt | null => {
    const open = code.indexOf('(', i)
    const close = open < 0 ? -1 : closeOf(code, open)
    const bo = close < 0 ? -1 : skipWs(code, close + 1)
    const bc = bo >= 0 && code[bo] === '{' ? closeOf(code, bo) : -1
    if (bc < 0 || bc >= to) return null
    const cases: (readonly Stmt[])[] = []
    let segStart = -1
    for (let k = bo + 1; k < bc;) {
      const at = skipWs(code, k)
      if (at >= bc) break
      const lab = sticky(CASE_Y, code, at)
      if (!lab) {
        const s = statementAt(at, bc)
        k = s ? s.span[1] : bc
        continue
      }
      if (segStart >= 0 && code.slice(segStart, at).trim()) cases.push(statements(segStart, at))
      let colon = at + lab[0].length
      while (
        colon < bc &&
        !(/[:;]/.test(code[colon]!) && code[colon + 1] !== ':' && code[colon - 1] !== ':')
      )
        colon += 1
      segStart = colon + 1
      k = colon + 1
    }
    if (segStart >= 0) cases.push(statements(segStart, bc))
    return { kind: 'switch', span: [i, bc + 1], cases }
  }
  const tryAt = (i: number, to: number): Stmt => {
    const [body, bodyEnd] = bodyAt(i + 3, to)
    const catches: (readonly Stmt[])[] = []
    let fin: readonly Stmt[] | null = null
    let e = bodyEnd
    for (;;) {
      const at = skipWs(code, e)
      if (fin === null && sticky(CATCH_Y, code, at)) {
        const h = headedBody(at, to)
        if (!h) break
        catches.push(h[1])
        e = h[2]
      } else if (fin === null && sticky(FINALLY_Y, code, at)) {
        ;[fin, e] = bodyAt(at + 7, to)
      } else break
    }
    return { kind: 'try', span: [i, e], body, catches, finally: fin }
  }
  /** One statement starting at offset `i` (already past whitespace), or null at a block end. */
  const statementAt = (i: number, to: number): Stmt | null => {
    if (i >= to || code[i] === '}') return null
    const simple = (): Stmt => ({
      kind: 'simple',
      span: [i, Math.max(simpleEnd(code, i, to), i + 1)],
    })
    if (sticky(IF_Y, code, i)) return ifAt(i, to) ?? simple()
    if (sticky(SWITCH_Y, code, i)) return switchAt(i, to) ?? simple()
    const decl = sticky(DECL_Y, code, i)
    if (decl) {
      const semi = code.indexOf(';', i),
        open = code.indexOf('{', i)
      if (open >= 0 && open < to && (semi < 0 || open < semi || decl[1] !== 'function')) {
        const e = closeOf(code, open)
        if (e >= 0 && e < to)
          return { kind: 'scope', span: [i, e + 1], body: statements(open + 1, e) }
      }
    }
    if (sticky(COMPOUND_Y, code, i)) {
      const h = headedBody(i, to)
      if (h) return { kind: 'compound', span: [i, h[2]], bodies: [h[1]] }
    }
    if (sticky(DO_Y, code, i)) {
      const [body, e] = bodyAt(i + 2, to)
      return { kind: 'compound', span: [i, simpleEnd(code, e, to)], bodies: [body] }
    }
    if (sticky(TRY_Y, code, i)) return tryAt(i, to)
    if (code[i] === '{') {
      const [body, e] = bodyAt(i, to)
      return { kind: 'compound', span: [i, e], bodies: [body] }
    }
    return simple()
  }
  const statements = (from: number, to: number): Stmt[] => {
    const out: Stmt[] = []
    for (let i = skipWs(code, from); i < to; i = skipWs(code, i)) {
      const s = statementAt(i, to)
      if (!s) break
      out.push(s)
      i = s.span[1]
    }
    return out
  }
  return statements
}

// ---- guard grammar ----------------------------------------------------------------------------------------------

const NATIVE_DENY_RE =
  /^(?:(?:exit|die)\b|throw\b|return\b(?!\s*(?:true|TRUE)\s*;)|http_response_code\s*\(\s*40[13]\s*\))/
const CALL_STMT_RE = /^(?:\$\w+\s*->\s*|\\?[A-Za-z_][\w\\]*\s*::\s*)?([A-Za-z_]\w*)\s*\(/
/** Argument tokens that are literal (masked strings, numbers, constants, `true`): anything else reads a value. */
const LITERAL_ARGS_RE =
  /^(?:\s|,|(['"])\s*\1|-?\d+(?:\.\d+)?|\\?[A-Za-z_][\w\\]*(?:::[A-Za-z_]\w*)?)*$/
const PRED_HEAD_Y =
  /(\$\w+)\s*(?:->\s*(\w+)|\[\s*(['"])\s*\3\s*\])|(?!(?:isset|empty|is_\w+)\s*\()([A-Za-z_]\w*)\s*(?=\()/y

/** The negated principal predicate of a guard condition, else null (connectives, comparisons, nested negation). */
function predicateOf(m: Masked, cond: Span): { member: string; literalArgs: boolean } | null {
  let a = skipWs(m.code, cond[0])
  let b = cond[1]
  while (b > a && /\s/.test(m.code[b - 1]!)) b -= 1
  if (m.code[a] !== '!') return null
  a = skipWs(m.code, a + 1)
  while (m.code[a] === '(' && closeOf(m.code, a) === b - 1) {
    a = skipWs(m.code, a + 1)
    b -= 1
    while (b > a && /\s/.test(m.code[b - 1]!)) b -= 1
  }
  const h = sticky(PRED_HEAD_Y, m.code, a)
  if (!h) return null
  const receiver = h[1] ?? null
  const member = h[2] ?? (h[3] ? m.lits.get(m.code.indexOf(h[3], a)) : h[4]) ?? ''
  if (!/^\w+$/.test(member)) return null
  let k = skipWs(m.code, a + h[0].length)
  let literalArgs = true
  if (m.code[k] === '(') {
    const e = closeOf(m.code, k)
    if (e < 0 || e >= b) return null
    literalArgs = LITERAL_ARGS_RE.test(m.code.slice(k + 1, e))
    k = skipWs(m.code, e + 1)
  } else if (receiver === null) return null
  return k === b ? { member, literalArgs } : null
}

/** Statements that always leave a `catch` (never `http_response_code(...)`, which falls through past the `try`). */
const CATCH_EXIT_RE = /^(?:(?:exit|die)\b|throw\b|return\b(?!\s*(?:true|TRUE)\s*;))/

function denyOf(
  code: string,
  body: readonly Stmt[],
  native: RegExp = NATIVE_DENY_RE,
): PhpGuardDeny {
  const callees: string[] = []
  for (const s of body) {
    if (s.kind !== 'simple') continue
    const t = code.slice(s.span[0], s.span[1]).trim()
    if (native.test(t)) return { kind: 'native' }
    const c = CALL_STMT_RE.exec(t)
    if (c) callees.push(c[1]!)
  }
  return callees.length > 0 ? { kind: 'calls', callees } : { kind: 'none' }
}

const NONE: PhpGuardDeny = { kind: 'none' }
/**
 * Both exits at once: `native` is neutral, `none` absorbs, and two call sets keep only callees both name (each side's
 * `calls` holds when one of its unconditional callees always exits, so a shared one makes both hold).
 */
function joinDeny(a: PhpGuardDeny, b: PhpGuardDeny): PhpGuardDeny {
  if (a.kind === 'native') return b
  if (b.kind === 'native') return a
  if (a.kind === 'none' || b.kind === 'none') return NONE
  const callees = a.callees.filter(c => b.callees.includes(c))
  return callees.length > 0 ? { kind: 'calls', callees } : NONE
}

/** Collects the principal guards of `body` (and every nested block); `tries` are the enclosing `try` bodies' exits. */
function walk(
  m: Masked,
  body: readonly Stmt[],
  tries: readonly TryExit[],
  guards: PhpPrincipalGuard[],
): void {
  const lineOf = (off: number): number => m.code.slice(0, off).split('\n').length
  for (const s of body) {
    if (s.kind === 'scope') walk(m, s.body, [], guards)
    else if (s.kind === 'compound') for (const b of s.bodies) walk(m, b, tries, guards)
    else if (s.kind === 'switch') for (const c of s.cases) walk(m, c, tries, guards)
    else if (s.kind === 'try') {
      const exit = s.catches
        .map(c => denyOf(m.code, c, CATCH_EXIT_RE))
        .reduce(joinDeny, { kind: 'native' })
      walk(m, s.body, [...tries, exit], guards)
      for (const b of s.finally ? [...s.catches, s.finally] : s.catches) walk(m, b, tries, guards)
    } else if (s.kind === 'if') {
      const [first] = s.arms
      const pred = first?.cond ? predicateOf(m, first.cond) : null
      if (first?.cond && pred)
        guards.push({
          line: lineOf(s.span[0]),
          headEnd: lineOf(first.cond[1]),
          member: pred.member,
          literalArgs: pred.literalArgs,
          deny: tries.reduce(
            (d, exit) => (exit.kind !== 'none' ? joinDeny(d, exit) : d),
            denyOf(m.code, first.body),
          ),
        })
      for (const arm of s.arms) walk(m, arm.body, tries, guards)
    }
  }
}

/** Parsed structural view of one PHP snippet: its principal guards in source order (outer before nested). */
export interface PhpStructure {
  readonly guards: readonly PhpPrincipalGuard[]
}

export function phpStructureOf(source: string): PhpStructure {
  const masked = maskPhp(source)
  const guards: PhpPrincipalGuard[] = []
  walk(masked, parserOf(masked)(0, masked.code.length), [], guards)
  return { guards }
}

/** The principal guard whose `if` header spans `line` (an `if` opening snippet parses as a whole file). */
export const phpGuardAtLine = (s: PhpStructure, line: number): PhpPrincipalGuard | undefined =>
  s.guards.find(g => g.line <= line && line <= g.headEnd)
