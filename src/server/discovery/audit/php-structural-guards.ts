/**
 * Structural PHP guard grammar (`layer: discovery`) shared by the policy-model extractor and the guard-anchor verifier.
 * A string / comment-masking statement walker over one PHP source finds DOMINATING principal guards: an `if` whose sole
 * condition negates one predicate read on a principal receiver (`!$cur->isAdministrator()`, `!$cur->editUsers()`,
 * `!$_SESSION['k']`, `!accessible('k')`) and whose consequent exits (`exit` / `die` / `throw` / `return` /
 * `http_response_code(401|403)`, or a call the caller resolves to an in-repo body that always exits). Grammar only: no
 * framework or method-name vocabulary.
 *
 *   - Entity binding: a predicate whose arguments are not all literals (`->canEdit($user)`) checks one object, never a
 *     role (`entity_binding_guard`).
 *   - Dominance: a guard nested in a non-dispatch conditional / loop, or preceded in its block by a statement that can
 *     leave it (`exit` / `return` / `break` / `continue`), guards only some requests and never binds an operation.
 *   - `try` bodies: a guard in a `try` body dominates only when EVERY `catch` of every enclosing `try` exits
 *     (`exit` / `die` / `throw` / non-`true` `return`, or an unconditional call the caller resolves to an always-exiting
 *     body); a swallowing catch resumes after the `try` with the guard skipped. The catches' exits join the guard's deny
 *     (a thrown deny is only as final as the handler catching it). Catch / finally bodies stay plain branches.
 *   - Dispatch binding: a guard inside a request-parameter dispatch branch (`switch ($getMode) { case 'delete': }`,
 *     `if ($_GET['mode'] === 'delete')`) binds only operation keys whose query carries that parameter value, so a
 *     `mode=delete` guard never satisfies an unguarded `mode=save` sibling. An unresolvable dispatch subject binds none.
 *   - Principal tracing: a receiver is session-traced when it is `$_SESSION`, or some assignment in the file or its
 *     literal `require` / `include` closure derives it (transitively) from `$_SESSION`, and no assignment in the
 *     anchored file derives it from request input.
 */
import { posix } from 'node:path'

/** One request-parameter dispatch branch enclosing a statement (`param` null: subject not traced to a parameter). */
export interface PhpDispatch {
  readonly param: string | null
  readonly values: readonly string[]
}

/** How a guard's consequent exits: a native exit, or calls whose in-repo bodies must always exit. */
export type PhpGuardDeny =
  | { readonly kind: 'native' }
  | { readonly kind: 'calls'; readonly callees: readonly string[] }
  | { readonly kind: 'none' }

/** One structural principal guard of a PHP file. */
export interface PhpPrincipalGuard {
  /** 1-based first and last line of the `if (...)` header. */
  readonly line: number
  readonly headEnd: number
  /** Receiver variable (`$cur`, `$_SESSION`), or null for a free predicate function. */
  readonly receiver: string | null
  readonly member: string
  /** False when the predicate reads a non-literal argument: an entity / object check, never a role. */
  readonly literalArgs: boolean
  readonly deny: PhpGuardDeny
  readonly dispatch: readonly PhpDispatch[]
  /** False when the guard sits in a non-dispatch branch or a preceding sibling statement can leave its block. */
  readonly dominates: boolean
  readonly text: string
}

type Span = readonly [number, number]
type Frame =
  | { readonly kind: 'dispatch'; readonly d: PhpDispatch }
  | { readonly kind: 'branch' }
  /** A `try` body; `exit` joins how its catches exit (`none`: some catch can fall through past the `try`). */
  | { readonly kind: 'try'; readonly exit: PhpGuardDeny }
type Stmt =
  | { readonly kind: 'if'; readonly span: Span; readonly arms: readonly Arm[] }
  | {
      readonly kind: 'switch'
      readonly span: Span
      readonly subject: Span
      readonly cases: readonly Case[]
    }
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
interface Case {
  /** Literal label values; `null` marks `default` or a non-literal label (never a resolvable dispatch). */
  readonly labels: readonly (string | null)[]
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
export function maskPhp(src: string): Masked {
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
const LABEL_LITERAL_RE = /^(['"])\s*\1$/

/** Statement parser over one masked source (literal values read from its `lits`). */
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
    const cases: Case[] = []
    let labels: (string | null)[] = []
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
      if (segStart >= 0 && code.slice(segStart, at).trim()) {
        cases.push({ labels, body: statements(segStart, at) })
        labels = []
      }
      const from = at + lab[0].length
      let colon = from
      while (
        colon < bc &&
        !(/[:;]/.test(code[colon]!) && code[colon + 1] !== ':' && code[colon - 1] !== ':')
      )
        colon += 1
      const lead = skipWs(code, from)
      const literal = lab[0] === 'case' && LABEL_LITERAL_RE.test(code.slice(lead, colon).trim())
      labels.push(literal ? (m.lits.get(lead) ?? null) : null)
      segStart = colon + 1
      k = colon + 1
    }
    if (segStart >= 0) cases.push({ labels, body: statements(segStart, bc) })
    return { kind: 'switch', span: [i, bc + 1], subject: [open + 1, close], cases }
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

// ---- guard / dispatch grammar ----------------------------------------------------------------------------------

const REQUEST_RE = /\$_(?:GET|POST|REQUEST)\b/
const LEAVES_RE = /\b(?:exit|die|return|break|continue)\b/
const NATIVE_DENY_RE =
  /^(?:(?:exit|die)\b|throw\b|return\b(?!\s*(?:true|TRUE)\s*;)|http_response_code\s*\(\s*40[13]\s*\))/
const CALL_STMT_RE = /^(?:\$\w+\s*->\s*|\\?[A-Za-z_][\w\\]*\s*::\s*)?([A-Za-z_]\w*)\s*\(/
/** Argument tokens that are literal (masked strings, numbers, constants, `true`): anything else reads a value. */
const LITERAL_ARGS_RE =
  /^(?:\s|,|(['"])\s*\1|-?\d+(?:\.\d+)?|\\?[A-Za-z_][\w\\]*(?:::[A-Za-z_]\w*)?)*$/
const PRED_HEAD_Y =
  /(\$\w+)\s*(?:->\s*(\w+)|\[\s*(['"])\s*\3\s*\])|(?!(?:isset|empty|is_\w+)\s*\()([A-Za-z_]\w*)\s*(?=\()/y

/** The negated principal predicate of a guard condition, else null (connectives, comparisons, nested negation). */
function predicateOf(
  m: Masked,
  cond: Span,
): { receiver: string | null; member: string; literalArgs: boolean } | null {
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
  return k === b ? { receiver, member, literalArgs } : null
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

const ASSIGN_RE = /(\$\w+)\s*=(?![=>])/g
const DIRECT_PARAM_RE = /^(\s*)\$_(?:GET|POST|REQUEST)\s*\[\s*['"]/
const VAR_SUBJECT_RE = /^\s*(\$\w+)\s*$/
const LEFT_DISPATCH_RE = /^\s*(\$\w+(?:\s*\[\s*(['"])\s*\2\s*\])?)\s*={2,3}\s*(['"])\s*\3\s*$/
const RIGHT_DISPATCH_RE = /^(\s*)(['"])\s*\2\s*={2,3}\s*(\$\w+(?:\s*\[\s*(['"])\s*\4\s*\])?)\s*$/

/** Assignments of masked code: assigned variable and its right-hand side span. */
const assignmentsOf = (code: string): { name: string; from: number; to: number }[] =>
  [...code.matchAll(ASSIGN_RE)].map(a => {
    const from = a.index + a[0].length
    return { name: a[1]!, from, to: simpleEnd(code, from, code.length) }
  })

/**
 * Request parameter a dispatch subject span reads: `$_GET['mode']`, or a `$v` every assignment of which reads one
 * request superglobal parameter (`$_GET['mode']`, `f($_GET, 'mode', ...)`); else null (never resolvable).
 */
function paramOf(m: Masked, subject: Span): string | null {
  const t = m.code.slice(subject[0], subject[1])
  const direct = DIRECT_PARAM_RE.exec(t)
  if (direct) return m.lits.get(subject[0] + direct[0].length - 1) ?? null
  const v = VAR_SUBJECT_RE.exec(t)?.[1]
  if (!v) return null
  const params = new Set<string>()
  for (const a of assignmentsOf(m.code)) {
    if (a.name !== v) continue
    const rhs = m.code.slice(a.from, a.to)
    const g = REQUEST_RE.exec(rhs)
    const q = g ? /['"]/.exec(rhs.slice(g.index)) : null
    const lit = g && q ? m.lits.get(a.from + g.index + q.index) : undefined
    if (lit === undefined) return null
    params.add(lit)
  }
  return params.size === 1 ? [...params][0]! : null
}

/** Dispatch frame of an `if` arm condition (`$x === 'v'` / `'v' == $x`), else a plain branch. */
function armFrame(m: Masked, cond: Span): Frame {
  const t = m.code.slice(cond[0], cond[1])
  const l = LEFT_DISPATCH_RE.exec(t)
  const r = l ? null : RIGHT_DISPATCH_RE.exec(t)
  let subject: Span, litAt: number
  if (l) {
    const s0 = cond[0] + t.indexOf(l[1]!)
    subject = [s0, s0 + l[1]!.length]
    litAt = cond[0] + t.lastIndexOf(l[3]!, t.lastIndexOf(l[3]!) - 1)
  } else if (r) {
    litAt = cond[0] + r[1]!.length
    const s0 = cond[0] + t.lastIndexOf(r[3]!)
    subject = [s0, s0 + r[3]!.length]
  } else return { kind: 'branch' }
  const value = m.lits.get(litAt)
  if (value === undefined) return { kind: 'branch' }
  return { kind: 'dispatch', d: { param: paramOf(m, subject), values: [value] } }
}

interface Visit {
  readonly frames: readonly Frame[]
  readonly exitedBefore: boolean
}
/** Statement spans with their enclosing frames (for dispatch binding of any guard line). */
interface Placed {
  readonly span: Span
  readonly frames: readonly Frame[]
  /**
   * Index in `placed` of the first statement of the block (one arm / case / body) holding this one: siblings share it,
   * while the arms of one `if` / `switch` (same frames depth) never do.
   */
  readonly block: number
}

function walk(
  m: Masked,
  body: readonly Stmt[],
  v: Visit,
  guards: PhpPrincipalGuard[],
  placed: Placed[],
): void {
  let exitedBefore = v.exitedBefore
  const lineOf = (off: number): number => m.code.slice(0, off).split('\n').length
  const block = placed.length
  for (const s of body) {
    placed.push({ span: s.span, frames: v.frames, block })
    let isGuard = false
    if (s.kind === 'scope') walk(m, s.body, { frames: [], exitedBefore: false }, guards, placed)
    else if (s.kind === 'compound')
      for (const b of s.bodies)
        walk(m, b, { frames: [...v.frames, { kind: 'branch' }], exitedBefore }, guards, placed)
    else if (s.kind === 'try') {
      const exit = s.catches
        .map(c => denyOf(m.code, c, CATCH_EXIT_RE))
        .reduce(joinDeny, { kind: 'native' })
      walk(
        m,
        s.body,
        { frames: [...v.frames, { kind: 'try', exit }], exitedBefore },
        guards,
        placed,
      )
      for (const b of s.finally ? [...s.catches, s.finally] : s.catches)
        walk(m, b, { frames: [...v.frames, { kind: 'branch' }], exitedBefore }, guards, placed)
    } else if (s.kind === 'switch') {
      const param = paramOf(m, s.subject)
      for (const c of s.cases) {
        const literal = c.labels.every((x): x is string => x !== null)
        const frame: Frame = literal
          ? { kind: 'dispatch', d: { param, values: c.labels } }
          : { kind: 'branch' }
        walk(m, c.body, { frames: [...v.frames, frame], exitedBefore }, guards, placed)
      }
    } else if (s.kind === 'if') {
      const [first] = s.arms
      const pred = first?.cond ? predicateOf(m, first.cond) : null
      if (first?.cond && pred) {
        const own = denyOf(m.code, first.body)
        isGuard = own.kind !== 'none'
        const deny = v.frames.reduce(
          (d, f) => (f.kind === 'try' && f.exit.kind !== 'none' ? joinDeny(d, f.exit) : d),
          own,
        )
        guards.push({
          line: lineOf(s.span[0]),
          headEnd: lineOf(first.cond[1]),
          ...pred,
          deny,
          dispatch: v.frames.flatMap(f => (f.kind === 'dispatch' ? [f.d] : [])),
          dominates:
            !exitedBefore &&
            v.frames.every(
              f => f.kind === 'dispatch' || (f.kind === 'try' && f.exit.kind !== 'none'),
            ),
          text: m.code
            .slice(s.span[0], first.cond[1] + 1)
            .replace(/\s+/g, ' ')
            .trim(),
        })
      }
      for (const arm of s.arms) {
        const frame =
          arm.cond && arm === first ? armFrame(m, arm.cond) : { kind: 'branch' as const }
        walk(m, arm.body, { frames: [...v.frames, frame], exitedBefore }, guards, placed)
      }
    }
    if (!isGuard && s.kind !== 'scope' && LEAVES_RE.test(m.code.slice(s.span[0], s.span[1])))
      exitedBefore = true
  }
}

/** Parsed structural view of one PHP source: principal guards and every statement's enclosing frames. */
export interface PhpStructure {
  readonly masked: Masked
  readonly guards: readonly PhpPrincipalGuard[]
  readonly placed: readonly Placed[]
}

export function phpStructureOf(source: string): PhpStructure {
  const masked = maskPhp(source)
  const guards: PhpPrincipalGuard[] = [],
    placed: Placed[] = []
  const top = parserOf(masked)(0, masked.code.length)
  walk(masked, top, { frames: [], exitedBefore: false }, guards, placed)
  return { masked, guards, placed }
}

/** The principal guard whose `if` header spans `line` (an `if` opening snippet parses as a whole file). */
export const phpGuardAtLine = (s: PhpStructure, line: number): PhpPrincipalGuard | undefined =>
  s.guards.find(g => g.line <= line && line <= g.headEnd)

/** Dispatch branches enclosing the innermost statement that starts on `line` or spans it. */
export function phpDispatchAt(s: PhpStructure, line: number): readonly PhpDispatch[] {
  const starts =
    s.masked.code
      .split('\n')
      .slice(0, line - 1)
      .join('\n').length + (line > 1 ? 1 : 0)
  const ends = starts + (s.masked.code.split('\n')[line - 1]?.length ?? 0)
  const holding = s.placed
    .filter(p => p.span[0] <= ends && p.span[1] > starts)
    .sort((a, b) => a.span[1] - a.span[0] - (b.span[1] - b.span[0]))[0]
  if (!holding) return []
  return holding.frames.flatMap(f => (f.kind === 'dispatch' ? [f.d] : []))
}

/** True when the operation key's query (`... ?mode=delete`) selects every dispatch branch (a null param never does). */
export function phpDispatchServes(dispatch: readonly PhpDispatch[], operationKey: string): boolean {
  if (dispatch.length === 0) return true
  const q = operationKey.indexOf('?')
  if (q < 0) return false
  const query = new URLSearchParams(operationKey.slice(q + 1).split(/[\s#]/)[0])
  return dispatch.every(d => {
    const v = d.param === null ? undefined : query.getAll(d.param).at(-1)
    return v !== undefined && d.values.includes(v)
  })
}

// ---- principal tracing ------------------------------------------------------------------------------------------

/** Variables an assignment derives (transitively, in file order fixpoint) from a seed expression. */
function taintedVars(code: string, seed: RegExp): Set<string> {
  const assigns = assignmentsOf(code).map(a => ({ name: a.name, rhs: code.slice(a.from, a.to) }))
  const out = new Set<string>()
  for (let grew = true; grew;) {
    grew = false
    for (const a of assigns) {
      if (out.has(a.name)) continue
      if (seed.test(a.rhs) || (a.rhs.match(/\$\w+/g) ?? []).some(x => out.has(x))) {
        out.add(a.name)
        grew = true
      }
    }
  }
  return out
}

const INCLUDE_RE = /\b(?:require|include)(?:_once)?\b\s*\(?([^;]*)/g

/** Repo-relative PHP files a file's literal `require` / `include` statements name (resolved from its directory). */
function includesOf(rel: string, m: Masked): string[] {
  const out: string[] = []
  for (const inc of m.code.matchAll(INCLUDE_RE)) {
    const from = inc.index + inc[0].length - inc[1]!.length
    const lit = [...m.lits.entries()].find(([at]) => at >= from && at < from + inc[1]!.length)?.[1]
    if (!lit || !/\.php$/i.test(lit)) continue
    const p = posix.normalize(posix.join(posix.dirname(rel), lit.replace(/^\/+/, '')))
    if (!p.startsWith('..')) out.push(p)
  }
  return out
}

/**
 * True when `receiver` is a session-derived principal for `rel` (see module doc): `$_SESSION`, or derived from it by
 * an assignment in `rel` or its literal include closure, and never assigned from request input in `rel` itself.
 */
export function phpSessionTraced(
  receiver: string,
  rel: string,
  anchored: PhpStructure,
  readFile: (rel: string) => string | null,
): boolean {
  if (receiver === '$_SESSION') return true
  if (taintedVars(anchored.masked.code, REQUEST_RE).has(receiver)) return false
  return phpSessionVars(rel, anchored, readFile).has(receiver)
}

/** Session-derived variables of `rel` and its literal include closure (cycle-safe; unreadable files bind nothing). */
export function phpSessionVars(
  rel: string,
  anchored: PhpStructure,
  readFile: (rel: string) => string | null,
): Set<string> {
  const seen = new Set<string>([rel]),
    queue: [string, Masked][] = [[rel, anchored.masked]],
    out = new Set<string>()
  for (let item = queue.shift(); item; item = queue.shift()) {
    for (const v of taintedVars(item[1].code, /\$_SESSION\b/)) out.add(v)
    for (const next of includesOf(item[0], item[1])) {
      if (seen.has(next)) continue
      seen.add(next)
      const text = readFile(next)
      if (text !== null) queue.push([next, maskPhp(text)])
    }
  }
  return out
}

/** True when the PHP function / method body declared at `line` of `source` always exits at its top level. */
export function phpBodyAlwaysExits(source: string, line: number): boolean {
  const m = maskPhp(source)
  const at = m.code
    .split('\n')
    .slice(0, line - 1)
    .join('\n').length
  const open = m.code.indexOf('{', at)
  const close = open < 0 ? -1 : closeOf(m.code, open)
  if (close < 0) return false
  return parserOf(m)(open + 1, close).some(
    s =>
      s.kind === 'simple' &&
      /^(?:(?:exit|die)\b|throw\b)/.test(m.code.slice(s.span[0], s.span[1]).trim()),
  )
}

/** True when the body declared at `line` of `source` reads `$_SESSION` or one of `vars` (a `global` principal). */
export function phpBodyReadsSession(
  source: string,
  line: number,
  vars: ReadonlySet<string>,
): boolean {
  const m = maskPhp(source)
  const at = m.code
    .split('\n')
    .slice(0, line - 1)
    .join('\n').length
  const open = m.code.indexOf('{', at)
  const close = open < 0 ? -1 : closeOf(m.code, open)
  if (close < 0) return false
  const body = m.code.slice(open, close)
  return /\$_SESSION\b/.test(body) || (body.match(/\$\w+/g) ?? []).some(v => vars.has(v))
}
