/**
 * Line-preserving dead-code mask for static guard / deny-signal scans (language grammar only, zero target-app identifiers,
 * zero policy-file dependencies). `maskDeadCode` blanks full-line comments, constant-false branches
 * (`if (false) { throw new ForbiddenException() }`), and statements after an unconditional `return` / `throw` in the same
 * block, so a dead check never reads as live code. Line count and every live character's offset are unchanged. The string /
 * brace / statement lexing helpers are shared with the guard body verdicts in `guard-body-liveness.ts`.
 */

export const BLOCK_OPEN = '{',
  BLOCK_CLOSE = '}'
/** Constant-false branch headers: C-family `if (false)`, Go / Python / Ruby `if false {` / `if False:` / `if 0`. */
const FALSY_IF_PAREN_RE =
  /\bif\s*\(\s*(?:false|0|null|undefined|nil|None|False|!\s*true|!\s*1)\s*\)/g
const FALSY_IF_BARE_RE = /\bif\s+(?:false|False|0|None|nil)\s*(?=[{:]|$)/gm
/** Constant-true branch prefix (`if (true) return true`): its consequent is unconditional. */
const TRUTHY_IF_PREFIX_RE =
  /^(?:if\s*\(\s*(?:true|1|!\s*0|!\s*false)\s*\)|if\s+(?:true|True|1)\s*[:{]?)\s*/
const EXIT_STMT_RE = /^(?:return|throw|raise)\b/
/** Unbraced conditional / loop headers whose next statement is not unconditional. */
const COND_HEADER_WORD_RE = /\b(?:if|for|while|with|elif|foreach|catch)\s*$/
const POSTFIX_COND_RE = /\s(?:if|unless)\s/
/** A line ending in an operator / opener, or a next line starting with one, continues the statement. */
const CONTINUES_LINE_RE = /[([{,=+\-*/&|?:.]/
const CONTINUATION_START_RE = /^(?:\.|\?|:|&&|\|\||\+)/
const HOISTED_FN_RE = /^\s*(?:export\s+)?(?:async\s+)?function\b/m

function maskRange(chars: string[], from: number, to: number): void {
  for (let k = Math.max(0, from); k < Math.min(chars.length, to); k += 1)
    if (chars[k] !== '\n') chars[k] = ' '
}

/** Index just past a string literal starting at `i` (quote at `i`), or `i + 1` when unterminated on the line. */
export function skipString(text: string, i: number): number {
  const q = text[i]!
  for (let k = i + 1; k < text.length; k += 1) {
    const c = text[k]!
    if (c === '\\') {
      k += 1
      continue
    }
    if (c === q) return k + 1
    if (c === '\n' && q !== '`') return k
  }
  return text.length
}

/** Index of the `}` matching the `{` at `open` (strings skipped), or -1. */
export function matchBrace(text: string, open: number): number {
  let depth = 0
  for (let k = open; k < text.length; k += 1) {
    const c = text[k]!
    if (c === '"' || c === "'" || c === '`') {
      k = skipString(text, k) - 1
      continue
    }
    if (c === BLOCK_OPEN) depth += 1
    else if (c === BLOCK_CLOSE && (depth -= 1) === 0) return k
  }
  return -1
}

/** End (exclusive) of the statement starting at `start`: `;` or a line break at nesting 0 not continued by an operator. */
export function statementEnd(text: string, start: number): number {
  let depth = 0
  for (let k = start; k < text.length; k += 1) {
    const c = text[k]!
    if (c === '"' || c === "'" || c === '`') {
      k = skipString(text, k) - 1
      continue
    }
    if (c === '(' || c === '[' || c === BLOCK_OPEN) depth += 1
    else if (c === ')' || c === ']' || c === BLOCK_CLOSE) {
      if ((depth -= 1) < 0) return k
    } else if (depth === 0 && c === ';') return k + 1
    else if (depth === 0 && c === '\n') {
      let b = k - 1,
        a = k + 1
      while (b > start && /\s/.test(text[b]!)) b -= 1
      while (a < text.length && /\s/.test(text[a]!)) a += 1
      if (
        !CONTINUES_LINE_RE.test(text[b] ?? '') &&
        !CONTINUATION_START_RE.test(text.slice(a, a + 2))
      )
        return k
    }
  }
  return text.length
}

const lineStartOf = (text: string, i: number): number => text.lastIndexOf('\n', i - 1) + 1
const indentOf = (text: string, lineStart: number): number => {
  let k = lineStart
  while (text[k] === ' ' || text[k] === '\t') k += 1
  return k - lineStart
}

/** First line start after `from` whose indentation is <= `indent` (non-blank), else text length. */
function dedentAfter(text: string, from: number, indent: number): number {
  let ls = text.indexOf('\n', from)
  while (ls >= 0) {
    const start = ls + 1,
      eol = text.indexOf('\n', start),
      line = text.slice(start, eol < 0 ? text.length : eol)
    if (line.trim() && indentOf(text, start) <= indent) return start
    ls = eol
  }
  return text.length
}

/** True when the statement at `pos` is the body of an unbraced conditional / loop / `else` / `case:` / arrow. */
function isGuardedStatement(text: string, pos: number): boolean {
  let k = pos - 1
  while (k >= 0 && /\s/.test(text[k]!)) k -= 1
  if (k < 0) return false
  const c = text[k]!
  if (c === ':')
    return !/^\s*(?:async\s+)?(?:def|class)\b/.test(text.slice(lineStartOf(text, k), k)) // `def f():` opens a body
  if (text.slice(Math.max(0, k - 1), k + 1) === '=>') return true
  if (/\b(?:else|do)$/.test(text.slice(Math.max(0, k - 4), k + 1))) return true
  if (c !== ')') return false
  for (let depth = 0; k >= 0; k -= 1) {
    if (text[k] === ')') depth += 1
    else if (text[k] === '(' && (depth -= 1) === 0)
      return COND_HEADER_WORD_RE.test(text.slice(Math.max(0, k - 12), k))
  }
  return false
}

/** Mask full-line comments (`//`, `/* … *\/`, `# `) so commented-out checks never read as live code. */
function maskComments(text: string, chars: string[]): void {
  let pos = 0
  for (const line of text.split('\n')) {
    const t = line.trimStart(),
      at = pos + (line.length - t.length)
    if (t.startsWith('//') || t.startsWith('# ') || t === '#')
      maskRange(chars, at, pos + line.length)
    else if (t.startsWith('/*')) {
      const close = text.indexOf('*/', at + 2)
      maskRange(chars, at, close < 0 ? text.length : close + 2)
    }
    pos += line.length + 1
  }
}

/** Mask constant-false branches; an attached `else` keyword is masked too so the else body stays live as a bare block. */
function maskFalsyBranches(text: string, chars: string[]): void {
  const live = chars.join('')
  for (const re of [FALSY_IF_PAREN_RE, FALSY_IF_BARE_RE]) {
    for (const m of live.matchAll(re)) {
      const start = m.index,
        headEnd = start + m[0].length
      if (chars[start] === ' ') continue
      let k = headEnd
      while (k < text.length && (text[k] === ' ' || text[k] === '\t')) k += 1
      if (text[k] === BLOCK_OPEN) {
        const close = matchBrace(text, k)
        if (close < 0) continue
        maskRange(chars, start, close + 1)
        const elseM = /^\s*else\b/.exec(text.slice(close + 1, close + 64))
        if (elseM) maskRange(chars, close + 1, close + 1 + elseM[0].length)
      } else if (text[k] === ':') {
        const ls = lineStartOf(text, start)
        maskRange(chars, start, dedentAfter(text, k, indentOf(text, ls)))
      } else {
        const rest = text
          .slice(k, text.indexOf('\n', k) < 0 ? text.length : text.indexOf('\n', k))
          .trim()
        const stmtStart = rest ? k : k + (/^\s*/.exec(text.slice(k))?.[0].length ?? 0)
        if (!rest && stmtStart >= text.length) continue
        maskRange(chars, start, statementEnd(text, stmtStart))
      }
    }
  }
}

/** Mask statements after an unconditional `return` / `throw` / `raise` up to the end of its block (brace or dedent). */
function maskUnreachable(text: string, chars: string[]): void {
  const live = chars.join('')
  let pos = 0
  for (const line of live.split('\n')) {
    const trimmed = line.trimStart(),
      lineAt = pos + (line.length - trimmed.length)
    pos += line.length + 1
    // `if (true) return x` exits unconditionally too: its consequent starts after the constant-true header.
    const truthy = TRUTHY_IF_PREFIX_RE.exec(trimmed)?.[0] ?? '',
      stmt = trimmed.slice(truthy.length),
      at = lineAt + truthy.length
    if (
      !EXIT_STMT_RE.test(stmt) ||
      POSTFIX_COND_RE.test(stmt) ||
      (!truthy && isGuardedStatement(live, at))
    )
      continue
    const end = statementEnd(live, at)
    if (end >= live.length) continue
    const blockEnd = Math.min(
      dedentAfter(live, end, indentOf(live, lineStartOf(live, lineAt)) - 1),
      closingBraceAfter(live, end),
    )
    // Hoisted JS function declarations after the exit stay callable: never mask a range that declares one.
    if (blockEnd > end && !HOISTED_FN_RE.test(live.slice(end, blockEnd)))
      maskRange(chars, end, blockEnd)
  }
}

/** Position of the `}` closing the block that contains `from` (strings skipped), else text length. */
function closingBraceAfter(text: string, from: number): number {
  let depth = 0
  for (let k = from; k < text.length; k += 1) {
    const c = text[k]!
    if (c === '"' || c === "'" || c === '`') {
      k = skipString(text, k) - 1
      continue
    }
    if (c === BLOCK_OPEN) depth += 1
    else if (c === BLOCK_CLOSE && (depth -= 1) < 0) return k
  }
  return text.length
}

/**
 * Line-preserving copy of `text` with dead code blanked: full-line comments, constant-false branches, and statements
 * after an unconditional exit in the same block. Line count and every live character's offset are unchanged.
 */
export function maskDeadCode(text: string): string {
  if (!text) return text
  const chars = [...text]
  if (chars.length !== text.length) return text // astral code points: offsets would drift; leave untouched (live)
  maskComments(text, chars)
  maskFalsyBranches(text, chars)
  maskUnreachable(text, chars)
  return chars.join('')
}

/** Line-array convenience over `maskDeadCode` (same length, same indexes). */
export const maskDeadCodeLines = (lines: readonly string[]): string[] =>
  maskDeadCode(lines.join('\n')).split('\n')
