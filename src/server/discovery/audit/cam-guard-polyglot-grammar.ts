/**
 * Language grammar primitives of the polyglot guard-anchor linkage (`cam-guard-polyglot-linkage.ts`, `layer: discovery`):
 * declaration heads, comments, boolean connectives, control-flow exits, indentation blocks and continuation joining of
 * Python / Ruby / Go / PHP / Java source lines. Grammar only: no role, guard or framework vocabulary.
 */
import type { PolicyLanguage } from './policy-model-types.ts'

/** Language definition keywords a polyglot handler declaration line starts with (grammar, not vocabulary). */
export const DECL_HEADS: ReadonlySet<string> = new Set([
  'def',
  'func',
  'fn',
  'fun',
  'function',
  'public',
  'private',
  'protected',
  'internal',
  'static',
  'async',
  'final',
  'override',
  'suspend',
])
export const COMMENT_RE = /^(?:#|\/\/|\/\*|\*|--)/
export const TS_EXT_RE = /^\.[cm]?[jt]sx?$/

/** Boolean connectives of every supported language (operators / keywords: grammar, never vocabulary). */
export const CONNECTIVE_RE = /\|\||&&|\b(?:or|and)\b/
/** A literal set of >= 2 string / symbol members (`('admin', 'agent')`, `[:admin, :agent]`, `%w[admin agent]`). */
export const LITERAL_SET_RE =
  /[[({]\s*(?:(?:'[^']*'|"[^"]*"|:\w+)\s*,\s*)+(?:'[^']*'|"[^"]*"|:\w+)\s*,?\s*[\])}]|%[wiWI][[({]\s*\S+\s+\S+/
/** A statement that grants unconditionally (`return true`, `True`, a bare `true` predicate value). */
export const LITERAL_GRANT_RE = /^(?:return\s+)?(?:true|True|TRUE)\s*;?\s*(?:$|\b(?:if|unless)\b)/
/** Exits that only deny: throwing control flow, Go's `http.Error`, or a numeric 401 / 403 status (grammar only). */
export const DENY_ONLY_RE = /\b(?:raise|throw|abort|panic)\b|\bhttp\.Error\b|\b40[13]\b/
/** Any control-flow exit (a bare `return` after `next(...)` grants, so it alone never proves a denial). */
export const EXIT_RE = /\b(?:return|raise|throw|abort|panic)\b/
/** A live deny exit of a guard branch / modifier statement: any exit (`return` included) or a deny-only signal. */
export const isDenyExit = (s: string): boolean => EXIT_RE.test(s) || DENY_ONLY_RE.test(s)
export const CONDITIONAL_HEAD_RE = /^(?:\}\s*)?(?:if|unless|elif|elsif|else\s+if)\b/
export const MODIFIER_RE = /\s(?:if|unless)\s/
const CONTINUES_RE = /(?:\|\||&&|\b(?:or|and)|[(,\\]|\b(?:if|unless))\s*$/
const CONTINUATION_HEAD_RE = /^(?:\|\||&&|(?:or|and)\b|\.)/
export const CLASS_DECL_RE =
  /^\s*(?:(?:export|public|final|abstract|open)\s+)*class\s+([A-Za-z_]\w*)/

/** Negation, alternation, ternary / null-coalescing and nested conditionals (grammar): a conjunct that is not positive. */
const NON_POSITIVE_CONJUNCT_RE = /\|\||!|\?\?|\?:|\s\?\s|\b(?:or|not|if|unless|else)\b/
const POSITIVE_GRANT_HEAD_RE = /^(?:\}\s*)?(?:return\s+|unless\s+)/

/**
 * De Morgan-safe positive conjunction: the guard line GRANTS only when every conjunct holds, so each conjunct (the role
 * check included) is required. Only the predicate's own returned value (`return a && b`, a bare final `a && b`) or an
 * `unless` deny (`raise X unless a && b`, `unless a && b` block) qualifies; an `if` deny (`if !admin && !owner: 403`,
 * `if !admin && cond: 403`) grants on `admin || owner` / `admin || !cond` and stays disjunctive, as does any negated,
 * alternative, ternary or null-coalescing conjunct. Ruby's `return a and b` is `(return a) and b`, so a returned
 * keyword `and` qualifies only in Python.
 */
export function isPositiveConjunctiveGrant(bare: string, language: PolicyLanguage): boolean {
  if (MODIFIER_RE.test(bare) && !/\sunless\s/.test(bare)) return false
  if (CONDITIONAL_HEAD_RE.test(bare) && !/^(?:\}\s*)?unless\b/.test(bare)) return false
  const cond = MODIFIER_RE.test(bare)
    ? bare.slice(bare.lastIndexOf(' unless ') + 8)
    : bare.replace(POSITIVE_GRANT_HEAD_RE, '').replace(/\s*(?:\bthen|\bdo|[:{;])\s*$/, '')
  const returned = /^(?:\}\s*)?return\b/.test(bare)
  const keywordAnd = /\band\b/.test(cond)
  if (!cond.includes('&&') && !keywordAnd) return false
  if (keywordAnd && returned && language !== 'python') return false
  return !NON_POSITIVE_CONJUNCT_RE.test(cond)
}

export const indentOf = (s: string): number => s.length - s.trimStart().length
export const wordsOf = (s: string): string[] => s.split(/[^A-Za-z0-9_$]+/).filter(Boolean)
export const stripStrings = (s: string): string => s.replace(/'[^']*'|"[^"]*"/g, "''")

export const live = (s: string | undefined): s is string =>
  !!s && !!s.trim() && !COMMENT_RE.test(s.trim())

/** Language-neutral handler declaration line of `symbol` nearest the guard line (comment lines never count). */
export function declLineOf(lines: readonly string[], symbol: string, near: number): number | null {
  let best: number | null = null
  lines.forEach((raw, i) => {
    const t = raw.trim()
    if (COMMENT_RE.test(t)) return
    const words = wordsOf(t)
    if (!words.includes(symbol) || !DECL_HEADS.has(words[0] ?? '')) return
    const ln = i + 1
    if (best === null || Math.abs(ln - near) < Math.abs(best - near)) best = ln
  })
  return best
}

/** 1-based body lines of the block a header line opens: every following line indented deeper (blank lines kept). */
export function blockLines(lines: readonly string[], header: number): number[] {
  const base = indentOf(lines[header - 1] ?? '')
  const out: number[] = []
  for (let i = header; i < lines.length; i += 1) {
    const s = lines[i] ?? ''
    if (s.trim() && indentOf(s) <= base) break
    if (live(s)) out.push(i + 1)
  }
  return out
}

/** The logical expression starting at a guard line, joined across operator / open-paren continuation lines. */
export function logicalLine(lines: readonly string[], line: number, last: number): string {
  let text = (lines[line - 1] ?? '').trim()
  for (let i = line; i < last; i += 1) {
    const next = (lines[i] ?? '').trim()
    if (!CONTINUES_RE.test(stripStrings(text)) && !CONTINUATION_HEAD_RE.test(next)) break
    text = `${text} ${next}`
  }
  return text
}

/** Name of the class a line sits in (nearest less-indented `class X` above it), else null. */
export function enclosingClass(lines: readonly string[], line: number): string | null {
  let ind = indentOf(lines[line - 1] ?? '')
  for (let i = line - 2; i >= 0; i -= 1) {
    const s = lines[i] ?? ''
    if (!s.trim() || indentOf(s) >= ind) continue
    const m = CLASS_DECL_RE.exec(s)
    if (m) return m[1]!
    ind = indentOf(s)
  }
  return null
}
