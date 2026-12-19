/**
 * Language grammar primitives of the polyglot guard-anchor linkage (`cam-guard-polyglot-linkage.ts`, `layer: discovery`):
 * declaration heads, comments, boolean connectives, control-flow exits, indentation blocks and continuation joining of
 * Python / Ruby / Go / PHP / Java source lines, plus the syntax-IR reads (enclosing class, callee chains) that replace
 * retired line scanners. Grammar only: no role, guard or framework vocabulary.
 */
import type { PolicyLanguage } from './policy-model-types.ts'
import { walkDecl, walkStmts } from '../syntax/flow.ts'
import type { Decl, Expr, ParsedSyntaxFile } from '../syntax/polyglot-ir.ts'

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

/** Rust visibility (`pub fn`, `pub(crate) async fn`) is grammar: its declaration head starts at `fn` / `async`. */
export const declView = (file: string, ls: readonly string[]): readonly string[] =>
  file.endsWith('.rs') ? ls.map(unPub) : ls
function unPub(l: string): string {
  const t = l.trimStart()
  const close = t.startsWith('pub(') ? t.indexOf(')') : t.startsWith('pub') ? 2 : -1
  const rest = close < 0 ? '' : t.slice(close + 1)
  return rest.trimStart() === rest ? l : l.slice(0, l.length - t.length) + rest.trimStart()
}

/** The dotted identifier chain a callee spells (`http.Error`, `abort`), else null. */
export function chainOf(e: Expr): string | null {
  if (e.kind === 'ident') return e.name
  const o = e.kind === 'member' ? chainOf(e.object) : null
  return o === null || e.kind !== 'member' ? null : `${o}.${e.property}`
}

/**
 * Name of the innermost syntax-IR class whose span holds `line`, else null (`undefined`: unparsed, or `line` lies in a
 * parse-error region / unlowered file-level declaration that may hide the enclosing class header: fails closed).
 */
export function classAt(sf: ParsedSyntaxFile | null, line: number): string | null | undefined {
  const hidden = [
    ...(sf?.errorSpans ?? []),
    ...(sf?.decls ?? []).flatMap(d => (d.kind === 'opaque' ? [d.span] : [])),
  ]
  if (!sf || hidden.some(s => s.startLine <= line && line <= s.endLine)) return undefined
  const classes: Extract<Decl, { kind: 'type' }>[] = []
  const v = {
    expr: () => undefined,
    decl: (d: Decl) => void (d.kind === 'type' && d.form === 'class' && classes.push(d)),
  }
  for (const d of sf.decls) walkDecl(d, v)
  walkStmts(sf.topLevel, v)
  const holds = classes.filter(c => c.span.startLine <= line && line <= c.span.endLine)
  return holds.sort((a, b) => b.span.startOffset - a.span.startOffset)[0]?.name ?? null
}
