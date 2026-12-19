/**
 * Extraction-scoped, content-keyed memo of the audit scanners' pure TypeScript work: compiler parses
 * (`parseTsSource`) and dead-code masks (`memoizedMask`). One policy-model extraction reads every file through several
 * independent scanners (dead-code mask, unit structure, decorator spans, call-arg guards, principal provenance, guard
 * bodies, tRPC router keys, const role maps); inside `withAuditParseMemo` each distinct (script kind, text) pair is
 * parsed at most once and each distinct (syntax, text) pair masked at most once.
 *
 * Equivalence: a parse is a pure function of its text, script kind and declaration-file bit, so the key is exactly
 * that triple (never a hash: two keys are equal only when their texts are). Trees are always built with parent
 * pointers (a superset: callers that asked for none never read them), share one deterministic label per script kind
 * (no caller reads a memoized tree's `fileName`), and are never mutated by any caller. Names whose script kind or
 * declaration bit is not plainly `.ts` / `.tsx` key on the exact name instead (never shared across names).
 *
 * Heap: memoized trees are bounded by `DISCOVERY_PARSE_CEILINGS.auditParseMemoTextChars` source chars; past it a parse
 * is returned unmemoized (identical result, re-parsed by its next caller) and `audit_parse_memo_full` is logged once.
 *
 * Lifetime: tables exist only while the outermost `withAuditParseMemo` runs (the extraction is synchronous) and are
 * dropped in its `finally`; outside a scope every call parses / masks afresh with the caller's exact arguments.
 */
import ts from 'typescript-v6'
import { DISCOVERY_PARSE_CEILINGS } from '../../run-safety-budgets.ts'

interface AuditParseMemo {
  readonly trees: Map<string, ts.SourceFile>
  readonly masks: Map<string, string>
  /** Source chars of the memoized trees, bounded by `auditParseMemoTextChars`. */
  treeChars: number
  full: boolean
}
let active: AuditParseMemo | null = null

/** Run `run` with one parse / mask memo (re-entrant: a nested call joins the open scope); dropped when it returns. */
export function withAuditParseMemo<T>(run: () => T): T {
  if (active) return run()
  active = { trees: new Map(), masks: new Map(), treeChars: 0, full: false }
  try {
    return run()
  } finally {
    active = null
  }
}

/** The canonical script kind of a plain `.ts` / `.tsx` name (no declaration-file segment), else undefined. */
function plainKindOf(fileName: string, kind: ts.ScriptKind | undefined): ts.ScriptKind | undefined {
  if (fileName.slice(fileName.lastIndexOf('/') + 1).includes('.d.')) return undefined
  const byName = fileName.endsWith('.tsx')
    ? ts.ScriptKind.TSX
    : fileName.endsWith('.ts')
      ? ts.ScriptKind.TS
      : undefined
  const k = kind ?? byName
  return k === ts.ScriptKind.TS || k === ts.ScriptKind.TSX ? k : undefined
}

/** `ts.createSourceFile(fileName, text, Latest, setParentNodes, kind)`, memoized by content inside an open scope. */
export function parseTsSource(
  fileName: string,
  text: string,
  setParentNodes: boolean,
  kind?: ts.ScriptKind,
): ts.SourceFile {
  const memo = active
  if (!memo)
    return ts.createSourceFile(fileName, text, ts.ScriptTarget.Latest, setParentNodes, kind)
  const plain = plainKindOf(fileName, kind)
  const key =
    plain === undefined ? `name\0${fileName}\0${kind ?? ''}\0${text}` : `kind\0${plain}\0${text}`
  const hit = memo.trees.get(key)
  if (hit) return hit
  const sf =
    plain === undefined
      ? ts.createSourceFile(fileName, text, ts.ScriptTarget.Latest, true, kind)
      : ts.createSourceFile(
          plain === ts.ScriptKind.TSX ? 'source.tsx' : 'source.ts',
          text,
          ts.ScriptTarget.Latest,
          true,
          plain,
        )
  const cap = DISCOVERY_PARSE_CEILINGS.auditParseMemoTextChars
  if (memo.treeChars + text.length <= cap) {
    memo.treeChars += text.length
    memo.trees.set(key, sf)
  } else if (!memo.full) {
    memo.full = true // heap guard only: an unmemoized tree is re-parsed identically by its next caller
    console.warn(`[ts-parse-memo] audit_parse_memo_full ${JSON.stringify({ capChars: cap })}`)
  }
  return sf
}

/** `compute(text)` memoized by (`syntax`, `text`) inside an open scope; `compute` must be a pure function of both. */
export function memoizedMask(syntax: string, text: string, compute: () => string): string {
  const memo = active
  if (!memo) return compute()
  const key = `${syntax}\0${text}`
  const hit = memo.masks.get(key)
  if (hit !== undefined) return hit
  const out = compute()
  memo.masks.set(key, out)
  return out
}
