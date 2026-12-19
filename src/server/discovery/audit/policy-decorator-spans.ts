/**
 * Bracket-balanced decorator spans for the polyglot policy-model extractor (`policy-model-extractor.ts`). Language grammar only.
 *
 * A multi-line decorator argument (`@UseGuards(\n  AccessPolicyGuard({\n    flags: [..],\n  }),\n)`) carries `{` / `}` / `(`
 * lines that a line-shape lookback mistakes for statement ends, truncating the decorator group above a handler (its
 * `@Mutation` / `@Get` route decorator is lost) and its nested properties for handlers. These helpers scan by bracket balance
 * instead (strings and `//` comments stripped), bounded by `MAX_DECORATOR_SPAN_LINES`. TypeScript decorator argument spans
 * (`decoratorArgSpanLines`, `multiLineUseGuardsSpans`) are read from `Decorator` nodes of the `typescript-v6` AST, so a
 * commented-out or string-embedded `@UseGuards(` never opens a span.
 */
import ts from 'typescript-v6'
import { parseTsSource } from './ts-parse-memo.ts'
import {
  balancedSlice,
  enclosingSymbolAt,
  identifiersIn,
  type SymbolStyle,
} from './data-access-obligations.ts'
import { classRoutePrefix, namesNonVacuousGuard, stripStrings } from './policy-callee-guards.ts'
import type { GuardVerdictIndex } from './guard-body-liveness.ts'
import { canonicalRoleOperationKey } from './policy-schema-premises.ts'
import { POLICY_ENTITY_KEY_SCAN_LINES } from '../../core/budgets/run-safety-budgets-workload.ts'

// kovo-cap: physical:decorator-span-scan (one decorator argument list; a longer span is not a decorator, fail closed)
const MAX_DECORATOR_SPAN_LINES = 64
const DECORATOR_LINE_RE = /^\s*@[A-Za-z_$]/

/** Closers minus openers on one line (strings / `//` comments stripped): > 0 closes a span opened above. */
function bracketNet(line: string): number {
  let net = 0
  for (const ch of stripStrings(line)) {
    if (ch === ')' || ch === '}' || ch === ']') net += 1
    else if (ch === '(' || ch === '{' || ch === '[') net -= 1
  }
  return net
}

/** Line (0-based) closing the multi-line decorator argument span opened on `open`, or -1 when balanced / unbalanced. */
function spanClose(lines: readonly string[], open: number): number {
  let depth = bracketNet(lines[open] ?? '')
  if (depth >= 0) return -1
  for (let j = open + 1; j < lines.length && j - open <= MAX_DECORATOR_SPAN_LINES; j += 1) {
    depth += bracketNet(lines[j] ?? '')
    if (depth >= 0) return depth === 0 ? j : -1
  }
  return -1
}

/** One multi-line TypeScript decorator leading its line: opener / closer lines (0-based) and its callee name. */
interface TsDecoratorSpan {
  readonly open: number
  readonly close: number
  readonly callee: string | undefined
}
const tsSpanCache = new WeakMap<readonly string[], readonly TsDecoratorSpan[]>()
/**
 * Multi-line `@Decorator(..)` nodes of the TypeScript module `lines` (source order, nested spans dropped), each the first
 * token of its line and closing within `MAX_DECORATOR_SPAN_LINES` (a longer span is not a decorator, fail closed).
 */
function tsDecoratorSpans(lines: readonly string[]): readonly TsDecoratorSpan[] {
  const hit = tsSpanCache.get(lines)
  if (hit) return hit
  const sf = parseTsSource('decorators.ts', lines.join('\n'), true, ts.ScriptKind.TS)
  const out: TsDecoratorSpan[] = []
  const visit = (n: ts.Node): void => {
    if (ts.isDecorator(n)) {
      const at = sf.getLineAndCharacterOfPosition(n.getStart(sf)),
        close = sf.getLineAndCharacterOfPosition(n.getEnd()).line,
        e = n.expression,
        callee =
          ts.isCallExpression(e) && ts.isIdentifier(e.expression) ? e.expression.text : undefined
      const leads = (lines[at.line] ?? '').slice(0, at.character).trim() === ''
      if (
        leads &&
        close > at.line &&
        close - at.line <= MAX_DECORATOR_SPAN_LINES &&
        at.line > (out.at(-1)?.close ?? -1)
      )
        out.push({ open: at.line, close, callee })
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  tsSpanCache.set(lines, out)
  return out
}

/** Lines (0-based) strictly inside a multi-line TS `@Decorator(...)` argument span: after its opener line, through its closer. */
export function decoratorArgSpanLines(lines: readonly string[]): Uint8Array {
  const out = new Uint8Array(lines.length)
  for (const d of tsDecoratorSpans(lines)) for (let j = d.open + 1; j <= d.close; j += 1) out[j] = 1
  return out
}

/**
 * First line (0-based) of the decorator group above the declaration line `from`. When `balanced`, a line closing brackets opened above
 * (`}),` / `)`) joins the group only when its balanced span opens on a decorator line (`@UseGuards(`) below `floor`; any other
 * line is accepted by `plain` (the caller's line-shape rule) within `window` lines of `from` (span lines not counted).
 */
export function decoratorGroupStart(
  lines: readonly string[],
  from: number,
  floor: number,
  window: number,
  balanced: boolean,
  plain: (trimmed: string, line: number) => boolean,
): number {
  let deco = from,
    spanned = 0 // decorator span lines never count against the line-shape window
  while (deco > 0 && from - deco - spanned < window && deco - 1 > floor) {
    const t = (lines[deco - 1] ?? '').trim()
    if (balanced && bracketNet(t) > 0) {
      let depth = 0,
        k = deco - 1
      for (; k > floor && deco - 1 - k < MAX_DECORATOR_SPAN_LINES; k -= 1) {
        depth += bracketNet(lines[k] ?? '')
        if (depth <= 0) break
      }
      if (depth !== 0 || k <= floor || !DECORATOR_LINE_RE.test(lines[k] ?? '')) break
      spanned += deco - 1 - k
      deco = k
      continue
    }
    if (!plain(t, deco - 1)) break
    deco -= 1
  }
  return deco
}

/** One decorator span `lines[open..close]` joined onto one line (block and `//` comments stripped). */
const joinSpan = (lines: readonly string[], open: number, close: number): string =>
  lines
    .slice(open, close + 1)
    .map(l =>
      l
        .replace(/\/\*.*?\*\//g, ' ')
        .replace(/(?:^|\s)\/\/.*$/, '')
        .trim(),
    )
    .join(' ')

/** Complete multi-line TS `@UseGuards(...)` spans opening in `lines[from, to)`, each joined onto one line, keyed by its opener line. */
export function multiLineUseGuardsSpans(
  lines: readonly string[],
  from: number,
  to: number,
): { readonly line: number; readonly text: string }[] {
  return tsDecoratorSpans(lines)
    .filter(d => d.callee === 'UseGuards' && d.open >= from && d.open < to)
    .map(d => ({ line: d.open, text: joinSpan(lines, d.open, d.close) }))
}

/**
 * Every line of `lines[from, to)` as decorator text: a complete multi-line `@Decorator(\n ..\n)` span is joined onto its opener
 * line (its inner lines are never yielded again); any other line is yielded as-is.
 */
export function decoratorTexts(
  lines: readonly string[],
  from: number,
  to: number,
): { readonly line: number; readonly text: string }[] {
  const out: { line: number; text: string }[] = []
  for (let k = Math.max(0, from); k < to; k += 1) {
    const close = DECORATOR_LINE_RE.test(lines[k] ?? '') ? spanClose(lines, k) : -1
    out.push({ line: k, text: close > k ? joinSpan(lines, k, close) : (lines[k] ?? '') })
    if (close > k) k = close
  }
  return out
}

/**
 * Line-shape rule of a decorator group (method or class): decorator / attribute / blank lines, and for brace languages comment
 * lines plus continuation lines of a decorator argument list opened above (no statement end, no declaration).
 */
export function decoratorLineShape(
  lines: readonly string[],
  style: SymbolStyle,
  brace: boolean,
): (trimmed: string, line: number) => boolean {
  return (t, k) => {
    const decoAbove = lines.slice(Math.max(0, k - 11), k).some(x => /^\s*@/.test(x))
    const last = t.at(-1),
      endsStatement = last === ';' || last === '{' || last === '}'
    const continuation =
      decoAbove && !endsStatement && enclosingSymbolAt([t], 1, style).name === '(module)'
    const lead = t[0]
    return (
      lead === '@' ||
      lead === '#' ||
      t === '' ||
      (brace && (lead === '*' || lead === '/' || continuation))
    )
  }
}

/** First line (0-based) of the bracket-balanced decorator group above the class declaration on `classLine`. */
export function classDecoratorGroupStart(
  lines: readonly string[],
  classLine: number,
  brace: boolean,
  style: SymbolStyle = 'js',
): number {
  return decoratorGroupStart(
    lines,
    classLine,
    -1,
    24,
    brace,
    decoratorLineShape(lines, style, brace),
  )
}

/** Class route prefix (`@Controller(..)`, multi-line spans joined) of the class decorator group `lines[from, to)`. */
export function classDecoratorRoutePrefix(
  lines: readonly string[],
  from: number,
  to: number,
): string | undefined {
  for (const d of decoratorTexts(lines, from, to)) {
    const prefix = classRoutePrefix(d.text)
    if (prefix !== undefined) return prefix
  }
  return undefined
}

/**
 * Does a handler's own decorator group or its enclosing class's decorator group name a restricting guard whose body is not proven
 * vacuous (unresolved / unknown / non-admin)? Its restriction is unknown, so it is never a cleanly unguarded operation (fail closed).
 * `deco` / `start` are 1-based (first decorator line, declaration line).
 */
export function namesUnprovenGuard(
  lines: readonly string[],
  u: { readonly deco: number; readonly start: number; readonly cls?: string | undefined },
  index: GuardVerdictIndex,
): boolean {
  if (namesNonVacuousGuard(lines.slice(Math.max(0, u.deco - 1), u.start).join('\n'), index))
    return true
  const head = u.cls ? `class ${u.cls}` : ''
  const classIdx = head
    ? lines.findIndex(l => l.includes(head) && !isWordChar(l[l.indexOf(head) + head.length]))
    : -1
  if (classIdx < 0) return false
  return namesNonVacuousGuard(
    lines.slice(classDecoratorGroupStart(lines, classIdx, true), classIdx).join('\n'),
    index,
  )
}

interface SchemaPremiseLike {
  readonly kind: string
  readonly file: string
  readonly line: number
  readonly operationHint: string
  readonly requiredRoles: readonly string[]
}
/**
 * Does a handler unit carry its OWN privileged `schema_role_annotation` premise (a declarative NestJS access policy bound at
 * its declaration line, or a schema directive on its operation key)? Such a unit is role-guarded, never a weak-guard lead.
 */
export function ownSchemaPremiseMatcher(
  premises: readonly SchemaPremiseLike[],
  privRoles: (roles: readonly string[]) => string[],
): (u: {
  readonly file: string
  readonly start: number
  readonly routeHint?: string | undefined
}) => boolean {
  const own = premises.filter(
    p => p.kind === 'schema_role_annotation' && privRoles(p.requiredRoles).length > 0,
  )
  const at = new Set(own.map(p => `${p.file}:${p.line}`)),
    ops = new Set(own.map(p => p.operationHint))
  return u =>
    at.has(`${u.file}:${u.start}`) ||
    (u.routeHint !== undefined && ops.has(canonicalRoleOperationKey(u.routeHint)))
}

/** ASCII word character (`[A-Za-z0-9_]`). */
function isWordChar(ch: string | undefined): boolean {
  if (ch === undefined) return false
  const c = ch.charCodeAt(0)
  return (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95
}
/** JS identifier character (`[A-Za-z0-9_$]`). */
const isIdentChar = (ch: string | undefined): boolean => ch === '$' || isWordChar(ch)

/** Entity-key identifier by naming shape (`id`, `userId`, `team_id`, `orgID`, plurals): a convention, not a vocabulary. */
function isEntityKey(name: string): boolean {
  const n = name.endsWith('s') ? name.slice(0, -1) : name
  return n === 'id' || n.endsWith('_id') || n.endsWith('ID') || (n.length > 2 && n.endsWith('Id'))
}

/**
 * A parameter (optionally decorated WITH arguments, so never an argument-less injected `@X()` value) annotated with a
 * declared PascalCase type: an opaque client input object whose fields (possibly an entity key) are not visible here.
 */
const OPAQUE_INPUT_PARAM_RE = /(?:^|,)\s*(?:@[\w$]+\(\s*[^)\s][^)]*\)\s*)?[\w$]+\??\s*:\s*[A-Z]/

/**
 * Can the 1-based `[start, end]` handler's client select WHICH record it writes? Structural: the first parenthesised
 * group that is not a decorator argument list (its parameter list, or a tRPC `.input(..)` schema; an inline callback
 * group descends to the callback's own parameters) names an entity-key identifier or takes an opaque typed input object.
 * A handler whose visible input proves no entity key writes an implicit record (caller-bound or global) and is never the
 * over-permissive target of a privileged sibling group (fail closed).
 */
export function acceptsTargetInput(
  lines: readonly string[],
  start: number,
  end: number,
  onScanCut?: () => void,
): boolean {
  const from = Math.max(0, start - 1),
    stop = Math.min(lines.length, end)
  // A header longer than the cap whose parameter group never closes inside the window is a truncated scan: fail
  // closed (no target input) and report it via `onScanCut` (policy-model truncation), never silently.
  const cut = stop - from > POLICY_ENTITY_KEY_SCAN_LINES
  const text = lines.slice(from, Math.min(stop, from + POLICY_ENTITY_KEY_SCAN_LINES)).join('\n')
  const unclosed = (i: number): boolean => balancedSlice(text, i) === '' && text[i + 1] !== ')'
  for (let i = text.indexOf('('); i >= 0; i = text.indexOf('(', i + 1)) {
    if (cut && unclosed(i)) break
    let j = i
    while (j > 0 && isIdentChar(text[j - 1])) j -= 1
    if (text[j - 1] === '@') {
      i += balancedSlice(text, i).length + 1 // skip the whole decorator argument list
      continue
    }
    const group = balancedSlice(text, i),
      trimmed = group.trimStart(),
      inner = trimmed.startsWith('async') ? trimmed.slice('async'.length).trimStart() : trimmed
    const params = inner.startsWith('(') ? balancedSlice(inner, 0) : group
    return identifiersIn(params).some(isEntityKey) || OPAQUE_INPUT_PARAM_RE.test(params)
  }
  if (cut) onScanCut?.()
  return false
}
